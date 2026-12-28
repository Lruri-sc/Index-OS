#!/usr/bin/env python3
"""The login on the serial console, as somebody at the machine has it.

Boots the product image (getty on /dev/console from /etc/inittab) and types: log in as
crowley, see whose terminal it is, stop a command with Ctrl-C, put one aside with Ctrl-Z and
get it back, use the keys of the line discipline, paste, log out; log in again as student,
who gets the console and nothing else of root's; log out, and getty has it back. What a
session leaves behind does not get what the next one types, and what is said by several at
once comes out line by line. At the end `reboot` and `poweroff`: the machine begins anew with what
was written a moment before, and is off, its disk in good order. No suite test covers this: they all
run without a controlling terminal, and nobody but the machine at the other end sees what the serial
line carries.

  python3 run_console_login.py [--kernel K] [--image I] [--smp N] [--logdir D]
Last line: CONSOLE_LOGIN PASS|FAIL. Shares runtests.py's QEMU lock, kills only its own QEMU.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile
import time

QEMU = "/opt/homebrew/bin/qemu-system-aarch64"
E2FSCK = "/opt/homebrew/opt/e2fsprogs/sbin/e2fsck"
LOCK = "/private/tmp/index-qemu-regression.lock"
FAULT = re.compile(r"\b(?:FAULT(?:LOOP)?|Unhandled|panic)\b|synchronous exception|\[(?:STACKGUARD|DBLFREE)\]", re.I)


class Console:
    ASK = b"\x1b[6n"  # the shell asks where the cursor is, after every prompt, and does without an answer

    def __init__(self, process, log):
        self.p, self.log, self.text, self.seen, self.held = process, log, b"", 0, b""

    def pump(self, seconds):
        ready, _, _ = select.select([self.p.stdout], [], [], seconds)
        if ready:
            data = os.read(self.p.stdout.fileno(), 65536)
            if not data:
                raise RuntimeError(f"QEMU exited (rc={self.p.poll()})")
            self.log.write(data)
            data = (self.held + data).replace(self.ASK, b"")
            part = next((n for n in (3, 2, 1) if data.endswith(self.ASK[:n])), 0)  # the rest is still to come
            self.held = data[len(data) - part:]
            self.text += data[:len(data) - part]

    def type(self, data):
        self.seen = len(self.text)
        self.p.stdin.write(data)
        self.p.stdin.flush()

    def until(self, pattern, seconds):
        """What has come since the last typing, up to a match of `pattern`; None: it did not come."""
        end = time.monotonic() + seconds
        while True:
            new = self.text[self.seen:]
            found = re.search(pattern, new)
            if found:
                return new[:found.end()].decode("utf-8", "replace").replace("\r", "")
            if time.monotonic() >= end:
                return None
            self.pump(0.2)


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--kernel", default=str(root / "build/Image"))
    parser.add_argument("--image", default=str(root / "build/ext2-jvm-26.img"))
    parser.add_argument("--smp", type=int, default=4)
    parser.add_argument("--boot-timeout", type=float, default=600.0)
    parser.add_argument("--wait", type=float, default=60.0)
    parser.add_argument("--logdir", required=True)
    o = parser.parse_args()
    logdir = Path(o.logdir)
    logdir.mkdir(parents=True, exist_ok=True)
    kernel = Path(o.kernel).resolve(strict=True)
    lock = open(LOCK, "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("another Index regression owns the QEMU test lock")
    steps, n = [], 0

    def step(name, ok, detail=""):
        steps.append({"name": name, "ok": bool(ok), "detail": detail[-600:]})
        print(f"  {name:42s} {'ok' if ok else 'WRONG ' + repr(detail[-200:])}", flush=True)

    with tempfile.TemporaryDirectory(prefix="index-console-", dir="/private/tmp") as scratch:
        disk = Path(scratch) / "disk.img"
        shutil.copyfile(o.image, disk)
        command = [QEMU, "-M", "virt,gic-version=2", "-cpu", "cortex-a72", "-m", "1024M", "-smp", str(o.smp),
                   "-nographic", "-monitor", "none", "-serial", "stdio", "-netdev", "user,id=n0",
                   "-device", "virtio-net-pci,netdev=n0",
                   "-drive", f"file={disk},if=none,id=hd0,format=raw,cache=directsync",
                   "-device", "virtio-blk-device,drive=hd0", "-kernel", str(kernel)]
        with (logdir / "serial.log").open("wb", buffering=0) as log:
            process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, bufsize=0)
            print(f"BOOT pid={process.pid} smp={o.smp}", flush=True)
            c = Console(process, log)

            def run(line, seconds=o.wait):
                """Type a command; what it says, without the echo of the typing. None: no end."""
                # (The marks are sums, so that the echo, which may be folded, holds neither.)
                nonlocal n
                n += 1
                c.type(f"echo BEGIN-$((1000+{n})); {line}; echo END-$((1000+{n}))\n".encode())
                got = c.until(rb"END-%d\s" % (1000 + n), seconds)
                if got is None:
                    return None
                lines = got.split(f"BEGIN-{1000 + n}\n", 1)[-1].rsplit("END-", 1)[0].split("\n")
                return "\n".join(l for l in lines if not l.startswith("  loaded ")).strip()  # (the kernel's own)

            try:
                c.seen = 0
                step("getty asks", c.until(rb"login: ?$", o.boot_timeout) is not None, c.text.decode("utf-8", "replace"))
                c.type(b"crowley\n")
                step("crowley gets a shell", c.until(rb"[#$] $", o.wait) is not None, c.text.decode("utf-8", "replace"))
                got = run("id -u; tty; stat -c '%A %t,%T' /dev/console")
                step("root, on a terminal of its own", got is not None and got.startswith("0\n/dev/") and "crw" in got, str(got))
                got = run("ps | grep -c ' [b]usybox\\|[s]h$'; stty | head -1; cut -d' ' -f7 /proc/self/stat")
                step("stty, and a controlling terminal", got is not None and "speed" in got and not got.endswith("\n0"), str(got))
                # Ctrl-C ends what is running and not the shell
                c.type(b"sleep 100\n")
                time.sleep(2)
                t = time.monotonic()
                c.type(b"\x03")
                step("Ctrl-C ends a command", c.until(rb"[#$] $", 10) is not None and time.monotonic() - t < 10, c.text[-300:].decode("utf-8", "replace"))
                got = run("echo still here")
                step("and the shell goes on", got == "still here", str(got))
                # Ctrl-Z puts it aside, fg gets it back
                c.type(b"sleep 100\n")
                time.sleep(2)
                c.type(b"\x1a")
                step("Ctrl-Z stops one", c.until(rb"Stopped", 10) is not None, c.text[-300:].decode("utf-8", "replace"))
                got = run("jobs")
                step("jobs knows it", got is not None and "sleep 100" in got, str(got))
                c.type(b"fg\n")
                time.sleep(2)
                c.type(b"\x03")
                step("fg, and Ctrl-C ends it", c.until(rb"[#$] $", 10) is not None, c.text[-300:].decode("utf-8", "replace"))
                got = run("jobs; echo none")
                step("no job is left", got == "none", str(got))
                # pasted: everything at once, as fast as the line takes it
                words = "".join(chr(ord("a") + i % 26) for i in range(180))
                got = run(f"echo {words}")
                step("a long line, pasted", got == words, str(got))
                # (What is typed while a command runs is echoed at once, in the middle of what the command prints: into a file.)
                c.type(("".join(f"echo p{i} >> /tmp/twenty\n" for i in range(20)) + "echo all-$((19+1))\n").encode())
                c.until(rb"\nall-20\s", 30)
                c.until(rb"[#$] $", 10)
                got = run("cat /tmp/twenty")
                step("twenty commands, pasted", got is not None and got.split() == [f"p{i}" for i in range(20)], str(got))
                # what a line can be edited with, and Ctrl-D for its end
                def into_cat(name, data, wait=2.0):
                    """Type into `cat > name`, then Ctrl-D: is the prompt back?"""
                    c.type(f"cat > {name}\n".encode())
                    time.sleep(1)
                    c.type(data)
                    time.sleep(wait)
                    c.type(b"\x04")
                    return c.until(rb"[#$] $", 10) is not None

                back = into_cat("/tmp/pasted", b"0123456789abcdef\n" * 12)
                step("Ctrl-D ends the input", back, c.text[-300:].decode("utf-8", "replace"))
                if not back:
                    c.type(b"\x03")
                    c.until(rb"[#$] $", 10)
                got = run("sort -u /tmp/pasted; wc -l < /tmp/pasted")
                step("twelve lines, pasted into cat", got is not None and got.split() == ["0123456789abcdef", "12"], str(got))
                run("stty iexten")  # (busybox's getty leaves it out, and without it Ctrl-W is a letter like any other)
                into_cat("/tmp/edited", b"wrong\x15right\none two\x17three\nab\x7fc\n")
                got = run("cat /tmp/edited")
                step("Ctrl-U, Ctrl-W and the erase key", got == "right\none three\nac", str(got))
                into_cat("/tmp/much", b"".join(b"%05d the quick brown fox jumps over the lazy dog, and that is a line\n" % i for i in range(300)), 6.0)
                got = run("wc -l < /tmp/much; cut -c7- /tmp/much | sort -u | wc -l; sort -c /tmp/much && tail -1 /tmp/much | cut -c-5")
                step("300 lines, pasted: 22 thousand bytes", got is not None and got.split() == ["300", "1", "00299"], str(got))
                # typed while nobody reads
                c.type(b"sleep 4\n")
                time.sleep(1)
                c.type("".join(f"echo ahead{i}\n" for i in range(60)).encode())
                got = c.until(rb"\nahead59\s", 40)
                step("sixty commands, typed ahead", got is not None and
                     re.findall(r"^ahead(\d+)$", got.replace("\r", ""), re.M) == [str(i) for i in range(60)], c.text[-600:].decode("utf-8", "replace"))
                c.until(rb"[#$] $", 10)
                c.type(b"sleep 100\n")
                time.sleep(2)
                t = time.monotonic()
                c.type(b"\x1c")
                step("Ctrl-\\ ends a command", c.until(rb"[#$] $", 10) is not None and time.monotonic() - t < 10, c.text[-300:].decode("utf-8", "replace"))
                c.type(b"\x03")  # (should it go on: it does not go on here)
                c.until(rb"[#$] $", 10)
                # (SIGTERM waits until it goes on: only SIGKILL and SIGCONT do anything to a process that is stopped.)
                got = run("cat & sleep 1; jobs; kill %1; sleep 1; jobs; bg %1; wait; jobs")
                step("a job in the background may not read", got is not None and got.count("topped (tty input)") == 2 and "Terminated" in got, str(got))
                got = run("stty size; stty rows 40 cols 100; stty size; stty rows 24 cols 80")
                step("the size of the window", got == "24 80\n40 100", str(got))
                got = run("echo hello | tee /dev/tty | wc -c")
                step("writing to /dev/tty by its own number", got is not None and sorted(got.split()) == ["6", "hello"], str(got))
                got = run("(sleep 1; echo late) & sleep 3; echo early", 30)
                step("a job in the background may write", got is not None and "late" in got and "early" in got, str(got))
                # Everybody at once: four loops, and a program that has the kernel say something each time.
                got = run("for j in a b c d; do (i=0; while [ $i -lt 150 ]; do echo $j$j$j$j-$i-$j$j$j$j$j$j$j$j$j$j$j$j$j$j$j$j; i=$((i+1)); done) & done; "
                          "idxchroot /apt-debian /usr/bin/perl -e 'for (1..200) { syscall(999) }'; wait", 120)
                said = [l for l in (got or "").split("\n") if l and "Done" not in l and not re.match(r"\[\d+\] \d+$", l)]
                want = [f"{j * 4}-{i}-{j * 16}" for j in "abcd" for i in range(150)] + ["[Index] ENOSYS syscall 999"] * 200
                odd = [l for l in said if l not in set(want)]
                step("800 lines at once, each of them whole", sorted(said) == sorted(want), f"{len(said)} lines, odd ones {odd[:6]}")
                run("echo for the console alone 4711")
                got = run("echo secret > /tmp/roots; chmod 600 /tmp/roots; stat -c %a /tmp/roots")
                step("a file of root's", got == "600", str(got))
                # Somebody who goes on after the end of the session, with the console open.
                got = run("rm -f /tmp/stolen; setsid sh -c 'exec 5</dev/console; echo here > /tmp/waits; sleep 5; cat <&5 > /tmp/stolen' > /dev/null 2>&1 & sleep 2; cat /tmp/waits")
                step("one stays behind", got is not None and got.endswith("here"), str(got))
                c.type(b"exit\n")
                step("exit brings getty back", c.until(rb"login: ?$", o.wait) is not None, c.text[-300:].decode("utf-8", "replace"))
                time.sleep(6)
                # an ordinary user
                c.type(b"student\n")
                step("student gets a shell", c.until(rb"[#$] $", o.wait) is not None, c.text[-300:].decode("utf-8", "replace"))
                got = run("id -u; stat -c '%A %u' /dev/console")
                step("whose console it is now", got is not None and re.fullmatch(r"(\d+)\ncrw\S+ \1", got) and not got.startswith("0"), str(got))
                got = run("ls -l /tmp/stolen | tr -s ' ' | cut -d' ' -f5; ps | grep -c '[c]at'")
                step("nobody else read what was typed", got == "0\n0", str(got))
                got = run("(cat /proc/kmsg; dmesg) 2>/dev/null | grep -c 'for the console [a]lone'")
                step("nor is it in the kernel's log", got is not None and got.split("\n")[-1] == "0", str(got))
                got = run("cat /tmp/roots; echo x > /etc/passwd; echo rc=$?")
                step("root's files are not", got is not None and "secret" not in got and got.count("ermission denied") == 2 and "rc=1" in got, str(got))
                c.type(b"sleep 100\n")
                time.sleep(2)
                c.type(b"\x03")
                step("Ctrl-C works for them, too", c.until(rb"[#$] $", 10) is not None, c.text[-300:].decode("utf-8", "replace"))
                c.type(b"exit\n")
                step("getty again", c.until(rb"login: ?$", o.wait) is not None, c.text[-300:].decode("utf-8", "replace"))
                c.type(b"crowley\n")
                c.until(rb"[#$] $", o.wait)
                got = run("id -u; stat -c %u /dev/console")
                step("and the console is root's again", got == "0\n0", str(got))
                # The end of the machine, as init brings it about. (Nobody says sync here.)
                c.type(b"echo kept-$((4700+11)) > /root-kept; busybox reboot\n")
                got = c.until(rb"Requesting system reboot[\s\S]*login: ?$", o.boot_timeout)
                step("reboot: getty asks again", got is not None and got.count("\nIndex booting") == 1 and "machine begins anew" in got, c.text[-600:].decode("utf-8", "replace"))
                c.type(b"crowley\n")
                c.until(rb"[#$] $", o.wait)
                got = run("cat /root-kept; rm /root-kept; cut -d. -f1 /proc/uptime; cat /proc/index_resources | grep -c .")
                step("what was written before it is there", got is not None and got.startswith("kept-4711\n") and int(got.split("\n")[1]) < o.boot_timeout, str(got))
                run("echo last-$((4700+12)) > /root-kept")
                c.type(b"busybox poweroff\n")
                try:
                    c.until(rb"nobody says this", o.wait)
                    step("poweroff: the machine is off", False, c.text[-600:].decode("utf-8", "replace"))
                except RuntimeError:
                    code = process.wait(10)
                    step("poweroff: the machine is off", code == 0 and b"machine is switched off" in c.text[c.seen:], f"rc={code} " + c.text[-600:].decode("utf-8", "replace"))
                    fsck = subprocess.run([E2FSCK, "-fn", str(disk)], capture_output=True, text=True, env={"LC_ALL": "C"})
                    kept = subprocess.run([E2FSCK.replace("e2fsck", "debugfs"), "-R", "cat /root-kept", str(disk)], capture_output=True, text=True, env={"LC_ALL": "C"})
                    step("and its disk is in good order", fsck.returncode == 0 and kept.stdout == "last-4712\n", f"rc={fsck.returncode} {fsck.stdout[-400:]} {kept.stdout!r}")
            except (RuntimeError, BrokenPipeError) as error:
                step("the machine runs on", False, str(error))
            finally:
                process.kill()
                process.wait()
            faults = [line for line in c.text.decode("utf-8", "replace").splitlines() if FAULT.search(line)]
    ok = not faults and bool(steps) and all(s["ok"] for s in steps)
    (logdir / "result.json").write_text(json.dumps({
        "kernel_sha256": hashlib.sha256(kernel.read_bytes()).hexdigest(), "smp": o.smp, "steps": steps,
        "faults": faults[:20], "result": "PASS" if ok else "FAIL"}, indent=1, ensure_ascii=False))
    print(f"CONSOLE_LOGIN {'PASS' if ok else 'FAIL'} steps={sum(s['ok'] for s in steps)}/{len(steps)} faults={len(faults)}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
