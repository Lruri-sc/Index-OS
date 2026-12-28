#!/usr/bin/env python3
"""End-to-end OpenSSH session check: `ssh host cmd` must finish on its own.

Boots the apt image (it starts `sshd -D -e` from /etc/inittab) with a SLIRP
port forward, then runs real `ssh crowley@guest '<cmd>'` sessions from the host:

  exit-now       `echo SSHOK-n`            -- the shell is gone almost at once
  exit-mid-poll  `echo SSHOK-n; sleep 1`   -- the shell exits while sshd-session
                                              sits in ppoll with SIGCHLD blocked
                                              in its process mask and unblocked
                                              only through ppoll's sigset

A session passes only if the ssh CLIENT exits 0 by itself (sshd sent
exit-status + CHANNEL_CLOSE, which needs the SIGCHLD reaper to have run) and the
marker came back. Then data goes through a session, both ways -- 256 KiB up to
a command that only starts reading two seconds later (`sleep 2; cat > file`),
and the same file back down -- and must arrive complete and byte-identical.
Afterwards a census session lists the guest's processes: the
sshd master reaps every finished sshd-session the same way, so a single zombie
means a SIGCHLD went missing.

The disk is a private copy; a throwaway ed25519 key is generated for the run and
installed as /etc/ssh/authorized_keys on that copy only (the user's own keys
are never used). Shares runtests.py's QEMU lock, kills only its own QEMU.

  python3 tools/run_ssh_session.py [--kernel K] [--image I] [--smp N]
                                   [--accel tcg|hvf] [--rounds R] [--logdir D]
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
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
QEMU = "/opt/homebrew/bin/qemu-system-aarch64"
DEBUGFS = "/opt/homebrew/opt/e2fsprogs/sbin/debugfs"
LOCK = "/private/tmp/index-qemu-regression.lock"
FAULT = re.compile(r"\b(?:FAULT(?:LOOP)?|Unhandled|panic)\b|synchronous exception|\[(?:STACKGUARD|DBLFREE)\]", re.I)
# The apt image's sshd binds :: first (that socket also takes IPv4 through
# v4-mapped addresses), so the 0.0.0.0 bind after it fails "Address in use".
LISTENING = re.compile(rb"Server listening on \S+ port 2222")
KINDS = (("exit-now", "echo SSHOK-{n}"),
         ("exit-mid-poll", "echo SSHOK-{n}; sleep 1"))


class Serial:
    """Non-blocking reader for QEMU's serial stdout, logged verbatim."""

    def __init__(self, process, log):
        self.process, self.log = process, log
        self.text = b""
        self.fault_lines = []
        self.pending = b""

    def pump(self, seconds):
        end = time.monotonic() + seconds
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return
            ready, _, _ = select.select([self.process.stdout], [], [], min(0.2, left))
            if not ready:
                continue
            data = os.read(self.process.stdout.fileno(), 65536)
            if not data:
                raise RuntimeError(f"QEMU exited (rc={self.process.poll()})")
            self.log.write(data)
            self.text += data
            self.pending += data
            *lines, self.pending = self.pending.split(b"\n")
            for line in lines:
                decoded = line.decode("utf-8", "replace").rstrip("\r")
                if FAULT.search(decoded) and len(self.fault_lines) < 20:
                    self.fault_lines.append(decoded)


def debugfs(image, command, write=False):
    args = [DEBUGFS] + (["-w"] if write else []) + ["-R", command, str(image)]
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=60, check=True).stdout


def install_key(disk, pub):
    dest = "/etc/ssh/authorized_keys"
    debugfs(disk, f"rm {dest}", write=True)
    debugfs(disk, f"write {pub} {dest}", write=True)
    for field, value in (("mode", "0100600"), ("uid", "0"), ("gid", "0")):
        debugfs(disk, f"sif {dest} {field} {value}", write=True)
    if debugfs(disk, f"cat {dest}") != Path(pub).read_bytes():
        raise RuntimeError("authorized_keys readback mismatch")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ssh(port, key, command, timeout, serial, stdin_bytes=None, raw=False, tty=False):
    args = ["ssh", "-F", "/dev/null", "-p", str(port), "-i", str(key),
            *(["-tt"] if tty else []),  # a terminal on the far side even though ours is a pipe
            "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=60",
            "-o", "KexAlgorithms=curve25519-sha256", "crowley@127.0.0.1", command]
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL if stdin_bytes is None else subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if stdin_bytes is not None:
        def feed():
            try:
                process.stdin.write(stdin_bytes)
                process.stdin.close()
            except OSError:
                pass  # the session ended early; the caller sees its exit status
        threading.Thread(target=feed, daemon=True).start()
    started = time.monotonic()
    out = b""
    err = b""
    while True:
        serial.pump(0.2)  # keep draining the guest console while we wait
        for stream in (process.stdout, process.stderr):
            ready, _, _ = select.select([stream], [], [], 0)
            if ready:
                chunk = os.read(stream.fileno(), 65536)
                if stream is process.stdout:
                    out += chunk
                else:
                    err += chunk
        if process.poll() is not None:
            out += process.stdout.read() or b""
            err += process.stderr.read() or b""
            return process.returncode, time.monotonic() - started, \
                (out if raw else out.decode("utf-8", "replace")), err.decode("utf-8", "replace")
        if time.monotonic() - started > timeout:
            process.kill()
            process.wait()
            return None, time.monotonic() - started, \
                (out if raw else out.decode("utf-8", "replace")), err.decode("utf-8", "replace")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--kernel", default=str(ROOT / "build/Image"))
    parser.add_argument("--image", default=str(ROOT / "build/ext2-jvm-26.img"))
    parser.add_argument("--smp", type=int, default=4)
    parser.add_argument("--accel", choices=("tcg", "hvf"), default="tcg")
    parser.add_argument("--memory", default="1024M")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--cmd-timeout", type=float, default=120.0)
    parser.add_argument("--boot-timeout", type=float, default=600.0)
    parser.add_argument("--logdir", default=None)
    options = parser.parse_args()

    kernel = Path(options.kernel).resolve(strict=True)
    image = Path(options.image).resolve(strict=True)
    logdir = Path(options.logdir or tempfile.mkdtemp(prefix="index-ssh-session-")).resolve()
    logdir.mkdir(parents=True, exist_ok=True)
    record = {"kernel": str(kernel), "kernel_sha256": hashlib.sha256(kernel.read_bytes()).hexdigest(),
              "image": str(image), "smp": options.smp, "accel": options.accel,
              "rounds": options.rounds, "sessions": [], "result": "FAIL"}

    lock = open(LOCK, "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("another Index regression owns the QEMU test lock")

    process = None
    exit_code = 1
    try:
        with tempfile.TemporaryDirectory(prefix="index-ssh-", dir="/private/tmp") as scratch:
            scratch = Path(scratch)
            disk = scratch / "disk.img"
            shutil.copyfile(image, disk)
            key = scratch / "id_ed25519"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "index-ssh-session",
                            "-f", str(key)], check=True)
            install_key(disk, f"{key}.pub")
            inittab = debugfs(disk, "cat /etc/inittab").decode()
            if "/usr/sbin/sshd" not in inittab:
                raise RuntimeError("image does not start sshd from /etc/inittab")
            port = free_port()
            machine, cpu = (("virt,gic-version=2", "cortex-a72") if options.accel == "tcg"
                            else ("virt,gic-version=3", "host"))
            command = [QEMU, "-M", machine, "-accel", options.accel, "-cpu", cpu,
                       "-m", options.memory, "-smp", str(options.smp), "-nographic",
                       "-monitor", "none", "-serial", "stdio",
                       "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{port}-:2222",
                       "-device", "virtio-net-pci,netdev=n0",
                       "-drive", f"file={disk},if=none,id=hd0,format=raw,cache=directsync",
                       "-device", "virtio-blk-device,drive=hd0", "-kernel", str(kernel)]
            record["qemu_command"] = command
            with (logdir / "serial.log").open("wb", buffering=0) as log:
                process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                           stderr=subprocess.STDOUT, bufsize=0)
                record["qemu_pid"] = process.pid
                print(f"BOOT pid={process.pid} smp={options.smp} accel={options.accel} port={port}",
                      flush=True)
                serial = Serial(process, log)
                started = time.monotonic()
                while not LISTENING.search(serial.text):
                    if time.monotonic() - started > options.boot_timeout:
                        raise TimeoutError("sshd never reported it was listening")
                    if serial.fault_lines:
                        raise RuntimeError("fault while booting")
                    serial.pump(0.5)
                print(f"SSHD listening after {time.monotonic() - started:.0f}s", flush=True)
                serial.pump(2)

                n = 0
                for _ in range(options.rounds):
                    for kind, template in KINDS:
                        n += 1
                        marker = f"SSHOK-{n}"
                        rc, elapsed, out, err = ssh(port, key, template.format(n=n),
                                                    options.cmd_timeout, serial)
                        ok = rc == 0 and marker in out
                        state = "PASS" if ok else ("HUNG" if rc is None else f"FAIL rc={rc}")
                        print(f"SESSION {n:2d} {kind:13s} {state:10s} {elapsed:6.1f}s", flush=True)
                        record["sessions"].append({"n": n, "kind": kind, "rc": rc, "ok": ok,
                                                   "seconds": round(elapsed, 1),
                                                   "stdout": out[-300:], "stderr": err[-300:]})

                # Data through a session, both ways. Up: to a command that
                # starts reading late, so everything on the way (sshd's channel,
                # the command's stdin) fills and has to wait. Down: the command
                # writes faster than the network takes it.
                payload = b"".join(hashlib.sha256(b"index-ssh-%d" % i).digest() for i in range(8192))
                transfers_ok = True
                rc, elapsed, out, err = ssh(port, key,
                                            "sleep 2; cat > /tmp/sshup.bin; wc -c < /tmp/sshup.bin; echo SSHUP-DONE",
                                            options.cmd_timeout, serial, stdin_bytes=payload)
                got = out.split()[0] if out.split() else "?"
                ok = rc == 0 and got == str(len(payload)) and "SSHUP-DONE" in out
                transfers_ok &= ok
                print(f"TRANSFER upload-late {'PASS' if ok else 'FAIL'} rc={rc} remote-bytes={got} "
                      f"sent={len(payload)} {elapsed:.1f}s", flush=True)
                record["upload"] = {"rc": rc, "ok": ok, "remote_bytes": got, "sent": len(payload),
                                    "seconds": round(elapsed, 1), "stderr": err[-300:]}
                rc, elapsed, outb, err = ssh(port, key, "cat /tmp/sshup.bin", options.cmd_timeout, serial, raw=True)
                ok = rc == 0 and outb == payload
                transfers_ok &= ok
                print(f"TRANSFER download    {'PASS' if ok else 'FAIL'} rc={rc} bytes={len(outb)} "
                      f"expected={len(payload)} identical={outb == payload} {elapsed:.1f}s", flush=True)
                record["download"] = {"rc": rc, "ok": ok, "bytes": len(outb), "expected": len(payload),
                                      "seconds": round(elapsed, 1), "stderr": err[-300:]}

                # Input through a TERMINAL while the program is not reading yet:
                # far more than the pty holds (4096 bytes) arrives during the
                # sleep, and sshd -- whose pty master is non-blocking -- has to
                # be told "not now" and wait, not "wrote nothing" (it takes 0
                # from write() for a failed write and closes the channel).
                # Printable text only: the terminal would act on control bytes.
                paste = b"".join(b"%05d the quick brown fox jumps over the lazy dog\n" % i for i in range(400))
                rc, elapsed, out, err = ssh(port, key,
                                            f"sleep 2; head -c {len(paste)} > /tmp/sshpty.txt; echo SSHPTY-DONE",
                                            options.cmd_timeout, serial, stdin_bytes=paste, tty=True)
                typed_ok = rc == 0 and "SSHPTY-DONE" in out
                rc2, elapsed2, outb, err2 = ssh(port, key, "cat /tmp/sshpty.txt", options.cmd_timeout, serial, raw=True)
                ok = typed_ok and rc2 == 0 and outb == paste
                transfers_ok &= ok
                print(f"TRANSFER tty-paste   {'PASS' if ok else 'FAIL'} rc={rc} session-done={typed_ok} "
                      f"remote-bytes={len(outb)} sent={len(paste)} identical={outb == paste} {elapsed:.1f}s", flush=True)
                record["paste"] = {"rc": rc, "ok": ok, "remote_bytes": len(outb), "sent": len(paste),
                                   "seconds": round(elapsed, 1), "stderr": err[-300:]}

                rc, elapsed, out, err = ssh(port, key, "sleep 2; ps -o pid,ppid,stat,comm",
                                            options.cmd_timeout, serial)
                rows = [line.split() for line in out.splitlines()[1:] if line.split()]
                zombies = [row for row in rows if len(row) >= 4 and row[2].startswith("Z")]
                census_ok = rc == 0 and len(rows) > 0 and not zombies
                print(f"CENSUS {'PASS' if census_ok else 'FAIL'} processes={len(rows)} "
                      f"zombies={len(zombies)} rc={rc} {elapsed:.1f}s", flush=True)
                for row in zombies:
                    print("  zombie: " + " ".join(row), flush=True)
                record["census"] = {"rc": rc, "processes": out, "zombies": len(zombies)}
                serial.pump(1)

                record["fault_lines"] = serial.fault_lines
                sessions_ok = all(s["ok"] for s in record["sessions"])
                if sessions_ok and census_ok and transfers_ok and not serial.fault_lines:
                    record["result"] = "PASS"
                    exit_code = 0
    except Exception as error:  # report, then fall through to cleanup
        record["error"] = f"{type(error).__name__}: {error}"
        print(record["error"], file=sys.stderr, flush=True)
    finally:
        if process is not None:
            try:
                if process.poll() is None:
                    process.kill()  # only our own QEMU; never by name
            except ProcessLookupError:
                pass
            record["qemu_returncode"] = process.wait()
        (logdir / "result.json").write_text(json.dumps(record, indent=2) + "\n")
        passed = sum(1 for s in record["sessions"] if s["ok"])
        print(f"SSH_SESSION_RESULT: {'GREEN' if exit_code == 0 else 'RED'} "
              f"sessions={passed}/{len(record['sessions'])} "
              f"transfers={sum(1 for k in ('upload', 'download', 'paste') if record.get(k, {}).get('ok'))}/3 "
              f"zombies={record.get('census', {}).get('zombies', 'n/a')} "
              f"faults={len(record.get('fault_lines', []))} logs={logdir}", flush=True)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
