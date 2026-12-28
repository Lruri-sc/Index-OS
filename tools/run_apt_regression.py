#!/usr/bin/env python3
"""Run Index's real, offline apt regression on a disposable disk copy.

Run QEMU regressions serially. Example:
  python3 tools/run_apt_regression.py --smp 4 --logdir /tmp/index-apt-smp4

The existing /usr/bin/apt wrapper caps EL0 to one core during apt and restores
eight afterwards. --smp selects the boot topology, not apt's active core count.
No host rootfs tree, network device, external package download, or original-image write
is required. serial.log, preparation.log and result.json survive disk cleanup.
"""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid


ROOT = Path(__file__).resolve().parent.parent
PACKAGES = ("file", "jq", "nano", "less", "htop", "bc")
REQUIRED_STEPS = ("apt-update", "apt-install", "package-status", "jq", "bc", "dash", "sync")
REPO = "/apt-debian/srv/aptrepo"
SOURCES = "deb [trusted=yes] file:/srv/aptrepo jammy main\n"
FAULT = re.compile(r"\b(?:FAULT(?:LOOP)?|Unhandled|panic)\b|synchronous exception|\[(?:STACKGUARD|DBLFREE)\]", re.I)

GUEST_SCRIPT = r'''#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export TERM=linux DEBIAN_FRONTEND=noninteractive LC_ALL=C
failed=0
step() {
    label=$1
    shift
    printf '\n@MARK@ START %s\n' "$label"
    "$@"
    rc=$?
    printf '\n@MARK@ STEP %s rc=%s\n' "$label" "$rc"
    if [ "$rc" -ne 0 ]; then failed=1; fi
    return "$rc"
}
apt_offline() {
    /usr/bin/apt -o Dir::Etc::sourcelist=/etc/apt/index-regression.list \
        -o Dir::Etc::sourceparts=- -o Acquire::Retries=0 \
        -o APT::Update::Error-Mode=any "$@"
}
printf '\n@MARK@ BEGIN\n'
printf 'Using installed apt wrapper: EL0 capped to 1 during apt, restored to 8.\n'
if step apt-update apt_offline update; then
    step apt-install apt_offline -y --no-install-recommends install --reinstall file jq nano less htop bc
fi
step package-status /usr/bin/idxchroot /apt-debian /usr/bin/dash /index-apt-smoke.sh installed
step jq /usr/bin/idxchroot /apt-debian /usr/bin/dash /index-apt-smoke.sh jq
step bc /usr/bin/idxchroot /apt-debian /usr/bin/dash /index-apt-smoke.sh bc
step dash /usr/bin/idxchroot /apt-debian /usr/bin/dash /index-apt-smoke.sh dash
step sync /bin/sync
if [ "$failed" -eq 0 ]; then
    printf '\n@MARK@ RESULT PASS\n'
else
    printf '\n@MARK@ RESULT FAIL\n'
fi
'''

SMOKE_SCRIPT = r'''#!/usr/bin/dash
case "$1" in
    installed)
        for pkg in file jq nano less htop bc; do
            state=$(/usr/bin/dpkg-query -W -f='${Status}' "$pkg") || exit 1
            printf '%s: %s\n' "$pkg" "$state"
            [ "$state" = 'install ok installed' ] || exit 1
        done
        ;;
    jq)
        value=$(/usr/bin/jq -n '6 * 7') || exit 1
        printf 'jq: %s\n' "$value"
        [ "$value" = 42 ] || exit 1
        ;;
    bc)
        value=$(printf '6*7\n' | /usr/bin/bc) || exit 1
        printf 'bc: %s\n' "$value"
        [ "$value" = 42 ] || exit 1
        ;;
    dash)
        value=0
        for n in 6 12 24; do value=$((value + n)); done
        printf 'dash: %s\n' "$value"
        [ "$value" = 42 ] || exit 1
        ;;
    *) exit 2 ;;
esac
exit 0
'''


class InterruptedRun(Exception):
    def __init__(self, signum):
        self.signum = signum
        super().__init__(f"interrupted by signal {signum}")


def interrupt(signum, _frame):
    raise InterruptedRun(signum)


def quoted(path):
    """Quote for debugfs' command parser; subprocess never invokes a shell."""
    value = str(path)
    if "\n" in value or "\r" in value or "\0" in value:
        raise ValueError("debugfs paths must not contain control characters")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


class Disk:
    def __init__(self, executable, source, writable, log):
        self.executable, self.source, self.writable, self.log = executable, source, writable, log

    def command(self, command, write=False):
        image = self.writable if write else self.source
        if write and (image == self.source or os.path.samefile(image, self.source)):
            raise RuntimeError("refusing to modify the original image")
        args = [self.executable] + (["-w"] if write else []) + ["-R", command, str(image)]
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=60, check=True)
        self.log.write((f"{args!r}\n").encode() + result.stdout + result.stderr + b"\n")
        # debugfs can return zero even when an individual command fails. Reads
        # below validate structure, and every injected file is read back exactly.
        return result.stdout

    def preflight(self):
        wrapper = self.command("cat /usr/bin/apt").decode("utf-8")
        if not wrapper.startswith("#!/bin/sh") or "/usr/bin/apt-get" not in wrapper:
            raise RuntimeError("image has no expected /usr/bin/apt wrapper")
        if self.command("cat /apt-debian/etc/apt/sources.list").decode().strip() != SOURCES.strip():
            raise RuntimeError("image's sources.list is not the expected offline repository")
        index = self.command(f"cat {REPO}/dists/jammy/main/binary-arm64/Packages").decode()
        found = {}
        for paragraph in index.split("\n\n"):
            fields = dict(line.split(": ", 1) for line in paragraph.splitlines()
                          if ": " in line and not line.startswith(" "))
            name = fields.get("Package")
            if name not in PACKAGES:
                continue
            relative = PurePosixPath(fields["Filename"])
            if relative.is_absolute() or ".." in relative.parts:
                raise RuntimeError("repository contains an unsafe package filename")
            stat = self.command(f"stat {quoted(REPO + '/' + str(relative))}").decode()
            size = re.search(r"\bSize:\s+(\d+)", stat)
            if "Type: regular" not in stat or not size or size.group(1) != fields["Size"]:
                raise RuntimeError(f"missing or size-mismatched offline payload: {name}")
            found[name] = fields["Version"]
        if set(found) != set(PACKAGES):
            raise RuntimeError(f"offline repository lacks packages: {set(PACKAGES) - set(found)}")
        return {"packages": found, "apt_wrapper": wrapper}

    def inject(self, directory, name, destination, contents):
        host_file = directory / name
        host_file.write_text(contents)
        self.command(f"rm {quoted(destination)}", write=True)
        self.command(f"write {quoted(host_file)} {quoted(destination)}", write=True)
        # Read the modified copy without ever opening the original writable.
        result = subprocess.run([self.executable, "-R", f"cat {quoted(destination)}",
                                 str(self.writable)], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=60, check=True)
        if result.stdout != contents.encode():
            raise RuntimeError(f"debugfs readback failed for {destination}")


class Transcript:
    def __init__(self, marker, serial):
        self.marker, self.serial = marker, serial
        self.pending = b""
        self.steps = {}
        self.result = None
        self.fault_count = 0
        self.fault_lines = []

    def line(self, raw):
        line = raw.decode("utf-8", "replace").strip("\r\n")
        hits = len(FAULT.findall(line))
        self.fault_count += hits
        if hits and len(self.fault_lines) < 20:
            self.fault_lines.append(line)
        match = re.search(re.escape(self.marker) + r" STEP ([a-z-]+) rc=(\d+)\s*$", line)
        if match:
            self.steps[match[1]] = int(match[2])
            print(f"STEP {match[1]} rc={match[2]}", flush=True)
        match = re.search(re.escape(self.marker) + r" RESULT (PASS|FAIL)\s*$", line)
        if match:
            self.result = match[1]

    def feed(self, data):
        self.serial.write(data)  # unbuffered: retain output even if the run dies
        self.pending += data
        while b"\n" in self.pending:
            line, self.pending = self.pending.split(b"\n", 1)
            self.line(line)

    def finish(self):
        if self.pending:
            self.line(self.pending)
            self.pending = b""


def run_qemu(args, transcript, timeout, record):
    process = None
    started = time.monotonic()
    deadline = started + timeout
    heartbeat = started + 30
    try:
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, bufsize=0)
        record["qemu_pid"] = process.pid
        print(f"QEMU pid={process.pid}; total boot/test timeout={timeout}s", flush=True)
        while transcript.result is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"QEMU boot/test exceeded {timeout}s")
            ready, _, _ = select.select([process.stdout], [], [], min(0.25, remaining))
            if ready:
                data = os.read(process.stdout.fileno(), 65536)
                if not data:
                    raise RuntimeError(f"QEMU exited before final result (rc={process.poll()})")
                transcript.feed(data)
            if transcript.fault_count:
                raise RuntimeError("fault detected in serial output")
            if time.monotonic() >= heartbeat:
                print(f"RUNNING elapsed={time.monotonic() - started:.0f}s", flush=True)
                heartbeat = time.monotonic() + 30
    finally:
        if process is not None:
            # Only this Popen is ours. No process-name matching or global kills.
            try:
                if process.poll() is None:
                    process.kill()
            except ProcessLookupError:
                pass  # It exited between poll and kill; still reap our child.
            finally:
                record["qemu_returncode"] = process.wait()
            try:
                while True:
                    data = os.read(process.stdout.fileno(), 65536)
                    if not data:
                        break
                    transcript.feed(data)
            finally:
                process.stdout.close()
        transcript.finish()
        record["qemu_elapsed_seconds"] = round(time.monotonic() - started, 3)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--smp", type=int, default=1)
    parser.add_argument("--image", type=Path, default=ROOT / "build/ext2-jvm-26.img")
    parser.add_argument("--kernel", type=Path, default=ROOT / "build/Image")
    parser.add_argument("--logdir", type=Path, help="new or empty output directory (default: temporary directory)")
    parser.add_argument("--timeout", type=int, default=2400, help="total QEMU boot + test seconds (default: 2400)")
    parser.add_argument("--accel", choices=("tcg", "hvf"), default="tcg")
    parser.add_argument("--memory", default="1024M")
    parser.add_argument("--qemu", default=shutil.which("qemu-system-aarch64") or "/opt/homebrew/bin/qemu-system-aarch64")
    parser.add_argument("--debugfs", default=shutil.which("debugfs") or "/opt/homebrew/opt/e2fsprogs/sbin/debugfs")
    options = parser.parse_args()
    if options.smp < 1 or options.timeout < 1:
        parser.error("--smp and --timeout must be positive")
    source, kernel = options.image.resolve(), options.kernel.resolve()
    if not source.is_file() or not kernel.is_file():
        parser.error("--image and --kernel must be existing files")
    # Share the gate harness's lock for the complete preparation/run lifetime.
    lock = open('/private/tmp/index-qemu-regression.lock', 'a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        parser.error('another Index regression owns the QEMU test lock')
    logdir = options.logdir.resolve() if options.logdir else Path(tempfile.mkdtemp(prefix="index-apt-logs-"))
    logdir.mkdir(parents=True, exist_ok=True)
    if any(logdir.iterdir()):
        parser.error("--logdir must be empty to preserve earlier evidence")
    marker = "INDEX_APT_" + uuid.uuid4().hex
    record = {"result": "FAIL", "image": str(source), "kernel": str(kernel),
              "smp": options.smp, "accel": options.accel, "marker": marker,
              "apt_core_policy": "installed wrapper: idxcpus 1, then idxcpus 8",
              "kernel_sha256": hashlib.sha256(kernel.read_bytes()).hexdigest()}
    exit_code = 1
    old_signals = {sig: signal.signal(sig, interrupt) for sig in (signal.SIGINT, signal.SIGTERM)}
    print(f"PREPARE SMP={options.smp} accel={options.accel} logs={logdir}", flush=True)
    try:
        with tempfile.TemporaryDirectory(prefix="index-apt-disk-") as temporary:
            directory = Path(temporary)
            disk = directory / "testdisk.img"
            # copyfile never hard-links the source; only this private pathname is
            # subsequently passed to writable debugfs or QEMU.
            shutil.copyfile(source, disk)
            with (logdir / "preparation.log").open("wb", buffering=0) as log:
                filesystem = Disk(options.debugfs, source, disk, log)
                record["preflight"] = filesystem.preflight()
                filesystem.inject(directory, "guest.sh", "/index-apt-regression.sh",
                                  GUEST_SCRIPT.replace("@MARK@", marker))
                filesystem.inject(directory, "smoke.sh", "/apt-debian/index-apt-smoke.sh", SMOKE_SCRIPT)
                filesystem.inject(directory, "sources.list", "/apt-debian/etc/apt/index-regression.list", SOURCES)
                filesystem.inject(directory, "inittab", "/etc/inittab",
                                  "::sysinit:/bin/echo Index apt regression booting\n"
                                  "::sysinit:/bin/sh /index-apt-regression.sh\n")
            machine, cpu = (("virt,gic-version=2", "cortex-a72") if options.accel == "tcg"
                            else ("virt,gic-version=3", "host"))
            command = [options.qemu, "-M", machine, "-accel", options.accel, "-cpu", cpu,
                       "-m", options.memory, "-smp", str(options.smp), "-nographic",
                       "-monitor", "none", "-serial", "stdio", "-nic", "none",
                       "-drive", f"file={disk},if=none,id=hd0,format=raw,cache=directsync",
                       "-device", "virtio-blk-device,drive=hd0", "-kernel", str(kernel)]
            record["qemu_command"] = command
            with (logdir / "serial.log").open("wb", buffering=0) as serial:
                transcript = Transcript(marker, serial)
                try:
                    run_qemu(command, transcript, options.timeout, record)
                finally:
                    record.update(steps=transcript.steps, guest_result=transcript.result,
                                  fault_count=transcript.fault_count, fault_lines=transcript.fault_lines)
            if (transcript.result != "PASS" or transcript.fault_count or
                    any(transcript.steps.get(step) != 0 for step in REQUIRED_STEPS)):
                raise RuntimeError("missing/nonzero step, guest FAIL, or serial fault")
            record["result"] = "PASS"
            exit_code = 0
    except InterruptedRun as error:
        record["result"] = "FAIL"
        record["error"] = str(error)
        exit_code = 128 + error.signum
    except Exception as error:
        record["result"] = "FAIL"
        record["error"] = f"{type(error).__name__}: {error}"
        exit_code = 1
    finally:
        for sig, old_handler in old_signals.items():
            signal.signal(sig, old_handler)
        (logdir / "result.json").write_text(json.dumps(record, indent=2) + "\n")
        print(f"APT_REGRESSION {record['result']} faults={record.get('fault_count', 'unavailable')} "
              f"logs={logdir}", flush=True)
        if "error" in record:
            print(record["error"], file=sys.stderr, flush=True)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
