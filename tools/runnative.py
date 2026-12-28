#!/usr/bin/env python3
"""Boot one Index-ABI ELF as /sbin/init and require its '<NAME> PASS' marker.

Usage: runnative.py SMP KERNEL PROGRAM [MARKER]

The ext2 regression shell is a Linux-ABI process and intentionally cannot exec
an Index-ABI image.  This runner copies the ext2 test disk, replaces /sbin/init
in that private copy, and lets the boot CPU launch the program directly.  It
judges the serial transcript without touching any other QEMU process.
"""

import fcntl
import hashlib
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
QEMU = "/opt/homebrew/bin/qemu-system-aarch64"
DEBUGFS = "/opt/homebrew/opt/e2fsprogs/sbin/debugfs"
FAULT = re.compile(r"FAULT|Unhandled|panic|KERNEL PANIC|synchronous exception|\[(?:STACKGUARD|DBLFREE)\]")

# Programs whose own children fault ON PURPOSE (keyed by the ELF's stem). Their
# expected fault lines are removed before the signature scan, and the number of
# such lines must match exactly -- so a missing or an extra fault still fails
# the stage, as does any other fault signature. Mirrors runtests.py's `sigstat`
# exemption, but pinned to the precise event: a null-address data abort of the
# Index-ABI program under test (installed as /sbin/init) with no mm.
EXPECTED_FAULTS = {
    "segvwait": (
        re.compile(r"\[EL0 FAULT\] ESR 0x[0-9a-f]+ ELR 0x[0-9a-f]+ FAR 0x0000000000000000 "
                   r"pid \d+ name /sbin/init abi=0 started=1 mmnull=1 [^\r\n]*"),
        2,
    ),
}


def main() -> int:
    if len(sys.argv) not in (4, 5):
        raise SystemExit(__doc__)
    smp = int(sys.argv[1])
    kernel = Path(sys.argv[2]).resolve(strict=True)
    program = Path(sys.argv[3]).resolve(strict=True)
    marker = sys.argv[4] if len(sys.argv) == 5 else program.stem.upper() + " PASS"
    timeout = int(os.environ.get("PER_TEST_TIMEOUT", "300"))
    source = Path(os.environ.get("EXT2_IMAGE", ROOT / "build/ext2.img")).resolve(strict=True)
    log_dir = Path(os.environ.get("LOG_DIR", ROOT / "tools")).resolve()
    log_dir.mkdir(parents=True, exist_ok=True)

    lock = open("/private/tmp/index-qemu-regression.lock", "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("another Index regression owns the QEMU test lock")

    with tempfile.TemporaryDirectory(prefix="index-native-", dir="/private/tmp") as tmp:
        disk = Path(tmp) / "native.img"
        shutil.copyfile(source, disk)
        subprocess.run(
            [DEBUGFS, "-w", "-R", "rm /sbin/init", str(disk)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [DEBUGFS, "-w", "-R", f"write {program} /sbin/init", str(disk)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        args = [
            QEMU, "-M", "virt,gic-version=2", "-cpu", "cortex-a72",
            "-m", "1024M", "-smp", str(smp), "-display", "none",
            "-serial", "stdio", "-monitor", "none",
            "-drive", f"file={disk},if=none,id=hd0,format=raw,cache=directsync",
            "-device", "virtio-blk-device,drive=hd0", "-kernel", str(kernel),
        ]
        digest = hashlib.sha256(kernel.read_bytes()).hexdigest()
        print(f"START NATIVE SMP={smp} SHA256={digest}", flush=True)
        print("RUN native /sbin/init", flush=True)
        p = subprocess.Popen(
            args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, bufsize=0,
        )
        transcript = bytearray()
        passed = False
        failed = False
        fault = False
        deadline = time.monotonic() + timeout
        log_path = log_dir / f"native-smp{smp}.full.log"
        try:
            with log_path.open("wb", buffering=0) as log:
                while time.monotonic() < deadline:
                    ready, _, _ = select.select(
                        [p.stdout], [], [], min(0.25, max(0, deadline - time.monotonic()))
                    )
                    if ready:
                        chunk = os.read(p.stdout.fileno(), 65536)
                        if not chunk:
                            if p.poll() is not None:
                                break
                            continue
                        log.write(chunk)
                        transcript.extend(chunk)
                        text = transcript.decode("utf-8", "replace")
                        if marker in text:
                            passed = True
                            break
                        if re.search(r"\b[A-Z0-9_]+ FAIL[^\r\n]*[\r\n]", text):
                            failed = True
                            break
                        if "init returned; falling back to Necessarius." in text:
                            failed = True
                            break
                    if p.poll() is not None:
                        break
        finally:
            if p.poll() is None:
                p.kill()
            p.wait()

        # Judge faults ONCE, over the complete transcript: scanning growing
        # prefixes could see half of an expected fault line and latch a false
        # positive. (For programs with no allowance this is equivalent to the
        # old per-chunk scan -- a signature present in a prefix is present here.)
        text = transcript.decode("utf-8", "replace")
        expected_note = ""
        expected = EXPECTED_FAULTS.get(program.stem)
        if expected is not None:
            pattern, want = expected
            seen = len(pattern.findall(text))
            text = pattern.sub("", text)
            if seen != want:
                expected_note = f", expected {want} intentional fault line(s) but saw {seen}"
        fault = bool(FAULT.search(text))
        if passed and not fault and not expected_note:
            print(f"RESULT native PASS ({marker})", flush=True)
            print("faults: NONE", flush=True)
            print("NATIVE_GATE_RESULT: GREEN", flush=True)
            return 0
        reason = "FAIL marker" if failed else "timeout/early-exit"
        if fault:
            reason += ", fault signature"
        reason += expected_note
        print(f"RESULT native FAIL ({reason})", flush=True)
        print("NATIVE_GATE_RESULT: RED", flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())
