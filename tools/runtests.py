#!/usr/bin/env python3
"""Index QEMU suite: runtests.py SMP EXT2_IMAGE [test1,test2,...].

Boot a test script from a private disk copy, avoiding serial-input stalls.
KERNEL overrides build/Image; LOG_DIR keeps live serial/results; timeout >=300s.
Only this harness's own QEMU process is stopped. Run suites serially.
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
GATE = ["vethtcp", "shmsplit", "eintrkill", "eintrread", "restartread", "xfsz", "ppollintr", "ppollmask", "sigdisp", "nssleep", "waitsem", "waitintr",
        "v6tcpw", "v6tcp", "renamedir", "ptracecow", "elfguard", "ftrunc", "ovldir",
        "cxx_audit", "jobstop", "shmleak", "cpustop", "killleak", "dirx", "trunczero", "ptysig", "clonefd", "clonesig",
        "sigrest", "userstr", "clonelife", "scmtest", "chanspsc", "ptyspsc",
        "nsrace", "antspsc", "anttcp", "bsleepreview", "b_wait_review", "csignalfd", "csigsuspend", "csuspendtrace", "csigtimedwait", "ctimedtrace", "ctimedexit", "cptracereturn", "cchildwait", "cchildtrace", "cchildintr",
        "dtgclone", "dtgexit", "yieldfair", "sigframefail", "dtgexec",
        "rocopy", "uarace", "futextime", "unixsr", "pageprot", "sigctx", "fdflags", "filepos", "openfile", "fileperm", "sigsend", "tcpsock", "tcpflow", "pipefit", "sockfull", "eintrsure", "tcpclose", "filelock", "trifles", "writeall", "namedpipe", "ptimer", "nbconnect", "idlewake", "polltime", "tcporder", "smpsleep", "largefile", "rnsafe", "socktimeo", "sigready", "busywake", "tmplink", "epedge", "ttymin", "evcount", "epwatch", "tfdtime", "idleclaim", "idleclock", "ttycanon", "ttyecho", "ttyflow", "pollargs", "pollleft", "sockinfo", "peercred", "msgio", "sockbatch", "sockname", "bigrange", "maprace", "diskrace", "trespass", "pathways", "ctty", "ptracestep", "mapcalls", "ownspace", "clockread", "nestsock", "mapshare", "tracebusy", "stillwait", "exitorder", "hangup", "crowd", "manynames", "ttyjobs", "execargs", "fdnames", "staticpie", "cputime", "proctell", "sysvipc", "identity", "reach", "endymion", "traps", "sockfile", "sigshare", "tracewait", "railgun", "links", "bigfile", "evenly", "wakes", "atonce", "rumour", "plenty", "fdtable", "courier", "manymaps", "thousands", "inkwell", "hungry", "puppet", "chance", "keepsword", "napping", "pinned"]
INFO = ["sigstat"]
# The kernel recovered from a fault it took on user memory inside a system call
# and failed the call with EFAULT ("[UACCESS] ..."). Every validated path
# refuses a bad buffer before touching it, so in any other test this line means
# a system call that stores into user memory without checking it first: RED.
# These tests provoke it on purpose (a sibling thread remaps the buffer).
UACCESS_EXPECTED = {"uarace"}
# Children of this test die of an exception nobody handles, exactly so many of them, and each leaves
# one "[EL0 FAULT]" line. One more or one less is a kernel fault like any other.
DEATHS_EXPECTED = {'traps': 7}
QEMU = "/opt/homebrew/bin/qemu-system-aarch64"
DEBUGFS = "/opt/homebrew/opt/e2fsprogs/sbin/debugfs"
E2FSCK = "/opt/homebrew/opt/e2fsprogs/sbin/e2fsck"


def host_fsck(disk):
    """`e2fsck -fn` on the disk the guest just used: (returncode, problem lines).

    An independent implementation's verdict on everything the suite did to the
    filesystem. It found two long-standing bugs the first time it was asked:
    freed inodes never got an i_dtime, and directory entries carried a file-type
    byte on volumes without the filetype feature.
    """
    env = dict(os.environ, LC_ALL="C", LANG="C")
    r = subprocess.run([E2FSCK, "-fn", str(disk)], stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, env=env)
    lines = [ln for ln in r.stdout.decode("utf-8", "replace").splitlines()
             if ln and not ln.startswith(("Pass ", "e2fsck ")) and "files (" not in ln]
    return r.returncode, lines


def main():
    if len(sys.argv) not in (3, 4):
        raise SystemExit(__doc__)
    smp = int(sys.argv[1])
    source = Path(sys.argv[2]).resolve(strict=True)
    gate, info = GATE[:], INFO[:]
    if len(sys.argv) == 4 and sys.argv[3]:
        gate = [t for t in sys.argv[3].split(',') if t]
        info = []
    tests = gate + info
    if not tests or any(not re.fullmatch(r'[A-Za-z0-9_]+', t) for t in tests):
        raise SystemExit('invalid test name')
    kernel = Path(os.environ.get('KERNEL', ROOT / 'build/Image')).resolve(strict=True)
    log_dir = Path(os.environ.get('LOG_DIR', ROOT / 'tools')).resolve()
    log_dir.mkdir(parents=True, exist_ok=True)
    per_test = int(os.environ.get('PER_TEST_TIMEOUT', '300'))
    # One lock across standalone invocations as well as an outer SMP loop.
    lock = open('/private/tmp/index-qemu-regression.lock', 'a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit('another Index regression owns the QEMU test lock')
    with tempfile.TemporaryDirectory(prefix='index-suite-', dir='/private/tmp') as scratch:
        scratch = Path(scratch)
        disk = scratch / 'test.img'
        shutil.copyfile(source, disk)
        script = scratch / 'suite.sh'
        lines = ['#!/bin/sh', 'sleep 2', 'echo INDEX-SUITE-READY']
        for t in tests:
            lines += [f'echo INDEX-TEST-START-{t}', f'/bin/{t}',
                      f'echo INDEX-TEST-END-{t}-$?']
        # What was written last is still in memory, as on Linux: the host wants all of it.
        lines += ['sync', 'echo INDEX-SUITE-DONE']
        script.write_text('\n'.join(lines) + '\n')
        inittab = scratch / 'inittab'
        inittab.write_text('::sysinit:/bin/echo Index regression boot\n'
                           '::sysinit:/bin/sh /index-suite.sh\n')
        for local, guest in ((script, '/index-suite.sh'), (inittab, '/etc/inittab')):
            subprocess.run([DEBUGFS, '-w', '-R', f'rm {guest}', str(disk)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            subprocess.run([DEBUGFS, '-w', '-R', f'write {local} {guest}', str(disk)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
            check = subprocess.run([DEBUGFS, '-R', f'cat {guest}', str(disk)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
            if check.stdout != local.read_bytes():
                raise RuntimeError(f'debugfs readback failed: {guest}')
        args = [QEMU, '-M', 'virt,gic-version=2', '-cpu', 'cortex-a72', '-m', '1024M',
                '-smp', str(smp), '-display', 'none', '-serial', 'stdio', '-monitor', 'none',
                '-drive', f'file={disk},if=none,id=hd0,format=raw,cache=directsync',
                '-device', 'virtio-blk-device,drive=hd0', '-kernel', str(kernel)]
        results = {}
        faults = []
        deaths = {}
        current = None
        deadline = time.monotonic() + 120
        buf = b''
        test_output = ''
        done = False
        with (log_dir / f'smp{smp}.full.log').open('wb', buffering=0) as log:
            p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, bufsize=0)
            print(f'START SMP={smp} pid={p.pid} SHA256={hashlib.sha256(kernel.read_bytes()).hexdigest()}', flush=True)
            try:
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([p.stdout], [], [], min(0.3, max(0, deadline-time.monotonic())))
                    if ready:
                        chunk = os.read(p.stdout.fileno(), 65536)
                        if not chunk:
                            if p.poll() is not None:
                                break
                            continue
                        log.write(chunk)
                        buf += chunk
                        while b'\n' in buf:
                            raw, buf = buf.split(b'\n', 1)
                            line = raw.decode('utf-8', 'replace').rstrip('\r')
                            if line == 'INDEX-SUITE-READY':
                                deadline = time.monotonic() + 30
                            start = re.fullmatch(r'INDEX-TEST-START-(\w+)', line)
                            end = re.fullmatch(r'INDEX-TEST-END-(\w+)-(\d+)', line)
                            if start:
                                current = start.group(1)
                                test_output = ''
                                deadline = time.monotonic() + per_test
                                print(f'RUN {current}', flush=True)
                            elif end:
                                t, rc = end.group(1), int(end.group(2))
                                passed = re.search(rf'\b{re.escape(t.upper())} PASS\b', test_output)
                                result = 'PASS' if rc == 0 and (passed or t == 'cxx_audit') else f'FAIL (exit={rc})'
                                results[t] = result
                                print(f'RESULT {t} {result}', flush=True)
                                current = None
                                deadline = time.monotonic() + 30
                            elif line == 'INDEX-SUITE-DONE':
                                done = True
                            if current:
                                test_output += line + '\n'
                            if re.search(r'FAULT|Unhandled|panic|KERNEL PANIC|synchronous exception|\[EXCEPTION\]', line):
                                if current in DEATHS_EXPECTED and line.startswith('[EL0 FAULT] '):
                                    deaths[current] = deaths.get(current, 0) + 1
                                elif current != 'sigstat':
                                    faults.append((current or 'boot/between-tests', line))
                            elif '[UACCESS]' in line and current not in UACCESS_EXPECTED:
                                faults.append((current or 'boot/between-tests', line))
                            elif '[GENTEN]' in line or '[STACKGUARD]' in line or '[DBLFREE]' in line or '[SHAHON]' in line:
                                # an open file description's reference count went wrong,
                                # or a kernel stack has run over its end
                                faults.append((current or 'boot/between-tests', line))
                        if done:
                            break
                    if p.poll() is not None:
                        break
                if not done:
                    print(f'STOP: {current or "boot/next-test"} did not finish; later tests were not counted as failures', flush=True)
                    # Preserve an unterminated final line too for fault diagnosis.
                    if re.search(rb'FAULT|panic|Unhandled|\[EXCEPTION\]', buf) and current != 'sigstat':
                        faults.append((current or 'boot/between-tests', buf.decode('utf-8', 'replace')))
                if done:
                    # Let the guest go quiet before the plug is pulled, so the
                    # disk is judged at rest rather than mid-transaction.
                    time.sleep(1.0)
            finally:
                if p.poll() is None:
                    p.kill()
                p.wait()
        fsck_rc, fsck_lines = host_fsck(disk) if done else (None, [])
        for t in tests:
            print(f'  [{"GATE" if t in gate else "info"}] {t:12s} {results.get(t, "NOT-COMPLETED")}')
        for t, n in DEATHS_EXPECTED.items():
            if t in results and deaths.get(t, 0) != n:
                faults.append((t, f'{deaths.get(t, 0)} children died of an exception, {n} should have'))
        green = done and all(results.get(t) == 'PASS' for t in gate) and not faults and fsck_rc == 0
        print(f'faults (non-sigstat): {faults or "NONE"}')
        if fsck_rc is None:
            print('fsck (host e2fsck -fn): SKIPPED (suite did not finish)')
        elif fsck_rc == 0:
            print('fsck (host e2fsck -fn): clean')
        else:
            print(f'fsck (host e2fsck -fn): rc={fsck_rc}, {len(fsck_lines)} line(s)')
            for ln in fsck_lines[:12]:
                print(f'    {ln}')
        print(f'GATE_RESULT: {"GREEN" if green else "RED"}', flush=True)
        return 0 if green else 1


if __name__ == '__main__':
    sys.exit(main())
