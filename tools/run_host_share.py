#!/usr/bin/env python3
"""/host, a directory of this Mac's that is shared with the machine (virtio-9p, as in `make run-qemu-ext2-share`): boots with one,
runs /bin/hostfile in there, answers it, and looks afterwards at what it has left.

    python3 tools/run_host_share.py --logdir <new directory> [--smp 4] [--kernel build/Image] [--image build/ext2.img]
                                    [--accel tcg|hvf] [--program <another hostfile>] [--only <part of a case's name>]

Last line: HOST_SHARE PASS or HOST_SHARE FAIL. Works on a copy of the disk, in a directory of its own."""
import argparse
import fcntl
import json
import os
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

QEMU = '/opt/homebrew/bin/qemu-system-aarch64'
DEBUGFS = '/opt/homebrew/opt/e2fsprogs/sbin/debugfs'
LOCK = '/private/tmp/index-qemu-regression.lock'
LARGE = 21 * (1 << 20) + 123
TROUBLE = re.compile(rb'[^\r\n]*(?:FAULT|Unhandled|panic|synchronous exception|\[(?:EXCEPTION|STACKGUARD|GENTEN|SHAHON|UACCESS|DBLFREE|DEADLOCK)[^\r\n]*)')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--kernel', default='build/Image')
    p.add_argument('--image', default='build/ext2.img')
    p.add_argument('--program', default='', help='the guest program, when it is not the one on the disk')
    p.add_argument('--logdir', required=True)
    p.add_argument('--smp', type=int, default=4)
    p.add_argument('--accel', default='tcg', choices=['tcg', 'hvf'])
    p.add_argument('--only', default='')
    p.add_argument('--timeout', type=int, default=300)
    a = p.parse_args()
    logs = Path(a.logdir)
    logs.mkdir(parents=True)
    lock = open(LOCK, 'a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit('another Index regression owns the QEMU test lock')
    machine = ['virt,gic-version=3', '-accel', 'hvf', '-cpu', 'host'] if a.accel == 'hvf' else ['virt,gic-version=2', '-cpu', 'cortex-a72']
    wrong = []
    with tempfile.TemporaryDirectory(prefix='index-share-', dir='/private/tmp') as tmp:
        tmp = Path(tmp)
        img, share = tmp / 'disk.img', tmp / 'share'
        given, work = share / 'given', share / 'work'
        shutil.copyfile(a.image, img)
        given.mkdir(parents=True)
        words = LARGE // 8 + 1
        (given / 'large').write_bytes(struct.pack(f'<{words}Q', *((i + 1) * 0x9E3779B97F4A7C15 & (1 << 64) - 1 for i in range(words)))[:LARGE])
        deep = given.joinpath('deep', *map(str, range(1, 21)))
        deep.mkdir(parents=True)
        (deep / 'leaf').write_text('twenty levels down\n')
        if a.program:
            program = Path(a.program)
        else:
            program = tmp / 'program'
            subprocess.run([DEBUGFS, '-R', f'dump /bin/hostfile {program}', img], capture_output=True, check=True)
        # (a program that is longer than what the heap gives at once)
        (given / 'program').write_bytes(program.read_bytes() + b'\xa5' * (6 << 20))
        (given / 'program').chmod(0o755)
        only = f' "{a.only}"' if a.only else ''
        (tmp / 'suite.sh').write_text(f'#!/bin/sh\nsleep 1\n/bin/hostfile{only}\necho HOSTFILE-DONE-$?\n')
        (tmp / 'inittab').write_text('::sysinit:/bin/sh /index-suite.sh\n')
        files = [('suite.sh', '/index-suite.sh'), ('inittab', '/etc/inittab')]
        if a.program:
            shutil.copyfile(a.program, tmp / 'hostfile')
            files.append(('hostfile', '/bin/hostfile'))
        for x, y in files:
            subprocess.run([DEBUGFS, '-w', '-R', f'rm {y}', img], capture_output=True)
            subprocess.run([DEBUGFS, '-w', '-R', f'write {tmp}/{x} {y}', img], capture_output=True, check=True)
        subprocess.run([DEBUGFS, '-w', '-R', 'set_inode_field /bin/hostfile mode 0100755', img], capture_output=True)
        q = subprocess.Popen(
            [QEMU, '-M', *machine, '-m', '1024M', '-smp', str(a.smp), '-display', 'none', '-serial', 'stdio', '-monitor', 'none',
             '-drive', f'file={img},if=none,id=hd0,format=raw,cache=directsync', '-device', 'virtio-blk-device,drive=hd0',
             '-fsdev', f'local,id=fs0,path={share},security_model=mapped-xattr',
             '-device', 'virtio-9p-device,mount_tag=hostshare,fsdev=fs0', '-kernel', a.kernel],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
        text, end = b'', time.monotonic() + a.timeout
        try:
            while time.monotonic() < end and not re.search(rb'HOSTFILE-DONE-\d+', text) and q.poll() is None:
                if select.select([q.stdout], [], [], 0.05)[0]:
                    text += os.read(q.stdout.fileno(), 65536)
                asked = work / 'ask'
                if asked.exists() and asked.stat().st_size == 14:
                    said = asked.read_text()
                    asked.unlink()
                    (work / 'answer').write_text(said[::-1])
        finally:
            q.kill()
            q.wait()
        # What the guest says is in there, is.
        for name, size, number in re.findall(r'SUM (\S+) (\d+) ([0-9a-f]{16})', text.decode(errors='replace')):
            h = 14695981039346656037
            data = (work / name).read_bytes() if (work / name).exists() else b''
            for byte in data:
                h = (h ^ byte) * 1099511628211 & (1 << 64) - 1
            if len(data) != int(size) or f'{h:016x}' != number:
                wrong.append(f'{name}: {len(data)} bytes, {h:016x}; the guest has {size}, {number}')
        if not a.only:
            for name, want in (('d/again', b'both'), ('new2', b'xyz'), ('open/his', b'his'), ('n0/' + '/'.join(f'n{i}' for i in range(1, 20)) + '/leaf', b'deep')):
                there = (work / name).read_bytes() if (work / name).exists() else None
                if there != want:
                    wrong.append(f'{name}: {there!r}, not {want!r}')
            for name in ('over', 'to', 'round', 'e', 'free', 'answer'):
                if os.path.lexists(work / name):
                    wrong.append(f'{name} is still there')
    (logs / 'serial.log').write_bytes(text)
    said = [x for x in text.decode(errors='replace').replace('\r', '').splitlines() if x.startswith('  ') or 'HOSTFILE' in x]
    trouble = [t.decode(errors='replace') for t in TROUBLE.findall(text)]
    ok = b'HOSTFILE PASS' in text and not trouble and not wrong
    print('\n'.join(x for x in said if 'loaded ' not in x and ' : ' not in x))
    for w in wrong:
        print('WRONG on the host:', w)
    for t in trouble[:5]:
        print('trouble:', t)
    (logs / 'result.json').write_text(json.dumps({'ok': ok, 'smp': a.smp, 'accel': a.accel, 'wrong': wrong, 'trouble': trouble}, indent=1))
    print(f'HOST_SHARE {"PASS" if ok else "FAIL"}')
    return not ok


if __name__ == '__main__':
    sys.exit(main())
