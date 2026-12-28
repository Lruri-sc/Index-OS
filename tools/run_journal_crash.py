#!/usr/bin/env python3
"""Exhaustive power-loss sweep for [JohannsPen], the ext2 journal.

What is written goes into memory first, and to the disk some time later, all that belongs together at
once (group commit). So for every scenario of /bin/jptest and for EVERY block k that the operation and
the sync() behind it give to the disk:

  boot 1   set the scenario up, sync(), arm a simulated power loss before block k, do the
           operation, sync()  ->  the kernel halts in the middle of that
  (host)   kill QEMU; the disk file is now what a power cut leaves
  boot 2   the SAME untouched disk: Index attaches the journal (playing back a committed
           transaction) and `jptest check` verifies that the filesystem is exactly the
           before- or the after-state of the operation. After it, if the first boot had been
           told by fsync() or an O_DSYNC write that it is on the disk (JPTEST ONDISK)
  (host)   `e2fsck -fn` on the disk must find nothing

A run without a power loss per scenario learns the number of blocks W and checks that the operation
really was one transaction. (A disk that keeps what it is given for itself, does it in another order and
tears blocks when the power goes is not simulated here.)

--mode nojournal plants /.nojournal first: the same sweep without the journal (it is EXPECTED to show
failures). --before IMAGE: the first boot is that kernel, one whose journal is of the first format,
and the second one has to understand what it left.

Usage:
  python3 tools/run_journal_crash.py [--kernel build/Image] [--image build/ext2.img]
      [--mode journal|nojournal] [--scenarios create,rename,...] [--points all|N]
      [--smp 1] [--jobs 3] [--logdir DIR] [--before IMAGE]

One regression at a time: it shares the lock of tools/runtests.py. The boots of this one are independent
of each other, each with a disk of its own, so a few of them (--jobs) run side by side.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import hashlib
import json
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
E2FSCK = "/opt/homebrew/opt/e2fsprogs/sbin/e2fsck"
SCENARIOS = ["create", "unlink", "rename", "mkdir", "rmdir", "append", "truncate", "link", "symlink",
             "unlinkopen", "replaceopen", "mkfifo", "largefile", "movedir", "fsync", "dsync", "several", "bulk"]
SPARSE = {"bulk": 24}  # thousands of blocks: so many of them, evenly spaced
OLD_SCENARIOS = ["rename", "truncate", "append", "unlink", "largefile"]  # for --before
NEVER = 1 << 40  # a write number no operation reaches
FAULT = re.compile(r"FAULT|Unhandled|panic|KERNEL PANIC|synchronous exception|\[STACKGUARD\]")


def debugfs_write(disk: Path, local: Path, guest: str) -> None:
    subprocess.run([DEBUGFS, "-w", "-R", f"rm {guest}", str(disk)],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    subprocess.run([DEBUGFS, "-w", "-R", f"write {local} {guest}", str(disk)],
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)
    back = subprocess.run([DEBUGFS, "-R", f"cat {guest}", str(disk)],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    if back.stdout != local.read_bytes():
        raise RuntimeError(f"debugfs readback failed: {guest}")


def prepare(image: Path, disk: Path, scratch: Path, scenario: str, first_boot: str, journal: bool) -> None:
    shutil.copyfile(image, disk)
    script = scratch / "suite.sh"
    # One script for both boots: the disk must not be touched between the power
    # loss and the recovery boot, so the phase is decided by a marker the first
    # boot's setup leaves behind.
    script.write_text(
        "#!/bin/sh\nsleep 1\necho INDEX-JP-READY\n"
        f"if [ -e /jt/armed ]; then /bin/jptest check {scenario}; else /bin/jptest {first_boot}; fi\n"
        "echo INDEX-JP-END-$?\n")
    inittab = scratch / "inittab"
    inittab.write_text("::sysinit:/bin/echo Index journal-crash boot\n::sysinit:/bin/sh /index-suite.sh\n")
    debugfs_write(disk, script, "/index-suite.sh")
    debugfs_write(disk, inittab, "/etc/inittab")
    if not journal:
        empty = scratch / "empty"
        empty.write_bytes(b"")
        debugfs_write(disk, empty, "/.nojournal")


def boot(kernel: Path, disk: Path, smp: int, log_path: Path, stop: re.Pattern, timeout: float) -> str:
    """Run QEMU until `stop` matches a line (or timeout); return the transcript."""
    args = [QEMU, "-M", "virt,gic-version=2", "-cpu", "cortex-a72", "-m", "1024M",
            "-smp", str(smp), "-display", "none", "-serial", "stdio", "-monitor", "none",
            "-drive", f"file={disk},if=none,id=hd0,format=raw,cache=directsync",
            "-device", "virtio-blk-device,drive=hd0", "-kernel", str(kernel)]
    p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, bufsize=0)
    transcript = bytearray()
    deadline = time.monotonic() + timeout
    try:
        with log_path.open("wb", buffering=0) as log:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([p.stdout], [], [], 0.25)
                if ready:
                    chunk = os.read(p.stdout.fileno(), 65536)
                    if not chunk:
                        if p.poll() is not None:
                            break
                        continue
                    log.write(chunk)
                    transcript.extend(chunk)
                    if stop.search(transcript.decode("utf-8", "replace")):
                        break
                if p.poll() is not None:
                    break
    finally:
        if p.poll() is None:
            p.kill()  # only the QEMU this function started
        p.wait()
    return transcript.decode("utf-8", "replace")


def fsck(disk: Path):
    env = dict(os.environ, LC_ALL="C", LANG="C")  # English messages, whatever the host locale
    r = subprocess.run([E2FSCK, "-fn", str(disk)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    text = r.stdout.decode("utf-8", "replace")
    problems = [ln for ln in text.splitlines()
                if ln and not ln.startswith(("Pass ", "e2fsck ")) and "files (" not in ln]
    return r.returncode, problems


def hash_of(p: bytes) -> int:
    """As in johanns_pen.cpp."""
    h, m = 0x9E3779B97F4A7C15, (1 << 64) - 1
    for i in range(0, len(p), 8):
        h = (h ^ int.from_bytes(p[i:i + 8], "little")) * 0xD6E8FEB86659FD93 & m
        h ^= h >> 32
    return h


def journal_state(disk: Path):
    """The journal's last word as the HOST reads it: 'clean', 'committed', or None. (Two headers, one at the
    beginning of each half: the one with the higher number counts. One of the first format is alone, and counts.)"""
    r = subprocess.run([DEBUGFS, "-R", "cat /.journal", str(disk)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    said, last = None, -1
    for at in (0, len(r.stdout) // 2):
        head = r.stdout[at:at + 64]
        if len(head) < 64:
            return None
        state = "committed" if int.from_bytes(head[20:24], "little") == 1 else "clean"
        if head[:8] == b"IDXJPEN1":
            return state
        seq = int.from_bytes(head[24:32], "little")
        if head[:8] == b"IDXJPEN2" and hash_of(head[:56]) == int.from_bytes(head[56:64], "little") and seq > last:
            said, last = state, seq
    return said


STOP_RUN = re.compile(r"CRASH-INJECT|JPTEST NOCRASH[^\r\n]*[\r\n]|JPTEST SETUP-FAIL[^\r\n]*[\r\n]|INDEX-JP-END-\d+")
STOP_CHECK = re.compile(r"JPTEST CHECK (PASS|FAIL)[^\r\n]*[\r\n]|INDEX-JP-END-\d+")


def one_point(opts, scenario: str, k: int, journal: bool, logs: Path, foreign=None, probe=False, first=None):
    """Returns a dict describing the outcome of crash point k (k=NEVER: no crash)."""
    with tempfile.TemporaryDirectory(prefix="index-jpcrash-", dir="/private/tmp") as tmp:
        scratch = Path(tmp)
        disk = scratch / "disk.img"
        prepare(opts.image, disk, scratch, scenario, f"run {scenario} {k}", journal)
        tag = "full" if k == NEVER else f"k{k:03d}"
        t1 = boot(first or opts.kernel, disk, opts.smp, logs / f"{tag}-boot1.log", STOP_RUN, opts.boot_timeout)
        out = {"k": None if k == NEVER else k, "crashed": "CRASH-INJECT" in t1}
        m = re.search(r"JPTEST NOCRASH count=(\d+) commits=(-?\d+) again=(-?\d+) rc=(-?\d+)", t1)
        if m:
            out.update(writes=int(m.group(1)), commits=int(m.group(2)), again=int(m.group(3)), op_rc=int(m.group(4)))
        out["on_disk"] = "JPTEST ONDISK" in t1  # the program has been told so
        if not out["crashed"] and not m:
            out.update(ok=False, why="boot 1 neither crashed nor completed the operation")
            return out
        out["fsck_before_recovery"] = fsck(disk)[0] if out["crashed"] else None
        out["journal_at_crash"] = journal_state(disk) if journal else None
        if probe:
            return out  # only the header state at the crash was wanted
        if foreign is not None:
            # Modify the volume behind the journal's back, as an old kernel or a
            # host tool would. A committed transaction must then be DISCARDED.
            (scratch / "foreign").write_bytes(foreign)
            debugfs_write(disk, scratch / "foreign", "/jt/foreign")
        t2 = boot(opts.kernel, disk, opts.smp, logs / f"{tag}-boot2.log", STOP_CHECK, opts.boot_timeout)
        c = re.search(r"JPTEST CHECK (PASS|FAIL)([^\r\n]*)", t2)
        out["check"] = (c.group(1) + c.group(2)) if c else "no verdict"
        out["replayed"] = "[JohannsPen] replayed transaction" in t2
        out["discarded"] = "[JohannsPen] WARNING: discarded" in t2
        rc, problems = fsck(disk)
        out["fsck"] = rc
        if problems:
            out["fsck_problems"] = problems[:6]
        faults = [ln for ln in (t1 + t2).splitlines() if FAULT.search(ln)]
        if foreign is not None:
            back = subprocess.run([DEBUGFS, "-R", "cat /jt/foreign", str(disk)],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
            out["foreign_intact"] = back == foreign
            return out  # judged by the caller
        # The host's reading of the header must agree with what the kernel did.
        agrees = (not journal) or (not out["crashed"]) or \
                 (out["replayed"] == (out["journal_at_crash"] == "committed"))
        kept = not out["on_disk"] or bool(c and re.search(r"state=(after|complete)\b", c.group(2)))
        out["ok"] = bool(c and c.group(1) == "PASS" and rc == 0 and not faults and not out["discarded"] and agrees and kept)
        if not out["ok"]:
            out["why"] = ("check: " + out["check"]) if not (c and c.group(1) == "PASS") else \
                         (f"e2fsck rc={rc}: " + "; ".join(problems[:2])) if rc != 0 else \
                         "fault signature" if faults else "journal discarded" if out["discarded"] else \
                         "it was said to be on the disk, and is not" if not kept else \
                         f"header was {out['journal_at_crash']} at the crash but replayed={out['replayed']}"
        return out


def functional(opts, mode: str, scenario: str, want_state: str, logs: Path):
    """`jptest abort|again <scenario>`: one boot, then the host fsck."""
    with tempfile.TemporaryDirectory(prefix="index-jpcrash-", dir="/private/tmp") as tmp:
        scratch = Path(tmp)
        disk = scratch / "disk.img"
        prepare(opts.image, disk, scratch, scenario, f"{mode} {scenario}", True)
        t = boot(opts.kernel, disk, opts.smp, logs / f"{mode}-{scenario}.log", STOP_CHECK, opts.boot_timeout)
        c = re.search(r"JPTEST CHECK (PASS|FAIL)([^\r\n]*)", t)
        took = re.search(r"JPTEST (?:ABORT|AGAIN) [^\r\n]*", t)
        rc, problems = fsck(disk)
        state = re.sub(r".*state=", "", c.group(2)).strip() if c else None
        ok = bool(c and c.group(1) == "PASS" and state == want_state and rc == 0 and not FAULT.search(t))
        return {"mode": mode, "scenario": scenario, "ok": ok, "state": state, "want": want_state,
                "fsck": rc, "detail": took.group(0) if took else None,
                "check": (c.group(1) + c.group(2)) if c else "no verdict", "fsck_problems": problems[:4]}


# An operation that fails when it has changed everything leaves the filesystem as it was; one that has to be done
# twice (the transaction has had no more room for it) leaves it as if it had been done once.
ABORT_CASES = {"rename": "before", "unlink": "intact", "mkdir": "absent", "truncate": "before", "link": "before", "largefile": "before", "movedir": "before"}
AGAIN_CASES = {"rename": "after", "unlink": "removed", "mkdir": "present", "truncate": "after", "largefile": "after", "movedir": "after"}


def extras(opts, logdir: Path, result: dict, pool):
    """What a power-loss sweep cannot reach: undoing, doing again, the guard against changes from outside."""
    logs = logdir / "journal" / "extras"
    logs.mkdir(parents=True, exist_ok=True)
    cases = [("abort", sc, want) for sc, want in ABORT_CASES.items()] + [("again", sc, want) for sc, want in AGAIN_CASES.items()]
    rows = list(pool.map(lambda c: functional(opts, *c, logs), cases))
    # The guard: the power goes in a rename (a) right after the header says "committed" and (b) just before it says
    # "clean" again; the host writes a file with debugfs; boot.
    swept = result["scenarios"].get("rename", {}).get("points") or []
    w = len(swept) if swept and opts.points == "all" else one_point(opts, "rename", NEVER, True, logs).get("writes", 0)
    foreign = b"written by the host while the journal held a committed transaction\n"
    if len(swept) != w:
        swept = pool.map(lambda k: one_point(opts, "rename", k, True, logs, probe=True), range(w))
    first_committed = next((r["k"] for r in swept if r.get("journal_at_crash") == "committed"), None)
    for label, k in (("after-commit", first_committed), ("before-clean", w - 1 if w else None)):
        if k is None:
            rows.append({"mode": "guard", "scenario": label, "ok": False, "check": "no committed crash point found"})
            continue
        r = one_point(opts, "rename", k, True, logs, foreign=foreign)
        ok = bool(r.get("discarded") and not r.get("replayed") and r.get("foreign_intact") and
                  r.get("check", "").startswith("PASS") and r.get("fsck") == 0)
        rows.append({"mode": "guard", "scenario": f"{label} (k={k})", "ok": ok, "check": r.get("check"),
                     "discarded": r.get("discarded"), "replayed": r.get("replayed"),
                     "foreign_intact": r.get("foreign_intact"), "fsck": r.get("fsck"),
                     "fsck_problems": r.get("fsck_problems")})
    result["extras"] = rows
    bad = [r for r in rows if not r["ok"]]
    for r in rows:
        print(f"EXTRA {r['mode']:5s} {r['scenario']:22s} {'ok' if r['ok'] else 'FAIL ' + json.dumps(r, sort_keys=True)}", flush=True)
    return len(rows), len(bad)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kernel", type=Path, default=ROOT / "build/Image")
    ap.add_argument("--image", type=Path, default=ROOT / "build/ext2.img")
    ap.add_argument("--mode", choices=("journal", "nojournal"), default="journal")
    ap.add_argument("--scenarios", default=",".join(SCENARIOS))
    ap.add_argument("--points", default="all", help="'all' or N evenly spaced crash points per scenario")
    ap.add_argument("--smp", type=int, default=1)
    ap.add_argument("--jobs", type=int, default=3, help="so many boots side by side")
    ap.add_argument("--before", type=Path, help="the first boot is this kernel, with a journal of the first format")
    ap.add_argument("--boot-timeout", type=float, default=90)
    ap.add_argument("--logdir", type=Path)
    ap.add_argument("--no-extras", action="store_true", help="skip the abort / again / guard checks")
    opts = ap.parse_args()
    opts.kernel = opts.kernel.resolve(strict=True)
    opts.image = opts.image.resolve(strict=True)
    if opts.before:
        opts.before = opts.before.resolve(strict=True)
        if opts.scenarios == ap.get_default("scenarios"):
            opts.scenarios = ",".join(OLD_SCENARIOS)
        opts.no_extras = True
    scenarios = [s for s in opts.scenarios.split(",") if s]
    if any(s not in SCENARIOS for s in scenarios):
        ap.error("unknown scenario")
    journal = opts.mode == "journal"
    logdir = (opts.logdir or Path(tempfile.mkdtemp(prefix="index-jpcrash-logs-", dir="/private/tmp"))).resolve()
    logdir.mkdir(parents=True, exist_ok=True)

    lock = open("/private/tmp/index-qemu-regression.lock", "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("another Index regression owns the QEMU test lock")

    sha = hashlib.sha256(opts.kernel.read_bytes()).hexdigest()
    print(f"START JOURNAL-CRASH mode={opts.mode} SMP={opts.smp} SHA256={sha}", flush=True)
    result = {"kernel_sha256": sha, "mode": opts.mode, "scenarios": {}}
    total = bad = 0
    started = time.monotonic()
    pool = ThreadPoolExecutor(opts.jobs)
    first = [opts.before] if opts.before else [None]
    logs_of = {sc: logdir / opts.mode / sc for sc in scenarios}
    for logs in logs_of.values():
        logs.mkdir(parents=True, exist_ok=True)
    if opts.before:
        result["first_kernel_sha256"] = hashlib.sha256(opts.before.read_bytes()).hexdigest()
    fulls = dict(zip(scenarios, pool.map(lambda sc: one_point(opts, sc, NEVER, journal, logs_of[sc], first=first[0]), scenarios)))
    for scenario in scenarios:
        logs = logs_of[scenario]
        full = fulls[scenario]
        w = full.get("writes", 0)
        record = {"discovery": full, "points": []}
        result["scenarios"][scenario] = record
        # (fsync() and an O_DSYNC write end a transaction, and what they do last changes the file's times once more)
        journaled = full.get("again", 1) == 0 and 1 <= full.get("commits", 0) <= {"fsync": 2, "dsync": 2, "bulk": 8}.get(scenario, 1)
        disc_ok = full["ok"] and full.get("op_rc") == 0 and w > 0 and (journaled or not journal or bool(opts.before))
        print(f"SCENARIO {scenario}: {w} block(s), {full.get('commits')} transaction(s), "
              f"done again {full.get('again')} time(s); without a power loss {'ok' if disc_ok else 'BAD: ' + str(full.get('why', full))}",
              flush=True)
        total += 1
        if not disc_ok:
            bad += 1
            continue
        n = max(2, SPARSE.get(scenario, w) if opts.points == "all" else int(opts.points))
        if n >= w:
            ks = list(range(w))
        else:
            ks = sorted({round(i * (w - 1) / (n - 1)) for i in range(n)})
        fails = []
        for k, r in zip(ks, pool.map(lambda k: one_point(opts, scenario, k, journal, logs, first=first[0]), ks)):
            record["points"].append(r)
            total += 1
            if not r["ok"]:
                bad += 1
                fails.append(r)
                print(f"  POINT {scenario} k={k}: FAIL -- {r.get('why')}", flush=True)
        states = {}
        for r in record["points"]:
            key = re.sub(r".*state=", "", r.get("check", "?")) if r["ok"] else "FAIL"
            states[key] = states.get(key, 0) + 1
        replays = sum(1 for r in record["points"] if r.get("replayed"))
        print(f"  {scenario}: {len(ks) - len(fails)}/{len(ks)} crash point(s) consistent; "
              f"outcomes {states}; {replays} replay(s)", flush=True)
    if journal and not opts.no_extras:
        n, nbad = extras(opts, logdir, result, pool)
        total += n
        bad += nbad
    result["points_total"] = total
    result["points_failed"] = bad
    result["elapsed_seconds"] = round(time.monotonic() - started, 1)
    green = bad == 0
    result["result"] = "PASS" if green else "FAIL"
    (logdir / f"journal-crash-{opts.mode}.json").write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    print(f"points: {total - bad}/{total} consistent in {result['elapsed_seconds']} s  (logs: {logdir})", flush=True)
    if journal:
        print("faults: NONE" if green else "faults/inconsistencies: see above", flush=True)
        print("JOURNAL_CRASH_RESULT: " + ("GREEN" if green else "RED"), flush=True)
        return 0 if green else 1
    # nojournal is the BEFORE picture: report, never gate.
    print(f"JOURNAL_CRASH_BASELINE: {bad} inconsistent point(s) without the journal", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
