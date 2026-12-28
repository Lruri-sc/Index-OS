#!/usr/bin/env python3
"""Run the complete, serial Index release matrix and preserve resumable evidence.

Default matrix:
  * full Linux gate at SMP 1 and SMP 4;
  * every Linux gate/info test in a fresh SMP-8 boot;
  * every native (Index-ABI) program in NATIVE at SMP 1/4/8;
  * the ext2 journal's exhaustive power-loss sweep (tools/run_journal_crash.py);
  * the offline apt regression at SMP 4;
  * end-to-end OpenSSH sessions at SMP 4 (tools/run_ssh_session.py);
  * a login on the serial console at SMP 4 (tools/run_console_login.py);
  * a neighbour of raw frames on the network card's wire at SMP 4 (tools/run_network_peer.py);
  * a directory of the host's shared with the guest at SMP 4 (tools/run_host_share.py).

The kernel and small ext2 test image are pinned into the evidence directory
before the first boot. Each stage has a driver log and JSON result. Resume an
interrupted run with the same --logdir plus --resume; only previously successful
stages whose pinned-kernel hash matches are skipped.

A red stage ends the run. With --keep-going the others are still run, so that one
test which measures times on a busy host does not cost the whole matrix: --resume
then repeats only what was red. PASS always means that every stage has passed.
"""

import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time

from runtests import GATE, INFO

# Index-ABI programs booted as /sbin/init by tools/runnative.py, each at SMP
# 1/4/8. Adding one here is the whole registration: option, pinned copy,
# manifest hash, resume compatibility and the stages all derive from this.
NATIVE = ("lastorder", "forkdemo", "segvwait", "regzero", "pipewin")


ROOT = Path(__file__).resolve().parent.parent


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def write_json(path: Path, value) -> None:
    temporary = path.with_suffix(path.suffix + ".new")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def stream_command(command, environment, log_path: Path) -> int:
    with log_path.open("wb", buffering=0) as log:
        process = subprocess.Popen(
            command, cwd=ROOT, env=environment, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, bufsize=0,
        )
        try:
            while True:
                chunk = process.stdout.readline()
                if not chunk:
                    break
                log.write(chunk)
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
        except KeyboardInterrupt:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            process.wait()
            raise
        finally:
            process.stdout.close()
        return process.wait()


def completed_stage(path: Path, kernel_sha256: str) -> bool:
    result = path / "result.json"
    if not result.is_file():
        return False
    try:
        record = json.loads(result.read_text())
    except (OSError, ValueError):
        return False
    return record.get("result") == "PASS" and record.get("kernel_sha256") == kernel_sha256


class StageFailed(RuntimeError):
    """The stage ran and is red (its record is written)."""


def run_stage(root: Path, name: str, command, environment, kernel_sha256: str,
              resume: bool) -> dict:
    stage = root / name
    if resume and completed_stage(stage, kernel_sha256):
        print(f"SKIP {name} (verified PASS)", flush=True)
        return json.loads((stage / "result.json").read_text())
    if stage.exists():
        if any(stage.iterdir()):
            if not resume:
                raise RuntimeError(f"stage is non-empty: {stage}")
            # Preserve an interrupted/failed attempt verbatim, then retry at the
            # same pathname so child LOG_DIR arguments remain deterministic.
            suffix = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
            archived = root / f"{name}.failed-{suffix}"
            counter = 2
            while archived.exists():
                archived = root / f"{name}.failed-{suffix}-{counter}"
                counter += 1
            stage.rename(archived)
            print(f"ARCHIVE {name} -> {archived.name}", flush=True)
            stage.mkdir()
    else:
        stage.mkdir(parents=True)
    started = time.time()
    print(f"\n=== STAGE {name} ===", flush=True)
    rc = stream_command(command, environment, stage / "driver.log")
    record = {
        "result": "PASS" if rc == 0 else "FAIL",
        "returncode": rc,
        "kernel_sha256": kernel_sha256,
        "command": [str(item) for item in command],
        "started_at": datetime.fromtimestamp(started).astimezone().isoformat(),
        "elapsed_seconds": round(time.time() - started, 3),
    }
    write_json(stage / "result.json", record)
    if rc != 0:
        raise StageFailed(f"stage failed: {name} (rc={rc})")
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--kernel", type=Path, default=ROOT / "build/Image")
    parser.add_argument("--image", type=Path, default=ROOT / "build/ext2.img")
    parser.add_argument("--apt-image", type=Path, default=ROOT / "build/ext2-jvm-26.img")
    for native_name in NATIVE:
        parser.add_argument(f"--{native_name}", type=Path, default=ROOT / f"build/{native_name}.elf")
    parser.add_argument("--logdir", type=Path)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--keep-going", action="store_true", help="run the other stages after a red one")
    parser.add_argument("--per-test-timeout", type=int, default=360)
    parser.add_argument("--apt-timeout", type=int, default=2400)
    options = parser.parse_args()
    if options.per_test_timeout < 1 or options.apt_timeout < 1:
        parser.error("timeouts must be positive")

    inputs = {
        "kernel": options.kernel.resolve(),
        "image": options.image.resolve(),
        "apt_image": options.apt_image.resolve(),
    }
    for native_name in NATIVE:
        inputs[native_name] = getattr(options, native_name).resolve()
    missing = [f"{name}={path}" for name, path in inputs.items() if not path.is_file()]
    if missing:
        parser.error("missing input: " + ", ".join(missing))

    default_name = "release-" + datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
    logdir = (options.logdir or ROOT / "verification" / default_name).resolve()
    if options.resume:
        if not logdir.is_dir():
            parser.error("--resume requires an existing --logdir")
    else:
        logdir.mkdir(parents=True, exist_ok=False)

    source_kernel_sha = digest(inputs["kernel"])
    pinned_dir = logdir / "inputs"
    pinned_dir.mkdir(exist_ok=True)
    pinned_kernel = pinned_dir / f"Image-{source_kernel_sha[:12]}"
    pinned_image = pinned_dir / "ext2.img"
    pinned_native = {name: pinned_dir / f"{name}.elf" for name in NATIVE}
    for source, target in (
        (inputs["kernel"], pinned_kernel),
        (inputs["image"], pinned_image),
        *((inputs[name], pinned_native[name]) for name in NATIVE),
    ):
        if not target.exists():
            shutil.copyfile(source, target)
        if digest(source) != digest(target):
            raise RuntimeError(f"pinned input mismatch: {source} -> {target}")

    kernel_sha256 = digest(pinned_kernel)
    manifest = {
        "kernel_sha256": kernel_sha256,
        "test_image_sha256": digest(pinned_image),
        "apt_image_sha256": digest(inputs["apt_image"]),
        **{f"{name}_sha256": digest(pinned_native[name]) for name in NATIVE},
        "linux_gate": GATE,
        "linux_info": INFO,
        "source_paths": {name: str(path) for name, path in inputs.items()},
    }
    manifest_path = logdir / "manifest.json"
    if options.resume:
        if not manifest_path.is_file():
            raise RuntimeError("resume requires the original input manifest")
        previous = json.loads(manifest_path.read_text())
        # The caller may spell the same byte-identical input with another path
        # on resume (for example the pinned candidate vs build/Image).  Paths
        # are provenance only; hashes and the stage lists define compatibility.
        comparable_keys = (
            "kernel_sha256", "test_image_sha256", "apt_image_sha256",
            *(f"{name}_sha256" for name in NATIVE),
            "linux_gate", "linux_info",
        )
        if any(previous.get(key) != manifest.get(key) for key in comparable_keys):
            raise RuntimeError("resume input manifest does not match the original run")
    else:
        write_json(manifest_path, manifest)

    python = sys.executable
    base_env = os.environ.copy()
    base_env.update(KERNEL=str(pinned_kernel), EXT2_IMAGE=str(pinned_image),
                    PER_TEST_TIMEOUT=str(options.per_test_timeout))
    records, red = {}, []
    result_path = logdir / "release-result.json"

    def stage(name: str, command, environment) -> None:
        try:
            records[name] = run_stage(logdir, name, command, environment, kernel_sha256, options.resume)
        except StageFailed as error:
            if not options.keep_going:
                raise
            print(f"RED {error}; going on", flush=True)
            red.append(name)
            records[name] = json.loads((logdir / name / "result.json").read_text())

    try:
        for smp in (1, 4):
            name = f"linux-smp{smp}"
            env = base_env.copy()
            env["LOG_DIR"] = str(logdir / name / "guest")
            stage(name, [python, "tools/runtests.py", str(smp), str(pinned_image)], env)
            for native_name, program in pinned_native.items():
                stage_name = f"native-{native_name}-smp{smp}"
                native_env = base_env.copy()
                native_env["LOG_DIR"] = str(logdir / stage_name / "guest")
                stage(stage_name, [python, "tools/runnative.py", str(smp), str(pinned_kernel), str(program)], native_env)

        for test in GATE + INFO:
            name = f"linux-smp8-{test}"
            env = base_env.copy()
            env["LOG_DIR"] = str(logdir / name / "guest")
            stage(name, [python, "tools/runtests.py", "8", str(pinned_image), test], env)
        for native_name, program in pinned_native.items():
            name = f"native-{native_name}-smp8"
            env = base_env.copy()
            env["LOG_DIR"] = str(logdir / name / "guest")
            stage(name, [python, "tools/runnative.py", "8", str(pinned_kernel), str(program)], env)

        apt_name = "apt-smp4"
        apt_logs = logdir / apt_name / "guest"
        stage(apt_name, [python, "tools/run_apt_regression.py", "--smp", "4",
             "--image", str(inputs["apt_image"]), "--kernel", str(pinned_kernel),
             "--logdir", str(apt_logs), "--timeout", str(options.apt_timeout)], base_env)

        # A real JVM on the same image: `java -version`, then a program that
        # sleeps, waits on a monitor with a timeout, joins a thread and forces
        # a collection. Timed futex waits and safepoints live here; before
        # FUTEX_WAIT honoured its timeout, Thread.sleep never returned.
        jvm_name = "jvm-smoke-smp4"
        stage(jvm_name, [python, "tools/run_jvm_smoke.py", "--smp", "4",
             "--image", str(inputs["apt_image"]), "--kernel", str(pinned_kernel),
             "--logdir", str(logdir / jvm_name / "guest"), "--timeout", "900"], base_env)

        # End-to-end OpenSSH on the apt image: every `ssh host cmd` must exit by
        # itself (sshd reaps the shell from its SIGCHLD handler, which only ppoll's
        # sigset unblocks) and the sshd master must leave no zombie sessions.
        ssh_name = "ssh-session-smp4"
        stage(ssh_name, [python, "tools/run_ssh_session.py", "--smp", "4",
             "--image", str(inputs["apt_image"]), "--kernel", str(pinned_kernel),
             "--logdir", str(logdir / ssh_name / "guest")], base_env)

        # The serial console as somebody at the machine has it: log in, Ctrl-C, Ctrl-Z and
        # fg, paste a line and a file's worth, log out, and in again as an ordinary user
        # who gets the console and nothing else of root's. Every other stage runs its
        # programs without a controlling terminal.
        console_name = "console-login-smp4"
        stage(console_name, [python, "tools/run_console_login.py", "--smp", "4",
             "--image", str(inputs["apt_image"]), "--kernel", str(pinned_kernel),
             "--logdir", str(logdir / console_name / "guest")], base_env)

        # A neighbour made of raw Ethernet frames at the other end of the card's wire: it is silent,
        # late, loses segments, shuts its window and says nothing, sends what no honest one would.
        # The other tests only ever see this machine itself.
        peer_name = "network-peer-smp4"
        stage(peer_name, [python, "tools/run_network_peer.py", "--smp", "4",
             "--image", str(pinned_image), "--kernel", str(pinned_kernel),
             "--logdir", str(logdir / peer_name / "guest")], base_env)

        # A directory of the host's, shared with the guest (virtio-9p): pieces of large files, names,
        # owners and times, what the host does there meanwhile, and what is in it afterwards.
        share_name = "host-share-smp4"
        stage(share_name, [python, "tools/run_host_share.py", "--smp", "4",
             "--image", str(pinned_image), "--kernel", str(pinned_kernel),
             "--logdir", str(logdir / share_name / "guest")], base_env)

        # [JohannsPen] exhaustive power-loss sweep of the ext2 journal: a crash
        # before EVERY device write of every jptest scenario, then the rollback,
        # spill and replay-guard checks; the host's e2fsck judges each recovery.
        journal_name = "journal-crash-smp1"
        stage(journal_name, [python, "tools/run_journal_crash.py", "--kernel", str(pinned_kernel),
             "--image", str(pinned_image), "--mode", "journal",
             "--logdir", str(logdir / journal_name / "guest")], base_env)

        if red:
            raise RuntimeError(f"{len(red)} red of {len(records)} stages: " + ", ".join(red))
        if digest(inputs["kernel"]) != source_kernel_sha:
            raise RuntimeError("build/Image changed while the matrix was running")
        if digest(inputs["apt_image"]) != manifest["apt_image_sha256"]:
            raise RuntimeError("apt image changed while the matrix was running")
        final = {"result": "PASS", "kernel_sha256": kernel_sha256,
                 "stage_count": len(records), "stages": records}
        write_json(result_path, final)
        print(f"\nRELEASE_MATRIX PASS stages={len(records)} SHA256={kernel_sha256}", flush=True)
        print(f"evidence: {logdir}", flush=True)
        return 0
    except (KeyboardInterrupt, Exception) as error:
        final = {"result": "FAIL", "kernel_sha256": kernel_sha256,
                 "stage_count": len(records), "stages": records,
                 "error": f"{type(error).__name__}: {error}"}
        write_json(result_path, final)
        print(f"\nRELEASE_MATRIX FAIL: {error}", file=sys.stderr, flush=True)
        return 130 if isinstance(error, KeyboardInterrupt) else 1


if __name__ == "__main__":
    sys.exit(main())
