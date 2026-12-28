#!/usr/bin/env python3
"""Boot the JVM image and run a small Java program on Index.

  python3 tools/run_jvm_smoke.py --smp 4 --logdir /tmp/index-jvm-smp4

`java -version`, then two single-file programs (compiled in memory by the
JDK's source launcher):
  - IndexSmoke: sleeps, waits on a monitor with a timeout, joins a thread and
    forces a garbage collection -- timed futex waits;
  - IndexSafepoint: a thread spins in a compiled loop while the main thread
    forces a collection. The collection needs every thread at a safepoint,
    and a thread in compiled code only gets there because its poll -- a load
    from a page the VM has made PROT_NONE -- faults with SIGSEGV and the right
    si_addr.
Reuses the apt regression's machinery: a
disposable copy of build/ext2-jvm-26.img, the guest script injected with
debugfs and run from inittab, marker lines on the serial console, and the same
serial-fault scan. Run QEMU regressions serially (it takes the same lock).
Verdict line: JVM_SMOKE PASS|FAIL.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_apt_regression as base  # noqa: E402

JAVA_SOURCE = r'''public class IndexSmoke {
    public static void main(String[] args) throws Exception {
        long t0 = System.nanoTime();
        Thread.sleep(300);
        long slept = (System.nanoTime() - t0) / 1000000;

        Object lock = new Object();
        long t1 = System.nanoTime();
        synchronized (lock) { lock.wait(200); }
        long waited = (System.nanoTime() - t1) / 1000000;

        Thread worker = new Thread(() -> {
            try { Thread.sleep(100); } catch (InterruptedException e) { }
        });
        worker.start();
        worker.join(20000);
        boolean joined = !worker.isAlive();

        byte[][] junk = new byte[64][];
        for (int i = 0; i < 4000; i++) junk[i % junk.length] = new byte[32 * 1024];
        System.gc();

        System.out.println("slept " + slept + " ms, waited " + waited + " ms, joined " + joined
                           + ", junk " + junk.length);
        if (slept < 290 || slept > 20000 || waited < 190 || waited > 20000 || !joined) {
            System.out.println("JVMSMOKE WRONG");
            System.exit(1);
        }
        System.out.println("JVMSMOKE PASS");
    }
}
'''

JAVA_SAFEPOINT = r'''public class IndexSafepoint {
    static volatile boolean stop;
    static volatile long sink;

    public static void main(String[] args) throws Exception {
        Thread spinner = new Thread(() -> {
            long x = 1;
            while (!stop) {
                for (int i = 0; i < 2_000_000; i++) x += (x >>> 3) ^ i;
            }
            sink = x;
        });
        spinner.start();
        Thread.sleep(3000); // long enough for the loop to be compiled
        long t0 = System.nanoTime();
        System.gc();
        long gc = (System.nanoTime() - t0) / 1000000;
        stop = true;
        spinner.join(30000);
        boolean done = !spinner.isAlive();
        System.out.println("collection with a spinning thread took " + gc + " ms; spinner finished " + done);
        if (!done) {
            System.out.println("JVMSAFEPOINT WRONG");
            System.exit(1);
        }
        System.out.println("JVMSAFEPOINT PASS");
    }
}
'''

# Same step()/marker protocol as the apt regression's guest script.
GUEST_SCRIPT = r'''#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export TERM=linux LC_ALL=C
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
printf '\n@MARK@ BEGIN\n'
step java-version /usr/bin/java -version
step java-program /usr/bin/java /IndexSmoke.java
step java-safepoint /usr/bin/java /IndexSafepoint.java
step sync /bin/sync
if [ "$failed" -eq 0 ]; then
    printf '\n@MARK@ RESULT PASS\n'
else
    printf '\n@MARK@ RESULT FAIL\n'
fi
'''

base.GUEST_SCRIPT = GUEST_SCRIPT
base.REQUIRED_STEPS = ("java-version", "java-program", "java-safepoint", "sync")
# The apt run injects its package smoke script at this path; give the Java
# source the same ride (the path only has to exist in the image).
base.SMOKE_SCRIPT = JAVA_SOURCE
_inject = base.Disk.inject


def inject(self, directory, name, destination, content):
    if name == "smoke.sh":
        _inject(self, directory, "IndexSafepoint.java", "/IndexSafepoint.java", JAVA_SAFEPOINT)
        name, destination = "IndexSmoke.java", "/IndexSmoke.java"
    return _inject(self, directory, name, destination, content)


base.Disk.inject = inject

if __name__ == "__main__":
    code = base.main()
    print(f"JVM_SMOKE {'PASS' if code == 0 else 'FAIL'}", flush=True)
    sys.exit(code)
