// cgroups cpu.max HARD cap against an idle core. Unlike cpucap.c (which needs a
// competitor to steal the throttled task's cycles), this runs the worker ALONE on
// a single core. A real cpu.max is a ceiling: a 10% task on an otherwise-idle core
// still gets only ~10%, wasting the other 90% as idle. The kernel enforces this by
// PARKING the over-budget task on the IRQ tick (like a nanosleep) so the core idles
// -- not just skipping it in the pick (which is a no-op with no competitor).
//
// Measured by running an unconstrained baseline alone, then the capped worker alone
// (same code, same wall time). Contention-only throttling would give the capped run
// ~100% (no competitor to skip toward) -> ratio ~1 -> FAIL. A true hard cap gives it
// ~10% -> a large ratio.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/prctl.h>
#include <signal.h>

#define PR_INDEX_SET_CPUS 0x49445843u /* 'IDXC' */

static int write_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    int n = (int)strlen(s);
    int w = (int)write(fd, s, n);
    close(fd);
    return w == n ? 0 : -1;
}

// Run a lone busy-loop child for ~2s of wall time; return its iteration count.
static unsigned long measure(volatile unsigned long *cnt, int join_cgroup) {
    *cnt = 0;
    pid_t c = fork();
    if (c == 0) {
        if (join_cgroup) {
            char pid[16]; snprintf(pid, sizeof pid, "%d", (int)getpid());
            write_file("/sys/fs/cgroup/hardcap/cgroup.procs", pid);
        }
        for (;;) (*cnt)++;
    }
    for (int i = 0; i < 200; ++i) usleep(10000); // ~2 s wall (parent parked -> child is alone)
    kill(c, 9);
    waitpid(c, 0, 0);
    return *cnt;
}

int main(void) {
    volatile unsigned long *cnt = mmap(0, 4096, PROT_READ | PROT_WRITE,
                                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (cnt == MAP_FAILED) { printf("HARDCAP FAIL mmap\n"); return 1; }

    mkdir("/sys/fs/cgroup/hardcap", 0755);
    if (write_file("/sys/fs/cgroup/hardcap/cpu.max", "10000 100000") != 0) { // 10%
        printf("HARDCAP FAIL set cpu.max\n"); return 1;
    }

    prctl(PR_INDEX_SET_CPUS, 1, 0, 0, 0); // one core, so "alone" is real

    unsigned long freerun = measure(cnt, 0); // unconstrained, alone -> ~100%
    unsigned long capped  = measure(cnt, 1); // 10%-capped, alone -> must be hard-capped

    prctl(PR_INDEX_SET_CPUS, 64, 0, 0, 0); // restore

    munmap((void *)cnt, 4096);
    if (freerun == 0 || capped == 0) {
        printf("HARDCAP FAIL no progress (free=%lu capped=%lu)\n", freerun, capped);
        return 1;
    }
    // 10% vs 100% is ~10x; a contention-only throttle would give ~1x. Require >=3x.
    if (freerun >= capped * 3) {
        printf("HARDCAP PASS (cpu.max 10%% enforced vs an IDLE core: free=%lu capped=%lu, ~%lux)\n",
               freerun, capped, freerun / capped);
        return 0;
    }
    printf("HARDCAP FAIL not capped vs idle (free=%lu capped=%lu ratio<3)\n", freerun, capped);
    return 1;
}
