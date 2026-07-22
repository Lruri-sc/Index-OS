// cgroups v2 cpu controller (cpu.max) enforced UNDER CONTENTION. Two CPU-burn
// workers share one core; one is placed in a cgroup capped to 10% CPU, the other
// runs unconstrained. The capped worker must make far less progress than the free
// one. Without the kernel's cpu.max throttling both would get ~50% (CFS fair share)
// -> near-equal counts -> this test fails; with it the capped one is skipped once
// over quota each period, so the free worker absorbs the CPU -> a large gap.
//
// Contention is forced regardless of the QEMU -smp count via the Index-private
// PR_INDEX_SET_CPUS prctl (cap EL0 to one core), restored afterwards. cpu.max only
// throttles under contention (a sole task on an otherwise-idle core is not capped
// yet -- that needs a park-and-rewake), which is exactly what this exercises.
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

int main(void) {
    volatile unsigned long *cnt = mmap(0, 4096, PROT_READ | PROT_WRITE,
                                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (cnt == MAP_FAILED) { printf("CPUCAP FAIL mmap\n"); return 1; }
    cnt[0] = 0; cnt[1] = 0; // [0]=capped worker, [1]=free worker

    mkdir("/sys/fs/cgroup/cpucap", 0755);
    if (write_file("/sys/fs/cgroup/cpucap/cpu.max", "10000 100000") != 0) { // 10 ms / 100 ms = 10%
        printf("CPUCAP FAIL set cpu.max\n"); return 1;
    }

    // Force single-core so the two workers actually contend at any -smp.
    prctl(PR_INDEX_SET_CPUS, 1, 0, 0, 0);

    pid_t a = fork();
    if (a == 0) {
        char pid[16]; snprintf(pid, sizeof pid, "%d", (int)getpid());
        write_file("/sys/fs/cgroup/cpucap/cgroup.procs", pid); // join the capped cgroup
        for (;;) cnt[0]++;
    }
    pid_t b = fork();
    if (b == 0) { for (;;) cnt[1]++; } // unconstrained worker

    for (int i = 0; i < 300; ++i) usleep(10000); // ~3 s of contention
    kill(a, 9); kill(b, 9);
    waitpid(a, 0, 0); waitpid(b, 0, 0);

    prctl(PR_INDEX_SET_CPUS, 64, 0, 0, 0); // restore (clamped to kMaxCpus = uncap)

    unsigned long capped = cnt[0], freeb = cnt[1];
    munmap((void *)cnt, 4096);
    if (capped == 0 || freeb == 0) {
        printf("CPUCAP FAIL no progress (capped=%lu free=%lu)\n", capped, freeb);
        return 1;
    }
    if (freeb >= capped * 3) { // 10%/90% is ~9x; require a clear >=3x gap
        printf("CPUCAP PASS (cpu.max 10%% throttled under contention: capped=%lu free=%lu, ~%lux)\n",
               capped, freeb, freeb / capped);
        return 0;
    }
    printf("CPUCAP FAIL not throttled (capped=%lu free=%lu ratio<3)\n", capped, freeb);
    return 1;
}
