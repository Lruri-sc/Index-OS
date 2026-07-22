// cgroups v2 io controller (io.max) enforced under contention. Two workers loop
// reading a file; one is in a cgroup capped to ~1 MB/s of file reads, the other is
// unconstrained. Both share one core. The kernel charges file-read bytes per cgroup
// and, once a cgroup is over its io.max byte budget for the period, the scheduler
// SKIPS its tasks (the same throttle mechanism as cpu.max) -- so the capped worker
// is descheduled and reads far fewer bytes than the free one. Without io.max both
// would read ~equally (CFS fair share), so the gap is the proof.
//
// This is a distinct controller from cpu.max: the workers are io-bound, and a task
// that read a lot while using little CPU trips io.max but not the cpu quota.
// Contention is forced single-core via PR_INDEX_SET_CPUS (restored after).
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
#define DATA "/tmp/iodata"
#define CHUNK 8192

static int write_file(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    int n = (int)strlen(s);
    int w = (int)write(fd, s, n);
    close(fd);
    return w == n ? 0 : -1;
}

static unsigned long read_loop(volatile unsigned long *cnt) {
    int fd = open(DATA, O_RDONLY);
    if (fd < 0) return 0;
    char buf[CHUNK];
    for (;;) {
        lseek(fd, 0, SEEK_SET);
        for (;;) {
            int n = (int)read(fd, buf, sizeof buf);
            if (n <= 0) break;
            *cnt += (unsigned long)n;
        }
    }
}

int main(void) {
    // Create ~256 KB of data to read.
    { int fd = open(DATA, O_WRONLY | O_CREAT | O_TRUNC, 0644);
      if (fd < 0) { printf("IOCAP FAIL create data\n"); return 1; }
      char blk[CHUNK]; memset(blk, 'x', sizeof blk);
      for (int i = 0; i < 32; ++i) { if (write(fd, blk, sizeof blk) != sizeof blk) { printf("IOCAP FAIL write data\n"); close(fd); return 1; } }
      close(fd); }

    volatile unsigned long *cnt = mmap(0, 4096, PROT_READ | PROT_WRITE,
                                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (cnt == MAP_FAILED) { printf("IOCAP FAIL mmap\n"); return 1; }
    cnt[0] = 0; cnt[1] = 0; // [0]=capped worker, [1]=free worker

    mkdir("/sys/fs/cgroup/iocap", 0755);
    if (write_file("/sys/fs/cgroup/iocap/io.max", "8:0 rbps=1048576 wbps=1048576") != 0) { // ~1 MB/s
        printf("IOCAP FAIL set io.max\n"); return 1;
    }

    prctl(PR_INDEX_SET_CPUS, 1, 0, 0, 0); // force single-core contention

    pid_t a = fork();
    if (a == 0) {
        char pid[16]; snprintf(pid, sizeof pid, "%d", (int)getpid());
        write_file("/sys/fs/cgroup/iocap/cgroup.procs", pid); // join the io-capped cgroup
        read_loop(&cnt[0]);
    }
    pid_t b = fork();
    if (b == 0) { read_loop(&cnt[1]); } // unconstrained

    for (int i = 0; i < 300; ++i) usleep(10000); // ~3 s of contention
    kill(a, 9); kill(b, 9);
    waitpid(a, 0, 0); waitpid(b, 0, 0);

    prctl(PR_INDEX_SET_CPUS, 64, 0, 0, 0); // restore (clamped to kMaxCpus = uncap)

    unsigned long capped = cnt[0], freeb = cnt[1];
    munmap((void *)cnt, 4096);
    unlink(DATA);
    if (capped == 0 || freeb == 0) {
        printf("IOCAP FAIL no progress (capped=%lu free=%lu)\n", capped, freeb);
        return 1;
    }
    if (freeb >= capped * 3) { // capped is throttled; require a clear >=3x gap
        printf("IOCAP PASS (io.max ~1MB/s throttled under contention: capped=%lu free=%lu, ~%lux)\n",
               capped, freeb, freeb / capped);
        return 0;
    }
    printf("IOCAP FAIL not throttled (capped=%lu free=%lu ratio<3)\n", capped, freeb);
    return 1;
}
