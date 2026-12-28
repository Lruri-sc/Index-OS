/* A system call's user buffer changes under it: another thread of the process
 * forks (every private page turns copy-on-write), write-protects the buffer,
 * or unmaps and remaps it, while this thread's call is copying into it on
 * another CPU. The kernel must come through all of it:
 *   - fork: invisible to the call. Linux breaks the copy-on-write from inside
 *     copy_to_user; the call succeeds and the data is complete.
 *   - mprotect / munmap: the call may fail with EFAULT (or succeed, if it won
 *     the race) -- nothing else.
 * A kernel that reaches user memory through plain pointers takes a fault in
 * kernel mode here; if it cannot recover from that, the machine stops.
 * Each mode runs in its own process. On one CPU nothing interleaves inside a
 * system call, so the modes only prove themselves on SMP.
 * Success marker: UARACE PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long sc(long n, long a, long b, long c, long d) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
    return x0;
}
static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

#define PAGE 4096
#define NPAGES 8
#define LEN (PAGE * NPAGES)
#define RUN_MS 700
/* Each kind of call has its own part of the buffer, so that what one thread's
 * read stored can be checked while the other thread's calls go on. */
#define READ_OFF (4 * PAGE)
#define READ_LEN (4 * PAGE)

enum { MODE_FORK, MODE_MPROTECT, MODE_REMAP, MODES };
static const char *const g_mode_name[MODES] = {
    "fork under a system call (copy-on-write)",
    "mprotect under a system call",
    "munmap + mmap under a system call",
};

static unsigned char *g_buf;       /* the buffer the system calls fill */
static unsigned char g_ref[READ_LEN]; /* what the file holds */
static int g_file;
static atomic_int g_stop;
static atomic_long g_calls, g_efault, g_other, g_mismatch, g_changes;
static int g_mode;

/* Per filler thread: a pipe of its own and a slot of the buffer for what it
 * reads back from it (the pipe's copy to user memory runs under other kernel
 * locks than a file read's). */
struct filler_arg { int id; int pipefd[2]; };
#define PIPE_OFF (2 * PAGE)
#define PIPE_LEN 256

static void *filler(void *varg) {
    const struct filler_arg *arg = varg;
    unsigned char *const slot = g_buf + PIPE_OFF + 1024 * arg->id;
    unsigned long round = 0;
    while (!atomic_load(&g_stop)) {
        long r;
        switch (round++ % 4) {
        case 0:
            r = sc(SYS_pread64, g_file, (long)g_buf + READ_OFF, READ_LEN, 0);
            if (r == READ_LEN && g_mode == MODE_FORK && memcmp(g_buf + READ_OFF, g_ref, READ_LEN) != 0)
                atomic_fetch_add(&g_mismatch, 1);
            if (r > 0) r = 0;
            break;
        case 1:
            r = sc(SYS_getrandom, (long)g_buf + PAGE, 256, 0, 0);
            if (r > 0) r = 0;
            break;
        case 2:
            r = sc(SYS_clock_gettime, CLOCK_MONOTONIC, (long)g_buf + 3 * PAGE + 64, 0, 0);
            break;
        default:
            /* Non-blocking write end: a full pipe (reads that were refused
             * leave their data in it) just skips the write. */
            sc(SYS_write, arg->pipefd[1], (long)g_ref, PIPE_LEN, 0);
            r = sc(SYS_read, arg->pipefd[0], (long)slot, PIPE_LEN, 0);
            if (r == PIPE_LEN && g_mode == MODE_FORK && memcmp(slot, g_ref, PIPE_LEN) != 0)
                atomic_fetch_add(&g_mismatch, 1);
            if (r > 0 || r == -EAGAIN) r = 0;
            break;
        }
        atomic_fetch_add(&g_calls, 1);
        if (r == -EFAULT) atomic_fetch_add(&g_efault, 1);
        else if (r != 0) atomic_fetch_add(&g_other, 1);
    }
    return NULL;
}

static void change_once(void) {
    switch (g_mode) {
    case MODE_FORK: {
        const pid_t c = fork();
        if (c == 0) _exit(0);
        if (c > 0) {
            int st;
            waitpid(c, &st, 0);
        }
        break;
    }
    case MODE_MPROTECT:
        mprotect(g_buf, LEN, PROT_READ);
        mprotect(g_buf, LEN, PROT_READ | PROT_WRITE);
        break;
    default:
        munmap(g_buf + 2 * PAGE, 4 * PAGE);
        mmap(g_buf + 2 * PAGE, 4 * PAGE, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        break;
    }
    atomic_fetch_add(&g_changes, 1);
}

static int run_mode(int mode) {
    g_mode = mode;
    g_file = open("/bin/busybox", O_RDONLY);
    if (g_file < 0 || pread(g_file, g_ref, READ_LEN, 0) != READ_LEN) return 2;
    g_buf = mmap(NULL, LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_buf == MAP_FAILED) return 2;
    memset(g_buf, 1, LEN);
    pthread_t th[2];
    static struct filler_arg args[2];
    for (int i = 0; i < 2; ++i) {
        args[i].id = i;
        if (pipe(args[i].pipefd)) return 2;
        fcntl(args[i].pipefd[0], F_SETFL, O_NONBLOCK);
        fcntl(args[i].pipefd[1], F_SETFL, O_NONBLOCK);
        if (pthread_create(&th[i], NULL, filler, &args[i]) != 0) return 2;
    }
    for (const long deadline = now_ms() + RUN_MS; now_ms() < deadline;) change_once();
    atomic_store(&g_stop, 1);
    for (int i = 0; i < 2; ++i) pthread_join(th[i], NULL);
    const long calls = atomic_load(&g_calls), efault = atomic_load(&g_efault),
               other = atomic_load(&g_other), mismatch = atomic_load(&g_mismatch);
    printf("    %ld calls, %ld refused, %ld other errors, %ld wrong reads; %ld changes\n", calls,
           efault, other, mismatch, atomic_load(&g_changes));
    int wrong = 0;
    if (calls < 10 || atomic_load(&g_changes) < 2) { printf("    WRONG: the race never ran\n"); wrong = 1; }
    if (other != 0) { printf("    WRONG: a call failed with something other than errno 14\n"); wrong = 1; }
    if (mode == MODE_FORK && (efault != 0 || mismatch != 0)) {
        printf("    WRONG: fork disturbed a system call in another thread\n");
        wrong = 1;
    }
    return wrong;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int failures = 0, ran = 0;
    for (int m = 0; m < MODES; ++m) {
        if (argc > 1 && strstr(g_mode_name[m], argv[1]) == NULL) continue;
        const pid_t c = fork();
        if (c == 0) _exit(run_mode(m));
        int st = 0, done = 0;
        for (const long deadline = now_ms() + 20000; now_ms() < deadline;) {
            if (waitpid(c, &st, WNOHANG) == c) { done = 1; break; }
            struct timespec nap = {0, 10 * 1000000L};
            nanosleep(&nap, NULL);
        }
        if (!done) {
            kill(c, SIGKILL);
            waitpid(c, &st, 0);
        }
        const int ok = done && WIFEXITED(st) && WEXITSTATUS(st) == 0;
        printf("  %s: %s status=%x%s\n", g_mode_name[m], ok ? "ok" : "WRONG", st, done ? "" : " (hung)");
        failures += !ok;
        ++ran;
    }
    printf("UARACE %s modes=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
