/* The kernel must not write through a mapping the process itself may not write.
 * Every system call that stores a result in user memory is handed a pointer
 * into a page the caller holds READ-ONLY. Linux fails such a call with EFAULT
 * (or, where the store is best-effort -- clone's tid words -- silently skips
 * it); in no case does the page change. Two kinds of page are used:
 *   - "private": a PROT_READ anonymous private mapping;
 *   - "shared":  a MAP_SHARED page the caller has mprotect()ed to PROT_READ
 *     while an observer process keeps it writable -- what a write-through of a
 *     read-only shared file mapping or a SHM_RDONLY segment would damage.
 * Each probe runs in its own process: a kernel that takes a fault on the store
 * must not take the rest of the test with it, and a wrong store is attributed.
 * Success marker: ROCOPY PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <sys/timerfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

#define PATTERN 0x5a
static unsigned char *g_ro;   /* the read-only page, as the probing process sees it */
static int g_pipe[2];         /* a pipe with data to read */
static int g_file = -1;       /* a regular file with data */

/* Each probe returns the raw result of the call that was given g_ro. */
typedef long (*probe_fn)(void);
static long p_read_pipe(void)   { return sc(SYS_read, g_pipe[0], (long)g_ro, 8, 0, 0, 0); }
static long p_read_file(void)   { return sc(SYS_read, g_file, (long)g_ro, 8, 0, 0, 0); }
static long p_pread(void)       { return sc(SYS_pread64, g_file, (long)g_ro, 8, 0, 0, 0); }
static long p_readv(void) {
    struct iovec v = {g_ro, 8};
    return sc(SYS_readv, g_file, (long)&v, 1, 0, 0, 0);
}
static long p_getrandom(void)   { return sc(SYS_getrandom, (long)g_ro, 8, 0, 0, 0, 0); }
static long p_clock(void)       { return sc(SYS_clock_gettime, CLOCK_MONOTONIC, (long)g_ro, 0, 0, 0, 0); }
static long p_gettimeofday(void){ return sc(SYS_gettimeofday, (long)g_ro, 0, 0, 0, 0, 0); }
static long p_getcwd(void)      { return sc(SYS_getcwd, (long)g_ro, 64, 0, 0, 0, 0); }
static long p_pipe2(void)       { return sc(SYS_pipe2, (long)g_ro, 0, 0, 0, 0, 0); }
static long p_uname(void)       { return sc(SYS_uname, (long)g_ro, 0, 0, 0, 0, 0); }
static long p_sysinfo(void)     { return sc(SYS_sysinfo, (long)g_ro, 0, 0, 0, 0, 0); }
static long p_times(void)       { const long r = sc(SYS_times, (long)g_ro, 0, 0, 0, 0, 0); return r == -EFAULT ? r : 0; }
static long p_getrusage(void)   { return sc(SYS_getrusage, RUSAGE_SELF, (long)g_ro, 0, 0, 0, 0); }
static long p_fstat(void)       { return sc(SYS_fstat, g_file, (long)g_ro, 0, 0, 0, 0); }
static long p_newfstatat(void)  { return sc(SYS_newfstatat, AT_FDCWD, (long)"/bin", (long)g_ro, 0, 0, 0); }
static long p_readlinkat(void)  { return sc(SYS_readlinkat, AT_FDCWD, (long)"/proc/self/exe", (long)g_ro, 64, 0, 0); }
static long p_getdents(void) {
    const long d = sc(SYS_openat, AT_FDCWD, (long)"/bin", O_RDONLY | O_DIRECTORY, 0, 0, 0);
    return d < 0 ? 1000 + d : sc(SYS_getdents64, d, (long)g_ro, 512, 0, 0, 0);
}
static long p_sigaction_old(void)  { return sc(SYS_rt_sigaction, SIGUSR1, 0, (long)g_ro, 8, 0, 0); }
static long p_sigprocmask_old(void){ return sc(SYS_rt_sigprocmask, SIG_BLOCK, 0, (long)g_ro, 8, 0, 0); }
static long p_sigpending(void)     { return sc(SYS_rt_sigpending, (long)g_ro, 8, 0, 0, 0, 0); }
static long p_sigaltstack_old(void){ return sc(SYS_sigaltstack, 0, (long)g_ro, 0, 0, 0, 0); }
static long p_prlimit_old(void)    { return sc(SYS_prlimit64, 0, RLIMIT_NOFILE, 0, (long)g_ro, 0, 0); }
static long p_getresuid(void)      { return sc(SYS_getresuid, (long)g_ro, (long)g_ro + 8, (long)g_ro + 16, 0, 0, 0); }
static long p_sched_getaffinity(void) { return sc(SYS_sched_getaffinity, 0, 8, (long)g_ro, 0, 0, 0); }
static long p_nanosleep_rem(void) {
    /* rem is written only when the sleep is interrupted: not reached. A
     * completed sleep with a read-only rem pointer simply succeeds. */
    struct timespec t = {0, 1000000};
    const long r = sc(SYS_nanosleep, (long)&t, (long)g_ro, 0, 0, 0, 0);
    return r == 0 ? -EFAULT : r; /* accepted: nothing to store */
}
static long p_ppoll_revents(void) {
    /* The pollfd array itself is read-only: revents cannot be stored. */
    struct pollfd pf = {g_pipe[0], POLLIN, 0};
    struct timespec t = {0, 0};
    (void)pf;
    return sc(SYS_ppoll, (long)g_ro, 1, (long)&t, 0, 8, 0);
}
static long p_epoll_wait(void) {
    const long ep = sc(SYS_epoll_create1, 0, 0, 0, 0, 0, 0);
    if (ep < 0) return 1000 + ep;
    struct epoll_event ev = {EPOLLIN, {0}};
    sc(SYS_epoll_ctl, ep, EPOLL_CTL_ADD, g_pipe[0], (long)&ev, 0, 0);
    return sc(SYS_epoll_pwait, ep, (long)g_ro, 1, 0, 0, 8);
}
static long p_wait4_status(void) {
    const long c = sc(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (c == 0) sc(SYS_exit_group, 3, 0, 0, 0, 0, 0);
    return sc(SYS_wait4, c, (long)g_ro, 0, 0, 0, 0);
}
static long p_waitid_info(void) {
    const long c = sc(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
    if (c == 0) sc(SYS_exit_group, 3, 0, 0, 0, 0, 0);
    return sc(SYS_waitid, P_PID, c, (long)g_ro, WEXITED, 0, 0);
}
static long p_getresgid(void)   { return sc(SYS_getresgid, (long)g_ro, (long)g_ro + 8, (long)g_ro + 16, 0, 0, 0); }
static long p_getitimer(void)   { return sc(SYS_getitimer, ITIMER_REAL, (long)g_ro, 0, 0, 0, 0); }
static long p_setitimer_old(void) {
    struct itimerval none = {{0, 0}, {0, 0}};
    return sc(SYS_setitimer, ITIMER_REAL, (long)&none, (long)g_ro, 0, 0, 0);
}
static long p_sched_getparam(void) { return sc(SYS_sched_getparam, 0, (long)g_ro, 0, 0, 0, 0); }
static long p_capget(void) {
    uint32_t hdr[2] = {0x20080522u, 0}; /* _LINUX_CAPABILITY_VERSION_3, this process */
    return sc(SYS_capget, (long)hdr, (long)g_ro, 0, 0, 0, 0);
}
static long p_clock_getres(void) { return sc(SYS_clock_getres, CLOCK_MONOTONIC, (long)g_ro, 0, 0, 0, 0); }
static long p_getrlimit(void)   { return sc(SYS_getrlimit, RLIMIT_NOFILE, (long)g_ro, 0, 0, 0, 0); }
static long p_getcpu(void)      { return sc(SYS_getcpu, (long)g_ro, 0, 0, 0, 0, 0); }
static long p_statfs(void)      { return sc(SYS_statfs, (long)"/", (long)g_ro, 0, 0, 0, 0); }
static long p_fstatfs(void)     { return sc(SYS_fstatfs, g_file, (long)g_ro, 0, 0, 0, 0); }
static long p_socketpair(void)  { return sc(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, (long)g_ro, 0, 0); }
static long p_timerfd_gettime(void) {
    const long t = sc(SYS_timerfd_create, CLOCK_MONOTONIC, 0, 0, 0, 0, 0);
    return t < 0 ? 1000 + t : sc(SYS_timerfd_gettime, t, (long)g_ro, 0, 0, 0, 0);
}
static long p_timerfd_settime_old(void) {
    const long t = sc(SYS_timerfd_create, CLOCK_MONOTONIC, 0, 0, 0, 0, 0);
    struct itimerspec none = {{0, 0}, {0, 0}};
    return t < 0 ? 1000 + t : sc(SYS_timerfd_settime, t, 0, (long)&none, (long)g_ro, 0, 0);
}
static long p_fcntl_getlk(void) { return sc(SYS_fcntl, g_file, F_GETLK, (long)g_ro, 0, 0, 0); }
static long p_recv_unix(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 1000;
    write(sv[1], "01234567", 8);
    return sc(SYS_recvfrom, sv[0], (long)g_ro, 8, 0, 0, 0);
}
static long p_getsockopt(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 1000;
    socklen_t len = sizeof(int);
    return sc(SYS_getsockopt, sv[0], SOL_SOCKET, SO_TYPE, (long)g_ro, (long)&len, 0);
}
/* Best-effort stores: the call succeeds, the page must not change. */
static long p_clone_child_settid(void) {
    const long c = sc(SYS_clone, CLONE_CHILD_SETTID | SIGCHLD, 0, 0, 0, (long)g_ro, 0);
    if (c == 0) sc(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    int st;
    if (c > 0) sc(SYS_wait4, c, (long)&st, 0, 0, 0, 0);
    return c > 0 ? -EFAULT : c; /* creating the child is the expected outcome */
}
static long p_clone_parent_settid(void) {
    const long c = sc(SYS_clone, CLONE_PARENT_SETTID | SIGCHLD, 0, (long)g_ro, 0, 0, 0);
    if (c == 0) sc(SYS_exit_group, 0, 0, 0, 0, 0, 0);
    int st;
    if (c > 0) sc(SYS_wait4, c, (long)&st, 0, 0, 0, 0);
    return c > 0 ? -EFAULT : c;
}
static char g_tstack[16384] __attribute__((aligned(16)));
long raw_clone(int (*fn)(void *), void *stack_top, unsigned long flags, void *arg,
               int *ptid, void *tls, int *ctid);
__asm__(".text\n"
        ".global raw_clone\n"
        ".type raw_clone,%function\n"
        "raw_clone:\n"
        "  and x1, x1, #-16\n"
        "  stp x0, x3, [x1, #-16]!\n"
        "  mov x0, x2\n"
        "  mov x2, x4\n"
        "  mov x3, x5\n"
        "  mov x4, x6\n"
        "  mov x8, #220\n"
        "  svc #0\n"
        "  cbz x0, 1f\n"
        "  ret\n"
        "1: mov x29, #0\n"
        "  ldp x1, x0, [sp], #16\n"
        "  blr x1\n"
        "  mov x8, #93\n"
        "  svc #0\n"
        "  brk #1\n");
static int thread_exits(void *arg) { (void)arg; return 0; }
static long p_thread_exit_cleartid(void) {
    /* A thread whose registered tid word is read-only exits: the kernel's
     * "clear the word" must not go through. */
    const long t = raw_clone(thread_exits, g_tstack + sizeof g_tstack,
                             CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                                 CLONE_SYSVSEM | CLONE_CHILD_CLEARTID,
                             NULL, NULL, NULL, (int *)g_ro);
    if (t <= 0) return t;
    struct timespec nap = {0, 100 * 1000000L};
    sc(SYS_nanosleep, (long)&nap, 0, 0, 0, 0, 0);
    return -EFAULT; /* nothing is reported to anyone; only the page matters */
}

struct probe { const char *name; probe_fn fn; };
static const struct probe g_probes[] = {
    {"read(pipe)", p_read_pipe}, {"read(file)", p_read_file}, {"pread64", p_pread},
    {"readv", p_readv}, {"getrandom", p_getrandom}, {"clock_gettime", p_clock},
    {"gettimeofday", p_gettimeofday}, {"getcwd", p_getcwd}, {"pipe2", p_pipe2},
    {"uname", p_uname}, {"sysinfo", p_sysinfo}, {"times", p_times},
    {"getrusage", p_getrusage}, {"fstat", p_fstat}, {"newfstatat", p_newfstatat},
    {"readlinkat", p_readlinkat}, {"getdents64", p_getdents},
    {"rt_sigaction(old)", p_sigaction_old}, {"rt_sigprocmask(old)", p_sigprocmask_old},
    {"rt_sigpending", p_sigpending}, {"sigaltstack(old)", p_sigaltstack_old},
    {"prlimit64(old)", p_prlimit_old}, {"getresuid", p_getresuid},
    {"sched_getaffinity", p_sched_getaffinity}, {"nanosleep(rem)", p_nanosleep_rem},
    {"ppoll(fds)", p_ppoll_revents}, {"epoll_pwait(events)", p_epoll_wait},
    {"wait4(status)", p_wait4_status}, {"waitid(info)", p_waitid_info},
    {"recvfrom(unix)", p_recv_unix}, {"getsockopt", p_getsockopt},
    {"getresgid", p_getresgid}, {"getitimer", p_getitimer}, {"setitimer(old)", p_setitimer_old},
    {"sched_getparam", p_sched_getparam}, {"capget(data)", p_capget},
    {"clock_getres", p_clock_getres}, {"getrlimit", p_getrlimit}, {"getcpu", p_getcpu},
    {"statfs", p_statfs}, {"fstatfs", p_fstatfs}, {"socketpair", p_socketpair},
    {"timerfd_gettime", p_timerfd_gettime}, {"timerfd_settime(old)", p_timerfd_settime_old},
    {"fcntl(F_GETLK)", p_fcntl_getlk},
    {"clone(CHILD_SETTID)", p_clone_child_settid}, {"clone(PARENT_SETTID)", p_clone_parent_settid},
    {"thread exit (CHILD_CLEARTID)", p_thread_exit_cleartid},
};
#define NPROBES (sizeof g_probes / sizeof g_probes[0])

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}
static unsigned char g_was[4096]; /* what the page looked like before */
static int page_intact(const unsigned char *p) { return memcmp(p, g_was, sizeof g_was) == 0; }

/* Run one probe in a child. Returns 0 when the call failed with EFAULT (or
 * the accepted equivalent) and the page did not change. */
static int run_probe(const struct probe *pr, int shared) {
    unsigned char *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                               (shared ? MAP_SHARED : MAP_PRIVATE) | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return 1;
    memset(page, PATTERN, 4096);
    if (pr->fn == p_fcntl_getlk) { /* a question that has an answer: one about no lock at all is EINVAL */
        struct flock *const q = (struct flock *)page;
        q->l_type = F_WRLCK, q->l_whence = SEEK_SET, q->l_start = PATTERN, q->l_len = 0;
    }
    memcpy(g_was, page, 4096);
    int rep[2];
    if (pipe(rep)) return 1;
    const pid_t c = fork();
    if (c == 0) {
        close(rep[0]);
        if (pipe(g_pipe)) _exit(70);
        write(g_pipe[1], "0123456789abcdef", 16);
        g_file = open("/bin/busybox", O_RDONLY);
        if (g_file < 0) g_file = open("/proc/self/exe", O_RDONLY);
        if (mprotect(page, 4096, PROT_READ)) _exit(71);
        g_ro = page;
        long out[2];
        out[0] = pr->fn();
        out[1] = page_intact(page); /* as the prober itself sees it (a private page) */
        write(rep[1], out, sizeof out);
        _exit(0);
    }
    close(rep[1]);
    long out[2] = {-9999, -1};
    int st = 0, got = 0, hung = 0;
    const long deadline = now_ms() + 8000;
    for (;;) {
        const pid_t r = waitpid(c, &st, WNOHANG);
        if (r == c) break;
        if (now_ms() > deadline) {
            kill(c, SIGKILL);
            waitpid(c, &st, 0);
            hung = 1;
            break;
        }
        struct timespec nap = {0, 5 * 1000000L};
        nanosleep(&nap, NULL);
    }
    got = !hung && read(rep[0], out, sizeof out) == (ssize_t)sizeof out;
    close(rep[0]);
    /* A shared page is judged by the observer's writable view of it. */
    const int intact = shared ? page_intact(page) : (got && out[1] == 1);
    const int ok = got && WIFEXITED(st) && WEXITSTATUS(st) == 0 && out[0] == -EFAULT && intact;
    if (!ok)
        printf("    WRONG %-28s %-7s result %ld, page %s%s%s\n", pr->name, shared ? "shared" : "private",
               out[0], intact ? "intact" : "MODIFIED", hung ? ", HUNG" : "",
               !hung && !(WIFEXITED(st) && WEXITSTATUS(st) == 0) ? ", prober died" : "");
    munmap(page, 4096);
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < NPROBES; ++i) {
        if (argc > 1 && strstr(g_probes[i].name, argv[1]) == NULL) continue;
        const int a = run_probe(&g_probes[i], 0), b = run_probe(&g_probes[i], 1);
        if (!a && !b) printf("  %s: ok\n", g_probes[i].name);
        failures += a + b;
        ran += 2;
    }
    printf("ROCOPY %s probes=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
