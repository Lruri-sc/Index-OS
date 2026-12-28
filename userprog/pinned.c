/* On which CPUs a program is to be, and how urgent it is. sched_setaffinity(), sched_setscheduler() and sched_setparam() used to answer "done",
 * and nothing was; sched_setattr(), sched_getattr() and sched_rr_get_interval() were not there. What Linux 6.12 says and does:
 * kernel/sched/syscalls.c, core.c, rt.c, fair.c, sched(7).
 * And two ways in which some got more than their part (group "light").
 * Marker: PINNED PASS
 * build with: -lpthread */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static struct shared {
    atomic_int cases, wrong;
    /* what the children tell */
    _Atomic uint32_t word, seen, go, done;
    _Atomic uint32_t logged;
    char log[4096];
    _Atomic uint64_t at[64], steps[64];
    _Atomic uint32_t seq[64], set[64], bad[64];
    _Atomic uint32_t up;
} *S;
#define IS(call, want) do { errno = 0; long r_ = (long)(call); const long w_ = (want); if (r_ == -1 && errno) r_ = -errno; \
    ++S->cases; if (r_ != w_) { ++S->wrong; printf("    wrong (line %d): %s: %ld, not %ld\n", __LINE__, #call, r_, w_); } } while (0)
#define OK(is, ...) do { ++S->cases; if (!(is)) { ++S->wrong; printf("    wrong (line %d): ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

enum { Other = 0, Fifo = 1, RoundRobin = 2, Batch = 3, Idle = 5, Alone = 0x40000000 };
struct attr { uint32_t size, policy; uint64_t flags; int32_t nice; uint32_t prio; uint64_t runtime, deadline, period; uint32_t least, most; };
static int cpus;
static long setcpus(int pid, unsigned long set) { return syscall(SYS_sched_setaffinity, (long)pid, 8l, &set); }
static long getcpus(int pid) { unsigned long set = 0; const long r = syscall(SYS_sched_getaffinity, (long)pid, 8l, &set); return r == 8 ? (long)set : r; }
static long setpol(int pid, int policy, int prio) { return syscall(SYS_sched_setscheduler, (long)pid, (long)policy, &prio); }
static long getpol(int pid) { return syscall(SYS_sched_getscheduler, (long)pid); }
static long getprio(int pid) { int p = -1; const long r = syscall(SYS_sched_getparam, (long)pid, &p); return r != 0 ? r : p; }
static long yields(void) { return syscall(SYS_sched_yield); }
static int here(void) { unsigned c = 99; syscall(SYS_getcpu, &c, 0l, 0l); return (int)c; }

static double clock_of(clockid_t c) { struct timespec t; return clock_gettime(c, &t) == 0 ? (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6 : -1; }
static double now(void) { return clock_of(CLOCK_MONOTONIC); }
static double mine(void) { return clock_of(CLOCK_THREAD_CPUTIME_ID); }
static double used(pid_t pid) { clockid_t c; return clock_getcpuclockid(pid, &c) == 0 ? clock_of(c) : -1; }
static void nap(double ms) {
    struct timespec t = {(time_t)(ms / 1000), (long)((long)(ms * 1e6) % 1000000000)};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}
static void compute(double ms) { const double end = mine() + ms; while (mine() < end) {} }
static void hog(void) { for (volatile unsigned long i = 0;; ++i) {} }
static pid_t child(void) {
    const pid_t p = fork();
    if (p < 0) { printf("    wrong: fork: %d\n", errno); ++S->wrong; _exit(3); }
    if (p == 0) { prctl(PR_SET_PDEATHSIG, SIGKILL); alarm(50); }
    return p;
}
static void over(pid_t p) { kill(p, SIGKILL); waitpid(p, 0, 0); }
static void put(const char *file, const char *text) {
    const int fd = open(file, O_WRONLY);
    OK(fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text), "%s does not take %s: %d", file, text, errno);
    close(fd);
}
static const char *get(const char *file) {
    static char text[4096];
    const int fd = open(file, O_RDONLY);
    const ssize_t n = fd >= 0 ? read(fd, text, sizeof text - 1) : 0;
    text[n > 0 ? n : 0] = 0;
    close(fd);
    return text;
}
static const char kRound[] = "/proc/sys/kernel/sched_rr_timeslice_ms", kPeriod[] = "/proc/sys/kernel/sched_rt_period_us", kMost[] = "/proc/sys/kernel/sched_rt_runtime_us";
/* A child that waits until it is told what it is to be, and then to begin: goes(). */
static int begins[32], waiting;
static pid_t waits_to(void (*f)(int), int arg) {
    int p[2];
    if (pipe(p) != 0) _exit(4);
    const pid_t k = child();
    if (k == 0) {
        char c;
        if (read(p[0], &c, 1) == 1) f(arg);
        _exit(0);
    }
    close(p[0]);
    begins[waiting = (waiting + 1) % 32] = p[1];
    return k;
}
static void goes(int back) { /* (the last one, or the one before it) */
    const int fd = begins[(waiting + 32 - back) % 32];
    if (write(fd, "x", 1) != 1) _exit(4);
    close(fd);
}

/* ---- what is said when somebody asks for what is not there ---- */
static void answers(void) {
    int zero = 0, one = 1, fifty = 50, hundred = 100, minus = -1, out = 7;
    void *const bad = (void *)8;
    const int nobody = 4000000;
    IS(syscall(SYS_sched_setscheduler, 0l, -1l, &zero), -EINVAL);
    IS(syscall(SYS_sched_setscheduler, 0l, 0l, 0l), -EINVAL);
    IS(syscall(SYS_sched_setscheduler, -5l, 0l, &zero), -EINVAL);
    IS(syscall(SYS_sched_setscheduler, 0l, 0l, bad), -EFAULT);
    IS(syscall(SYS_sched_setscheduler, (long)nobody, 0l, bad), -EFAULT);
    IS(syscall(SYS_sched_setscheduler, (long)nobody, 4l, &zero), -ESRCH);
    IS(setpol(0, 4, 0), -EINVAL);
    IS(setpol(0, 6, 0), -EINVAL);
    IS(setpol(0, 8, 0), -EINVAL);
    IS(setpol(0, Other, 1), -EINVAL);
    IS(setpol(0, Batch, 1), -EINVAL);
    IS(setpol(0, Idle, 1), -EINVAL);
    IS(setpol(0, Fifo, 0), -EINVAL);
    IS(setpol(0, RoundRobin, 0), -EINVAL);
    IS(setpol(0, Fifo, 100), -EINVAL);
    IS(setpol(0, Fifo, -1), -EINVAL);
    IS(getpol(0), Other);
    IS(getpol(-1), -EINVAL);
    IS(getpol(nobody), -ESRCH);
    IS(syscall(SYS_sched_setparam, 0l, 0l), -EINVAL);
    IS(syscall(SYS_sched_setparam, -1l, &zero), -EINVAL);
    IS(syscall(SYS_sched_setparam, 0l, bad), -EFAULT);
    IS(syscall(SYS_sched_setparam, (long)nobody, &zero), -ESRCH);
    IS(syscall(SYS_sched_setparam, 0l, &one), -EINVAL);
    IS(syscall(SYS_sched_setparam, 0l, &zero), 0);
    IS(syscall(SYS_sched_getparam, 0l, 0l), -EINVAL);
    IS(syscall(SYS_sched_getparam, -1l, &out), -EINVAL);
    IS(syscall(SYS_sched_getparam, (long)nobody, bad), -ESRCH);
    IS(syscall(SYS_sched_getparam, 0l, bad), -EFAULT);
    IS(getprio(0), 0);
    static const struct { int policy; long most, least; } known[] = {{0, 0, 0}, {1, 99, 1}, {2, 99, 1}, {3, 0, 0}, {5, 0, 0}, {-1, -EINVAL, -EINVAL}, {4, -EINVAL, -EINVAL}, {8, -EINVAL, -EINVAL}};
    for (unsigned i = 0; i < sizeof known / sizeof *known; ++i) {
        IS(syscall(SYS_sched_get_priority_max, (long)known[i].policy), known[i].most);
        IS(syscall(SYS_sched_get_priority_min, (long)known[i].policy), known[i].least);
    }
    /* Each of them, and back. */
    IS(setpol(0, Batch, 0), 0);
    IS(getpol(0), Batch);
    IS(setpol(0, Idle, 0), 0);
    IS(getpol(0), Idle);
    IS(setpol(0, Fifo, 50), 0);
    IS(getpol(0), Fifo);
    IS(getprio(0), 50);
    IS(syscall(SYS_sched_setparam, 0l, &hundred), -EINVAL);
    IS(syscall(SYS_sched_setparam, 0l, &zero), -EINVAL);
    IS(syscall(SYS_sched_setparam, 0l, &minus), -EINVAL);
    IS(syscall(SYS_sched_setparam, 0l, &one), 0);
    IS(getprio(0), 1);
    IS(setpol(0, RoundRobin | Alone, 99), 0);
    IS(getpol(0), RoundRobin | Alone);
    IS(getprio(0), 99);
    IS(syscall(SYS_sched_setparam, 0l, &fifty), 0); /* (which leaves that as it is) */
    IS(getpol(0), RoundRobin | Alone);
    IS(setpol(0, Other, 0), 0);
    IS(getpol(0), Other);

    struct timespec t = {9, 9};
    IS(syscall(SYS_sched_rr_get_interval, -1l, &t), -EINVAL);
    IS(syscall(SYS_sched_rr_get_interval, (long)nobody, bad), -ESRCH);
    IS(syscall(SYS_sched_rr_get_interval, 0l, bad), -EFAULT);
    IS(syscall(SYS_sched_rr_get_interval, 0l, &t), 0);
    OK(t.tv_sec == 0 && t.tv_nsec >= 0 && t.tv_nsec <= 100000000, "a turn of %ld.%09ld", (long)t.tv_sec, t.tv_nsec);
    IS(setpol(0, Fifo, 1), 0);
    IS(syscall(SYS_sched_rr_get_interval, 0l, &t), 0);
    OK(t.tv_sec == 0 && t.tv_nsec == 0, "SCHED_FIFO: a turn of %ld.%09ld", (long)t.tv_sec, t.tv_nsec);
    IS(setpol(0, RoundRobin, 1), 0);
    IS(syscall(SYS_sched_rr_get_interval, 0l, &t), 0);
    OK(t.tv_sec == 0 && t.tv_nsec == 100000000, "SCHED_RR: a turn of %ld.%09ld", (long)t.tv_sec, t.tv_nsec);
    IS(setpol(0, Other, 0), 0);

    /* The long form. */
    struct { struct attr a; uint64_t more[2]; } big = {{0}, {0, 0}};
    struct attr *const a = &big.a;
    const long size = sizeof *a;
#define SET(pid, flags) syscall(SYS_sched_setattr, (long)(pid), a, (long)(flags))
#define WITH(...) (*a = (struct attr){__VA_ARGS__})
    IS(syscall(SYS_sched_setattr, 0l, 0l, 0l), -EINVAL);
    WITH(.size = 48);
    IS(SET(-1, 0), -EINVAL);
    IS(SET(0, 1), -EINVAL);
    IS(syscall(SYS_sched_setattr, 0l, bad, 0l), -EFAULT);
    IS(SET(0, 0), 0);
    WITH(.size = 0);
    IS(SET(0, 0), 0);
    WITH(.size = 47);
    IS(SET(0, 0), -E2BIG);
    IS(a->size, size);
    WITH(.size = 4097);
    IS(SET(0, 0), -E2BIG);
    IS(a->size, size);
    WITH(.size = 72);
    IS(SET(0, 0), 0);
    big.more[1] = 1;
    IS(SET(0, 0), -E2BIG);
    IS(a->size, size);
    big.more[1] = 0;
    WITH(.size = 48, .policy = 0xffffffffu);
    IS(SET(nobody, 0), -EINVAL);
    WITH(.size = 48, .policy = 4);
    IS(SET(nobody, 0), -ESRCH);
    IS(SET(0, 0), -EINVAL);
    WITH(.size = 48, .flags = 0x80);
    IS(SET(0, 0), -EINVAL);
    WITH(.size = 48, .flags = 0x20);
    IS(SET(0, 0), -EINVAL);
    WITH(.size = 48, .prio = 1);
    IS(SET(0, 0), -EINVAL);
    WITH(.size = 48, .policy = Fifo);
    IS(SET(0, 0), -EINVAL);
    WITH(.size = 48, .policy = Fifo, .prio = 100);
    IS(SET(0, 0), -EINVAL);
    WITH(.size = 48, .nice = 100);
    IS(SET(0, 0), 0);
    IS(getpriority(PRIO_PROCESS, 0), 19);
    WITH(.size = 48, .nice = -100, .policy = Batch, .flags = 1);
    IS(SET(0, 0), 0);
    IS(getpriority(PRIO_PROCESS, 0), -20);
    IS(getpol(0), Batch | Alone);
    WITH(.size = 48, .nice = 3, .policy = Fifo, .prio = 7, .flags = 8 /*KEEP_POLICY*/);
    IS(SET(0, 0), -EINVAL);
    WITH(.size = 48, .nice = 3, .policy = Fifo, .flags = 8);
    IS(SET(0, 0), 0);
    IS(getpol(0), Batch | Alone); /* (that is kept, too) */
    IS(getpriority(PRIO_PROCESS, 0), 3);
    WITH(.size = 48, .nice = 9, .policy = Other, .flags = 0x10 /*KEEP_PARAMS*/);
    IS(SET(0, 0), 0);
    IS(getpol(0), Batch); /* (nothing changes with that but the flag) */
    IS(getpriority(PRIO_PROCESS, 0), 3);
    WITH(.size = 48, .policy = RoundRobin, .prio = 12);
    IS(SET(0, 0), 0);
    IS(getpol(0), RoundRobin);
    IS(getprio(0), 12);
    IS(getpriority(PRIO_PROCESS, 0), 3); /* (for when it is not urgent any more) */
    IS(setpol(0, Other, 0), 0);
    IS(getpriority(PRIO_PROCESS, 0), 3);
#define GET(pid, n, flags) syscall(SYS_sched_getattr, (long)(pid), a, (long)(n), (long)(flags))
    IS(syscall(SYS_sched_getattr, 0l, 0l, 48l, 0l), -EINVAL);
    IS(GET(-1, 48, 0), -EINVAL);
    IS(GET(0, 47, 0), -EINVAL);
    IS(GET(0, 4097, 0), -EINVAL);
    IS(GET(0, 48, 1), -EINVAL);
    IS(GET(nobody, 48, 0), -ESRCH);
    IS(syscall(SYS_sched_getattr, 0l, bad, 48l, 0l), -EFAULT);
    memset(&big, 0x55, sizeof big);
    IS(GET(0, 48, 0), 0);
    OK(a->size == 48 && a->policy == Other && a->flags == 0 && a->nice == 3 && a->prio == 0 && a->least == 0x55555555u, "size %u policy %u flags %lu nice %d urgency %u", a->size, a->policy, (unsigned long)a->flags, a->nice, a->prio);
    IS(setpol(0, Fifo | Alone, 33), 0);
    memset(&big, 0x55, sizeof big);
    IS(GET(0, 72, 0), 0);
    OK(a->size == size && a->policy == Fifo && a->flags == 1 && a->prio == 33 && big.more[0] == 0x5555555555555555ull, "size %u policy %u flags %lu urgency %u", a->size, a->policy, (unsigned long)a->flags, a->prio);
    IS(setpol(0, Other, 0), 0);

    /* The CPUs. */
    const unsigned long all = (1ul << cpus) - 1;
    unsigned long sets[2] = {all, 0x5555}, got[2] = {7, 7};
    IS(getcpus(0), (long)all);
    IS(syscall(SYS_sched_setaffinity, 0l, 8l, bad), -EFAULT);
    IS(syscall(SYS_sched_setaffinity, (long)nobody, 8l, bad), -EFAULT);
    IS(setcpus(nobody, 0), -ESRCH);
    IS(setcpus(-1, all), -ESRCH);
    IS(setcpus(0, 0), -EINVAL);
    IS(setcpus(0, 1ul << cpus), -EINVAL);
    IS(syscall(SYS_sched_setaffinity, 0l, 0l, &sets[0]), -EINVAL);
    IS(syscall(SYS_sched_setaffinity, 0l, 1l, &sets[0]), 0);
    IS(syscall(SYS_sched_setaffinity, 0l, 16l, &sets[0]), 0);
    IS(setcpus(0, 1ul << (cpus - 1) | 1ul << 40), 0); /* (what is not there does not count) */
    IS(getcpus(0), 1l << (cpus - 1));
    IS(here(), cpus - 1);
    IS(syscall(SYS_sched_getaffinity, 0l, 0l, &got[0]), -EINVAL);
    IS(syscall(SYS_sched_getaffinity, 0l, 4l, &got[0]), -EINVAL);
    IS(syscall(SYS_sched_getaffinity, 0l, 12l, &got[0]), -EINVAL);
    IS(syscall(SYS_sched_getaffinity, (long)nobody, 8l, bad), -ESRCH);
    IS(syscall(SYS_sched_getaffinity, 0l, 8l, bad), -EFAULT);
    IS(syscall(SYS_sched_getaffinity, 0l, 16l, &got[0]), 8);
    OK(got[0] == 1ul << (cpus - 1) && got[1] == 7, "%#lx %#lx", got[0], got[1]);
    IS(setcpus(0, all), 0);
    IS(getcpus(0), (long)all);
}

/* ---- who may do that ---- */
static void rights_of_a_user(int root) {
    IS(setresuid(1000, 1000, 1000), 0);
    const unsigned long all = (1ul << cpus) - 1;
    IS(setcpus(0, 1), 0);
    IS(setcpus(0, all), 0);
    IS(setcpus(root, 1), -EPERM);
    IS(setcpus(root, 0), -EPERM);
    IS(getcpus(root), (long)all);
    IS(setpol(root, Other, 0), -EPERM);
    IS(setpol(root, Other, 1), -EINVAL);
    IS(getpol(root), Other);
    IS(setpol(0, Batch, 0), 0);
    IS(setpol(0, Other, 0), 0);
    /* RLIMIT_RTPRIO is 10 now. */
    IS(setpol(0, Fifo, 11), -EPERM);
    IS(setpol(0, Fifo, 10), 0);
    IS(setpol(0, RoundRobin, 10), 0);
    IS(setpol(0, Fifo, 8), 0);
    struct rlimit r = {0, 0};
    IS(setrlimit(RLIMIT_RTPRIO, &r), 0);
    IS(setpol(0, Fifo, 9), -EPERM);
    IS(setpol(0, Fifo, 7), 0); /* (less is always allowed) */
    IS(setpol(0, RoundRobin, 7), -EPERM);
    IS(setpol(0, Fifo | Alone, 7), 0);
    IS(setpol(0, Fifo, 7), -EPERM); /* (that flag stays) */
    IS(setpol(0, Other | Alone, 0), 0);
    IS(setpol(0, Fifo | Alone, 1), -EPERM);
    /* RLIMIT_NICE is 25: down to -5. */
    struct attr a = {.size = 48, .flags = 1, .nice = -5};
    IS(syscall(SYS_sched_setattr, 0l, &a, 0l), 0);
    a.nice = -6;
    IS(syscall(SYS_sched_setattr, 0l, &a, 0l), -EPERM);
    a.nice = 5;
    IS(syscall(SYS_sched_setattr, 0l, &a, 0l), 0);
    IS(setpol(0, Idle | Alone, 0), 0);
    IS(setpol(0, Other | Alone, 0), 0);
    r = (struct rlimit){14, 14}; /* (nice 6) */
    IS(setrlimit(RLIMIT_NICE, &r), 0);
    IS(setpol(0, Idle | Alone, 0), 0);
    IS(setpol(0, Other | Alone, 0), -EPERM); /* as if that were a nice of 20 */
    IS(setpol(0, Idle | Alone, 0), 0);
    /* Another one of the same user. */
    const pid_t k = child();
    if (k == 0) { for (;;) pause(); }
    IS(setcpus(k, 1), 0);
    IS(getcpus(k), 1);
    over(k);
}
static void rights(void) {
    struct rlimit r = {10, 10};
    IS(setrlimit(RLIMIT_RTPRIO, &r), 0);
    r = (struct rlimit){25, 25};
    IS(setrlimit(RLIMIT_NICE, &r), 0);
    const pid_t k = child();
    if (k == 0) { rights_of_a_user(getppid()); _exit(0); }
    int st = 0;
    waitpid(k, &st, 0);
    IS(st, 0);
}

/* ---- what those have that somebody makes ---- */
static void *thread_tells(void *p) {
    long *const v = p;
    v[0] = getcpus(0), v[1] = getpol(0), v[2] = getprio(0), v[3] = getpriority(PRIO_PROCESS, (id_t)gettid());
    return 0;
}
static void child_has(int line, long set, long policy, long prio, long nice) {
    int p[2];
    long v[4] = {-1, -1, -1, -1};
    OK(!pipe(p), "no pipe");
    const pid_t k = child();
    if (k == 0) { thread_tells(v); if (write(p[1], v, sizeof v) != sizeof v) _exit(1); _exit(0); }
    OK(read(p[0], v, sizeof v) == sizeof v && v[0] == set && v[1] == policy && v[2] == prio && v[3] == nice, "from line %d: a child has CPUs %#lx, policy %#lx, urgency %ld, nice %ld", line, v[0], v[1], v[2], v[3]);
    waitpid(k, 0, 0);
    close(p[0]), close(p[1]);
}
#define CHILD(set, policy, prio, nice) child_has(__LINE__, set, policy, prio, nice)
static void given(void) {
    const long last = 1l << (cpus - 1), all = (1l << cpus) - 1;
    IS(setcpus(0, (unsigned long)last), 0);
    IS(setpriority(PRIO_PROCESS, 0, 4), 0);
    CHILD(last, Other, 0, 4);
    IS(setpol(0, RoundRobin, 5), 0);
    CHILD(last, RoundRobin, 5, 4);
    long v[4];
    pthread_t t;
    IS(pthread_create(&t, 0, thread_tells, v), 0);
    IS(pthread_join(t, 0), 0);
    OK(v[0] == last && v[1] == RoundRobin && v[2] == 5 && v[3] == 4, "a thread has CPUs %#lx, policy %#lx, urgency %ld, nice %ld", v[0], v[1], v[2], v[3]);
    IS(setpol(0, Idle, 0), 0);
    CHILD(last, Idle, 0, 4);
    IS(setpol(0, RoundRobin | Alone, 5), 0);
    CHILD(last, Other, 0, 0);
    IS(getpol(0), RoundRobin | Alone); /* (it has it still itself) */
    IS(setpol(0, Batch | Alone, 0), 0);
    CHILD(last, Batch, 0, 4);
    IS(setpriority(PRIO_PROCESS, 0, -4), 0);
    CHILD(last, Batch, 0, 0);
    IS(setcpus(0, (unsigned long)all), 0);
    CHILD(all, Batch, 0, 0);
    /* Another program has all of it. */
    IS(setcpus(0, 1), 0);
    IS(setpol(0, Fifo | Alone, 3), 0);
    int p[2], st = 0;
    OK(!pipe(p), "no pipe");
    char fd[16], line[128] = "";
    snprintf(fd, sizeof fd, "%d", p[1]);
    IS(setpol(0, Fifo, 3), 0);
    const pid_t k = child();
    if (k == 0) { execl("/proc/self/exe", "pinned", "tell", fd, (char *)0); _exit(9); }
    waitpid(k, &st, 0);
    const ssize_t n = read(p[0], line, sizeof line - 1);
    line[n > 0 ? n : 0] = 0;
    OK(st == 0 && !strcmp(line, "0x1 0x1 3 -4"), "after an exec: %#x, %s", st, line);
}

/* ---- it is never where it may not be ---- */
static void *moves(void *p) {
    const int me = (int)(long)p;
    for (;;) {
        const uint32_t seq = S->seq[me], set = S->set[me];
        const int c = here();
        if ((seq & 1u) == 0 && S->seq[me] == seq) {
            if ((set >> c & 1) == 0) ++S->bad[me];
            ++S->steps[me];
        }
        if (me % 3 == 0) nap(0.05);
        if (S->done) return 0;
    }
}
static void there(void) {
    if (cpus == 1) return;
    const unsigned long all = (1ul << cpus) - 1;
    pid_t busy[8];
    for (int i = 0; i < cpus; ++i) if ((busy[i] = child()) == 0) hog();
    /* Itself: when the call returns it is there. */
    int wrong = 0;
    for (int i = 0; i < 40 * cpus; ++i) {
        const int c = (i * 7 + i / cpus) % cpus;
        if (setcpus(0, 1ul << c) != 0 || here() != c) ++wrong;
    }
    OK(wrong == 0, "%d of %d times it was on another CPU than it had just asked for", wrong, 40 * cpus);
    IS(setcpus(0, all), 0);
    /* And others, that run, wait or sleep meanwhile. */
    pthread_t t[6];
    int tid[6];
    S->done = 0;
    for (int i = 0; i < 6; ++i) S->set[i] = (uint32_t)all, S->seq[i] = S->bad[i] = 0, S->steps[i] = 0;
    const pid_t k = child();
    if (k == 0) {
        for (long i = 1; i < 6; ++i) pthread_create(&t[i], 0, moves, (void *)i);
        moves(0);
        for (int i = 1; i < 6; ++i) pthread_join(t[i], 0);
        _exit(0);
    }
    nap(200);
    char dir[64];
    for (int i = 0; i < 6; ++i) tid[i] = k + i; /* (its threads have the next numbers) */
    snprintf(dir, sizeof dir, "/proc/%d/task/%d/stat", k, tid[5]);
    OK(*get(dir) != 0, "%s is not there", dir);
    unsigned r = 12345, calls = 0;
    for (const double end = now() + 2500; now() < end; ++calls) {
        const int i = (int)(r = r * 1103515245u + 12345u, r >> 16) % 6;
        r = r * 1103515245u + 12345u;
        unsigned long set = r >> 16 & all;
        if (set == 0) set = 1ul << calls % (unsigned)cpus;
        ++S->seq[i];
        if (setcpus(tid[i], set) != 0) { OK(0, "the CPUs of %d: %d", tid[i], errno); break; }
        S->set[i] = (uint32_t)set;
        ++S->seq[i];
        if (calls % 4 == 0) nap(0.2);
    }
    S->done = 1;
    int st = 0;
    waitpid(k, &st, 0);
    IS(st, 0);
    uint64_t steps = 0;
    for (int i = 0; i < 6; ++i) {
        OK(S->bad[i] == 0, "thread %d was %u times where it may not be (%lu looks)", i, S->bad[i], (unsigned long)S->steps[i]);
        OK(S->steps[i] > 0, "thread %d has not run", i);
        steps += S->steps[i];
    }
    OK(calls > 100 && steps > 1000, "only %u changes and %lu looks", calls, (unsigned long)steps);
    for (int i = 0; i < cpus; ++i) over(busy[i]);
}

/* ---- who gets how much ---- */
struct one { int cpu, policy, prio, nice; pid_t pid; double before, got; };
static void run_all(struct one *o, int n, double settle, double ms) {
    for (int i = 0; i < n; ++i) {
        if ((o[i].pid = child()) == 0) {
            if (o[i].cpu >= 0) setcpus(0, 1ul << o[i].cpu);
            if (o[i].nice != 0) setpriority(PRIO_PROCESS, 0, o[i].nice);
            if (o[i].policy != 0) setpol(0, o[i].policy, o[i].prio);
            hog();
        }
    }
    nap(settle);
    const double t = now();
    for (int i = 0; i < n; ++i) o[i].before = used(o[i].pid);
    nap(ms);
    const double all = now() - t;
    for (int i = 0; i < n; ++i) o[i].got = (used(o[i].pid) - o[i].before) / all;
    for (int i = 0; i < n; ++i) kill(o[i].pid, SIGKILL);
    for (int i = 0; i < n; ++i) waitpid(o[i].pid, 0, 0);
}
/* `a` of what `a` and `b` have together */
static int tells; /* called by the name of one group: it says what it has found */
#define PART(what, a, b, low, high) do { const double a_ = (a), p_ = a_ / (a_ + (b)); if (tells) printf("    %s: %.3f (%.3f to %.3f)\n", what, p_, (double)(low), (double)(high)); OK(p_ >= (low) && p_ <= (high), "%s: %.3f, not %.3f to %.3f", what, p_, (double)(low), (double)(high)); } while (0)
static void parts(void) {
    IS(setpol(0, Fifo, 90), 0); /* (it sleeps, and is there when it wants to be) */
    IS(setpol(0, Fifo | Alone, 90), 0);
    const int last = cpus - 1;
    struct one a[] = {{last, 0, 0, 0}, {last, 0, 0, 0}, {last, 0, 0, 0}};
    run_all(a, 3, 100, 900);
    for (int i = 0; i < 3; ++i) PART("one of three on one CPU", a[i].got, a[(i + 1) % 3].got + a[(i + 2) % 3].got, 0.27, 0.40);
    struct one b[] = {{last, 0, 0, 0}, {last, 0, 0, 5}};
    run_all(b, 2, 100, 1200);
    PART("nice 5 beside nice 0", b[1].got, b[0].got, 0.17, 0.33);
    struct one c[] = {{last, 0, 0, 0}, {last, Idle, 0, 0}, {last, Batch, 0, 0}};
    run_all(c, 3, 100, 1200);
    PART("SCHED_IDLE beside others", c[1].got, c[0].got + c[2].got, 0, 0.03);
    PART("SCHED_BATCH beside SCHED_OTHER", c[2].got, c[0].got, 0.40, 0.60);
    if (cpus < 2) return;
    /* Three may be on the last CPU only, and as many as there are CPUs anywhere: those leave it to them as far as that is fair. */
    struct one d[3 + 8] = {{last, 0, 0, 0}, {last, 0, 0, 0}, {last, 0, 0, 0}};
    for (int i = 0; i < cpus; ++i) d[3 + i] = (struct one){-1, 0, 0, 0, 0, 0, 0};
    run_all(d, 3 + cpus, 300, 1500);
    double bound = 0, rest = 0;
    for (int i = 0; i < 3; ++i) bound += d[i].got;
    for (int i = 0; i < cpus; ++i) rest += d[3 + i].got;
    /* n CPUs, n + 3 tasks: each n / (n + 3), but the three no more than one CPU together. */
    const double each = (double)cpus / (cpus + 3) * 3 > 1 ? 1.0 / 3 : (double)cpus / (cpus + 3);
    PART("three that are bound to one CPU, beside others that are not", bound, rest, 3 * each / cpus - 0.05, 3 * each / cpus + 0.05);
    for (int i = 0; i < 3; ++i) PART("one of these", d[i].got, bound - d[i].got, 0.24, 0.43);
    /* Somebody alone on his CPU has all of it, whatever the others do. */
    struct one e[] = {{0, 0, 0, 19}, {last, 0, 0, 0}, {last, 0, 0, 0}};
    run_all(e, 3, 100, 800);
    PART("one that has a CPU to itself", e[0].got, e[1].got + e[2].got, 0.42, 0.58);
}

/* ---- whoever is urgent comes at once ---- */
static int pipes[2], pairs[2], event;
static void reader(int how) {
    char c;
    uint64_t n;
    siginfo_t i;
    sigset_t usr;
    sigemptyset(&usr);
    sigaddset(&usr, SIGUSR1);
    for (uint32_t k = 1;; ++k) {
        S->up = k;
        switch (how) {
        case 0: if (read(pipes[0], &c, 1) != 1) _exit(1); break;
        case 1: if (read(pairs[0], &c, 1) != 1) _exit(1); break;
        case 2: if (read(event, &n, 8) != 8) _exit(1); break;
        case 3: while (S->word < k) syscall(SYS_futex, &S->word, FUTEX_WAIT, k - 1, 0, 0, 0); break;
        case 4: if (syscall(SYS_rt_sigtimedwait, &usr, &i, 0l, 8l) != SIGUSR1) _exit(1); break;
        }
        S->seen = k;
    }
}
static void wakes(int how, pid_t who, uint32_t k) {
    const uint64_t one = 1;
    long r = 0;
    switch (how) {
    case 0: r = write(pipes[1], "x", 1); break;
    case 1: r = write(pairs[1], "x", 1); break;
    case 2: r = write(event, &one, 8) == 8; break;
    case 3: S->word = k; r = syscall(SYS_futex, &S->word, FUTEX_WAKE, 1, 0, 0, 0); break;
    case 4: r = kill(who, SIGUSR1) == 0; break;
    }
    if (r != 1) { ++S->wrong; printf("    wrong: waking by %d: %ld, %d\n", how, r, errno); }
}
static void asleep(pid_t p) { /* (until it is) */
    char file[64];
    snprintf(file, sizeof file, "/proc/%d/stat", p);
    for (const double end = now() + 3000; now() < end; nap(0.2)) {
        const char *const s = strrchr(get(file), ')');
        if (s != 0 && s[2] == 'S') return;
    }
    OK(0, "%d does not go to sleep", p);
}
static void at_once(void) {
    static const char *const names[] = {"a pipe", "a socket", "an eventfd", "a futex", "a signal"};
    sigset_t usr;
    sigemptyset(&usr);
    sigaddset(&usr, SIGUSR1);
    sigprocmask(SIG_BLOCK, &usr, 0);
    const int last = cpus - 1;
    IS(setcpus(0, 1ul << last), 0);
    for (int how = 0; how < 5; ++how) {
        OK(!pipe(pipes) && !socketpair(AF_UNIX, SOCK_STREAM, 0, pairs) && (event = eventfd(0, 0)) >= 0, "no files");
        S->seen = S->word = S->up = 0;
        const pid_t k = child();
        if (k == 0) { setpol(0, how % 2 ? RoundRobin : Fifo, 10); reader(how); }
        asleep(k);
        /* On the same CPU: before this one goes on after its call. */
        int late = 0;
        for (uint32_t i = 1; i <= 50; ++i) {
            wakes(how, k, i);
            late += S->seen != i || S->up != i + 1;
            if (S->up != i + 1) asleep(k);
        }
        OK(late == 0, "woken by %s it has run %d of 50 times later than whoever has woken it", names[how], late);
        if (cpus > 1) {
            /* From another CPU, while somebody computes on its own: not only at the next beat. */
            const pid_t busy = child();
            if (busy == 0) hog();
            IS(setcpus(0, 1), 0);
            nap(5);
            late = 0;
            for (uint32_t i = 51; i <= 110; ++i) {
                const double t = now();
                wakes(how, k, i);
                while (S->seen != i && now() - t < 1000) {}
                late += now() - t > 3;
                compute(0.3);
            }
            OK(late <= 12, "woken by %s from another CPU it has come later than after 3 ms %d of 60 times", names[how], late);
            IS(setcpus(0, 1ul << last), 0);
            over(busy);
        }
        over(k);
        close(pipes[0]), close(pipes[1]), close(pairs[0]), close(pairs[1]), close(event);
    }
    /* Made more urgent it runs before that call is over; and a child of an urgent one that is as urgent waits. */
    S->go = S->done = 0;
    pid_t k = child();
    if (k == 0) { while (!S->go) yields(); S->done = 1; for (;;) pause(); }
    nap(20);
    S->go = 1;
    IS(setpol(k, Fifo, 5), 0);
    OK(S->done == 1, "it has been made more urgent, and has not run");
    over(k);
    IS(setpol(0, Fifo, 20), 0);
    S->done = 0;
    k = child();
    if (k == 0) { S->done = 1; _exit(0); }
    const double t = now();
    while (now() - t < 35) {}
    OK(S->done == 0, "a child has run beside its parent, which is as urgent and has not given way");
    waitpid(k, 0, 0);
    OK(S->done == 1, "the child has not run");
}

/* ---- in which order ----
 * Everybody is on one CPU, and urgent; the parent, most of all, says who begins. Each does what its text says: a capital letter is written into the
 * log, y yields, s sleeps until somebody writes to it, 0 to 9 wakes that one, <n> makes itself so urgent, w computes for three beats. */
static int lines[10][2];
static void acts(int me, const char *text) {
    char c;
    for (const char *t = text; *t != 0; ++t) {
        if (*t >= 'A' && *t <= 'Z') S->log[S->logged++] = *t;
        else if (*t == 'y') yields();
        else if (*t == 's') { if (read(lines[me][0], &c, 1) != 1) _exit(1); }
        else if (*t >= '0' && *t <= '9') { if (write(lines[*t - '0'][1], "x", 1) != 1) _exit(1); }
        else if (*t == '<') { char *end; const long p = strtol(t + 1, &end, 10); setpol(0, Fifo, (int)p); t = end; }
        else if (*t == 'w') { const double end = now() + 30; while (now() < end) {} }
    }
    _exit(0);
}
struct actor { int prio; const char *text; };
/* `then`: what the parent does before it lets them begin: pairs of who and how urgent. */
static void play(int line, const char *want, const struct actor *a, int n, const int *then) {
    pid_t k[10];
    memset(S->log, 0, sizeof S->log);
    S->logged = 0;
    for (int i = 0; i < n; ++i) if (pipe(lines[i]) != 0) _exit(5);
    for (int i = 0; i < n; ++i) {
        if ((k[i] = child()) == 0) { char c; setpol(0, Fifo, a[i].prio); if (read(lines[i][0], &c, 1) != 1) _exit(1); acts(i, a[i].text); }
        asleep(k[i]);
    }
    for (int i = 0; i < n; ++i) if (a[i].text[0] != 's' && write(lines[i][1], "x", 1) != 1) _exit(5);
    for (int i = 0; i < n; ++i) if (a[i].text[0] == 's' && write(lines[i][1], "x", 1) != 1) _exit(5);
    for (; then != 0 && *then >= 0; then += 2) IS(setpol(k[then[0]], Fifo, then[1]), 0);
    const double end = now() + 4000;
    int st = 0, left = n;
    while (left != 0 && now() < end) {
        nap(1);
        while (waitpid(-1, &st, WNOHANG) > 0) --left;
    }
    OK(left == 0 && !strcmp(S->log, want), "from line %d: %s, not %s (%d are left)", line, S->log, want, left);
    for (int i = 0; i < n; ++i) if (left != 0) kill(k[i], SIGKILL);
    while (waitpid(-1, 0, 0) > 0) {}
    for (int i = 0; i < n; ++i) close(lines[i][0]), close(lines[i][1]);
}
#define PLAY(want, then, ...) do { const struct actor a_[] = {__VA_ARGS__}; play(__LINE__, want, a_, (int)(sizeof a_ / sizeof *a_), then); } while (0)
static void order(void) {
    IS(setcpus(0, 1ul << (cpus - 1)), 0);
    IS(setpol(0, Fifo, 99), 0);
    PLAY("AAB", 0, {10, "AwA"}, {10, "B"});                    /* nobody who is as urgent comes in between */
    PLAY("BA", 0, {10, "A"}, {11, "B"});
    PLAY("ABAB", 0, {10, "AyA"}, {10, "ByB"});                 /* to the end */
    PLAY("ABCABC", 0, {10, "AyA"}, {10, "ByB"}, {10, "CyC"});
    PLAY("AAB", 0, {10, "AyA"}, {9, "B"});                     /* there is nobody else in that line */
    PLAY("ACAB", 0, {10, "A2A"}, {10, "B"}, {20, "sC"});       /* interrupted, it goes on before those that wait */
    PLAY("ABBA", 0, {10, "AsA"}, {10, "B0B"});                 /* woken, it goes to the end */
    PLAY("ABCA", 0, {10, "AsA"}, {10, "B0"}, {10, "C"});
    PLAY("ABA", 0, {10, "A<5>A"}, {10, "B"});                  /* less urgent than another one from now on */
    PLAY("AAB", 0, {10, "A<12><10>A"}, {10, "B"});             /* less urgent than before: in front of its line */
    PLAY("ACBA", 0, {10, "A<8><10>A"}, {9, "B"}, {10, "C"});   /* (it was behind both for a moment) */
    static const int down[] = {2, 20, 2, 10, -1}, up[] = {0, 5, 0, 10, -1}, same[] = {1, 10, 2, 10, 0, 10, -1}, high[] = {1, 11, -1};
    PLAY("CAB", down, {10, "A"}, {10, "B"}, {10, "C"});
    PLAY("BCA", up, {10, "A"}, {10, "B"}, {10, "C"});
    PLAY("ABC", same, {10, "A"}, {10, "B"}, {10, "C"});
    PLAY("BAC", high, {10, "A"}, {10, "B"}, {10, "C"});
}

/* ---- rounds, and the twentieth that is left for the others ---- */
static void turns(int me) { /* counts how often the other one has come in between */
    for (const double end = mine() + 150; mine() < end;)
        if (S->word != (uint32_t)me) S->word = (uint32_t)me, ++S->seen;
}
static int changes_of(int policy) {
    pid_t k[2];
    S->word = S->seen = 0;
    for (int i = 0; i < 2; ++i) k[i] = waits_to(turns, i + 1), setpol(k[i], policy, 10);
    asleep(k[0]), asleep(k[1]);
    goes(1), goes(0);
    waitpid(k[0], 0, 0), waitpid(k[1], 0, 0);
    return (int)S->seen;
}
static void rounds(void) {
    const int last = cpus - 1;
    IS(setcpus(0, 1ul << last), 0);
    IS(setpol(0, Fifo | Alone, 99), 0);
    IS(atoi(get(kRound)), 100);
    IS(atoi(get(kPeriod)), 1000000);
    IS(atoi(get(kMost)), 950000);
    put(kMost, "-1\n");
    IS(atoi(get(kMost)), -1);
    int n = changes_of(Fifo);
    OK(n == 2, "SCHED_FIFO: %d changes, not 2", n);
    put(kRound, "30");
    n = changes_of(RoundRobin);
    OK(n >= 6 && n <= 12, "SCHED_RR with rounds of 30 ms: %d changes in 300 ms, not about 10", n);
    put(kRound, "0"); /* (as it was at first) */
    IS(atoi(get(kRound)), 100);
    n = changes_of(RoundRobin);
    OK(n >= 3 && n <= 5, "SCHED_RR with rounds of 100 ms: %d changes in 300 ms, not about 4", n);
    struct one a[] = {{last, Fifo, 10, 0}, {last, 0, 0, 0}};
    run_all(a, 2, 50, 700);
    PART("somebody who is not urgent, and nothing is left for him", a[1].got, a[0].got, 0, 0.004);
    put(kMost, "950000");
    run_all(a, 2, 1000, 2000);
    PART("somebody who is not urgent", a[1].got, a[0].got, 0.02, 0.11);
    put(kMost, "500000");
    run_all(a, 2, 1000, 2000);
    PART("somebody who is not urgent, and half is for him", a[1].got, a[0].got, 0.42, 0.58);
    if (cpus > 1) { /* nobody else wants its CPU: it has all of it */
        a[1].cpu = 0;
        run_all(a, 2, 500, 1000);
        PART("somebody urgent who disturbs nobody", a[0].got, a[1].got, 0.45, 0.55);
        a[1].cpu = last;
    }
    /* What is no setting. */
    const int fd = open(kMost, O_WRONLY), per = open(kPeriod, O_WRONLY);
    IS(write(fd, "1000001", 7), -EINVAL);
    IS(write(fd, "x", 1), -EINVAL);
    IS(write(fd, "-2", 2), -EINVAL);
    IS(write(per, "0", 1), -EINVAL);
    IS(write(per, "400000", 6), -EINVAL);
    IS(write(fd, "950000", 6), 6);
    close(fd), close(per);
    IS(atoi(get(kPeriod)), 1000000);
    IS(atoi(get(kMost)), 950000);
}

/* ---- RLIMIT_RTTIME ---- */
static void counts(int s) { (void)s; S->at[S->seen++ & 31] = (uint64_t)(mine() * 1000); }
static void limited(int how) {
    signal(SIGXCPU, counts);
    struct rlimit r = {60000, how == 2 ? 120000 : RLIM_INFINITY};
    setrlimit(15 /*RLIMIT_RTTIME*/, &r);
    if (how == 1) { for (int i = 0; i < 12; ++i) compute(20), nap(1); _exit(0); }
    compute(1300);
    _exit(0);
}
static volatile sig_atomic_t rang;
static void rings(int s) { (void)s; rang = 1; }
static double profiled(int ms) { /* so long after it was set ITIMER_PROF rings, in time of its own */
    const struct itimerval t = {{0, 0}, {0, ms * 1000}}, off = {{0, 0}, {0, 0}};
    const double from = mine();
    rang = 0;
    signal(SIGPROF, rings);
    setitimer(ITIMER_PROF, &t, 0);
    while (!rang && mine() - from < 2000) {}
    setitimer(ITIMER_PROF, &off, 0);
    return mine() - from;
}
static void limits(void) {
    IS(setpol(0, Fifo | Alone, 99), 0);
    for (int how = 0; how < 4; ++how) {
        S->seen = 0;
        const pid_t k = waits_to(limited, how == 3 ? 0 : how);
        if (how != 3) setpol(k, Fifo, 10);
        goes(0);
        int st = 0;
        waitpid(k, &st, 0);
        if (how == 0) {
            OK(st == 0 && S->seen == 2, "%#x, told %u times", st, S->seen);
            const double a = (double)S->at[0] / 1000, b = (double)S->at[1] / 1000;
            OK(a >= 55 && a < 110 && b >= 1050 && b < 1120, "told after %.1f and %.1f ms, not 60 and 1060", a, b);
        } else if (how == 2) {
            OK(st == SIGKILL && S->seen == 1, "%#x, told %u times", st, S->seen);
        } else {
            OK(st == 0 && S->seen == 0, "%s: %#x, told %u times", how == 1 ? "one that sleeps now and then" : "one that is not urgent", st, S->seen);
        }
    }
    /* CPU 0 looks after such limits at every beat. In a moment when nobody could run (somebody large is taken apart, and his father waits for
       him) it lies down for longer: whoever begins to run on another CPU then is not to be forgotten. */
    const size_t much = 64 << 20;
    double worst = 0;
    IS(setcpus(0, 1ul << (cpus - 1)), 0);
    for (int i = 0; i < 24; ++i) {
        const pid_t k = child();
        if (k == 0) {
            volatile char *const m = mmap(0, much, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            for (size_t at = 0; at < much; at += 4096) m[at] = 1;
            _exit(0);
        }
        waitpid(k, 0, 0);
        const double t = profiled(20);
        if (t > worst) worst = t;
    }
    OK(worst >= 20 && worst < 70, "ITIMER_PROF of 20 ms has rung after %.1f ms", worst);
}

/* ---- whom a futex wakes first ---- */
static void waiter(int me) {
    while (S->word == 0) if (syscall(SYS_futex, &S->word, FUTEX_WAIT, 0, 0, 0, 0) == 0) break;
    S->log[S->logged++] = (char)('A' + me);
}
static void first(void) {
    static const int prio[] = {0, 5, 50, 5, 0, 70};
    IS(setpol(0, Fifo | Alone, 99), 0);
    pid_t k[6];
    memset(S->log, 0, sizeof S->log);
    S->logged = S->word = 0;
    for (int i = 0; i < 6; ++i) {
        k[i] = waits_to(waiter, i);
        if (prio[i] != 0) setpol(k[i], Fifo, prio[i]);
        asleep(k[i]);
        goes(0);
        nap(5);
        asleep(k[i]);
    }
    for (int i = 0; i < 6; ++i) {
        IS(syscall(SYS_futex, &S->word, FUTEX_WAKE, 1, 0, 0, 0), 1);
        for (const double end = now() + 2000; S->logged != (uint32_t)i + 1 && now() < end;) nap(0.5);
    }
    OK(!strcmp(S->log, "FCBDAE"), "a futex has woken %s, not FCBDAE", S->log);
    for (int i = 0; i < 6; ++i) waitpid(k[i], 0, 0);
}

/* ---- what the others are owed ---- */
static void dozes(int ms) { for (;;) compute(ms), nap(1); }
static void light(void) {
    const int last = cpus - 1;
    /* One of nice 19 has a seventieth, also if the other one sleeps for a moment now and then: it has had that moment, and more is not owed to it. */
    pid_t a = child();
    if (a == 0) { setcpus(0, 1ul << last); setpriority(PRIO_PROCESS, 0, 19); hog(); }
    pid_t b = child();
    if (b == 0) { setcpus(0, 1ul << last); dozes(49); }
    nap(1000);
    double x = used(a), y = used(b);
    nap(4000);
    x = used(a) - x, y = used(b) - y;
    PART("nice 19 beside one that computes for 49 ms and sleeps for 1", x, y, 0.005, 0.07);
    over(a), over(b);
    if (cpus < 2) return;
    /* One weighs so much that it has a CPU of its own all the time. Whoever comes back from a long sleep has what the others have, all the same. */
    struct one o[2 * 8];
    const int n = 2 * (cpus - 1);
    pid_t heavy = child();
    if (heavy == 0) { setpriority(PRIO_PROCESS, 0, -20); hog(); }
    pid_t late = child();
    if (late == 0) { nap(3000); hog(); }
    for (int i = 0; i < n; ++i) if ((o[i].pid = child()) == 0) hog();
    nap(3050);
    double all = 0, its = used(late);
    for (int i = 0; i < n; ++i) all -= used(o[i].pid);
    nap(1200);
    its = used(late) - its;
    for (int i = 0; i < n; ++i) all += used(o[i].pid);
    const double part = 1.0 / (n + 1);
    PART("one that has slept, beside others and one of nice -20", its, all, part * 0.6, part * 1.5);
    over(heavy), over(late);
    for (int i = 0; i < n; ++i) over(o[i].pid);
}

/* ---- fewer CPUs take part (prctl 'IDXC') ---- */
static void fewer(void) {
    if (cpus < 2) return;
    const int last = cpus - 1;
    IS(setcpus(0, 1ul << last), 0);
    pid_t k[6];
    for (int i = 0; i < 6; ++i) if ((k[i] = child()) == 0) { if (i % 2) setcpus(0, 1ul << i % cpus); if (i == 4) setpriority(PRIO_PROCESS, 0, 10); hog(); }
    nap(50);
    for (int turn = 0; turn < 6; ++turn) {
        const int n = turn % 2 ? cpus : 1 + turn / 2 % cpus;
        IS(prctl(0x49445843, n), 0);
        IS(getcpus(0), 1l << last); /* (it has not been told anything else) */
        nap(1);
        const int c = here();
        OK(n == cpus ? c == last : c < n, "%d CPUs take part, and it is on %d", n, c);
        double before[6];
        for (int i = 0; i < 6; ++i) before[i] = used(k[i]);
        nap(700); /* (one of them has a tenth of the others' weight) */
        for (int i = 0; i < 6; ++i) OK(used(k[i]) > before[i], "%d of 6 has not run while %d CPUs take part", i, n);
    }
    IS(prctl(0x49445843, 8), 0);
    for (int i = 0; i < 6; ++i) over(k[i]);
}

/* ---- where one can read all that ---- */
static long field(const char *stat, int n) { /* (counted as in proc(5)) */
    const char *s = strrchr(stat, ')');
    if (s == 0) return LONG_MIN;
    for (s += 2; n > 3 && s != 0; --n) if ((s = strchr(s, ' ')) != 0) ++s;
    return s != 0 ? atol(s) : LONG_MIN;
}
static void says(int line, long prio, long nice, long cpu, long rt, long policy) {
    const char *const s = get("/proc/self/stat");
    OK(field(s, 18) == prio && field(s, 19) == nice && (cpu < 0 || field(s, 39) == cpu) && field(s, 40) == rt && field(s, 41) == policy,
       "from line %d: priority %ld nice %ld CPU %ld urgency %ld policy %ld", line, field(s, 18), field(s, 19), field(s, 39), field(s, 40), field(s, 41));
}
static void status_says(int line, const char *mask, const char *list) {
    char want[128];
    snprintf(want, sizeof want, "Cpus_allowed:\t%s\nCpus_allowed_list:\t%s\n", mask, list);
    OK(strstr(get("/proc/self/status"), want) != 0, "from line %d: /proc/self/status does not say %s", line, want);
}
static void told(void) {
    char mask[16], list[16];
    says(__LINE__, 20, 0, -1, 0, 0);
    snprintf(mask, sizeof mask, "%0*x", (cpus + 3) / 4, (1u << cpus) - 1);
    snprintf(list, sizeof list, cpus == 1 ? "0" : "0-%d", cpus - 1);
    status_says(__LINE__, mask, list);
    IS(setpriority(PRIO_PROCESS, 0, 5), 0);
    says(__LINE__, 25, 5, -1, 0, 0);
    IS(setcpus(0, 1ul << (cpus - 1)), 0);
    IS(setpol(0, Fifo, 50), 0);
    says(__LINE__, -51, 5, cpus - 1, 50, 1);
    IS(setpol(0, RoundRobin | Alone, 1), 0);
    says(__LINE__, -2, 5, cpus - 1, 1, 2);
    IS(setpol(0, Idle, 0), 0);
    says(__LINE__, 25, 5, cpus - 1, 0, 5);
    snprintf(mask, sizeof mask, "%0*x", (cpus + 3) / 4, 1u << (cpus - 1));
    snprintf(list, sizeof list, "%d", cpus - 1);
    status_says(__LINE__, mask, list);
    if (cpus >= 4) {
        IS(setcpus(0, 0xd), 0);
        snprintf(mask, sizeof mask, "%0*x", (cpus + 3) / 4, 0xd);
        status_says(__LINE__, mask, "0,2-3");
    }
}

/* ---- everything at a time ---- */
static void works(int me) {
    unsigned r = (unsigned)me * 7919u + 1;
    for (;;) {
        r = r * 1103515245u + 12345u;
        const uint32_t seq = S->seq[me], set = S->set[me];
        const int c = here();
        if ((seq & 1u) == 0 && S->seq[me] == seq && (set >> c & 1) == 0) ++S->bad[me];
        switch (r >> 16 & 3) {
        case 0: compute((r >> 20 & 15) / 10.0); break;
        case 1: yields(); break;
        case 2: case 3: nap((r >> 20 & 31) / 20.0); break;
        }
        ++S->steps[me];
        S->at[me] = (uint64_t)now();
    }
}
static void crowd(void) {
    const unsigned long all = (1ul << cpus) - 1;
    const int n = 3 * cpus + 5;
    pid_t k[32], back = child();
    if (back == 0) hog();
    IS(setpol(0, Fifo | Alone, 99), 0);
    for (int i = 0; i < n; ++i) {
        S->set[i] = (uint32_t)all, S->seq[i] = S->bad[i] = 0, S->steps[i] = 0, S->at[i] = (uint64_t)now();
        if ((k[i] = child()) == 0) works(i);
    }
    unsigned r = 4711, calls = 0;
    int stuck = 0;
    for (const double end = now() + 4000; now() < end && !stuck; ++calls) {
        r = r * 1103515245u + 12345u;
        const int i = (int)(r >> 16) % n;
        r = r * 1103515245u + 12345u;
        const unsigned v = r >> 16;
        if (calls % 3 == 0) {
            unsigned long set = v & all;
            if (set == 0) set = all;
            ++S->seq[i];
            if (setcpus(k[i], set) != 0) OK(0, "the CPUs of %d: %d", k[i], errno);
            S->set[i] = (uint32_t)set;
            ++S->seq[i];
        } else if (calls % 3 == 1) {
            if (setpol(k[i], v % 3 == 0 ? Fifo : v % 3 == 1 ? RoundRobin : Other, v % 3 == 2 ? 0 : 1 + (int)(v >> 3) % 60) != 0) OK(0, "the policy of %d: %d", k[i], errno);
        } else {
            if (setpriority(PRIO_PROCESS, (id_t)k[i], (int)(v % 40) - 20) != 0) OK(0, "the nice of %d: %d", k[i], errno);
        }
        nap(0.5);
        for (int o = 0; o < n && calls % 64 == 0; ++o)
            if ((double)S->at[o] < now() - 3000) stuck = o + 1;
    }
    OK(!stuck, "%d has not come forward for three seconds (%lu steps)", stuck - 1, (unsigned long)S->steps[stuck > 0 ? stuck - 1 : 0]);
    unsigned long steps = 0;
    for (int i = 0; i < n; ++i) {
        OK(S->bad[i] == 0, "%d was %u times where it may not be", i, S->bad[i]);
        steps += (unsigned long)S->steps[i];
        over(k[i]);
    }
    over(back);
    OK(calls > 300 && steps > 1000, "only %u changes and %lu steps", calls, steps);
}

static const struct { const char *name; void (*f)(void); } groups[] = {
    {"answers", answers}, {"rights", rights}, {"given", given}, {"there", there}, {"parts", parts}, {"at-once", at_once}, {"order", order},
    {"rounds", rounds}, {"limits", limits}, {"first", first}, {"light", light}, {"fewer", fewer}, {"told", told}, {"crowd", crowd},
};
int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "tell")) {
        char line[128];
        const int n = snprintf(line, sizeof line, "%#lx %#lx %ld %d", (unsigned long)getcpus(0), (unsigned long)getpol(0), getprio(0), getpriority(PRIO_PROCESS, 0));
        return write(atoi(argv[2]), line, (size_t)n) == n ? 0 : 1;
    }
    setvbuf(stdout, 0, _IOLBF, 0);
    cpus = (int)sysconf(_SC_NPROCESSORS_CONF);
    if (cpus < 1 || cpus > 8) cpus = 1;
    S = mmap(0, sizeof *S, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int n = 0, bad = 0;
    const char *only = argc > 1 ? argv[1] : 0; /* (by the name of pinnedlimits: that group) */
    if (only == 0 && (only = strstr(argv[0], "pinned")) != 0 && *(only += 6) == 0) only = 0;
    tells = only != 0 && argc == 1;
    for (unsigned i = 0; i < sizeof groups / sizeof *groups; ++i) {
        if (only != 0 && strcmp(only, groups[i].name)) continue;
        const int before = S->wrong, first_case = S->cases;
        const double t = now();
        const pid_t k = fork();
        if (k == 0) {
            alarm(60);
            groups[i].f();
            _exit(0);
        }
        int st = 0;
        waitpid(k, &st, 0);
        OK(st == 0, "the group %s ended with %#x", groups[i].name, st);
        ++n;
        bad += S->wrong != before;
        printf("  %-8s %3d cases, wrong %d, %.0f ms\n", groups[i].name, S->cases - first_case, S->wrong - before, now() - t);
    }
    if (only != 0 && argc == 1) { /* (its mark is its name) */
        printf("PINNED");
        for (const char *c = only; *c != 0; ++c) putchar(*c & ~0x20);
        printf(" %s\n", S->wrong ? "FAIL" : "PASS");
    }
    printf("PINNED %s cases=%d wrong=%d (groups %d wrong %d, %d cpus)\n", S->wrong ? "FAIL" : "PASS", S->cases, S->wrong, n, bad, cpus);
    return S->wrong != 0;
}
