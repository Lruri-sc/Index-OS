// What a process, a thread, a child has used of the CPUs, and what hangs on it: clocks,
// getrusage(), times(), wait4(), timers and limits. cputime [part of a group's name]
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int cases, wrong;
static void check(int good, const char *fmt, ...) {
    char s[200];
    va_list a;
    va_start(a, fmt);
    vsnprintf(s, sizeof s, fmt, a);
    va_end(a);
    ++cases;
    if (!good) ++wrong;
    printf("  %s %s\n", good ? "ok   " : "WRONG", s);
    fflush(stdout);
}
static int64_t now_on(clockid_t c) {
    struct timespec t = {-1, 0};
    if (syscall(SYS_clock_gettime, c, &t) != 0) return -1;
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}
static int64_t now(void) { return now_on(CLOCK_MONOTONIC); }
static int64_t us(struct timeval t) { return t.tv_sec * 1000000LL + t.tv_usec; }
static struct rusage usage(int who) {
    struct rusage r;
    memset(&r, 0xee, sizeof r);
    if (getrusage(who, &r) != 0) memset(&r, 0xdd, sizeof r);
    return r;
}
static volatile uint64_t sink;
// Work for so many milliseconds of this thread's own user time, however long the machine takes
// over them (it may have others to look after). By the clock on the wall where there is no such
// clock, and never for more than twenty times as long.
#define MY_USER_TIME ((clockid_t)(~0u << 3 | 4 | 1))
static void busy_ms(int ms) {
    const int64_t begun = now(), used = now_on(MY_USER_TIME);
    for (;;) {
        uint64_t x = sink;
        for (int i = 0; i < 100000; ++i) x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        sink = x;
        const int64_t gone = now() - begun;
        if ((used < 0 ? gone : now_on(MY_USER_TIME) - used) >= ms * 1000000LL || gone >= ms * 20000000LL) return;
    }
}
static int64_t both(void) { const struct rusage r = usage(RUSAGE_SELF); return us(r.ru_utime) + us(r.ru_stime); }
// Signals of a timer that rings every `every` us, over `work` us of what it goes by.
static int as_many(int n, int64_t work, int64_t every) { return n >= work / every - 2 && n <= work / every + 1; }
static void calls_ms(int ms) { // in the kernel: calls that give it something to do (of a small one half of the time is the way there and back)
    static char block[65536];
    const int zeros = open("/dev/zero", O_RDONLY);
    const int64_t end = now() + ms * 1000000LL;
    while (now() < end)
        for (int i = 0; i < 20; ++i) (void)!read(zeros, block, sizeof block);
    close(zeros);
}
static void rest_ms(int ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000L};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}
static int reaped(pid_t p) {
    int st = -1;
    while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
    return st;
}

static void g_split(void) {
    struct rusage a = usage(RUSAGE_SELF);
    int64_t t = now();
    busy_ms(300);
    struct rusage b = usage(RUSAGE_SELF);
    t = (now() - t) / 1000;
    int64_t u = us(b.ru_utime) - us(a.ru_utime), s = us(b.ru_stime) - us(a.ru_stime);
    check(u >= t * 7 / 10 && u + s <= t + 1000, "a program that computes: user %lld us, system %lld us of %lld us", (long long)u, (long long)s, (long long)t);
    check(s <= t / 5, "and the kernel hardly works for it: %lld us", (long long)s);
    a = usage(RUSAGE_SELF);
    t = now();
    calls_ms(300);
    b = usage(RUSAGE_SELF);
    t = (now() - t) / 1000;
    u = us(b.ru_utime) - us(a.ru_utime), s = us(b.ru_stime) - us(a.ru_stime);
    check(s >= t / 2 && u + s >= t * 8 / 10 && u + s <= t + 1000, "a program that calls the kernel: user %lld us, system %lld us of %lld us", (long long)u, (long long)s, (long long)t);
    a = usage(RUSAGE_SELF);
    rest_ms(300);
    b = usage(RUSAGE_SELF);
    u = us(b.ru_utime) - us(a.ru_utime), s = us(b.ru_stime) - us(a.ru_stime);
    check(u + s < 20000, "asleep for 300 ms: %lld us", (long long)(u + s));
    struct tms m1, m2;
    const clock_t c1 = times(&m1);
    busy_ms(300);
    const clock_t c2 = times(&m2);
    const long gone = c2 - c1, du = m2.tms_utime - m1.tms_utime, ds = m2.tms_stime - m1.tms_stime;
    check(gone >= 29 && du >= 29 && du >= gone * 7 / 10 - 1 && du + ds <= gone + 2, "times(): %ld + %ld of %ld ticks", du, ds, gone);
    const int64_t p1 = now_on(CLOCK_PROCESS_CPUTIME_ID);
    const struct rusage r = usage(RUSAGE_SELF);
    const int64_t p2 = now_on(CLOCK_PROCESS_CPUTIME_ID), same = (us(r.ru_utime) + us(r.ru_stime)) * 1000;
    check(p1 <= same + 2000 && same <= p2 + 2000, "the clock and getrusage() say the same: %lld <= %lld <= %lld", (long long)p1, (long long)same, (long long)p2);
}

static void g_exact(void) {
    int good = 0;
    int64_t last = 0, worst = 0;
    for (int i = 0; i < 50; ++i) { // far less than a tick
        const int64_t a = now_on(CLOCK_THREAD_CPUTIME_ID), t = now();
        const int64_t end = t + 1000000;
        while (now() < end) {}
        const int64_t used = now_on(CLOCK_THREAD_CPUTIME_ID) - a, gone = now() - t;
        if (used >= 500000 && used <= gone + 300000) ++good; else worst = used;
    }
    check(good >= 40, "1 ms of work is 1 ms on the clock: %d of 50 (one that was not: %lld ns)", good, (long long)worst);
    int back = 0;
    for (int i = 0; i < 20000; ++i) {
        const int64_t t = now_on(i & 1 ? CLOCK_PROCESS_CPUTIME_ID : CLOCK_THREAD_CPUTIME_ID);
        if ((i & 1) == 0) { if (t < last) ++back; last = t; }
    }
    check(back == 0, "it never goes back: %d times", back);
    struct timespec r = {9, 9};
    int ok = clock_getres(CLOCK_PROCESS_CPUTIME_ID, &r) == 0 && r.tv_sec == 0 && r.tv_nsec == 1;
    check(ok, "and says it counts single nanoseconds: %ld", (long)r.tv_nsec);
    // Awake for a moment, a hundred times a second: a sample never finds it, or always.
    int64_t awake = 0;
    const int64_t a = now_on(CLOCK_THREAD_CPUTIME_ID);
    for (int i = 0; i < 100; ++i) {
        rest_ms(1);
        const int64_t t = now();
        while (now() - t < 300000) {}
        awake += now() - t;
    }
    const int64_t used = now_on(CLOCK_THREAD_CPUTIME_ID) - a;
    check(used >= awake * 6 / 10 && used <= awake * 2 + 20000000, "awake for %lld us in small pieces: %lld us", (long long)awake / 1000, (long long)used / 1000);
}

static pthread_barrier_t gate;
static volatile pid_t tid_of;
static void *worker(void *arg) {
    tid_of = syscall(SYS_gettid);
    pthread_barrier_wait(&gate); // here it is
    pthread_barrier_wait(&gate); // (the clocks have been read)
    if (arg != NULL) busy_ms(200);
    pthread_barrier_wait(&gate);
    pthread_barrier_wait(&gate);
    return NULL;
}
static void g_threads(void) {
    pthread_t t;
    clockid_t c = 0;
    pthread_barrier_init(&gate, NULL, 2);
    pthread_create(&t, NULL, worker, (void *)1);
    pthread_barrier_wait(&gate);
    const int64_t mine = now_on(CLOCK_THREAD_CPUTIME_ID), all = now_on(CLOCK_PROCESS_CPUTIME_ID);
    const int got = pthread_getcpuclockid(t, &c);
    const int64_t before = now_on(c);
    pthread_barrier_wait(&gate); // it may begin
    pthread_barrier_wait(&gate); // it has worked
    const int64_t its = now_on(c) - before, own = now_on(CLOCK_THREAD_CPUTIME_ID) - mine;
    check(got == 0 && its >= 199000000, "another thread's clock: %lld us", (long long)its / 1000);
    check(own < 60000000, "this thread's own while the other worked: %lld us", (long long)own / 1000);
    const struct rusage th = usage(RUSAGE_THREAD), se = usage(RUSAGE_SELF);
    check(us(se.ru_utime) - us(th.ru_utime) >= 199000, "RUSAGE_THREAD is this one's, RUSAGE_SELF everybody's: %lld and %lld us", (long long)us(th.ru_utime), (long long)us(se.ru_utime));
    pthread_barrier_wait(&gate);
    pthread_join(t, NULL);
    rest_ms(30);
    const int64_t after = now_on(CLOCK_PROCESS_CPUTIME_ID) - all;
    check(after >= 199000000, "a thread that has ended still counts for its process: %lld us", (long long)after / 1000);
    check(now_on(c) == -1 && errno == EINVAL, "and has no clock any more: %s", strerror(errno));
    struct rusage r;
    check(syscall(SYS_getrusage, 2, &r) == -1 && errno == EINVAL && syscall(SYS_getrusage, -2, &r) == -1 && errno == EINVAL, "getrusage() of nobody: %s", strerror(errno));
    check(syscall(SYS_getrusage, 0, NULL) == -1 && errno == EFAULT, "getrusage() to nowhere: %s", strerror(errno));
}

static void g_children(void) {
    const struct rusage none = usage(RUSAGE_CHILDREN), self = usage(RUSAGE_SELF);
    pid_t p = fork();
    if (p == 0) {
        const struct rusage c = usage(RUSAGE_SELF), cc = usage(RUSAGE_CHILDREN);
        if (us(c.ru_utime) + us(c.ru_stime) > 50000 || us(cc.ru_utime) != 0) _exit(1); // a new process has used nothing
        const pid_t g = fork();
        if (g == 0) { busy_ms(150); _exit(0); }
        busy_ms(150);
        reaped(g);
        _exit(0);
    }
    struct rusage r;
    memset(&r, 0, sizeof r);
    int st = -1;
    pid_t w;
    while ((w = wait4(p, &st, 0, &r)) < 0 && errno == EINTR) {}
    check(w == p && st == 0, "a new process begins with nothing: status %x", st);
    check(us(r.ru_utime) >= 299000, "wait4() says what the child used, and its child: %lld us", (long long)us(r.ru_utime));
    const struct rusage now_ = usage(RUSAGE_CHILDREN), me = usage(RUSAGE_SELF);
    const int64_t d = us(now_.ru_utime) - us(none.ru_utime);
    check(d >= 299000 && d <= us(r.ru_utime) + 1000, "RUSAGE_CHILDREN has it: %lld us", (long long)d);
    check(us(me.ru_utime) + us(me.ru_stime) - us(self.ru_utime) - us(self.ru_stime) < 60000, "the parent itself did not work: %lld us",
          (long long)(us(me.ru_utime) + us(me.ru_stime) - us(self.ru_utime) - us(self.ru_stime)));
    struct tms t;
    times(&t);
    const long want = (us(now_.ru_utime)) / 10000;
    check(t.tms_cutime >= want - 1 && t.tms_cutime <= want + 1, "times() has it: %ld ticks, %ld wanted", (long)t.tms_cutime, want);
    // Not waited for: not counted.
    signal(SIGCHLD, SIG_IGN);
    p = fork();
    if (p == 0) { busy_ms(100); _exit(0); }
    while (waitpid(p, NULL, 0) < 0 && errno == EINTR) {}
    signal(SIGCHLD, SIG_DFL);
    const struct rusage ign = usage(RUSAGE_CHILDREN);
    check(us(ign.ru_utime) == us(now_.ru_utime), "a child nobody waits for is not: %lld us", (long long)(us(ign.ru_utime) - us(now_.ru_utime)));
    // waitid() has it too, and may ask twice.
    p = fork();
    if (p == 0) { busy_ms(100); _exit(3); }
    siginfo_t si;
    struct rusage r1, r2;
    memset(&r1, 0, sizeof r1), memset(&r2, 0, sizeof r2), memset(&si, 0, sizeof si);
    const long a = syscall(SYS_waitid, P_PID, p, &si, WEXITED | WNOWAIT, &r1);
    const struct rusage still = usage(RUSAGE_CHILDREN);
    const long b = syscall(SYS_waitid, P_PID, p, &si, WEXITED, &r2);
    const struct rusage then = usage(RUSAGE_CHILDREN);
    check(a == 0 && b == 0 && si.si_status == 3 && us(r1.ru_utime) >= 99000 && us(r1.ru_utime) == us(r2.ru_utime), "waitid() twice: %lld and %lld us",
          (long long)us(r1.ru_utime), (long long)us(r2.ru_utime));
    check(us(still.ru_utime) == us(ign.ru_utime) && llabs(us(then.ru_utime) - us(ign.ru_utime) - us(r2.ru_utime)) <= 2, "and it counts once, when it is over: +%lld us", (long long)(us(then.ru_utime) - us(ign.ru_utime)));
}

static void g_clocks(void) {
    int p[2];
    char c;
    if (pipe(p) != 0) exit(2);
    const pid_t child = fork();
    if (child == 0) { close(p[1]); busy_ms(100); while (read(p[0], &c, 1) > 0) {} _exit(0); }
    close(p[0]);
    clockid_t id = 0;
    const int got = clock_getcpuclockid(child, &id);
    int64_t t = now_on(id);
    for (int i = 0; i < 200 && t < 100000000; ++i) { rest_ms(20); t = now_on(id); }
    check(got == 0 && t >= 99000000, "a child's clock: %lld us", (long long)t / 1000);
    const int64_t prof = now_on((clockid_t)(~(unsigned)child << 3 | 0)), virt = now_on((clockid_t)(~(unsigned)child << 3 | 1));
    check(virt > 0 && virt <= prof && prof >= t, "with and without the kernel's part: %lld and %lld us", (long long)prof / 1000, (long long)virt / 1000);
    check(now_on((clockid_t)(~(unsigned)child << 3 | 6)) == -1 && errno == EINVAL, "one of its threads' is not to be had: %s", strerror(errno));
    close(p[1]);
    siginfo_t si;
    waitid(P_PID, child, &si, WEXITED | WNOWAIT);
    check(now_on(id) >= t, "it shows the end as long as nobody has waited for it: %lld us", (long long)now_on(id) / 1000);
    reaped(child);
    check(now_on(id) == -1 && errno == EINVAL, "then there is none: %s", strerror(errno));
    const int bad[] = {10, 12, 99, 1 << 20, -5 /* a descriptor's */, (int)(~99999u << 3 | 2)};
    int refused = 0;
    for (unsigned i = 0; i < sizeof bad / sizeof *bad; ++i) {
        struct timespec ts;
        errno = 0;
        refused += syscall(SYS_clock_gettime, bad[i], &ts) == -1 && errno == EINVAL;
        errno = 0;
        refused += syscall(SYS_clock_getres, bad[i], &ts) == -1 && errno == EINVAL;
    }
    check(refused == 12, "clocks that do not exist: %d of 12 refused", refused);
    const struct timespec ts = {1, 0};
    const long a = syscall(SYS_clock_settime, CLOCK_PROCESS_CPUTIME_ID, &ts);
    const int ea = errno;
    const long b = syscall(SYS_clock_settime, CLOCK_MONOTONIC, &ts);
    check(a == -1 && ea == EPERM && b == -1 && errno == EINVAL, "clocks that cannot be set: %s, %s", strerror(ea), strerror(errno));
}

static volatile sig_atomic_t hits;
static void on_signal(int s) { (void)s; ++hits; }
static void catching(int sig) {
    struct sigaction a;
    memset(&a, 0, sizeof a);
    a.sa_handler = on_signal;
    a.sa_flags = SA_RESTART;
    sigaction(sig, &a, NULL);
    hits = 0;
}
static void g_timers(void) {
    struct itimerval every = {{0, 50000}, {0, 50000}}, off = {{0, 0}, {0, 0}}, was;
    catching(SIGPROF);
    int64_t work = both();
    setitimer(ITIMER_PROF, &every, NULL);
    busy_ms(500);
    setitimer(ITIMER_PROF, &off, &was);
    work = both() - work;
    int n = hits;
    check(as_many(n, work, 50000), "ITIMER_PROF, 50 ms, over %lld us of work: %d signals", (long long)work, n);
    check(was.it_interval.tv_usec == 50000 && was.it_value.tv_sec == 0 && was.it_value.tv_usec <= 50000, "and what it was: %ld, %ld us", (long)was.it_interval.tv_usec, (long)was.it_value.tv_usec);
    hits = 0;
    setitimer(ITIMER_PROF, &every, NULL);
    rest_ms(300);
    getitimer(ITIMER_PROF, &was);
    check(hits == 0 && was.it_value.tv_usec > 20000, "none while asleep: %d, %ld us are left", (int)hits, (long)was.it_value.tv_usec);
    setitimer(ITIMER_PROF, &off, NULL);
    catching(SIGVTALRM);
    struct rusage u0 = usage(RUSAGE_SELF);
    setitimer(ITIMER_VIRTUAL, &every, NULL);
    busy_ms(400);
    n = hits;
    struct rusage u1 = usage(RUSAGE_SELF);
    hits = 0;
    calls_ms(400);
    const int m = hits;
    struct rusage u2 = usage(RUSAGE_SELF);
    setitimer(ITIMER_VIRTUAL, &off, NULL);
    const int64_t w1 = us(u1.ru_utime) - us(u0.ru_utime), w2 = us(u2.ru_utime) - us(u1.ru_utime);
    check(as_many(n, w1, 50000) && as_many(m, w2, 50000), "ITIMER_VIRTUAL: %d signals for a program that computes (%lld us), %d for one that calls (%lld us)", n, (long long)w1, m, (long long)w2);
    const struct itimerval odd = {{0, 0}, {0, 1000000}}, less = {{0, 0}, {-1, 0}};
    const long a = syscall(SYS_setitimer, 3, &off, NULL), b = syscall(SYS_setitimer, 0, &odd, NULL), c = syscall(SYS_setitimer, 0, &less, NULL);
    const long d = syscall(SYS_getitimer, 3, &was), e = syscall(SYS_getitimer, 0, NULL);
    check(a == -1 && b == -1 && c == -1 && d == -1 && e == -1 && errno == EFAULT, "what makes no sense is refused: %ld %ld %ld %ld %ld", a, b, c, d, e);

    for (int which = 0; which < 2; ++which) {
        catching(SIGUSR1);
        timer_t t;
        struct sigevent ev;
        memset(&ev, 0, sizeof ev);
        ev.sigev_notify = SIGEV_SIGNAL;
        ev.sigev_signo = SIGUSR1;
        const int made = timer_create(which ? CLOCK_THREAD_CPUTIME_ID : CLOCK_PROCESS_CPUTIME_ID, &ev, &t);
        const struct itimerspec its = {{0, 40000000}, {0, 40000000}};
        struct itimerspec left = {{0, 0}, {0, 0}};
        if (made == 0) timer_settime(t, 0, &its, NULL);
        rest_ms(100);
        const int idle = hits;
        work = both();
        busy_ms(400);
        work = both() - work;
        if (made == 0) timer_gettime(t, &left), timer_delete(t);
        check(made == 0 && idle == 0 && as_many(hits, work, 40000) && left.it_value.tv_nsec > 0 && left.it_value.tv_nsec <= 40000000,
              "a timer on the %s's CPU clock: %d signals asleep, %d at work", which ? "thread" : "process", idle, (int)hits);
    }
    timer_t t;
    const long raw = syscall(SYS_timer_create, CLOCK_MONOTONIC_RAW, NULL, &t);
    const int er = errno;
    const long none = syscall(SYS_timer_create, 77, NULL, &t);
    check(raw == -1 && er == EOPNOTSUPP && none == -1 && errno == EINVAL, "clocks without timers: %s, %s", strerror(er), strerror(errno));
}

static void *sets_alarm(void *arg) {
    (void)arg;
    const struct itimerval once = {{0, 0}, {0, 150000}};
    setitimer(ITIMER_REAL, &once, NULL);
    return NULL;
}
static void g_real(void) {
    catching(SIGALRM);
    pthread_t t;
    pthread_create(&t, NULL, sets_alarm, NULL);
    pthread_join(t, NULL);
    struct itimerval left;
    getitimer(ITIMER_REAL, &left);
    check(left.it_value.tv_usec > 50000 && left.it_value.tv_usec <= 150000, "an alarm is the process's, whoever set it: %ld us are left", (long)left.it_value.tv_usec);
    rest_ms(300);
    check(hits == 1, "and it rings although that thread is gone: %d", (int)hits);
    getitimer(ITIMER_REAL, &left);
    check(left.it_value.tv_sec == 0 && left.it_value.tv_usec == 0, "once: %ld us", (long)left.it_value.tv_usec);
    const pid_t p = fork();
    if (p == 0) { signal(SIGALRM, SIG_DFL); alarm(1); for (;;) pause(); }
    const int64_t a = now();
    const int st = reaped(p);
    check(WIFSIGNALED(st) && WTERMSIG(st) == SIGALRM && now() - a < 3000000000LL, "nobody catches it: status %x after %lld ms", st, (long long)(now() - a) / 1000000);
}

static void g_limit(void) {
    pid_t p = fork();
    if (p == 0) {
        const struct rlimit r = {1, 5};
        setrlimit(RLIMIT_CPU, &r);
        for (;;) busy_ms(100);
    }
    struct rusage r;
    memset(&r, 0, sizeof r);
    int st = -1;
    wait4(p, &st, 0, &r);
    const int64_t used = us(r.ru_utime) + us(r.ru_stime);
    check(WIFSIGNALED(st) && WTERMSIG(st) == SIGXCPU && used >= 1000000 && used < 1500000, "one second of CPU time and no more: status %x after %lld us", st, (long long)used);
    int fd[2];
    if (pipe(fd) != 0) exit(2);
    p = fork();
    if (p == 0) {
        catching(SIGXCPU);
        const struct rlimit l = {1, 3};
        setrlimit(RLIMIT_CPU, &l);
        for (int seen = 0;;) {
            busy_ms(20);
            if (hits != seen) { seen = hits; if (write(fd[1], "x", 1) != 1) _exit(1); }
        }
    }
    close(fd[1]);
    char x;
    int told = 0;
    while (read(fd[0], &x, 1) == 1) ++told;
    memset(&r, 0, sizeof r);
    wait4(p, &st, 0, &r);
    const int64_t two = us(r.ru_utime) + us(r.ru_stime);
    check(told == 2, "one that catches it is told every second: %d times", told);
    check(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL && two >= 3000000 && two < 3600000, "until the hard limit: status %x after %lld us", st, (long long)two);
    p = fork();
    if (p == 0) {
        const struct rlimit l = {1, 5};
        setrlimit(RLIMIT_CPU, &l);
        rest_ms(1500);
        _exit(7);
    }
    st = reaped(p);
    check(WIFEXITED(st) && WEXITSTATUS(st) == 7, "asleep one uses nothing up: status %x", st);
}

static void g_memory(void) {
    const size_t n = 6u << 20;
    struct rusage a = usage(RUSAGE_SELF);
    char *m = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    for (size_t i = 0; i < n; i += 4096) m[i] = 1;
    struct rusage b = usage(RUSAGE_SELF);
    const long f = b.ru_minflt - a.ru_minflt, rss = b.ru_maxrss - a.ru_maxrss;
    check(f >= 1536 && f < 1600, "1536 new pages: %ld minor faults, %ld major", f, b.ru_majflt - a.ru_majflt);
    check(rss >= 4000 && b.ru_maxrss < 200000, "6 MiB more at most: %ld KiB", rss);
    munmap(m, n);
    const struct rusage c = usage(RUSAGE_SELF);
    check(c.ru_maxrss == b.ru_maxrss, "and it is remembered: %ld KiB", c.ru_maxrss);
    const pid_t p = fork();
    if (p == 0) {
        char *big = mmap(NULL, 3 * n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        for (size_t i = 0; i < 3 * n; i += 4096) big[i] = 1;
        _exit(0);
    }
    struct rusage r;
    memset(&r, 0, sizeof r);
    int st;
    wait4(p, &st, 0, &r);
    const struct rusage ch = usage(RUSAGE_CHILDREN);
    check(r.ru_maxrss >= 18000 && ch.ru_maxrss >= r.ru_maxrss && r.ru_minflt >= 4608, "a child that had 18 MiB: %ld KiB, %ld faults; the most of all children: %ld KiB", r.ru_maxrss, r.ru_minflt, ch.ru_maxrss);
}

static void g_switches(void) {
    struct rusage a = usage(RUSAGE_SELF);
    for (int i = 0; i < 50; ++i) rest_ms(1);
    struct rusage b = usage(RUSAGE_SELF);
    const long v = b.ru_nvcsw - a.ru_nvcsw;
    check(v >= 50 && v < 400, "it waited 50 times: %ld voluntary switches", v);
    const int many = get_nprocs() + 1;
    pid_t p[17];
    for (int i = 0; i < many && i < 17; ++i)
        if ((p[i] = fork()) == 0) { busy_ms(400); _exit(0); }
    a = usage(RUSAGE_CHILDREN);
    for (int i = 0; i < many && i < 17; ++i) reaped(p[i]);
    b = usage(RUSAGE_CHILDREN);
    const long n = b.ru_nivcsw - a.ru_nivcsw;
    check(n >= 5 && n < 20000, "%d processes on %d CPUs take turns: %ld involuntary switches", many, many - 1, n);
    const int64_t work = us(b.ru_utime) - us(a.ru_utime);
    check(work >= many * 399000LL && work < many * 420000LL, "and each has what it needs: %lld us", (long long)work);
}

static void cpus(uint64_t t[4]) { // user + nice, system, idle, everything; in ticks
    FILE *f = fopen("/proc/stat", "r");
    unsigned long long v[10] = {0};
    if (f == NULL || fscanf(f, "cpu %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu", v, v + 1, v + 2, v + 3, v + 4, v + 5, v + 6, v + 7, v + 8, v + 9) < 4) exit(2);
    fclose(f);
    t[0] = v[0] + v[1], t[1] = v[2], t[2] = v[3], t[3] = 0;
    for (int i = 0; i < 8; ++i) t[3] += v[i];
}
static void g_machine(void) {
    const int n = get_nprocs();
    uint64_t a[4], b[4];
    cpus(a);
    int64_t t = now();
    rest_ms(1000);
    cpus(b);
    long d = (now() - t) / 10000000;
    check(labs((long)(b[3] - a[3]) - n * d) <= n * d / 20 + n + 2, "/proc/stat: %d CPUs, %ld ticks, %ld in all", n, d, (long)(b[3] - a[3]));
    check((long)(b[2] - a[2]) >= n * d * 7 / 10, "nobody works: idle %ld, user %ld, system %ld", (long)(b[2] - a[2]), (long)(b[0] - a[0]), (long)(b[1] - a[1]));
    cpus(a);
    t = now();
    busy_ms(1000);
    cpus(b);
    d = (now() - t) / 10000000;
    check((long)(b[0] - a[0]) >= 98 && (long)(b[0] - a[0]) >= d * 6 / 10 && (long)(b[0] - a[0]) <= d * 3 / 2 + 5, "one works: user %ld of %ld, idle %ld, system %ld", (long)(b[0] - a[0]), d, (long)(b[2] - a[2]), (long)(b[1] - a[1]));
    struct sysinfo s0, s1;
    sysinfo(&s0);
    busy_ms(11000);
    sysinfo(&s1);
    // Two looks at least with one at work: at least 0.08 more of the way to 1.
    const double l0 = s0.loads[0] / 65536.0, l1 = s1.loads[0] / 65536.0;
    double text = -1;
    FILE *f = fopen("/proc/loadavg", "r");
    if (f != NULL) { if (fscanf(f, "%lf", &text) != 1) text = -2; fclose(f); }
    check(l1 >= 0.1 && l1 < 3 && l1 >= l0 * 0.8 && text > l1 - 0.06 && text < l1 + 0.06, "after 11 s of work the load is %.2f (it was %.2f), /proc/loadavg says %.2f", l1, l0, text);
}

static void g_exec(const char *self) {
    busy_ms(100);
    int fd[2];
    if (pipe(fd) != 0) exit(2);
    const pid_t p = fork();
    if (p == 0) {
        busy_ms(150);
        signal(SIGALRM, SIG_DFL);
        const struct itimerval once = {{0, 0}, {0, 700000}};
        setitimer(ITIMER_REAL, &once, NULL);
        dup2(fd[1], 1);
        execl(self, self, "--used", (char *)NULL);
        _exit(1);
    }
    close(fd[1]);
    char s[64] = {0};
    long long used = 0;
    if (read(fd[0], s, sizeof s - 1) > 0) used = atoll(s);
    const int st = reaped(p);
    check(used >= 149000 && used < 1000000, "the new program goes on with the process's account: %lld us", used);
    check(WIFSIGNALED(st) && WTERMSIG(st) == SIGALRM, "and with its alarm: status %x", st);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--used") == 0) {
        const struct rusage r = usage(RUSAGE_SELF);
        printf("%lld\n", (long long)(us(r.ru_utime) + us(r.ru_stime)));
        fflush(stdout);
        for (;;) pause();
    }
    const struct { const char *name; void (*f)(void); } groups[] = {
        {"split", g_split}, {"exact", g_exact}, {"threads", g_threads}, {"children", g_children}, {"clocks", g_clocks},
        {"timers", g_timers}, {"real", g_real}, {"limit", g_limit}, {"memory", g_memory}, {"switches", g_switches}, {"machine", g_machine}};
    for (unsigned i = 0; i < sizeof groups / sizeof *groups; ++i) {
        if (argc > 1 && strstr(groups[i].name, argv[1]) == NULL) continue;
        printf("%s\n", groups[i].name);
        groups[i].f();
    }
    if (argc < 2 || strstr("exec", argv[1]) != NULL) { printf("exec\n"); g_exec("/bin/cputime"); }
    printf("CPUTIME %s cases=%d wrong=%d\n", wrong ? "FAIL" : "PASS", cases, wrong);
    return wrong != 0;
}
