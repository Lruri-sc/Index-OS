/* POSIX timers: timer_create(), timer_settime(), timer_gettime(),
 * timer_getoverrun(), timer_delete().
 *
 *  - "one shot": the default notification (SIGALRM) once, after the time
 *    asked for; the handler is told it was a timer (SI_TIMER) and which;
 *  - "periodic": an interval timer keeps firing until it is disarmed;
 *  - "value": the value given at creation arrives with the signal -- a
 *    pointer, all 64 bits of it (and sigqueue()'s pointer likewise);
 *  - "none": SIGEV_NONE counts down and sends nothing;
 *  - "thread": SIGEV_THREAD runs a function in a thread;
 *  - "to thread": SIGEV_THREAD_ID sends the signal to the thread named;
 *  - "absolute": TIMER_ABSTIME, on the monotonic and the real-time clock;
 *  - "overrun": expirations while the signal cannot be delivered are counted;
 *  - "manage": the old setting comes back from timer_settime(); a deleted
 *    timer is gone; bad arguments are refused; sixteen timers at once;
 *  - "lifetime": a child does not inherit timers; exec() deletes them; a
 *    timer whose signal nobody handles ends the process, as alarm() does;
 *  - "interrupt": the timer's signal interrupts a blocked read().
 * Index had none of it: timer_create() was ENOSYS. (And a pointer handed to
 * sigqueue() arrived cut to 32 bits.)
 * Linux kernel/time/posix-timers.c.
 * Success marker: PTIMER PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}
static void nap_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}
static long ms_of(const struct timespec *t) { return t->tv_sec * 1000L + t->tv_nsec / 1000000L; }
static struct itimerspec spec(long first_ms, long every_ms) {
    struct itimerspec s = {{every_ms / 1000, (every_ms % 1000) * 1000000L}, {first_ms / 1000, (first_ms % 1000) * 1000000L}};
    return s;
}
static int reap(pid_t c) {
    int st = 0;
    waitpid(c, &st, 0);
    return st;
}

static volatile sig_atomic_t g_hits, g_code, g_timerid, g_overrun, g_tid, g_getoverrun;
static timer_t g_ask_overrun; /* case "overrun": the handler asks this timer on its first run */
static volatile sig_atomic_t g_ask;
static void *volatile g_ptr;
static volatile int g_int;
static void on_timer(int sig, siginfo_t *si, void *uc) {
    (void)sig; (void)uc;
    if (g_ask && g_hits == 0) {
        g_getoverrun = timer_getoverrun(g_ask_overrun);
        g_overrun = si->si_overrun;
    } else if (!g_ask) {
        g_overrun = si->si_overrun;
    }
    ++g_hits;
    g_code = si->si_code;
    g_timerid = si->si_timerid;
    g_ptr = si->si_value.sival_ptr;
    g_int = si->si_value.sival_int;
    g_tid = (int)syscall(SYS_gettid);
}
static void handle(int sig, int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_timer;
    sa.sa_flags = SA_SIGINFO | flags;
    sigaction(sig, &sa, NULL);
    g_hits = 0; g_code = 0; g_timerid = -1; g_overrun = -1; g_ptr = NULL; g_int = 0; g_tid = 0; g_getoverrun = -1; g_ask = 0;
}
/* Wait (asleep) until the handler has run `want` times, at most `limit` ms. */
static long wait_hits(int want, long limit) {
    const long t0 = now_ms();
    while (g_hits < want && now_ms() - t0 < limit) {
        struct timespec ts = {0, 5 * 1000000L};
        nanosleep(&ts, NULL); /* a signal ends it early: fine */
    }
    return now_ms() - t0;
}

static int case_oneshot(void) {
    handle(SIGALRM, 0);
    timer_t t;
    errno = 0;
    const int r = timer_create(CLOCK_MONOTONIC, NULL, &t);
    CHECK(r == 0, "timer_create returned %d errno %d", r, errno);
    if (r != 0) return 1;
    struct itimerspec its = spec(100, 0), cur;
    const long t0 = now_ms();
    CHECK(timer_settime(t, 0, &its, NULL) == 0, "timer_settime: errno %d", errno);
    CHECK(timer_gettime(t, &cur) == 0 && ms_of(&cur.it_value) > 50 && ms_of(&cur.it_value) <= 100 && ms_of(&cur.it_interval) == 0,
          "timer_gettime just after arming: %ld ms left, interval %ld ms (errno %d)", ms_of(&cur.it_value), ms_of(&cur.it_interval), errno);
    wait_hits(1, 2000);
    const long took = now_ms() - t0;
    printf("    armed for 100 ms: the handler ran %d time(s) after %ld ms; si_code %d, si_timerid %d, si_value %d\n",
           (int)g_hits, took, (int)g_code, (int)g_timerid, g_int);
    CHECK(g_hits == 1 && took >= 95 && took < 1500, "the handler ran %d times after %ld ms, want once at 100 ms", (int)g_hits, took);
    CHECK(g_code == SI_TIMER, "si_code %d, want SI_TIMER (%d)", (int)g_code, SI_TIMER);
    CHECK(g_timerid == (int)(long)t && g_int == (int)(long)t, "si_timerid %d and si_value %d, want the timer's id %d", (int)g_timerid, g_int, (int)(long)t);
    nap_ms(300);
    CHECK(g_hits == 1, "a one-shot timer fired %d times", (int)g_hits);
    CHECK(timer_gettime(t, &cur) == 0 && ms_of(&cur.it_value) == 0 && cur.it_value.tv_nsec == 0, "after it fired %ld ms are left", ms_of(&cur.it_value));
    CHECK(timer_delete(t) == 0, "timer_delete: errno %d", errno);
    errno = 0;
    CHECK(timer_gettime(t, &cur) == -1 && errno == EINVAL, "timer_gettime on a deleted timer: errno %d, want EINVAL (%d)", errno, EINVAL);
    return g_wrong;
}

static int case_periodic(void) {
    handle(SIGALRM, 0);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, NULL, &t)) { CHECK(0, "timer_create: errno %d", errno); return 1; }
    struct itimerspec its = spec(50, 50), cur, zero = spec(0, 0);
    CHECK(timer_settime(t, 0, &its, NULL) == 0, "timer_settime: errno %d", errno);
    nap_ms(520);
    CHECK(timer_gettime(t, &cur) == 0 && ms_of(&cur.it_interval) == 50 && ms_of(&cur.it_value) <= 50 && (cur.it_value.tv_sec || cur.it_value.tv_nsec),
          "timer_gettime while running: %ld ms left, interval %ld ms", ms_of(&cur.it_value), ms_of(&cur.it_interval));
    CHECK(timer_settime(t, 0, &zero, NULL) == 0, "disarming: errno %d", errno);
    /* An expiration from just before the disarming may still be on its way to
     * the handler: here a signal that is generated while its target is awake
     * is delivered at the target's next tick, or at its next call that can
     * wait -- up to 10 ms later. (That has been seen: the handler ran right
     * after this line.) What must not
     * happen is a NEW expiration. So: let a straggler arrive, then count. */
    nap_ms(30);
    const int hits = g_hits;
    nap_ms(200);
    printf("    every 50 ms for 520 ms: %d expirations; %d more after it was disarmed\n", hits, (int)g_hits - hits);
    CHECK(hits >= 6 && hits <= 12, "%d expirations in 520 ms at 50 ms each, want about 10", hits);
    CHECK(g_hits == hits, "%d expirations after the timer was disarmed", (int)g_hits - hits);
    timer_delete(t);
    return g_wrong;
}

static int case_value(void) {
    void *ptr = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED) { CHECK(0, "mmap: errno %d", errno); return 1; }
    handle(SIGRTMIN + 3, 0);
    struct sigevent sev;
    memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_SIGNAL;
    sev.sigev_signo = SIGRTMIN + 3;
    sev.sigev_value.sival_ptr = ptr;
    timer_t t;
    if (timer_create(CLOCK_REALTIME, &sev, &t)) {
        CHECK(0, "timer_create: errno %d", errno);
    } else {
        struct itimerspec its = spec(50, 0);
        timer_settime(t, 0, &its, NULL);
        wait_hits(1, 2000);
        printf("    a timer's value: sent %p, the handler got %p (si_code %d)\n", ptr, g_ptr, (int)g_code);
        CHECK(g_hits == 1 && g_ptr == ptr && g_code == SI_TIMER, "the handler ran %d times and got %p, want %p", (int)g_hits, g_ptr, ptr);
        timer_delete(t);
    }
    /* the same for sigqueue() */
    handle(SIGRTMIN + 4, 0);
    union sigval v;
    v.sival_ptr = ptr;
    CHECK(sigqueue(getpid(), SIGRTMIN + 4, v) == 0, "sigqueue: errno %d", errno);
    wait_hits(1, 1000);
    printf("    sigqueue's value: sent %p, the handler got %p (si_code %d)\n", ptr, g_ptr, (int)g_code);
    CHECK(g_hits == 1 && g_ptr == ptr && g_code == SI_QUEUE, "the handler ran %d times and got %p (si_code %d), want %p", (int)g_hits, g_ptr, (int)g_code, ptr);
    return g_wrong;
}

static int case_none(void) {
    handle(SIGALRM, 0);
    struct sigevent sev;
    memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_NONE;
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, &sev, &t)) { CHECK(0, "timer_create: errno %d", errno); return 1; }
    struct itimerspec its = spec(150, 0), a, b;
    timer_settime(t, 0, &its, NULL);
    nap_ms(50);
    timer_gettime(t, &a);
    nap_ms(250);
    timer_gettime(t, &b);
    printf("    SIGEV_NONE armed for 150 ms: %ld ms left after 50 ms, %ld ms after 300 ms; %d signals\n", ms_of(&a.it_value), ms_of(&b.it_value), (int)g_hits);
    CHECK(ms_of(&a.it_value) > 30 && ms_of(&a.it_value) <= 110, "%ld ms left after 50 ms of 150", ms_of(&a.it_value));
    CHECK(ms_of(&b.it_value) == 0 && b.it_value.tv_nsec == 0, "%ld ms left after it expired", ms_of(&b.it_value));
    CHECK(g_hits == 0, "a SIGEV_NONE timer sent %d signals", (int)g_hits);
    timer_delete(t);
    return g_wrong;
}

static volatile int g_calls, g_call_value, g_call_tid;
static void in_thread(union sigval v) {
    g_call_value = v.sival_int;
    g_call_tid = (int)syscall(SYS_gettid);
    ++g_calls;
}
static int case_thread(void) {
    struct sigevent sev;
    memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_THREAD;
    sev.sigev_notify_function = in_thread;
    sev.sigev_value.sival_int = 77;
    timer_t t;
    errno = 0;
    if (timer_create(CLOCK_MONOTONIC, &sev, &t)) { CHECK(0, "timer_create(SIGEV_THREAD): errno %d", errno); return 1; }
    struct itimerspec its = spec(50, 50);
    timer_settime(t, 0, &its, NULL);
    nap_ms(430);
    const int calls = g_calls;
    printf("    SIGEV_THREAD every 50 ms for 430 ms: the function ran %d times with value %d in thread %d (main is %d)\n",
           calls, g_call_value, g_call_tid, (int)syscall(SYS_gettid));
    CHECK(calls >= 4 && calls <= 10, "the function ran %d times, want about 8", calls);
    CHECK(g_call_value == 77 && g_call_tid != 0 && g_call_tid != (int)syscall(SYS_gettid), "value %d in thread %d", g_call_value, g_call_tid);
    CHECK(timer_delete(t) == 0, "timer_delete: errno %d", errno);
    nap_ms(150);
    CHECK(g_calls <= calls + 1, "the function ran %d more times after the timer was deleted", g_calls - calls);
    return g_wrong;
}

static volatile int g_worker_tid, g_worker_quit;
static void *worker(void *arg) {
    (void)arg;
    g_worker_tid = (int)syscall(SYS_gettid);
    while (!g_worker_quit) nap_ms(20);
    return NULL;
}
static int case_to_thread(void) {
    handle(SIGUSR1, 0);
    pthread_t th;
    if (pthread_create(&th, NULL, worker, NULL)) { CHECK(0, "pthread_create"); return 1; }
    while (g_worker_tid == 0) nap_ms(5);
    struct sigevent sev;
    memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_THREAD_ID;
    sev.sigev_signo = SIGUSR1;
    sev.sigev_notify_thread_id = g_worker_tid;
    timer_t t;
    errno = 0;
    const int r = timer_create(CLOCK_MONOTONIC, &sev, &t);
    CHECK(r == 0, "timer_create(SIGEV_THREAD_ID): errno %d", errno);
    if (r == 0) {
        struct itimerspec its = spec(100, 0);
        timer_settime(t, 0, &its, NULL);
        wait_hits(1, 2000);
        printf("    SIGEV_THREAD_ID to thread %d: the handler ran %d time(s) in thread %d (main is %d)\n",
               (int)g_worker_tid, (int)g_hits, (int)g_tid, (int)syscall(SYS_gettid));
        CHECK(g_hits == 1 && g_tid == g_worker_tid, "the handler ran %d times in thread %d, want once in %d", (int)g_hits, (int)g_tid, (int)g_worker_tid);
        timer_delete(t);
    }
    g_worker_quit = 1;
    pthread_join(th, NULL);
    /* a thread of another process is refused */
    sev.sigev_notify_thread_id = getppid();
    errno = 0;
    CHECK(timer_create(CLOCK_MONOTONIC, &sev, &t) == -1 && errno == EINVAL, "SIGEV_THREAD_ID for another process's thread: errno %d, want EINVAL (%d)", errno, EINVAL);
    return g_wrong;
}

static int case_absolute(void) {
    static const clockid_t clocks[2] = {CLOCK_MONOTONIC, CLOCK_REALTIME};
    for (int k = 0; k < 2; ++k) {
        handle(SIGALRM, 0);
        timer_t t;
        if (timer_create(clocks[k], NULL, &t)) { CHECK(0, "timer_create: errno %d", errno); return 1; }
        struct itimerspec its;
        memset(&its, 0, sizeof its);
        clock_gettime(clocks[k], &its.it_value);
        its.it_value.tv_nsec += 150 * 1000000L;
        if (its.it_value.tv_nsec >= 1000000000L) { its.it_value.tv_nsec -= 1000000000L; ++its.it_value.tv_sec; }
        const long t0 = now_ms();
        CHECK(timer_settime(t, TIMER_ABSTIME, &its, NULL) == 0, "timer_settime(TIMER_ABSTIME): errno %d", errno);
        wait_hits(1, 2000);
        const long took = now_ms() - t0;
        printf("    %s clock, an absolute time 150 ms ahead: the handler ran %d time(s) after %ld ms\n", k ? "real-time" : "monotonic", (int)g_hits, took);
        CHECK(g_hits == 1 && took >= 140 && took < 1500, "the handler ran %d times after %ld ms, want once at 150 ms", (int)g_hits, took);
        /* a time already past: at once */
        handle(SIGALRM, 0);
        clock_gettime(clocks[k], &its.it_value);
        its.it_value.tv_sec -= 1; /* (the machine has been up longer than that) */
        const long t1 = now_ms();
        timer_settime(t, TIMER_ABSTIME, &its, NULL);
        wait_hits(1, 1000);
        CHECK(g_hits == 1 && now_ms() - t1 < 300, "a time in the past: the handler ran %d times after %ld ms", (int)g_hits, now_ms() - t1);
        timer_delete(t);
    }
    return g_wrong;
}

static int case_overrun(void) {
    handle(SIGALRM, 0);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, NULL, &t)) { CHECK(0, "timer_create: errno %d", errno); return 1; }
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGALRM);
    sigprocmask(SIG_BLOCK, &set, &old);
    struct itimerspec its = spec(10, 10), zero = spec(0, 0);
    g_ask_overrun = t;
    g_ask = 1;
    timer_settime(t, 0, &its, NULL);
    nap_ms(300);
    CHECK(g_hits == 0, "the handler ran %d times while the signal was blocked", (int)g_hits);
    sigprocmask(SIG_SETMASK, &old, NULL); /* the one pending signal is delivered here */
    const int hits = g_hits;
    timer_settime(t, 0, &zero, NULL);
    printf("    every 10 ms for 300 ms with the signal blocked: on unblocking the handler ran %d time(s); it read timer_getoverrun() %d, si_overrun %d\n",
           hits, (int)g_getoverrun, (int)g_overrun);
    CHECK(hits >= 1 && hits <= 2, "the handler ran %d times on unblocking, want once: a timer has one signal pending at most", hits);
    CHECK(g_getoverrun >= 10 && g_getoverrun <= 60, "timer_getoverrun() said %d in the handler, want about 29", (int)g_getoverrun);
    CHECK(g_overrun == g_getoverrun, "si_overrun %d, timer_getoverrun() %d: they are the same count", (int)g_overrun, (int)g_getoverrun);
    timer_delete(t);
    return g_wrong;
}

static int case_manage(void) {
    handle(SIGALRM, 0);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, NULL, &t)) { CHECK(0, "timer_create: errno %d", errno); return 1; }
    struct itimerspec a = spec(1000, 0), b = spec(2000, 250), old, cur;
    timer_settime(t, 0, &a, NULL);
    nap_ms(100);
    memset(&old, 0xff, sizeof old);
    CHECK(timer_settime(t, 0, &b, &old) == 0, "timer_settime: errno %d", errno);
    CHECK(ms_of(&old.it_value) > 600 && ms_of(&old.it_value) <= 950 && ms_of(&old.it_interval) == 0, "the old setting: %ld ms left, interval %ld", ms_of(&old.it_value), ms_of(&old.it_interval));
    CHECK(timer_gettime(t, &cur) == 0 && ms_of(&cur.it_value) > 1800 && ms_of(&cur.it_value) <= 2000 && ms_of(&cur.it_interval) == 250,
          "the new setting: %ld ms left, interval %ld", ms_of(&cur.it_value), ms_of(&cur.it_interval));
    struct itimerspec bad = spec(100, 0);
    bad.it_value.tv_nsec = 1000000000L;
    errno = 0;
    CHECK(timer_settime(t, 0, &bad, NULL) == -1 && errno == EINVAL, "a nanosecond count of a whole second: errno %d, want EINVAL (%d)", errno, EINVAL);
    CHECK(timer_delete(t) == 0, "timer_delete: errno %d", errno);
    errno = 0;
    CHECK(timer_settime(t, 0, &a, NULL) == -1 && errno == EINVAL, "timer_settime on a deleted timer: errno %d", errno);
    errno = 0;
    const int again = timer_delete(t); /* (musl hands the kernel's -EINVAL straight back) */
    CHECK((again == -1 && errno == EINVAL) || again == -EINVAL, "deleting it twice returned %d errno %d", again, errno);
    errno = 0;
    CHECK(timer_create((clockid_t)12345, NULL, &t) == -1 && errno == EINVAL, "a clock that does not exist: errno %d, want EINVAL (%d)", errno, EINVAL);
    struct sigevent sev;
    memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_SIGNAL;
    sev.sigev_signo = 0;
    errno = 0;
    CHECK(timer_create(CLOCK_MONOTONIC, &sev, &t) == -1 && errno == EINVAL, "signal number 0: errno %d, want EINVAL (%d)", errno, EINVAL);
    /* sixteen at once, each with its own id */
    timer_t many[16];
    int made = 0, distinct = 1;
    for (int k = 0; k < 16; ++k) {
        if (timer_create(CLOCK_MONOTONIC, NULL, &many[k])) break;
        for (int j = 0; j < k; ++j) if (many[j] == many[k]) distinct = 0;
        ++made;
    }
    CHECK(made == 16 && distinct, "%d of 16 timers made (errno %d), ids distinct: %d", made, errno, distinct);
    for (int k = 0; k < made; ++k) CHECK(timer_delete(many[k]) == 0, "deleting timer %d: errno %d", k, errno);
    CHECK(g_hits == 0, "%d signals from timers that never ran out", (int)g_hits);
    return g_wrong;
}

static int case_lifetime(void) {
    handle(SIGALRM, 0);
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, NULL, &t)) { CHECK(0, "timer_create: errno %d", errno); return 1; }
    struct itimerspec its = spec(300, 0), cur;
    timer_settime(t, 0, &its, NULL);
    const pid_t c = fork();
    if (c == 0) {
        errno = 0;
        const int r = timer_gettime(t, &cur);
        _exit(r == -1 && errno == EINVAL ? 0 : 5);
    }
    int st = reap(c);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the child: status %#x (5 = it has the parent's timer)", st);
    wait_hits(1, 2000);
    CHECK(g_hits == 1, "the parent's timer fired %d times after the fork", (int)g_hits);
    timer_delete(t);
    /* nobody handles the signal: its default action ends the process */
    const pid_t d = fork();
    if (d == 0) {
        signal(SIGALRM, SIG_DFL);
        timer_t u;
        if (timer_create(CLOCK_MONOTONIC, NULL, &u)) _exit(6);
        struct itimerspec soon = spec(100, 0);
        timer_settime(u, 0, &soon, NULL);
        nap_ms(3000);
        _exit(8); /* it outlived its own timer */
    }
    const long td = now_ms();
    st = reap(d);
    printf("    a timer nobody handles: the process ended with status %#x after %ld ms\n", st, now_ms() - td);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGALRM && now_ms() - td < 2000, "status %#x after %ld ms, want ended by SIGALRM (%d) at 100 ms", st, now_ms() - td, SIGALRM);
    /* exec: the new program has no timers (SIGALRM would end it) */
    const pid_t x = fork();
    if (x == 0) {
        signal(SIGALRM, SIG_DFL);
        timer_t u;
        if (timer_create(CLOCK_MONOTONIC, NULL, &u)) _exit(6);
        struct itimerspec soon = spec(200, 0);
        timer_settime(u, 0, &soon, NULL);
        execl("/bin/ptimer", "ptimer", "after-exec", (char *)NULL);
        _exit(7);
    }
    st = reap(x);
    printf("    a timer armed before exec(): the new program ended with status %#x\n", st);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "after exec: status %#x (ended by signal %d = the old program's timer fired)", st, WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    return g_wrong;
}

static int case_interrupt(void) {
    handle(SIGALRM, 0);
    int p[2];
    if (pipe(p)) { CHECK(0, "pipe: errno %d", errno); return 1; }
    timer_t t;
    if (timer_create(CLOCK_MONOTONIC, NULL, &t)) { CHECK(0, "timer_create: errno %d", errno); return 1; }
    struct itimerspec its = spec(100, 0);
    const long t0 = now_ms();
    timer_settime(t, 0, &its, NULL);
    char c;
    errno = 0;
    const long r = read(p[0], &c, 1);
    const int e = errno;
    const long took = now_ms() - t0;
    printf("    a read() with a 100 ms timer running: returned %ld errno %d after %ld ms\n", r, e, took);
    CHECK(r == -1 && e == EINTR && g_hits == 1 && took >= 95 && took < 1500, "read returned %ld errno %d after %ld ms, handler ran %d times: want -1 / EINTR (%d) at 100 ms", r, e, took, (int)g_hits, EINTR);
    timer_delete(t);
    return g_wrong;
}

struct tcase { const char *name; int (*run)(void); };
static int run_case(const struct tcase *t) {
    const pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) {
        alarm(60);
        const int r = t->run();
        fflush(stdout);
        _exit(r);
    }
    int st = 0;
    waitpid(c, &st, 0);
    const int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    printf("  %s: %s status=%x\n", t->name, ok ? "ok" : "WRONG", st);
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && strcmp(argv[1], "after-exec") == 0) { /* case "lifetime": must outlive the old program's timer */
        nap_ms(500);
        return 0;
    }
    static const struct tcase cases[] = {
        {"one shot", case_oneshot},
        {"periodic", case_periodic},
        {"value", case_value},
        {"none", case_none},
        {"thread", case_thread},
        {"to thread", case_to_thread},
        {"absolute", case_absolute},
        {"overrun", case_overrun},
        {"manage", case_manage},
        {"lifetime", case_lifetime},
        {"interrupt", case_interrupt},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(cases[i].name, argv[1]) != 0) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("PTIMER %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
