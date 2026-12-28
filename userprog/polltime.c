/* poll(), select() and epoll_wait() end when their timeout says.
 *
 *  - "zero": a timeout of zero is a look, not a wait: it returns at once
 *    whether or not anything is ready (poll, ppoll, select, epoll_wait);
 *  - "short": a 2 ms timeout ends after 2 ms, not at some later timer beat;
 *  - "exact": a 20 ms timeout does not end early, nor a beat and more late;
 *  - "data first": data that arrives before the timeout ends the wait THEN
 *    -- within a millisecond or two of the write, epoll_wait included --,
 *    and what is left of the timeout does not come back later;
 *  - "bystander": wake-ups meant for others (every pipe write wakes every
 *    poller to look again) neither shorten the timeout nor start it over;
 *  - "afterwards": a wait that was ended early -- by a signal, by data --
 *    leaves nothing behind: an untimed futex wait made right after it is not
 *    ended by the old timeout;
 *  - "invalid": a timeout that is not a time is EINVAL.
 * Index kept these timeouts in timer beats (10 ms) and looked at them once a
 * beat: every timeout ended 10 to 20 ms late, and a zero timeout on poll or
 * select -- "is anything ready?" -- waited for the next beat when nothing was.
 * Linux fs/select.c (poll_select_set_timeout, poll_schedule_timeout),
 * fs/eventpoll.c (ep_poll).
 * Success marker: POLLTIME PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static long now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000L + ts.tv_nsec / 1000L;
}
static void nap_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}
static volatile sig_atomic_t g_hits;
static void on_signal(int sig) { (void)sig; ++g_hits; }

/* A wait is "a beat late" when it ends 6 ms or more after its time (see
 * idlewake.c: short waits, and "at most k of n", so that the kernel's part of
 * the error is what is judged). */
#define LATE_US 6000L
struct tally { long best, worst; int late, n; };
static void tally_init(struct tally *t) { t->best = 1L << 40; t->worst = 0; t->late = 0; t->n = 0; }
static void tally_add(struct tally *t, long took, long nominal) {
    if (took < t->best) t->best = took;
    if (took > t->worst) t->worst = took;
    if (took >= nominal + LATE_US) ++t->late;
    ++t->n;
}

/* The four ways to wait, each with a timeout in milliseconds, on a descriptor
 * that never becomes readable. Each returns what the call returned. */
static int g_quiet[2], g_ep = -1;
static int wait_poll(int ms) { struct pollfd pf = {g_quiet[0], POLLIN, 0}; return poll(&pf, 1, ms); }
static int wait_ppoll(int ms) {
    struct pollfd pf = {g_quiet[0], POLLIN, 0};
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    return ppoll(&pf, 1, &ts, NULL);
}
static int wait_select(int ms) {
    fd_set r;
    FD_ZERO(&r);
    FD_SET(g_quiet[0], &r);
    struct timeval tv = {ms / 1000, (ms % 1000) * 1000L};
    return select(g_quiet[0] + 1, &r, NULL, NULL, &tv);
}
static int wait_epoll(int ms) { struct epoll_event ev; return epoll_wait(g_ep, &ev, 1, ms); }
struct waiter { const char *name; int (*wait)(int ms); };
static const struct waiter waiters[] = {
    {"poll", wait_poll}, {"ppoll", wait_ppoll}, {"select", wait_select}, {"epoll_wait", wait_epoll},
};
enum { NWAITERS = sizeof waiters / sizeof waiters[0] };
static int setup(void) {
    if (pipe(g_quiet)) return -1;
    g_ep = epoll_create1(0);
    struct epoll_event ev = {EPOLLIN, {.fd = g_quiet[0]}};
    return g_ep >= 0 && epoll_ctl(g_ep, EPOLL_CTL_ADD, g_quiet[0], &ev) == 0 ? 0 : -1;
}

static int case_zero(void) {
    if (setup()) { CHECK(0, "setup: errno %d", errno); return 1; }
    for (int w = 0; w < NWAITERS; ++w) {
        long worst = 0;
        const long t0 = now_us();
        for (int k = 0; k < 200; ++k) {
            const long c0 = now_us();
            const int r = waiters[w].wait(0);
            const long took = now_us() - c0;
            if (took > worst) worst = took;
            if (r != 0) { CHECK(0, "%s with a zero timeout: %d errno %d", waiters[w].name, r, errno); break; }
        }
        const long total = now_us() - t0;
        printf("    %s, zero timeout, nothing ready, 200 times: %ld us in all, the slowest %ld us\n", waiters[w].name, total, worst);
        CHECK(total < 200000, "200 looks with %s took %ld us (%ld us each): a zero timeout does not wait", waiters[w].name, total, total / 200);
    }
    /* and with something ready it says so, at once */
    int p[2];
    if (pipe(p) == 0 && write(p[1], "x", 1) == 1) {
        struct pollfd pf = {p[0], POLLIN, 0};
        const long c0 = now_us();
        const int r = poll(&pf, 1, 0);
        CHECK(r == 1 && (pf.revents & POLLIN) && now_us() - c0 < 5000, "poll with a zero timeout and a byte waiting: %d revents %#x", r, (unsigned)pf.revents);
    }
    return g_wrong;
}

static int timed(const char *label, int ms, int rounds, int allowed) {
    for (int w = 0; w < NWAITERS; ++w) {
        struct tally t;
        tally_init(&t);
        for (int k = 0; k < rounds; ++k) {
            nap_ms(3);
            const long c0 = now_us();
            const int r = waiters[w].wait(ms);
            const long took = now_us() - c0;
            CHECK(r == 0 && took >= ms * 1000L, "%s with a %d ms timeout: %d after %ld us", waiters[w].name, ms, r, took);
            tally_add(&t, took, ms * 1000L);
        }
        printf("    %s, %d ms timeout, %d times: between %ld and %ld us, %d of them a beat late\n", waiters[w].name, ms, rounds, t.best, t.worst, t.late);
        CHECK(t.late <= allowed, "%s: %d of %d %s timeouts of %d ms ended after %ld us or more (the latest %ld us)",
              waiters[w].name, t.late, rounds, label, ms, ms * 1000L + LATE_US, t.worst);
    }
    return g_wrong;
}
static int case_short(void) {
    if (setup()) { CHECK(0, "setup: errno %d", errno); return 1; }
    return timed("short", 2, 20, 4);
}
static int case_exact(void) {
    if (setup()) { CHECK(0, "setup: errno %d", errno); return 1; }
    /* Twelve of 20 ms each, on an otherwise idle machine. With nothing else
     * running, the emulator's own wake-up of an idle CPU adds up to most of a
     * beat (it does to nanosleep as well -- idlewake.c), so "6 ms late" is not
     * judged here; a beat AND MORE is: the old timeout ended at 30 or 40 ms. */
    for (int w = 0; w < NWAITERS; ++w) {
        struct tally t;
        tally_init(&t);
        int far = 0;
        for (int k = 0; k < 12; ++k) {
            nap_ms(3);
            const long c0 = now_us();
            const int r = waiters[w].wait(20);
            const long took = now_us() - c0;
            CHECK(r == 0 && took >= 20000, "%s with a 20 ms timeout: %d after %ld us", waiters[w].name, r, took);
            tally_add(&t, took, 20000);
            if (took >= 32000) ++far;
        }
        printf("    %s, 20 ms timeout, 12 times: between %ld and %ld us; %d a beat late, %d of them 12 ms or more\n", waiters[w].name, t.best, t.worst, t.late, far);
        CHECK(far <= 1, "%s: %d of 12 timeouts of 20 ms ended after 32 ms or more (the latest %ld us)", waiters[w].name, far, t.worst);
    }
    return g_wrong;
}

static int case_data_first(void) {
    volatile long *written_at = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (written_at == MAP_FAILED) { CHECK(0, "mmap: errno %d", errno); return 1; }
    for (int w = 0; w < NWAITERS; ++w) {
        if (setup()) { CHECK(0, "setup: errno %d", errno); return 1; }
        long slowest = 0;
        int slow = 0;
        /* eight bytes, each written 30 ms into a wait: how long after the write does the wait end? */
        for (int k = 0; k < 8; ++k) {
            *written_at = 0;
            const pid_t c = fork();
            if (c == 0) {
                nap_ms(30);
                *written_at = now_us();
                _exit(write(g_quiet[1], "d", 1) == 1 ? 0 : 1);
            }
            const int r = waiters[w].wait(400);
            const long back = now_us();
            const long lag = *written_at ? back - *written_at : -1;
            int st;
            waitpid(c, &st, 0);
            CHECK(r == 1 && lag >= 0, "%s (400 ms timeout) with a byte arriving at 30 ms: returned %d (errno %d)", waiters[w].name, r, errno);
            char b;
            CHECK(read(g_quiet[0], &b, 1) == 1, "the byte: errno %d", errno);
            if (lag > slowest) slowest = lag;
            if (lag >= 3000) ++slow;
        }
        const long took = slowest;
        CHECK(slow <= 1, "%s: %d of 8 waits ended 3 ms or more after the byte they were waiting for had been written (the slowest: %ld us)", waiters[w].name, slow, slowest);
        /* the 370 ms that were left must not end anything later: a wait of 150 ms takes 150 ms */
        const long d0 = now_us();
        const int r2 = waiters[w].wait(150);
        const long took2 = now_us() - d0;
        printf("    %s: a byte ends the wait at most %ld us after it was written (%d of 8 took 3 ms or more); the next wait of 150 ms took %ld us\n", waiters[w].name, took, slow, took2);
        CHECK(r2 == 0 && took2 >= 150000 && took2 < 175000, "%s: the wait after it returned %d after %ld us, want 0 after 150 ms", waiters[w].name, r2, took2);
        close(g_quiet[0]);
        close(g_quiet[1]);
        close(g_ep);
    }
    return g_wrong;
}

static int case_bystander(void) {
    if (setup()) { CHECK(0, "setup: errno %d", errno); return 1; }
    /* two processes passing a byte back and forth: every write wakes every poller */
    int a[2], b[2];
    if (pipe(a) || pipe(b)) { CHECK(0, "pipe: errno %d", errno); return 1; }
    const pid_t noisy = fork();
    if (noisy == 0) {
        const pid_t other = fork();
        char x = 'n';
        if (other == 0) {
            alarm(20);
            while (read(a[0], &x, 1) == 1 && write(b[1], &x, 1) == 1) { }
            _exit(0);
        }
        alarm(20);
        for (;;) {
            if (write(a[1], &x, 1) != 1 || read(b[0], &x, 1) != 1) break;
        }
        _exit(0);
    }
    nap_ms(20);
    for (int w = 0; w < NWAITERS; ++w) {
        struct tally t;
        tally_init(&t);
        for (int k = 0; k < 6; ++k) {
            const long c0 = now_us();
            const int r = waiters[w].wait(50);
            const long took = now_us() - c0;
            CHECK(r == 0 && took >= 50000, "%s with a 50 ms timeout beside the noise: %d after %ld us", waiters[w].name, r, took);
            tally_add(&t, took, 50000);
        }
        printf("    %s, 50 ms timeout, beside two processes passing a byte back and forth, 6 times: between %ld and %ld us, %d a beat late\n",
               waiters[w].name, t.best, t.worst, t.late);
        CHECK(t.late <= 3, "%s: %d of 6 timeouts of 50 ms ended after 56 ms or more beside unrelated wake-ups (the latest %ld us)", waiters[w].name, t.late, t.worst);
    }
    kill(noisy, SIGKILL);
    int st;
    waitpid(noisy, &st, 0);
    return g_wrong;
}

static int case_afterwards(void) {
    if (setup()) { CHECK(0, "setup: errno %d", errno); return 1; }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal; /* no SA_RESTART */
    sigaction(SIGALRM, &sa, NULL);
    timer_t tm;
    if (timer_create(CLOCK_MONOTONIC, NULL, &tm)) { CHECK(0, "timer_create: errno %d", errno); return 1; }
    static int word;
    for (int w = 0; w < NWAITERS; ++w) {
        /* a wait with 80 ms to go is ended by a signal after 10 ... */
        g_hits = 0;
        struct itimerspec its;
        memset(&its, 0, sizeof its);
        its.it_value.tv_nsec = 10 * 1000000L;
        timer_settime(tm, 0, &its, NULL);
        const long c0 = now_us();
        errno = 0;
        const int r = waiters[w].wait(80);
        const int e = errno;
        const long took = now_us() - c0;
        CHECK(r == -1 && e == EINTR && g_hits == 1 && took < 40000, "%s (80 ms timeout) under a signal at 10 ms: %d errno %d after %ld us", waiters[w].name, r, e, took);
        /* ... and then a futex wait WITHOUT a timeout must sleep until it is woken (at 200 ms), not until those 80 ms are up */
        word = 0;
        struct itimerspec later;
        memset(&later, 0, sizeof later);
        later.it_value.tv_nsec = 200 * 1000000L;
        g_hits = 0;
        timer_settime(tm, 0, &later, NULL);
        const long f0 = now_us();
        errno = 0;
        const long f = syscall(SYS_futex, &word, FUTEX_WAIT, 0, NULL, NULL, 0);
        const int fe = errno;
        const long ftook = now_us() - f0;
        printf("    %s: ended by a signal after %ld us; the untimed futex wait after it: %ld errno %d after %ld us\n", waiters[w].name, took, f, fe, ftook);
        CHECK(f == -1 && fe == EINTR && ftook >= 190000, "%s: the untimed futex wait after an interrupted wait returned %ld errno %d after %ld us; "
              "want EINTR from the 200 ms signal (an early ETIMEDOUT is the old timeout coming back)", waiters[w].name, f, fe, ftook);
    }
    timer_delete(tm);
    return g_wrong;
}

static int case_invalid(void) {
    if (setup()) { CHECK(0, "setup: errno %d", errno); return 1; }
    struct pollfd pf = {g_quiet[0], POLLIN, 0};
    struct timespec bad = {0, 1000000000L};
    errno = 0;
    long r = syscall(SYS_ppoll, &pf, 1, &bad, NULL, 0);
    CHECK(r == -1 && errno == EINVAL, "ppoll with tv_nsec = 1000000000: %ld errno %d, want -1 / EINVAL (%d)", r, errno, EINVAL);
    struct timespec neg = {-1, 0};
    errno = 0;
    r = syscall(SYS_ppoll, &pf, 1, &neg, NULL, 0);
    CHECK(r == -1 && errno == EINVAL, "ppoll with tv_sec = -1: %ld errno %d, want -1 / EINVAL", r, errno);
    fd_set rd;
    FD_ZERO(&rd);
    FD_SET(g_quiet[0], &rd);
    errno = 0;
    r = syscall(SYS_pselect6, g_quiet[0] + 1, &rd, NULL, NULL, &bad, NULL);
    CHECK(r == -1 && errno == EINVAL, "pselect6 with tv_nsec = 1000000000: %ld errno %d, want -1 / EINVAL", r, errno);
    /* a negative poll() timeout is "for ever": it waits (here: for a byte at 30 ms) */
    const pid_t c = fork();
    if (c == 0) { nap_ms(30); _exit(write(g_quiet[1], "d", 1) == 1 ? 0 : 1); }
    const long c0 = now_us();
    const int n = poll(&pf, 1, -1);
    const long took = now_us() - c0;
    int st;
    waitpid(c, &st, 0);
    CHECK(n == 1 && took >= 25000 && took < 80000, "poll with no timeout and a byte at 30 ms: %d after %ld us", n, took);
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
    static const struct tcase cases[] = {
        {"zero", case_zero},
        {"short", case_short},
        {"exact", case_exact},
        {"data first", case_data_first},
        {"bystander", case_bystander},
        {"afterwards", case_afterwards},
        {"invalid", case_invalid},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(cases[i].name, argv[1]) != 0) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("POLLTIME %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
