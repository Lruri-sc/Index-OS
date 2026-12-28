/* A timed wait ends on time whichever CPU its task went to sleep on.
 *
 *  - "woken elsewhere" (three CPUs or more): a relay of three processes puts
 *    the last one on a CPU other than CPU 0 while CPU 0 is idle; there it
 *    sleeps 3 ms and reports how long that took;
 *  - "spans beats": on an otherwise idle machine, timeouts of 25 ms -- longer
 *    than two timer beats -- with poll() and epoll_wait(). (Not nanosleep():
 *    a poller keeps CPU 0 looking every beat, so its last stretch of idling
 *    is short; one long stretch comes back from the emulator up to 10 ms
 *    late by itself, which is not this test's subject.)
 *  - "once": a timeout runs once -- 60 epoll_wait() calls and 60 poll() calls
 *    of 25 ms each, none of which may take anywhere near 50.
 * Deadlines are noticed by CPU 0. While any task is running, an idle CPU 0
 * sleeps one timer beat (10 ms) at a time, because a running task might set
 * a deadline that CPU 0 would otherwise sleep through -- and that was all the
 * provision there was: a task that went to sleep on another CPU with a
 * deadline nearer than CPU 0's next look was woken up to a beat late. poll()
 * and epoll_wait() ran into it on any wait that spans a beat (every beat
 * wakes all pollers to look again, another CPU picks the poller up, and it
 * goes back to sleep there).
 * And the change that made these timeouts exact also made epoll_wait() start its
 * timeout over now and then: it took "I am still the running task after the
 * park call" to mean "the call was ended without sleeping" and forgot the
 * deadline -- but a task whose deadline passes just as it parks is put back
 * on the CPU at once, and that is the same thing to look at.
 * Success marker: SMPSLEEP PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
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

static int case_woken_elsewhere(void) {
    const long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (cpus < 3) {
        printf("    fewer than three CPUs: no two CPUs besides CPU 0 to run on (skipped)\n");
        return 0;
    }
    /* A relay: this process wakes the middle one and goes to sleep at once (so the CPU it runs
     * on -- CPU 0, where its own timed sleep ended -- is idle); the middle one, picked up by
     * another CPU, wakes the sleeper and stays busy for a millisecond; the sleeper, picked up
     * by yet another CPU, sleeps 3 ms and reports how long that took. */
    int to_mid[2], to_sleeper[2], report[2];
    if (pipe(to_mid) || pipe(to_sleeper) || pipe(report)) { CHECK(0, "pipe: errno %d", errno); return 1; }
    const pid_t mid = fork();
    if (mid == 0) {
        alarm(60);
        close(to_mid[1]);
        close(report[0]);
        char b;
        while (read(to_mid[0], &b, 1) == 1) {
            if (write(to_sleeper[1], &b, 1) != 1) _exit(2);
            const long s0 = now_us();
            volatile unsigned long spin = 0;
            while (now_us() - s0 < 1000) { for (int i = 0; i < 50; ++i) ++spin; }
        }
        _exit(0);
    }
    const pid_t sleeper = fork();
    if (sleeper == 0) {
        alarm(60);
        close(to_mid[1]);
        close(to_sleeper[1]);
        close(report[0]);
        char b;
        while (read(to_sleeper[0], &b, 1) == 1) {
            struct timespec ts = {0, 3 * 1000000L};
            const long t0 = now_us();
            nanosleep(&ts, NULL);
            const long took = now_us() - t0;
            if (write(report[1], &took, sizeof took) != (long)sizeof took) _exit(2);
        }
        _exit(0);
    }
    close(to_mid[0]);
    close(to_sleeper[0]);
    close(to_sleeper[1]);
    close(report[1]);
    enum { ROUNDS = 40 };
    long worst = 0, best = 1L << 40, total = 0;
    int late = 0;
    for (int k = 0; k < ROUNDS; ++k) {
        nap_ms(12); /* everything asleep; this process wakes up on the CPU that notices deadlines */
        if (write(to_mid[1], "g", 1) != 1) { CHECK(0, "write: errno %d", errno); break; }
        long took = 0;
        if (read(report[0], &took, sizeof took) != (long)sizeof took) { CHECK(0, "report: errno %d", errno); break; }
        CHECK(took >= 3000, "a 3 ms sleep returned after %ld us", took);
        total += took;
        if (took > worst) worst = took;
        if (took < best) best = took;
        if (took >= 3000 + 6000) ++late;
    }
    close(to_mid[1]);
    int st = 0, st2 = 0;
    kill(sleeper, SIGTERM);
    waitpid(mid, &st, 0);
    waitpid(sleeper, &st2, 0);
    printf("    %d sleeps of 3 ms by a process two hand-overs away from this one (%ld CPUs): between %ld and %ld us, %ld us on average; %d of them a beat late\n",
           (int)ROUNDS, cpus, best, worst, total / ROUNDS, late);
    CHECK(late <= ROUNDS / 8, "%d of %d sleeps of 3 ms took 9 ms or more (the longest %ld us): the deadline was set on a CPU that CPU 0 was not watching",
          late, (int)ROUNDS, worst);
    return g_wrong;
}

static int g_quiet[2], g_ep = -1;
static int w_poll(int ms) { struct pollfd pf = {g_quiet[0], POLLIN, 0}; return poll(&pf, 1, ms); }
static int w_epoll(int ms) { struct epoll_event ev; return epoll_wait(g_ep, &ev, 1, ms); }
static int case_spans_beats(void) {
    if (pipe(g_quiet)) { CHECK(0, "pipe: errno %d", errno); return 1; }
    g_ep = epoll_create1(0);
    struct epoll_event ev = {EPOLLIN, {.fd = g_quiet[0]}};
    if (g_ep < 0 || epoll_ctl(g_ep, EPOLL_CTL_ADD, g_quiet[0], &ev)) { CHECK(0, "epoll: errno %d", errno); return 1; }
    static const struct { const char *name; int (*wait)(int); } ways[] = {
        {"poll", w_poll}, {"epoll_wait", w_epoll},
    };
    for (unsigned w = 0; w < sizeof ways / sizeof ways[0]; ++w) {
        long worst = 0, best = 1L << 40;
        int late = 0;
        enum { ROUNDS = 16 };
        for (int k = 0; k < ROUNDS; ++k) {
            nap_ms(3);
            const long t0 = now_us();
            const int r = ways[w].wait(25);
            const long took = now_us() - t0;
            CHECK(r == 0 && took >= 25000, "%s for 25 ms: %d after %ld us", ways[w].name, r, took);
            if (took > worst) worst = took;
            if (took < best) best = took;
            /* (7 ms: with nothing else running, the emulator itself brings an idle CPU back a few ms late) */
            if (took >= 25000 + 7000) ++late;
        }
        printf("    %s, 25 ms, %d times: between %ld and %ld us; %d of them 7 ms late or more\n", ways[w].name, (int)ROUNDS, best, worst, late);
        CHECK(late <= 2, "%s: %d of %d waits of 25 ms ended after 32 ms or more (the latest %ld us)", ways[w].name, late, (int)ROUNDS, worst);
    }
    return g_wrong;
}

static int case_once(void) {
    if (pipe(g_quiet)) { CHECK(0, "pipe: errno %d", errno); return 1; }
    g_ep = epoll_create1(0);
    struct epoll_event ev = {EPOLLIN, {.fd = g_quiet[0]}};
    if (g_ep < 0 || epoll_ctl(g_ep, EPOLL_CTL_ADD, g_quiet[0], &ev)) { CHECK(0, "epoll: errno %d", errno); return 1; }
    static const struct { const char *name; int (*wait)(int); } ways[] = { {"epoll_wait", w_epoll}, {"poll", w_poll} };
    for (unsigned w = 0; w < sizeof ways / sizeof ways[0]; ++w) {
        long worst = 0;
        int twice = 0;
        enum { ROUNDS = 60 };
        for (int k = 0; k < ROUNDS; ++k) {
            const long t0 = now_us();
            const int r = ways[w].wait(25);
            const long took = now_us() - t0;
            CHECK(r == 0 && took >= 25000, "%s for 25 ms: %d after %ld us", ways[w].name, r, took);
            if (took > worst) worst = took;
            if (took >= 45000) ++twice;
        }
        printf("    %s, 25 ms, %d times in a row: the longest %ld us; %d took 45 ms or more\n", ways[w].name, (int)ROUNDS, worst, twice);
        CHECK(twice == 0, "%s: %d of %d timeouts of 25 ms took 45 ms or more (the longest %ld us): the timeout was started over", ways[w].name, twice, (int)ROUNDS, worst);
    }
    return g_wrong;
}

struct tcase { const char *name; int (*run)(void); };
static int run_case(const struct tcase *t) {
    const pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) {
        alarm(90);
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
        {"woken elsewhere", case_woken_elsewhere},
        {"spans beats", case_spans_beats},
        {"once", case_once},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(cases[i].name, argv[1]) != 0) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("SMPSLEEP %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
