// clockread: a program may read the counter itself (cntvct_el0, cntfrq_el0), as on Linux: Go's runtime, benchmark
// libraries and profilers do. It has to be the very counter that the kernel's clock and its waits go by, on every CPU.
//     clockread [part of a name]
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int cases, wrong, bad;
static const char *only, *now_at;
#define WRONG(...) do { if (!bad++) { printf("  %-46s WRONG: ", now_at); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define CASE(name) if ((!only || strstr(name, only)) && (now_at = name, bad = 0, ++cases, alarm(60), 1))
#define DONE do { if (bad) ++wrong; else printf("  %-46s ok\n", now_at); alarm(0); fflush(stdout); } while (0)

static inline uint64_t counter(void) { uint64_t v; __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v)); return v; }
static inline uint64_t rate(void) { uint64_t v; __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(v)); return v; }
static double hz;
static double seconds(void) { return (double)counter() / hz; }
static double clock_of(clockid_t c) { struct timespec t; clock_gettime(c, &t); return (double)t.tv_sec + (double)t.tv_nsec / 1e9; }
static void nap(double s) { struct timespec t = {(time_t)s, (long)((s - (double)(time_t)s) * 1e9)}; while (nanosleep(&t, &t) != 0 && errno == EINTR) {} }

// How far the counter is from this clock, by the narrowest of many looks; *room is how wide that one was.
static double apart(clockid_t c, double *room) {
    double best = 1e9, at = 0;
    for (int i = 0; i < 500; ++i) {
        const double a = clock_of(c), n = seconds(), b = clock_of(c);
        if (b - a < best) best = b - a, at = n - (a + b) / 2;
    }
    *room = best;
    return at;
}

// ---- one after another, whoever is on whichever CPU: nobody may read less than the one before
#define THREADS 8
static pthread_mutex_t one = PTHREAD_MUTEX_INITIALIZER;
static uint64_t last_count, back_by;
static double last_clock;
static int went_back, clock_back;
static unsigned seen_cpus;
static void *reader(void *p) {
    (void)p;
    for (int i = 0; i < 2500; ++i) {
        unsigned cpu = 0;
        pthread_mutex_lock(&one);
        const uint64_t c = counter();
        const double t = clock_of(CLOCK_MONOTONIC);
        if (c < last_count) { ++went_back; if (last_count - c > back_by) back_by = last_count - c; }
        if (t < last_clock) ++clock_back;
        last_count = c;
        last_clock = t;
        pthread_mutex_unlock(&one);
        if (syscall(SYS_getcpu, &cpu, NULL, NULL) == 0 && cpu < 32) __atomic_or_fetch(&seen_cpus, 1u << cpu, __ATOMIC_RELAXED);
        if (i % 64 == 0) sched_yield();
    }
    return NULL;
}

static volatile int rang;
static volatile uint64_t rang_at;
static void ring(int s) { (void)s; rang_at = counter(); rang = 1; }

int main(int argc, char **argv) {
    only = argc > 1 ? argv[1] : NULL;
    // In a child first: a kernel that does not let it ends the program.
    fflush(stdout);
    int st = 0;
    const pid_t p = fork();
    if (p == 0) { const uint64_t a = counter(), f = rate(), b = counter(); _exit(f >= 1000000 && b >= a ? 0 : 1); }
    waitpid(p, &st, 0);
    if (st != 0) {
        printf("  reading the counter ended the program: status %#x\nCLOCKREAD FAIL cases=1 wrong=1\n", st);
        return 1;
    }
    hz = (double)rate();

    CASE("the counter runs as fast as the clock") {
        const clockid_t with[] = {CLOCK_MONOTONIC, CLOCK_MONOTONIC_RAW, CLOCK_BOOTTIME, CLOCK_REALTIME};
        double before[4], room[4], after, r;
        for (int i = 0; i < 4; ++i) before[i] = apart(with[i], &room[i]);
        nap(0.5);
        for (int i = 0; i < 4; ++i) {
            after = apart(with[i], &r);
            const double by = after > before[i] ? after - before[i] : before[i] - after;
            if (by > 0.0005 + room[i] + r) WRONG("clock %d and the counter came %.6f s apart within half a second (looks as wide as %.6f and %.6f s)", with[i], by, room[i], r);
        }
        DONE;
    }
    CASE("it never goes back, on whichever CPU") {
        pthread_t t[THREADS];
        for (int i = 0; i < THREADS; ++i) pthread_create(&t[i], NULL, reader, NULL);
        for (int i = 0; i < THREADS; ++i) pthread_join(t[i], NULL);
        if (went_back) WRONG("the counter went back %d times, by up to %llu", went_back, (unsigned long long)back_by);
        if (clock_back) WRONG("CLOCK_MONOTONIC went back %d times", clock_back);
        long n = sysconf(_SC_NPROCESSORS_ONLN);
        if (n > 1 && __builtin_popcount(seen_cpus) < 2) WRONG("%ld CPUs, and only one of them was seen (%#x)", n, seen_cpus);
        DONE;
    }
    CASE("no wait is over before its time") {
        for (int i = 0; i < 20; ++i) {
            const double want = 0.002 + 0.001 * (i % 5);
            struct timespec t = {0, (long)(want * 1e9)};
            struct pollfd none = {.fd = -1};
            double a = seconds(), took;
            nanosleep(&t, NULL);
            if ((took = seconds() - a) < want) WRONG("nanosleep() of %.3f s was over after %.6f s", want, took);
            a = seconds();
            ppoll(&none, 1, &t, NULL);
            if ((took = seconds() - a) < want) WRONG("ppoll() of %.3f s was over after %.6f s", want, took);
            struct timespec until;
            clock_gettime(CLOCK_MONOTONIC, &until);
            a = seconds();
            until.tv_nsec += t.tv_nsec;
            if (until.tv_nsec >= 1000000000) until.tv_nsec -= 1000000000, ++until.tv_sec;
            clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &until, NULL);
            if ((took = seconds() - a) < want - 0.0002) WRONG("clock_nanosleep() to a time %.3f s ahead was over after %.6f s", want, took); // (the time was read before the counter)
            int f = timerfd_create(CLOCK_MONOTONIC, 0);
            struct itimerspec it = {.it_value = t};
            uint64_t n = 0;
            a = seconds();
            timerfd_settime(f, 0, &it, NULL);
            if (read(f, &n, sizeof n) != sizeof n || n != 1) WRONG("the timerfd said %llu", (unsigned long long)n);
            if ((took = seconds() - a) < want) WRONG("a timerfd of %.3f s rang after %.6f s", want, took);
            close(f);
        }
        DONE;
    }
    CASE("a timer's signal is not early either") {
        timer_t t;
        struct sigevent e = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
        signal(SIGUSR1, ring);
        if (timer_create(CLOCK_MONOTONIC, &e, &t) != 0) WRONG("timer_create: %s", strerror(errno));
        for (int i = 0; i < 10 && !bad; ++i) {
            const double want = 0.003 + 0.002 * (i % 4);
            struct itimerspec it = {.it_value = {0, (long)(want * 1e9)}};
            rang = 0;
            const uint64_t a = counter();
            timer_settime(t, 0, &it, NULL);
            const double limit = seconds() + 10;
            while (!rang && seconds() < limit) {} // busy: the signal comes while it computes
            if (!rang) WRONG("no signal within 10 s");
            else if ((double)(rang_at - a) / hz < want) WRONG("a timer of %.3f s rang after %.6f s", want, (double)(rang_at - a) / hz);
        }
        timer_delete(t);
        DONE;
    }
    CASE("a program started by another reads it, too") {
        fflush(stdout);
        const pid_t c = fork();
        if (c == 0) { execl("/proc/self/exe", "clockread", "as fast", (char *)NULL); execl(argv[0], "clockread", "as fast", (char *)NULL); _exit(99); }
        waitpid(c, &st, 0);
        if (st != 0) WRONG("it ended with %#x", st);
        DONE;
    }
    printf("CLOCKREAD %s cases=%d wrong=%d\n", wrong || !cases ? "FAIL" : "PASS", cases, wrong);
    return wrong || !cases;
}
