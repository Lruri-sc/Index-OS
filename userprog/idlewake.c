/* An idle machine wakes up on time.
 *
 * Everything here waits with nothing else to run, so the CPU is idle while
 * the wait lasts, and measures when the wait ended:
 *  - "sleep": nanosleep(10 ms), fifteen times (and five of 100 ms, reported);
 *  - "short": nanosleep(2 ms), thirty times -- a wait much shorter than a
 *    timer beat;
 *  - "timer": a 5 ms POSIX timer interrupts a 300 ms sleep;
 *  - "alarm": a 5 ms interval timer (setitimer) interrupts a blocked read;
 *  - "timeout": a futex wait with a 5 ms timeout; poll() with one of 100 ms;
 *  - "ping": two processes hand a byte back and forth over a pair of pipes,
 *    each sleeping until the other writes;
 *  - "kick" (two CPUs or more): one process writes a byte and stays busy;
 *    the reader has to be woken on ANOTHER, idle CPU, and says through
 *    shared memory when it ran.
 * Index went idle with a firmware call (PSCI CPU_SUSPEND) followed by WFI.
 * Where the firmware call is itself a sleep -- QEMU implements it as WFI --
 * the interrupt that ended it was taken at once, and the WFI behind it then
 * slept through whatever that interrupt had made ready, until the next timer
 * beat: every wake-up of an idle CPU came up to 10 ms late (a 100 ms sleep
 * took 110-124 ms, a 2 ms sleep 12, and a byte across two CPUs waited for
 * the receiving CPU's next beat).
 * Success marker: IDLEWAKE PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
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
static volatile sig_atomic_t g_hits;
static void on_signal(int sig) { (void)sig; ++g_hits; }
static void handle(int sig) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal; /* no SA_RESTART: the wait it interrupts ends */
    sigaction(sig, &sa, NULL);
    g_hits = 0;
}
/* Let whatever the previous measurement left behind settle, and start the
 * next one a little after a timer beat rather than at an arbitrary phase. */
static void settle(void) {
    struct timespec ts = {0, 30 * 1000000L};
    nanosleep(&ts, NULL);
}

/* A wait is "a beat late" when it ends 6 ms or more after its time. A whole
 * timer beat is 10 ms, and the fault this test is about added one beat to
 * every wake-up of an idle CPU, so each wait here is SHORT: the beat is then
 * most of what is measured, and the host's own timing slack (a few per cent of
 * the duration under an emulator) is not. One wait in five may be late: the
 * emulator's hiccups are not the kernel's. */
#define LATE_US 6000L

struct tally { long best, worst; int late, n; };
static void tally_init(struct tally *t) { t->best = 1L << 40; t->worst = 0; t->late = 0; t->n = 0; }
static void tally_add(struct tally *t, long took, long nominal) {
    if (took < t->best) t->best = took;
    if (took > t->worst) t->worst = took;
    if (took >= nominal + LATE_US) ++t->late;
    ++t->n;
}

static int case_sleep(void) {
    struct tally ten, hundred;
    tally_init(&ten);
    tally_init(&hundred);
    for (int k = 0; k < 15; ++k) {
        settle();
        struct timespec ts = {0, 10 * 1000000L};
        const long t0 = now_us();
        const int r = nanosleep(&ts, NULL);
        const long took = now_us() - t0;
        CHECK(r == 0 && took >= 10000, "a 10 ms sleep: %d after %ld us", r, took);
        tally_add(&ten, took, 10000);
    }
    for (int k = 0; k < 5; ++k) { /* measured and reported; judged only for not being short */
        settle();
        struct timespec ts = {0, 100 * 1000000L};
        const long t0 = now_us();
        nanosleep(&ts, NULL);
        const long took = now_us() - t0;
        CHECK(took >= 100000, "a 100 ms sleep returned after %ld us", took);
        tally_add(&hundred, took, 100000);
    }
    printf("    fifteen sleeps of 10 ms took between %ld and %ld us, %d of them a beat late; five of 100 ms between %ld and %ld us\n",
           ten.best, ten.worst, ten.late, hundred.best, hundred.worst);
    CHECK(ten.late <= 3, "%d of 15 sleeps of 10 ms took %ld us or more (the longest %ld us): the CPU was idle and had only this to wake for", ten.late, 10000 + LATE_US, ten.worst);
    return g_wrong;
}

static int case_short(void) {
    struct tally t;
    tally_init(&t);
    long total = 0;
    for (int k = 0; k < 30; ++k) {
        struct timespec ts = {0, 2 * 1000000L};
        const long t0 = now_us();
        nanosleep(&ts, NULL);
        const long took = now_us() - t0;
        total += took;
        CHECK(took >= 2000, "a 2 ms sleep returned after %ld us", took);
        tally_add(&t, took, 2000);
    }
    printf("    thirty sleeps of 2 ms: %ld us in all, the longest %ld us; %d of them a beat late\n", total, t.worst, t.late);
    CHECK(t.late <= 6, "%d of 30 sleeps of 2 ms took %ld us or more (the longest %ld us)", t.late, 2000 + LATE_US, t.worst);
    return g_wrong;
}

static int case_timer(void) {
    handle(SIGALRM);
    timer_t tm;
    if (timer_create(CLOCK_MONOTONIC, NULL, &tm)) { CHECK(0, "timer_create: errno %d", errno); return 1; }
    struct tally t;
    tally_init(&t);
    for (int k = 0; k < 10; ++k) {
        settle();
        g_hits = 0;
        struct itimerspec its;
        memset(&its, 0, sizeof its);
        its.it_value.tv_nsec = 5 * 1000000L;
        struct timespec nap = {0, 300 * 1000000L};
        const long t0 = now_us();
        timer_settime(tm, 0, &its, NULL);
        errno = 0;
        const int r = nanosleep(&nap, NULL);
        const int e = errno;
        const long took = now_us() - t0;
        CHECK(r == -1 && e == EINTR && g_hits == 1 && took >= 5000, "the sleep under a 5 ms timer: %d errno %d, handler ran %d times after %ld us", r, e, (int)g_hits, took);
        tally_add(&t, took, 5000);
    }
    printf("    a 5 ms timer interrupting a 300 ms sleep, ten times: between %ld and %ld us, %d of them a beat late\n", t.best, t.worst, t.late);
    CHECK(t.late <= 2, "%d of 10 times the timer's signal ended the sleep after %ld us or more (the latest %ld us)", t.late, 5000 + LATE_US, t.worst);
    timer_delete(tm);
    return g_wrong;
}

static int case_alarm(void) {
    handle(SIGALRM);
    int p[2];
    if (pipe(p)) { CHECK(0, "pipe: errno %d", errno); return 1; }
    struct tally t;
    tally_init(&t);
    for (int k = 0; k < 10; ++k) {
        settle();
        g_hits = 0;
        struct itimerval it;
        memset(&it, 0, sizeof it);
        it.it_value.tv_usec = 5000;
        char c;
        const long t0 = now_us();
        setitimer(ITIMER_REAL, &it, NULL);
        errno = 0;
        const long r = read(p[0], &c, 1);
        const int e = errno;
        const long took = now_us() - t0;
        CHECK(r == -1 && e == EINTR && g_hits == 1 && took >= 5000, "the read under a 5 ms interval timer: %ld errno %d, handler ran %d times after %ld us", r, e, (int)g_hits, took);
        tally_add(&t, took, 5000);
    }
    printf("    a 5 ms interval timer interrupting a blocked read, ten times: between %ld and %ld us, %d of them a beat late\n", t.best, t.worst, t.late);
    CHECK(t.late <= 2, "%d of 10 times SIGALRM ended the read after %ld us or more (the latest %ld us)", t.late, 5000 + LATE_US, t.worst);
    close(p[0]);
    close(p[1]);
    return g_wrong;
}

static int case_timeout(void) {
    struct tally fx, pl;
    tally_init(&fx);
    tally_init(&pl);
    static int word;
    for (int k = 0; k < 10; ++k) {
        settle();
        struct timespec ts = {0, 5 * 1000000L};
        const long t0 = now_us();
        errno = 0;
        const long f = syscall(SYS_futex, &word, FUTEX_WAIT, 0, &ts, NULL, 0);
        const int e = errno;
        const long took = now_us() - t0;
        CHECK(f == -1 && e == ETIMEDOUT && took >= 5000, "a futex wait with a 5 ms timeout: %ld errno %d after %ld us", f, e, took);
        tally_add(&fx, took, 5000);
    }
    /* poll keeps its timeout in timer beats and is looked at once a beat: its
     * 100 ms may end anywhere up to 120 ms. Judged against that -- a beat more
     * is the fault. */
    for (int k = 0; k < 6; ++k) {
        settle();
        const long t0 = now_us();
        const int r = poll(NULL, 0, 100);
        const long took = now_us() - t0;
        CHECK(r == 0 && took >= 100000, "poll with a 100 ms timeout: %d after %ld us", r, took);
        tally_add(&pl, took, 120000);
    }
    printf("    a futex wait with a 5 ms timeout, ten times: between %ld and %ld us, %d a beat late; poll with a 100 ms timeout, six times: between %ld and %ld us, %d beyond 126 ms\n",
           fx.best, fx.worst, fx.late, pl.best, pl.worst, pl.late);
    CHECK(fx.late <= 2, "%d of 10 futex waits with a 5 ms timeout ended after %ld us or more (the latest %ld us)", fx.late, 5000 + LATE_US, fx.worst);
    CHECK(pl.late <= 1, "%d of 6 polls with a 100 ms timeout ended after 126 ms or more (the latest %ld us)", pl.late, pl.worst);
    return g_wrong;
}

static int case_ping(void) {
    int to_child[2], to_parent[2];
    if (pipe(to_child) || pipe(to_parent)) { CHECK(0, "pipe: errno %d", errno); return 1; }
    const pid_t c = fork();
    if (c == 0) {
        close(to_child[1]);
        close(to_parent[0]);
        alarm(60);
        char b;
        while (read(to_child[0], &b, 1) == 1) {
            if (write(to_parent[1], &b, 1) != 1) _exit(2);
        }
        _exit(0);
    }
    close(to_child[0]);
    close(to_parent[1]);
    enum { ROUNDS = 300 };
    char b = 'x';
    /* a few rounds to get both sides to where they sleep between bytes */
    for (int k = 0; k < 20; ++k) {
        if (write(to_child[1], &b, 1) != 1 || read(to_parent[0], &b, 1) != 1) { CHECK(0, "warm-up: errno %d", errno); break; }
    }
    long worst = 0, slow = 0;
    const long t0 = now_us();
    for (int k = 0; k < ROUNDS; ++k) {
        const long r0 = now_us();
        if (write(to_child[1], &b, 1) != 1 || read(to_parent[0], &b, 1) != 1) { CHECK(0, "round %d: errno %d", k, errno); break; }
        const long took = now_us() - r0;
        if (took > worst) worst = took;
        if (took >= 3000) ++slow;
    }
    const long total = now_us() - t0;
    close(to_child[1]);
    int st = 0;
    waitpid(c, &st, 0);
    printf("    %d round trips of one byte between two processes: %ld us in all (%ld us each), the slowest %ld us, %ld of them 3 ms or more; %ld CPU(s)\n",
           (int)ROUNDS, total, total / ROUNDS, worst, slow, sysconf(_SC_NPROCESSORS_ONLN));
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the other side: status %#x", st);
    CHECK(slow <= ROUNDS / 20, "%ld of %d round trips took 3 ms or more (%ld us each on average): a byte's receiver waited for a timer beat", slow, (int)ROUNDS, total / ROUNDS);
    return g_wrong;
}

static int case_kick(void) {
    const long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (cpus < 2) {
        printf("    one CPU: nothing to wake but this one (skipped)\n");
        return 0;
    }
    volatile long *seen = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int p[2];
    if (seen == MAP_FAILED || pipe(p)) { CHECK(0, "setup: errno %d", errno); return 1; }
    *seen = 0;
    const pid_t c = fork();
    if (c == 0) {
        close(p[1]);
        alarm(60);
        long round;
        while (read(p[0], &round, sizeof round) == (long)sizeof round) *seen = round;
        _exit(0);
    }
    close(p[0]);
    enum { ROUNDS = 100 };
    long worst = 0, total = 0, slow = 0, lost = 0;
    for (long k = 1; k <= ROUNDS; ++k) {
        /* let the reader get back into its read() and its CPU go idle */
        struct timespec gap = {0, 3 * 1000000L};
        nanosleep(&gap, NULL);
        const long t0 = now_us();
        if (write(p[1], &k, sizeof k) != (long)sizeof k) { CHECK(0, "write: errno %d", errno); break; }
        /* stay on this CPU: the reader must run somewhere else */
        long took = 0;
        volatile unsigned long spin = 0;
        while (*seen != k && (took = now_us() - t0) < 100000) { for (int i = 0; i < 50; ++i) ++spin; }
        if (*seen != k) { ++lost; continue; }
        took = now_us() - t0;
        total += took;
        if (took > worst) worst = took;
        if (took >= 3000) ++slow;
    }
    close(p[1]);
    int st = 0;
    waitpid(c, &st, 0);
    printf("    %d wake-ups of a reader on another CPU (%ld CPUs): %ld us each on average, the slowest %ld us, %ld of them 3 ms or more, %ld not within 100 ms\n",
           (int)ROUNDS, cpus, total / ROUNDS, worst, slow, lost);
    CHECK(lost == 0, "%ld wake-ups did not happen within 100 ms", lost);
    CHECK(slow <= ROUNDS / 10, "%ld of %d wake-ups took 3 ms or more (the slowest %ld us): the idle CPU that was kicked went back to sleep until its next beat", slow, (int)ROUNDS, worst);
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
        {"sleep", case_sleep},
        {"short", case_short},
        {"timer", case_timer},
        {"alarm", case_alarm},
        {"timeout", case_timeout},
        {"ping", case_ping},
        {"kick", case_kick},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(cases[i].name, argv[1]) != 0) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("IDLEWAKE %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
