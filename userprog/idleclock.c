/* A wakeup before a deadline must not move the deadline.
 * The absolute sleep gets a signal. Two timer descriptors then share one
 * idle interval, with both orders of insertion. Use smpsleep's 25 ms
 * window and idlewake's 5 ms timer. Success marker: IDLECLOCK PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    printf("    WRONG line=%d errno=%d\n", __LINE__, errno); return 1; \
} } while (0)

static int64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) _exit(2);
    return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}
static struct timespec at(int64_t ns) {
    return (struct timespec){ns / 1000000000LL, ns % 1000000000LL};
}

enum { ROUNDS = 16 };
static volatile sig_atomic_t hits;
static void caught(int sig) { (void)sig; ++hits; }

/* Keep the original absolute end even when the earlier signal has already
 * arrived between setup and entry. Do not require a particular IRQ order. */
static int interrupted(void) {
    struct sigaction sa = {0};
    sa.sa_handler = caught;
    sigemptyset(&sa.sa_mask);
    CHECK(!sigaction(SIGUSR1, &sa, NULL));
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
    timer_t t;
    CHECK(!timer_create(CLOCK_MONOTONIC, &ev, &t));
    long worst = 0;
    int late = 0, restarts = 0;
    for (int i = 0; i < ROUNDS; ++i) {
        struct timespec gap = at(3000000);
        while (nanosleep(&gap, &gap) && errno == EINTR) {}
        int64_t start = now_ns(), due = start + 25000000;
        struct itimerspec first = {.it_value = at(start + 5000000)};
        struct timespec end = at(due);
        CHECK(!timer_settime(t, TIMER_ABSTIME, &first, NULL));
        for (;;) {
            int rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &end, NULL);
            if (!rc) break;
            CHECK(rc == EINTR);
            ++restarts;
        }
        int64_t done = now_ns();
        CHECK(done >= due);
        long us = (long)((done - start) / 1000);
        if (us > worst) worst = us;
        if (us >= 32000) ++late;
    }
    CHECK(!timer_delete(t));
    printf("    absolute rounds=%d hits=%d interrupted=%d worst=%ld late=%d\n",
           ROUNDS, (int)hits, restarts, worst, late);
    CHECK(hits && restarts && late <= 2);
    return 0;
}

static int stagger(int reverse) {
    int fd[2];
    for (int i = 0; i < 2; ++i) {
        fd[i] = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
        CHECK(fd[i] >= 0);
    }
    int split = 0;
    for (int i = 0; i < ROUNDS; ++i) {
        int64_t start = now_ns();
        int64_t due[] = {start + 5000000, start + 25000000};
        struct pollfd p[2] = {{fd[0], POLLIN, 0}, {fd[1], POLLIN, 0}};
        for (int j = 0; j < 2; ++j) {
            int k = j ^ reverse;
            struct itimerspec ts = {.it_value = at(due[k])};
            CHECK(!timerfd_settime(fd[k], TFD_TIMER_ABSTIME, &ts, NULL));
        }
        int ready = poll(p, 2, -1);
        CHECK((ready == 1 || ready == 2) && p[0].revents == POLLIN);
        CHECK(now_ns() >= due[0]);
        uint64_t count = 0;
        CHECK(read(fd[0], &count, sizeof count) == sizeof count && count == 1);
        if (ready == 1) {
            ++split;
            CHECK(!p[1].revents);
            CHECK(poll(p, 2, -1) == 1);
        }
        CHECK(p[1].revents == POLLIN && now_ns() >= due[1]);
        CHECK(read(fd[1], &count, sizeof count) == sizeof count && count == 1);
        CHECK(poll(p, 2, 0) == 0);
    }
    printf("    paired reverse=%d split=%d rounds=%d\n", reverse, split, ROUNDS);
    CHECK(split);
    return 0;
}
static int earlier_first(void) { return stagger(0); }
static int later_first(void) { return stagger(1); }

static int run(const char *name, int (*fn)(void)) {
    pid_t c = fork();
    if (c < 0) return 1;
    if (!c) {
        alarm(60);
        int r = fn();
        _exit(r);
    }
    int st = -1;
    int ok = waitpid(c, &st, 0) == c && WIFEXITED(st) && !WEXITSTATUS(st);
    printf("  %s: %s status=%x\n", name, ok ? "ok" : "WRONG", st);
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct { const char *name; int (*fn)(void); } cases[] = {
        {"absolute", interrupted}, {"early", earlier_first}, {"late", later_first},
    };
    int ran = 0, bad = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(cases[i].name, argv[1])) continue;
        bad += run(cases[i].name, cases[i].fn);
        ++ran;
    }
    printf("IDLECLOCK %s cases=%d failures=%d\n", bad || !ran ? "FAIL" : "PASS", ran, bad);
    return bad || !ran;
}
