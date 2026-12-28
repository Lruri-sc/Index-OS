/* CPU 0 also owns deadlines while it runs a user task. A child on
 * another CPU sleeps for 3 ms while the parent, just woken on CPU 0,
 * either blocks immediately or continues doing work. Two local cases
 * exercise the same deadline while the arming task keeps computing.
 * Same 40 samples and late criterion as the relay in smpsleep.
 * Success marker: BUSYWAKE PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <signal.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { \
    printf("    WRONG line=%d errno=%d\n", __LINE__, errno); return 1; } } while (0)
enum { ROUNDS = 40 };
static long now_us(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) _exit(40);
    return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}
static void settle(void) {
    struct timespec t = {0, 12000000L};
    while (nanosleep(&t, &t)) if (errno != EINTR) _exit(41);
}
static void spin(void) {
    volatile unsigned long count = 0;
    for (int j = 0; j < 50; ++j) ++count;
}
static int check_times(const char *name, const long *times) {
    int late = 0, early = 0;
    long lo = times[0], hi = lo, total = 0;
    for (int i = 0; i < ROUNDS; ++i) {
        const long t = times[i];
        if (t < lo) lo = t;
        if (t > hi) hi = t;
        total += t;
        if (t < 3000) ++early;
        if (t >= 9000) ++late;
    }
    printf("    %s: n=%d min=%ld avg=%ld max=%ld us early=%d late=%d\n",
           name, ROUNDS, lo, total / ROUNDS, hi, early, late);
    CHECK(!early && late <= ROUNDS / 8);
    return 0;
}
static int relay(int busy, int futex) {
    int command[2], report[2], st;
    CHECK(!pipe(command) && !pipe(report));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        alarm(60);
        close(command[1]);
        close(report[0]);
        char c;
        while (read(command[0], &c, 1) == 1) {
            struct timespec nap = {0, 3000000L};
            int word = 0;
            long start = now_us();
            if (futex) {
                if (syscall(SYS_futex, &word, FUTEX_WAIT, 0, &nap, NULL, 0) != -1 ||
                    errno != ETIMEDOUT) _exit(2);
            } else if (nanosleep(&nap, NULL) != 0) _exit(3);
            long elapsed = now_us() - start;
            if (write(report[1], &elapsed, sizeof elapsed) != sizeof elapsed) _exit(4);
        }
        _exit(0);
    }
    close(command[0]);
    close(report[1]);
    long times[ROUNDS];
    for (int i = 0; i < ROUNDS; ++i) {
        settle();
        CHECK(write(command[1], "x", 1) == 1);
        if (busy) {
            const long start = now_us();
            while (now_us() - start < 15000) spin();
        }
        CHECK(read(report[0], &times[i], sizeof(long)) == sizeof(long));
    }
    close(command[1]);
    close(report[0]);
    CHECK(waitpid(child, &st, 0) == child && WIFEXITED(st) && !WEXITSTATUS(st));
    return check_times(futex ? "busy futex" : busy ? "busy sleep" : "idle sleep", times);
}

static volatile sig_atomic_t hits;
static void handler(int sig) { (void)sig; ++hits; }
static int local_timer(int posix) {
    struct sigaction sa = {0};
    sa.sa_handler = handler;
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0);
    timer_t tm;
    struct sigevent ev = {0};
    ev.sigev_notify = SIGEV_SIGNAL;
    ev.sigev_signo = SIGUSR1;
    if (posix) {
        CHECK(!timer_create(CLOCK_MONOTONIC, &ev, &tm));
    } else {
        CHECK(!sigaction(SIGALRM, &sa, NULL));
    }
    const struct itimerspec pt = {{0,0}, {0,3000000L}};
    const struct itimerval it = {{0,0}, {0,3000}};
    long times[ROUNDS];
    for (int i = 0; i < ROUNDS; ++i) {
        settle();
        hits = 0;
        long start = now_us();
        if (posix) CHECK(!timer_settime(tm, 0, &pt, NULL));
        else CHECK(!setitimer(ITIMER_REAL, &it, NULL));
        while (!hits && now_us() - start < 1000000) spin();
        times[i] = now_us() - start;
        CHECK(hits == 1);
    }
    if (posix) CHECK(!timer_delete(tm));
    return check_times(posix ? "busy POSIX" : "busy real", times);
}
/* Keep a later deadline live when the earlier one takes the timer.
 * Alternate the insertion order. Both handlers must run exactly once. */
static volatile sig_atomic_t first_count, second_count;
static volatile long first_time, second_time;
static void record_time(int sig) {
    if (sig == SIGUSR1) {
        first_time = now_us();
        ++first_count;
    } else {
        second_time = now_us();
        ++second_count;
    }
}
static int overlap(void) {
    struct sigaction sa = {0};
    sa.sa_handler = record_time;
    CHECK(!sigaction(SIGALRM, &sa, NULL) && !sigaction(SIGUSR1, &sa, NULL));
    struct sigevent ev = {0};
    ev.sigev_notify = SIGEV_SIGNAL;
    ev.sigev_signo = SIGUSR1;
    timer_t tm;
    CHECK(!timer_create(CLOCK_MONOTONIC, &ev, &tm));
    const struct itimerspec pt = {{0,0}, {0,3000000L}};
    const struct itimerval it = {{0,0}, {0,5000}};
    long times[ROUNDS];
    int late = 0;
    long worst = 0;
    for (int i = 0; i < ROUNDS; ++i) {
        settle();
        first_count = second_count = 0;
        long t3, t5;
        if (i % 2) {
            t5 = now_us();
            CHECK(!setitimer(ITIMER_REAL, &it, NULL));
            t3 = now_us();
            CHECK(!timer_settime(tm, 0, &pt, NULL));
        } else {
            t3 = now_us();
            CHECK(!timer_settime(tm, 0, &pt, NULL));
            t5 = now_us();
            CHECK(!setitimer(ITIMER_REAL, &it, NULL));
        }
        while ((!first_count || !second_count) && now_us() - t3 < 1000000) spin();
        CHECK(first_count == 1 && second_count == 1);
        times[i] = first_time - t3;
        const long elapsed = second_time - t5;
        CHECK(elapsed >= 5000);
        if (elapsed >= 11000) ++late;
        if (elapsed > worst) worst = elapsed;
    }
    CHECK(!timer_delete(tm));
    printf("    overlap real: n=%d max=%ld us late=%d\n", ROUNDS, worst, late);
    CHECK(check_times("overlap POSIX", times) == 0);
    CHECK(late <= ROUNDS / 5);
    return 0;
}
static long thread_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t)) _exit(42);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000;
}
/* An early IRQ must neither bill a full scheduler beat nor continually
 * push the next ordinary beat out. Reuse the CPU clock limits in trifles. */
static int accounting(void) {
    struct sigaction sa = {0};
    sa.sa_handler = handler;
    CHECK(!sigaction(SIGUSR1, &sa, NULL));
    struct sigevent ev = {0};
    ev.sigev_notify = SIGEV_SIGNAL;
    ev.sigev_signo = SIGUSR1;
    timer_t tm;
    CHECK(!timer_create(CLOCK_MONOTONIC, &ev, &tm));
    const struct itimerspec pt = {{0,3000000L}, {0,3000000L}};
    settle();
    hits = 0;
    const long start = now_us(), before = thread_ms();
    CHECK(!timer_settime(tm, 0, &pt, NULL));
    while (now_us() - start < 400000) spin();
    const long cpu = thread_ms() - before;
    CHECK(!timer_delete(tm));
    printf("    periodic: signals=%d cpu=%ld ms\n", (int)hits, cpu);
    CHECK(hits > 1 && cpu >= 300 && cpu < 600);
    return 0;
}
static int run(int which) {
    if (which < 3) return relay(which != 0, which == 2);
    if (which < 5) return local_timer(which == 3);
    if (which == 5) return overlap();
    return accounting();
}
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int failed = 0;
    for (int i = 0; i < 7; ++i) {
        pid_t child = fork();
        if (child < 0) return 2;
        if (child == 0) {
            if (i != 4 && i != 5) alarm(60);
            _exit(run(i));
        }
        int st = 0;
        const int ok = waitpid(child, &st, 0) == child && WIFEXITED(st) && !WEXITSTATUS(st);
        printf("  case %d: %s status=%x\n", i, ok ? "ok" : "WRONG", st);
        if (!ok) ++failed;
    }
    printf("BUSYWAKE %s cases=7 failures=%d\n", failed ? "FAIL" : "PASS", failed);
    return !!failed;
}
