/* Independent B-batch sleep review. Raw syscalls avoid libc normalization.
 * Expected behavior: Linux v6.12 kernel/time/{hrtimer,posix-timers}.c.
 * Does not change clocks, create persistent files, or leave child processes.
 * All requested waits are <= 1.2 s, even on the known Index defects.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static int failures;
static volatile sig_atomic_t handled;

static void on_alarm(int sig) { (void)sig; handled++; }

static long long now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void check(int ok, const char *name) {
    printf("  %-65s %s\n", name, ok ? "ok" : "WRONG");
    if (!ok) failures++;
}

static void invalid_request(long sec, long nsec, int use_clock, const char *name) {
    struct timespec req = {sec, nsec};
    errno = 0;
    long rc = use_clock
        ? syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, &req, NULL)
        : syscall(SYS_nanosleep, &req, NULL);
    int err = errno;
    printf("    rc=%ld errno=%d\n", rc, err);
    check(rc == -1 && err == EINVAL, name);
}

static void interrupted_remainder(int use_clock, int restart) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sa.sa_flags = restart ? SA_RESTART : 0;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM, &sa, NULL);
    struct timespec req = {1, 200000000L};
    struct timespec rem = {12345, 6789};
    struct itimerval alarm_time;
    memset(&alarm_time, 0, sizeof alarm_time);
    alarm_time.it_value.tv_usec = 200000;
    handled = 0;
    if (setitimer(ITIMER_REAL, &alarm_time, NULL) != 0) {
        check(0, "setitimer setup");
        return;
    }
    long long started = now_ns();
    errno = 0;
    long rc = use_clock
        ? syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, &req, &rem)
        : syscall(SYS_nanosleep, &req, &rem);
    int err = errno;
    int hits = handled;
    long long elapsed = now_ns() - started;
    memset(&alarm_time, 0, sizeof alarm_time);
    setitimer(ITIMER_REAL, &alarm_time, NULL);
    long long remain_ns = (long long)rem.tv_sec * 1000000000LL + rem.tv_nsec;
    printf("    %s restart=%d rc=%ld errno=%d handler=%d rem=%ld.%09ld\n",
           use_clock ? "clock_nanosleep" : "nanosleep", restart,
           rc, err, hits, (long)rem.tv_sec, rem.tv_nsec);
    check(rc == -1 && err == EINTR && hits == 1,
          "caught signal interrupts relative sleep, even with SA_RESTART");
    check(rem.tv_sec >= 0 && rem.tv_nsec >= 0 && rem.tv_nsec < 1000000000L &&
          remain_ns > 0 && remain_ns < 1200000000LL,
          "EINTR writes a valid remaining duration below the original request");
    check(elapsed < 700000000LL && remain_ns > 500000000LL,
          "200ms alarm is honored before the one-second idle fallback");
}

static void bad_remainder(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM, &sa, NULL);
    struct itimerval timer = {{0, 0}, {0, 150000}};
    struct timespec req = {1, 0};
    handled = 0;
    setitimer(ITIMER_REAL, &timer, NULL);
    errno = 0;
    long rc = syscall(SYS_nanosleep, &req, (void *)1);
    int err = errno;
    int hits = handled;
    memset(&timer, 0, sizeof timer);
    setitimer(ITIMER_REAL, &timer, NULL);
    printf("    bad rem rc=%ld errno=%d handler=%d\n", rc, err, hits);
    check(rc == -1 && err == EFAULT && hits == 1,
          "interrupted relative sleep returns errno14 for inaccessible rem");

    struct timespec *readonly = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (readonly == MAP_FAILED) { check(0, "read-only rem mapping setup"); return; }
    readonly->tv_sec = 12345;
    readonly->tv_nsec = 6789;
    if (mprotect(readonly, 4096, PROT_READ) != 0) {
        check(0, "read-only rem protection setup");
        munmap(readonly, 4096);
        return;
    }
    timer.it_value.tv_usec = 150000;
    handled = 0;
    setitimer(ITIMER_REAL, &timer, NULL);
    errno = 0;
    rc = syscall(SYS_nanosleep, &req, readonly);
    err = errno;
    hits = handled;
    memset(&timer, 0, sizeof timer);
    setitimer(ITIMER_REAL, &timer, NULL);
    printf("    read-only rem rc=%ld errno=%d handler=%d\n", rc, err, hits);
    check(rc == -1 && err == EFAULT && hits == 1 &&
          readonly->tv_sec == 12345 && readonly->tv_nsec == 6789,
          "read-only rem returns errno14 and retains its bytes");
    munmap(readonly, 4096);
}

static void absolute_future(int clockid, int interrupt) {
    struct timespec target, rem = {12345, 6789};
    clock_gettime(clockid, &target);
    target.tv_nsec += interrupt ? 800000000L : 200000000L;
    if (target.tv_nsec >= 1000000000L) { target.tv_nsec -= 1000000000L; target.tv_sec++; }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sa.sa_flags = SA_RESTART;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGALRM, &sa, NULL);
    /* An incorrect relative interpretation cannot hang the test: alarm is
     * either the intended interruption or a one-second watchdog. */
    struct itimerval timer = {{0, 0}, {interrupt ? 0 : 1, interrupt ? 150000 : 0}};
    handled = 0;
    setitimer(ITIMER_REAL, &timer, NULL);
    long long started = now_ns();
    errno = 0;
    long rc = syscall(SYS_clock_nanosleep, clockid, TIMER_ABSTIME, &target, &rem);
    int err = errno;
    long long elapsed = now_ns() - started;
    int hits = handled;
    memset(&timer, 0, sizeof timer);
    setitimer(ITIMER_REAL, &timer, NULL);
    printf("    absolute clock=%d interrupted=%d rc=%ld errno=%d elapsed=%lld ns\n",
           clockid, interrupt, rc, err, elapsed);
    if (interrupt)
        check(rc == -1 && err == EINTR && hits == 1 && elapsed < 700000000LL,
              "caught signal interrupts absolute sleep despite SA_RESTART");
    else
        check(rc == 0 && hits == 0 && elapsed >= 170000000LL && elapsed < 900000000LL,
              "future absolute deadline sleeps only until that clock's deadline");
    check(rem.tv_sec == 12345 && rem.tv_nsec == 6789,
          "absolute sleep never writes rem, including EINTR");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    invalid_request(-1, 0, 0, "nanosleep rejects negative tv_sec");
    invalid_request(0, -1, 0, "nanosleep rejects negative tv_nsec");
    invalid_request(0, 1000000000L, 0, "nanosleep rejects tv_nsec == 1000000000");
    invalid_request(-1, 0, 1, "clock_nanosleep rejects negative tv_sec");

    struct timespec zero = {0, 0};
    errno = 0;
    long rc = syscall(SYS_clock_nanosleep, 0x12345678, 0, &zero, NULL);
    check(rc == -1 && errno == EINVAL, "clock_nanosleep rejects an invalid clock ID");
    errno = 0;
    rc = syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC_RAW, 0, &zero, NULL);
    check(rc == -1 && errno == EOPNOTSUPP,
          "CLOCK_MONOTONIC_RAW is readable but does not support nanosleep");

    /* Make {0, 250ms} unambiguously past even if launched at guest boot. */
    if (now_ns() < 1000000000LL) {
        struct timespec settle = {1, 0};
        syscall(SYS_nanosleep, &settle, NULL);
    }
    struct timespec past = {0, 250000000L};
    struct timespec untouched = {12345, 6789};
    long long started = now_ns();
    rc = syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, TIMER_ABSTIME,
                 &past, &untouched);
    long long elapsed = now_ns() - started;
    printf("    past absolute deadline rc=%ld elapsed=%lld ns\n", rc, elapsed);
    check(rc == 0 && elapsed >= 0 && elapsed < 150000000LL,
          "past TIMER_ABSTIME deadline completes immediately");
    check(untouched.tv_sec == 12345 && untouched.tv_nsec == 6789,
          "absolute sleep leaves rem untouched");

    interrupted_remainder(0, 0);
    interrupted_remainder(1, 1);
    bad_remainder();
    absolute_future(CLOCK_MONOTONIC, 0);
    absolute_future(CLOCK_REALTIME, 0);
    absolute_future(CLOCK_MONOTONIC, 1);
    printf("BSLEEPREVIEW %s failures=%d\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
