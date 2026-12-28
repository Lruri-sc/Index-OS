/* evenly: whose turn on a CPU it is.
 *
 * As many programs as there are CPUs compute all the time, and then as many again want to: some that have only just begun,
 * some that have slept for seconds, some that were stopped. From the first second on both sides get the same. (They used to
 * get everything: whoever had computed for a while stood still until the others had caught up with it.) What a nice is
 * worth is what Linux makes of it: one step a quarter, five a third, nineteen a seventieth; and it counts from the moment it is
 * changed. A script whose commands are short uses as much as its commands do. Who had a CPU for itself, because there
 * were enough of them, does not stand still for it later.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MOST 16
static int n, cases, wrong;
static struct {
    _Atomic uint64_t family[MOST]; /* what a script and its commands have used, in ns */
} *S;

static double clock_of(clockid_t c) {
    struct timespec t;
    return clock_gettime(c, &t) == 0 ? t.tv_sec + t.tv_nsec / 1e9 : -1;
}
static double now(void) { return clock_of(CLOCK_MONOTONIC); }
static void rest(double s) {
    struct timespec t = {(time_t)s, (long)((s - (time_t)s) * 1e9)};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}
static double used(pid_t pid) {
    clockid_t c;
    if (clock_getcpuclockid(pid, &c) != 0) return -1;
    return clock_of(c);
}
static double sum(const pid_t *p, int k) {
    double s = 0;
    for (int i = 0; i < k; i++) {
        const double u = used(p[i]);
        if (u < 0) {
            printf("    wrong: no clock of %d\n", p[i]);
            wrong++;
            return 0;
        }
        s += u;
    }
    return s;
}
static void part(const char *what, double got, double low, double high) {
    cases++;
    const int ok = got >= low && got <= high;
    if (!ok) wrong++;
    printf("  %s %s: %.3f (%.2f to %.2f)\n", ok ? "ok   " : "WRONG", what, got, low, high);
}

static void computes(void) {
    for (volatile unsigned long i = 0;; i++) {}
}
static pid_t child(void) {
    const pid_t p = fork();
    if (p != 0) {
        if (p < 0) {
            printf("EVENLY FAIL fork: %d\n", errno);
            exit(1);
        }
        return p;
    }
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    alarm(120);
    return 0;
}
static void hogs(pid_t *p, int k) {
    for (int i = 0; i < k; i++)
        if ((p[i] = child()) == 0) computes();
}
static void over(pid_t *p, int k) {
    for (int i = 0; i < k; i++) kill(p[i], SIGKILL);
    for (int i = 0; i < k; i++) waitpid(p[i], 0, 0);
}
/* What the second ones have of all that both have in the next `s` seconds. */
static double share(const pid_t *one, int k, const pid_t *two, int m, double s) {
    const double a = sum(one, k), b = sum(two, m);
    rest(s);
    const double c = sum(two, m) - b, d = sum(one, k) - a;
    return c / (c + d);
}

static uint64_t cpu_ns(clockid_t c) {
    struct timespec t;
    clock_gettime(c, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}
static uint64_t of_rusage(int who) {
    struct rusage r;
    getrusage(who, &r);
    return ((uint64_t)r.ru_utime.tv_sec + (uint64_t)r.ru_stime.tv_sec) * 1000000000u + ((uint64_t)r.ru_utime.tv_usec + (uint64_t)r.ru_stime.tv_usec) * 1000u;
}
static void script(int me, uint64_t ns) {
    for (;;) {
        const pid_t p = fork();
        if (p == 0) {
            while (cpu_ns(CLOCK_PROCESS_CPUTIME_ID) < ns) {}
            _exit(0);
        }
        if (p < 0) _exit(1);
        waitpid(p, 0, 0);
        S->family[me] = of_rusage(RUSAGE_SELF) + of_rusage(RUSAGE_CHILDREN);
    }
}
static double families(void) {
    double s = 0;
    for (int i = 0; i < n; i++) s += (double)S->family[i] / 1e9;
    return s;
}

int main(void) {
    pid_t old[MOST], begun[MOST], slept[MOST], stopped[MOST];
    n = (int)sysconf(_SC_NPROCESSORS_ONLN);
    if (n < 1 || n > 8) n = n < 1 ? 1 : 8;
    setvbuf(stdout, 0, _IOLBF, 0);
    S = mmap(0, sizeof *S, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (S == MAP_FAILED) return printf("EVENLY FAIL mmap\n"), 1;
    printf("evenly: %d cpus\n", n);

    /* 1: whoever comes later */
    double t0 = now();
    for (int i = 0; i < n; i++)
        if ((slept[i] = child()) == 0) {
            rest(3.4);
            computes();
        }
    hogs(stopped, n);
    rest(0.2);
    for (int i = 0; i < n; i++) kill(stopped[i], SIGSTOP);
    hogs(old, n);
    rest(2);
    hogs(begun, n);
    part("those that have just begun, in their first second", share(old, n, begun, n, 1), 0.38, 0.62);
    over(begun, n);
    if (now() - t0 < 3.45) rest(3.45 - (now() - t0));
    part("those that have slept for three seconds", share(old, n, slept, n, 1), 0.38, 0.62);
    over(slept, n);
    for (int i = 0; i < n; i++) kill(stopped[i], SIGCONT);
    part("those that were stopped for four", share(old, n, stopped, n, 1), 0.38, 0.62);
    over(stopped, n);

    /* 2: nice */
    hogs(begun, n);
    for (int i = 0; i < n; i++) setpriority(PRIO_PROCESS, (id_t)begun[i], 5);
    rest(0.2);
    part("with nice 5", share(old, n, begun, n, 1.5), 0.17, 0.33);
    for (int i = 0; i < n; i++) setpriority(PRIO_PROCESS, (id_t)begun[i], 10);
    rest(0.2);
    part("with nice 10", share(old, n, begun, n, 1.5), 0.04, 0.16);
    for (int i = 0; i < n; i++) setpriority(PRIO_PROCESS, (id_t)begun[i], 19);
    rest(0.2);
    part("with nice 19", share(old, n, begun, n, 2.5), 0.001, 0.05);
    cases++;
    for (int i = 0; i < n; i++)
        if (setpriority(PRIO_PROCESS, (id_t)begun[i], 0) != 0) wrong++;
    part("and with nice 0 again, in the next second", share(old, n, begun, n, 1), 0.36, 0.64);
    over(begun, n);

    /* 3: a script; and one that sleeps a little now and then */
    for (int i = 0; i < n; i++)
        if ((begun[i] = child()) == 0) script(i, 3000000);
    rest(0.3);
    double a = sum(old, n), b = families();
    rest(1.5);
    double c = families() - b, d = sum(old, n) - a;
    part("scripts whose commands take three milliseconds", c / (c + d), 0.35, 0.62);
    over(begun, n);
    for (int i = 0; i < n; i++)
        if ((begun[i] = child()) == 0)
            for (;;) {
                const uint64_t end = cpu_ns(CLOCK_PROCESS_CPUTIME_ID) + 8000000;
                while (cpu_ns(CLOCK_PROCESS_CPUTIME_ID) < end) {}
                rest(0.001);
            }
    rest(0.2);
    part("those that sleep for a millisecond after every eight", share(old, n, begun, n, 1.5), 0.28, 0.60);
    over(begun, n);
    over(old, n);

    /* 4: one of nice 19 that had a CPU to itself, and has to share it now */
    if (n > 1) {
        pid_t one;
        hogs(old, n - 1);
        hogs(&one, 1);
        setpriority(PRIO_PROCESS, (id_t)one, 19);
        rest(3);
        hogs(begun, n);
        rest(0.1);
        const double u = used(one), t1 = now();
        while (used(one) - u < 0.002 && now() - t1 < 3) rest(0.05);
        part("one of nice 19 that had a CPU to itself runs again within, in seconds", now() - t1, 0, 2.7);
        over(begun, n);
        over(&one, 1);
        over(old, n - 1);
    }
    printf("EVENLY %s cases=%d wrong=%d\n", wrong ? "FAIL" : "PASS", cases, wrong);
    return wrong != 0;
}
