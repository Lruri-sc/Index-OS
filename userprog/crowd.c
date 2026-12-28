/* The kernel's locks, as a program can notice them. A call that has nothing to wait for costs the same
 * however many CPUs have nothing to do; and when many processes call at once each of them gets somewhere,
 * no call is lost and none stands still.
 * Marker: CROWD PASS cases=N wrong=0 */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { kinds = 5, most = 64 };
static const char *const names[kinds] = {"getppid()", "sched_yield()", "a byte through a pipe", "stat()", "vfork(), exit, waitpid()"};
static struct { volatile int ready, go; volatile unsigned long n[most]; volatile long longest[most]; } *s;
static int p[2], cases, wrong;
static long now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000L + t.tv_nsec; }
static void check(int right, const char *what, ...) __attribute__((format(printf, 2, 3)));
static void check(int right, const char *what, ...) {
    va_list a;
    ++cases;
    if (!right) ++wrong;
    printf(right ? "  ok " : "  WRONG ");
    va_start(a, what);
    vprintf(what, a);
    va_end(a);
    printf("\n");
}
static void once(int what) {
    struct stat st;
    char c = 'x';
    pid_t k;
    switch (what) {
    case 0: if (syscall(SYS_getppid) <= 0) _exit(1); break;
    case 1: if (sched_yield() != 0) _exit(1); break;
    case 2: if (write(p[1], &c, 1) != 1 || (c = 0, read(p[0], &c, 1)) != 1 || c != 'x') _exit(1); break;
    case 3: if (stat("/bin", &st) != 0 || !S_ISDIR(st.st_mode)) _exit(1); break;
    case 4: if ((k = vfork()) == 0) _exit(0); if (k < 0 || waitpid(k, NULL, 0) != k) _exit(1); break;
    }
}

/* One process calls, the others sleep: the best of ten rounds of 2000. In QEMU it was 2 us with one CPU, 7
 * with four and 30 to 90 with eight, because every lock that was let go of woke all the CPUs that slept. */
static void alone(void) {
    long best = 1L << 60;
    for (int round = 0; round < 10; ++round) {
        usleep(20000);
        const long t = now();
        for (int i = 0; i < 2000; ++i) once(0);
        const long took = (now() - t) / 2000;
        if (took < best) best = took;
    }
    check(best < 15000, "getppid() on a machine that has nothing else to do: %ld ns", best);
}
/* `n` processes at once for 300 ms. Two of them share a pipe (there are not many): each writes before it
 * reads, so whoever reads finds a byte. */
static void crowd(int what, int n) {
    s->ready = s->go = 0;
    int bad = 0;
    for (int i = 0; i < n; ++i) {
        s->n[i] = 0;
        s->longest[i] = 0;
        if (what == 2 && i % 2 == 0) {
            if (i != 0) close(p[0]), close(p[1]);
            if (pipe(p) != 0) { bad = errno; n = i; break; }
        }
        const pid_t k = fork();
        if (k < 0) { bad = errno; n = i; break; }
        if (k == 0) {
            alarm(60);
            __atomic_add_fetch(&s->ready, 1, __ATOMIC_SEQ_CST);
            while (!s->go) usleep(1000);
            const long end = now() + 300000000L;
            for (long t = now(), then; t < end; t = then) {
                for (int j = 0; j < 8; ++j) once(what);
                s->n[i] += 8;
                then = now();
                if (then - t > s->longest[i]) s->longest[i] = then - t;
            }
            _exit(0);
        }
    }
    if (what == 2) close(p[0]), close(p[1]);
    while (s->ready < n) usleep(1000);
    s->go = 1;
    for (int i = 0, st = 0; i < n; ++i) if (waitpid(-1, &st, 0) <= 0 || st != 0) bad = bad != 0 ? bad : 1000 + st;
    unsigned long all = 0, least = ~0ul, top = 0;
    long longest = 0;
    for (int i = 0; i < n; ++i) {
        all += s->n[i];
        if (s->n[i] < least) least = s->n[i];
        if (s->n[i] > top) top = s->n[i];
        if (s->longest[i] > longest) longest = s->longest[i];
    }
    check(bad == 0 && least > 0 && longest < 10000000000L, "%s, %d at once: %lu, each %lu to %lu, eight of them took %ld ms at most (%d)", names[what], n, all, least, top, longest / 1000000, bad);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    alarm(200);
    s = mmap(NULL, sizeof *s, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    const int cpus = (int)sysconf(_SC_NPROCESSORS_ONLN);
    printf("  %d CPUs\n", cpus);
    alone();
    for (int what = 0; what < kinds; ++what) {
        crowd(what, cpus);
        crowd(what, 2 * cpus + 1);
    }
    printf(wrong ? "CROWD FAIL cases=%d wrong=%d\n" : "CROWD PASS cases=%d wrong=%d\n", cases, wrong);
    return wrong != 0;
}
