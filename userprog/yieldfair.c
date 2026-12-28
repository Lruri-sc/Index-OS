/* sched_yield() gives the CPU away, and tasks of equal weight take turns.
 *
 * A token travels round a ring of N tasks. A task whose turn it is not waits
 * with sched_yield() only -- no sleep, no blocking call -- so on one CPU the
 * token can only move when a yield really hands the CPU to another ready task,
 * and it only reaches every member if the scheduler rotates among equals
 * instead of always preferring the same ones. Counting the yields each
 * hand-over needed turns both properties into a number: a working scheduler
 * needs a few, one that waits for the next timer tick needs thousands.
 * With several CPUs the members run in parallel and a waiting member spins on
 * its own core, so there only completion is required.
 *
 * Linux: sched_yield(2) "the thread is moved to the end of the queue for its
 * static priority and a new thread gets to run"; kernel/sched/core.c do_sched_yield.
 * Success marker: YIELDFAIR PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { MAX_RING = 5, SPIN_LIMIT = 4000000 };
struct ring {
    atomic_int turn;      /* whose turn; -1 until the parent starts the ring */
    atomic_int failed;
    atomic_long value;    /* total hand-overs performed */
    atomic_long yields;   /* total sched_yield() calls spent waiting */
    atomic_long worst;    /* most yields any single hand-over needed */
};
static struct ring *g_ring;
static long g_cpus;

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

/* One ring member: `rounds` times, wait for the token, then pass it on. */
static int member(int me, int n, int rounds) {
    for (int r = 0; r < rounds; ++r) {
        long spins = 0;
        while (atomic_load(&g_ring->turn) != me) {
            if (atomic_load(&g_ring->failed)) return 3;
            if (++spins > SPIN_LIMIT) { atomic_store(&g_ring->failed, 1); return 2; }
            sched_yield();
        }
        atomic_fetch_add(&g_ring->yields, spins);
        long w = atomic_load(&g_ring->worst);
        while (spins > w && !atomic_compare_exchange_weak(&g_ring->worst, &w, spins)) {}
        atomic_fetch_add(&g_ring->value, 1);
        atomic_store(&g_ring->turn, (me + 1) % n);
    }
    return 0;
}

static void ring_reset(void) {
    atomic_store(&g_ring->turn, -1);
    atomic_store(&g_ring->failed, 0);
    atomic_store(&g_ring->value, 0);
    atomic_store(&g_ring->yields, 0);
    atomic_store(&g_ring->worst, 0);
}

/* Judge a finished ring. On one CPU each hand-over must take only a few yields. */
static int ring_verdict(const char *what, int n, int rounds, int members_ok, long ms) {
    const long handoffs = (long)n * rounds;
    const long value = atomic_load(&g_ring->value), yields = atomic_load(&g_ring->yields);
    const long worst = atomic_load(&g_ring->worst);
    printf("    %s ring of %d: %ld/%ld hand-overs, %ld yields (worst %ld), %ld ms\n", what, n,
           value, handoffs, yields, worst, ms);
    int wrong = 0;
    if (!members_ok || value != handoffs || atomic_load(&g_ring->failed)) {
        printf("    WRONG: the ring did not complete\n");
        wrong = 1;
    }
    if (g_cpus == 1 && yields > 20 * handoffs) {
        printf("    WRONG: %ld yields for %ld hand-overs; a yield is not handing the CPU over\n",
               yields, handoffs);
        wrong = 1;
    }
    return wrong;
}

static int process_ring(int n, int rounds) {
    ring_reset();
    pid_t pid[MAX_RING];
    for (int i = 0; i < n; ++i) {
        pid[i] = fork();
        if (pid[i] == 0) _exit(member(i, n, rounds));
        if (pid[i] < 0) return 1;
    }
    const long t0 = now_ms();
    atomic_store(&g_ring->turn, 0);
    int ok = 1;
    for (int i = 0; i < n; ++i) {
        int st = 0;
        while (waitpid(pid[i], &st, 0) < 0 && errno == EINTR) {}
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) ok = 0;
    }
    return ring_verdict("process", n, rounds, ok, now_ms() - t0);
}

struct targ { int me, n, rounds, rc; };
static void *thread_member(void *arg) {
    struct targ *a = arg;
    a->rc = member(a->me, a->n, a->rounds);
    return NULL;
}
static int thread_ring(int n, int rounds) {
    ring_reset();
    pthread_t t[MAX_RING];
    struct targ a[MAX_RING];
    for (int i = 1; i < n; ++i) { /* this thread is member 0 */
        a[i] = (struct targ){i, n, rounds, -1};
        if (pthread_create(&t[i], NULL, thread_member, &a[i]) != 0) return 1;
    }
    const long t0 = now_ms();
    atomic_store(&g_ring->turn, 0);
    int ok = member(0, n, rounds) == 0;
    for (int i = 1; i < n; ++i) {
        pthread_join(t[i], NULL);
        if (a[i].rc != 0) ok = 0;
    }
    return ring_verdict("thread", n, rounds, ok, now_ms() - t0);
}

/* A freshly forked child is ready: a few yields by the parent must let it run. */
static int child_runs_on_yield(void) {
    ring_reset();
    pid_t c = fork();
    if (c == 0) {
        atomic_store(&g_ring->value, 1);
        _exit(0);
    }
    if (c < 0) return 1;
    long spins = 0;
    while (atomic_load(&g_ring->value) == 0 && spins < SPIN_LIMIT) { sched_yield(); ++spins; }
    int st = 0;
    while (waitpid(c, &st, 0) < 0 && errno == EINTR) {}
    printf("    forked child ran after %ld parent yields\n", spins);
    if (atomic_load(&g_ring->value) != 1) { printf("    WRONG: the child never ran\n"); return 1; }
    if (g_cpus == 1 && spins > 50) {
        printf("    WRONG: %ld yields before a ready child got the CPU\n", spins);
        return 1;
    }
    return 0;
}

/* With nothing else to run, a yield comes straight back. */
static int lone_yield_returns(void) {
    for (int i = 0; i < 20000; ++i)
        if (sched_yield() != 0) { printf("    WRONG: sched_yield returned %d\n", errno); return 1; }
    return 0;
}

static int case_processes(void) {
    return process_ring(2, 60) | process_ring(3, 60) | process_ring(5, 40);
}
static int case_threads(void) { return thread_ring(2, 60) | thread_ring(4, 40); }

struct tcase { const char *name; int (*run)(void); };
static int run_case(const struct tcase *t) {
    pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) _exit(t->run());
    const long deadline = now_ms() + 90000;
    int st = 0;
    for (;;) {
        const pid_t r = waitpid(c, &st, WNOHANG);
        if (r == c) break;
        if (now_ms() > deadline) {
            kill(c, SIGKILL);
            waitpid(c, &st, 0);
            st = 0xdead01; /* case hung */
            break;
        }
        struct timespec nap = {0, 10 * 1000000L};
        nanosleep(&nap, NULL);
    }
    const int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0 && st != 0xdead01;
    printf("  %s: %s status=%x\n", t->name, ok ? "ok" : "WRONG", st);
    return !ok;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    g_cpus = sysconf(_SC_NPROCESSORS_ONLN);
    g_ring = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g_ring == MAP_FAILED) { printf("YIELDFAIR FAIL mmap\n"); return 1; }
    printf("  online CPUs: %ld%s\n", g_cpus,
           g_cpus == 1 ? " (yield counts are judged)" : " (only completion is judged)");
    static const struct tcase cases[] = {
        {"a lone task's yield returns at once", lone_yield_returns},
        {"a ready child runs when its parent yields", child_runs_on_yield},
        {"token ring of processes waiting by sched_yield", case_processes},
        {"token ring of threads waiting by sched_yield", case_threads},
    };
    int failures = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) failures += run_case(&cases[i]);
    printf("YIELDFAIR %s cases=%u failures=%d\n", failures ? "FAIL" : "PASS",
           (unsigned)(sizeof cases / sizeof cases[0]), failures);
    return failures != 0;
}
