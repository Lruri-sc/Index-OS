/* As long as a CPU has nothing to do, nobody who could run waits for one.
 *
 * As many are woken as there are CPUs, all in one go, and each of them spins until the last one has come: so everybody
 * needs a CPU to himself. A CPU that nobody calls comes by itself at its next beat, at any time in the next 10 ms; one
 * that is called is there in some 20 us, unless the host lets its thread wait (plain threads of a Mac that is busy with
 * other things as well: one in eight comes up to 10 ms late). So it counts the rounds in which all of them were there
 * within 2 ms. When only one is called that is a matter of luck: 1 in 25 with three, never with seven.
 *
 * With one CPU there is nothing to see but that everybody comes in the end. */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ROUNDS 61
#define SOON 2000000 /* ns */
#define WHOLE 15    /* in so many of a hundred rounds all have to be there by then */
#define MOST 8
static int64_t ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ll + t.tv_nsec; }
static void nap(long us) { struct timespec t = {us / 1000000, us % 1000000 * 1000}; while (nanosleep(&t, &t) != 0 && errno == EINTR) {} }

/* What all see: which round it is, who has come to it and when, and when they shall go. */
struct all { atomic_int round, come, quit, ready; _Atomic int64_t from, at[MOST]; int cases, wrong; };
static struct all *S;
static int N; /* how many are woken: one less than there are CPUs, for the one that wakes them spins as well */
static int g_cpus;

#define OK(c, ...) do { S->cases++; if (!(c)) { S->wrong++; printf("    wrong (line %d): ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static long futex(atomic_int *w, int op, int v) { return syscall(SYS_futex, w, op, v, 0, 0, 0); }
/* One of those who have been woken has a CPU, and keeps it until all of them have one. */
static void arrives(void) {
    const int round = atomic_load(&S->round);
    const int64_t now = ns();
    const int k = atomic_fetch_add(&S->come, 1);
    if (k < MOST) atomic_store(&S->at[k], now);
    while (atomic_load(&S->come) < N && atomic_load(&S->round) == round && !atomic_load(&S->quit)) {}
}

static int cmp(const void *a, const void *b) { const int64_t x = *(const int64_t *)a, y = *(const int64_t *)b; return (x > y) - (x < y); }
/* A round is over: when did they come, counted from `from`? */
#define THE_FIRST (-1) /* from when the first one came */
static struct { int64_t took[ROUNDS]; int never, soon, whole; } T;
static void over(int r, int64_t from) {
    const int come = atomic_load(&S->come), all = come < N ? come : N;
    int64_t at[MOST], first = INT64_MAX, last = 0;
    for (int k = 0; k < all; k++) {
        while ((at[k] = atomic_load(&S->at[k])) == 0) {} /* (told a moment after it has been counted) */
        if (at[k] < first) first = at[k];
    }
    if (from == THE_FIRST) from = first;
    for (int k = 0; k < all; k++) {
        T.soon += at[k] - from < SOON;
        if (at[k] - from > last) last = at[k] - from;
    }
    T.took[r] = all < N ? 2000000000 : last;
    T.whole += T.took[r] < SOON;
    T.never += all < N;
}
static void begins(void) {
    for (int k = 0; k < MOST; k++) atomic_store(&S->at[k], 0);
    atomic_store(&S->come, 0);
}
static void tell(const char *what) {
    qsort(T.took, ROUNDS, sizeof *T.took, cmp);
    const int whole = T.whole * 100 / ROUNDS;
    printf("    %-34s %3d of 100 within 2 ms, all of them in %3d of 100 rounds; the last one after %6ld us (one in ten %6ld, longest %6ld)\n", what,
           T.soon * 100 / (ROUNDS * N), whole,
           (long)(T.took[ROUNDS / 2] / 1000), (long)(T.took[ROUNDS * 9 / 10] / 1000), (long)(T.took[ROUNDS - 1] / 1000));
    OK(T.never == 0, "%s: %d times somebody never came", what, T.never);
    if (g_cpus > 1) OK(whole >= WHOLE, "%s: all there within 2 ms in %d of 100 rounds only", what, whole);
    memset(&T, 0, sizeof T);
}
/* `wake` calls them all. */
static void rounds(const char *what, void (*wake)(int)) {
    for (int r = 0; r < ROUNDS; r++) {
        nap(2500 + r * 137 % 5000); /* everybody sleeps, at any time between two beats */
        begins();
        atomic_fetch_add(&S->round, 1);
        const int64_t from = ns();
        atomic_store(&S->from, from);
        wake(r);
        while (atomic_load(&S->come) < N && ns() - from < 2000000000ll) if (g_cpus == 1) sched_yield();
        over(r, from);
    }
    tell(what);
}

/* ---- threads that wait for a word; the same for processes ---- */
static atomic_int *g_word;
static void *waits(void *a) {
    for (int seen = (int)(long)a;;) {
        while (atomic_load(g_word) == seen) futex(g_word, FUTEX_WAIT, seen);
        seen = atomic_load(g_word);
        if (atomic_load(&S->quit)) return 0;
        arrives();
    }
}
static void wakes(int r) { (void)r; atomic_fetch_add(g_word, 1); futex(g_word, FUTEX_WAKE, 1000); }
static void threads(void) {
    pthread_t t[MOST];
    const int now = atomic_load(g_word);
    for (int i = 0; i < N; i++) pthread_create(&t[i], 0, waits, (void *)(long)now);
    rounds("threads, a broadcast", wakes);
    atomic_store(&S->quit, 1);
    wakes(0);
    for (int i = 0; i < N; i++) pthread_join(t[i], 0);
}
static pid_t g_child[MOST];
static void all_of(void (*body)(int)) {
    fflush(stdout);
    for (int i = 0; i < N; i++)
        if ((g_child[i] = fork()) == 0) { alarm(60); body(i); _exit(0); }
}
static void gone(void) { for (int i = 0; i < N; i++) { kill(g_child[i], SIGKILL); waitpid(g_child[i], 0, 0); } }
static int g_now;
static void waits_there(int i) { (void)i; waits((void *)(long)g_now); }
static void processes(void) {
    g_now = atomic_load(g_word);
    all_of(waits_there);
    rounds("processes, a broadcast", wakes);
    gone();
}

/* ---- as many bytes as there are readers of one pipe ---- */
static int g_pipe[2];
static void reads(int i) { (void)i; for (char c; read(g_pipe[0], &c, 1) == 1;) arrives(); }
static void writes(int r) { (void)r; if (write(g_pipe[1], "12345678", N) != N) S->wrong++; }
static void readers(void) {
    if (pipe(g_pipe) != 0) { OK(0, "pipe: %s", strerror(errno)); return; }
    all_of(reads);
    rounds("readers of a pipe", writes);
    gone();
    close(g_pipe[0]);
    close(g_pipe[1]);
}

/* ---- everybody looks at the same thing with an epoll of his own ---- */
static int g_event;
static void looks(int i) {
    (void)i;
    const int ep = epoll_create1(0);
    struct epoll_event e = {.events = EPOLLIN | EPOLLET};
    epoll_ctl(ep, EPOLL_CTL_ADD, g_event, &e);
    while (epoll_wait(ep, &e, 1, -1) == 1) arrives();
}
static void rings(int r) { (void)r; const uint64_t one = 1; if (write(g_event, &one, 8) != 8) S->wrong++; }
static void lookers(void) {
    g_event = eventfd(0, EFD_NONBLOCK);
    all_of(looks);
    nap(20000);
    rounds("epoll_wait() for one event", rings);
    gone();
    close(g_event);
}

/* ---- a signal to the whole group ---- */
static void on_signal(int sig) { (void)sig; }
static void pauses(int i) {
    (void)i;
    sigset_t none, usr;
    sigemptyset(&none);
    sigemptyset(&usr);
    sigaddset(&usr, SIGUSR1);
    sigprocmask(SIG_BLOCK, &usr, 0);
    struct sigaction a = {.sa_handler = on_signal};
    sigaction(SIGUSR1, &a, 0);
    atomic_fetch_add(&S->ready, 1);
    for (;;) { sigsuspend(&none); arrives(); }
}
static void signals(int r) { (void)r; if (kill(0, SIGUSR1) != 0) S->wrong++; }
static void a_group(void) {
    signal(SIGUSR1, SIG_IGN);
    atomic_store(&S->ready, 0);
    all_of(pauses);
    for (const int64_t till = ns() + 5000000000ll; atomic_load(&S->ready) < N && ns() < till;) nap(500);
    rounds("a signal to a process group", signals);
    gone();
}

/* ---- whose time comes at the same moment ---- */
static void sleeps(int i) {
    (void)i;
    for (int seen = 0;;) {
        while (atomic_load(&S->round) == seen) futex(&S->round, FUTEX_WAIT, seen);
        seen = atomic_load(&S->round);
        int64_t at;
        while ((at = atomic_load(&S->from)) == 0) sched_yield();
        const struct timespec t = {at / 1000000000, at % 1000000000};
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &t, 0);
        arrives();
    }
}
static void sleepers(void) {
    atomic_store(&S->round, 0);
    atomic_store(&S->from, 0);
    all_of(sleeps);
    for (int r = 0; r < ROUNDS; r++) {
        nap(2500);
        begins();
        const int64_t at = ns() + 6000000 + r * 137000 % 5000000;
        atomic_store(&S->from, at);
        atomic_fetch_add(&S->round, 1);
        futex(&S->round, FUTEX_WAKE, 1000);
        nap((at - ns()) / 1000 - 1500); /* (up a little before them, and spinning like them) */
        while (atomic_load(&S->come) < N && ns() - at < 2000000000ll) if (g_cpus == 1) sched_yield();
        over(r, THE_FIRST); /* (how exact the clock of an idle machine is is another question) */
        atomic_store(&S->from, 0);
    }
    gone();
    tell("sleepers with one deadline");
}

/* ---- children that begin ---- */
static int64_t g_begun[MOST];
static void comes(int i) {
    const int64_t now = ns();
    atomic_store(&S->at[i], now - g_begun[i]);
    atomic_fetch_add(&S->come, 1);
    while (atomic_load(&S->come) < N && !atomic_load(&S->quit)) {}
}
static void children(void) {
    for (int r = 0; r < ROUNDS; r++) {
        nap(2500);
        begins();
        const int64_t from = ns();
        for (int i = 0; i < N; i++) {
            g_begun[i] = ns();
            fflush(stdout);
            if ((g_child[i] = fork()) == 0) { alarm(60); comes(i); _exit(0); }
        }
        while (atomic_load(&S->come) < N && ns() - from < 2000000000ll) if (g_cpus == 1) sched_yield();
        over(r, 0); /* (each has said how long after its own fork() it came) */
        for (int i = 0; i < N; i++) waitpid(g_child[i], 0, 0);
    }
    tell("children of one process");
}

static const struct { const char *name; void (*what)(void); } kGroups[] = {
    {"threads", threads}, {"processes", processes}, {"readers", readers}, {"lookers", lookers},
    {"signal", a_group}, {"sleepers", sleepers}, {"children", children},
};
int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    g_cpus = (int)sysconf(_SC_NPROCESSORS_ONLN);
    N = g_cpus - 1 < 1 ? 1 : g_cpus - 1 > MOST ? MOST : g_cpus - 1;
    S = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    g_word = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    printf("    %d CPUs, %d are woken at a time\n", g_cpus, N);
    int groups = 0, wrong = 0;
    for (unsigned i = 0; i < sizeof kGroups / sizeof *kGroups; i++) {
        if (argc > 1 && strcmp(argv[1], kGroups[i].name)) continue;
        const int before = S->wrong;
        atomic_store(&S->quit, 0);
        fflush(stdout);
        const pid_t p = fork();
        if (p == 0) { setpgid(0, 0); alarm(100); kGroups[i].what(); fflush(stdout); _exit(0); }
        setpgid(p, p);
        int status = -1;
        waitpid(p, &status, 0);
        kill(-p, SIGKILL);
        const int is = status == 0 && S->wrong == before;
        if (!is) printf("  %s WRONG (status %x)\n", kGroups[i].name, (unsigned)status);
        groups++;
        wrong += !is;
    }
    printf("ATONCE %s cases=%d wrong=%d (groups %d wrong %d)\n", wrong ? "FAIL" : "PASS", S->cases, S->wrong, groups, wrong);
    return wrong != 0;
}
