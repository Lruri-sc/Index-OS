// nanosleep woken without a signal to deliver must keep sleeping to its
// ORIGINAL deadline, and a SIGCHLD must only cut a sleep short when it can
// actually be delivered (then: handler first, EINTR). Index's nanosleep park
// saved its completion value 0 over the svc's first argument, so a wake that
// replayed the svc ran musl's nanosleep(NULL) -> EFAULT (busybox `sleep`
// ended at the first blocked signal), clock_nanosleep restarted the whole
// interval, and a child's exit resumed a SIGCHLD-handling parent's sleep with
// "completed" after a fraction of it -- even with SIGCHLD blocked.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_fail = 0;
static volatile sig_atomic_t g_chld = 0;
static void on_chld(int s) { (void)s; g_chld = 1; }
static void on_usr1(int s) { (void)s; }

static void check(int ok, const char *what) {
    printf("  %-60s %s\n", what, ok ? "ok" : "WRONG");
    if (!ok) g_fail = 1;
}

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

// Child: block SIGUSR1, sleep `ms` with nanosleep (nr 101) or clock_nanosleep
// (nr 115); exit 0 iff the call returned 0 after (close to) the full time and
// SIGUSR1 is still pending. Prints what it saw.
static void blocked_sleeper(int use_clock, int ms, int pipe_w) {
    signal(SIGUSR1, on_usr1);
    sigset_t b;
    sigemptyset(&b);
    sigaddset(&b, SIGUSR1);
    sigprocmask(SIG_BLOCK, &b, NULL);
    write(pipe_w, "R", 1);
    struct timespec req = {ms / 1000, (ms % 1000) * 1000000L};
    long t0 = now_ms();
    long r = use_clock ? syscall(SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, &req, NULL)
                       : syscall(SYS_nanosleep, &req, NULL);
    int e = errno;
    long el = now_ms() - t0;
    sigset_t p;
    sigpending(&p);
    int pend = sigismember(&p, SIGUSR1);
    printf("    (%s: r=%ld errno=%d slept %ld/%d ms, SIGUSR1 pending=%d)\n",
           use_clock ? "clock_nanosleep" : "nanosleep", r, r ? e : 0, el, ms, pend);
    _exit(r == 0 && el >= ms - 30 && el < ms + 1200 ? (pend ? 0 : 2) : 1);
}

static int run_blocked(int use_clock, int signo) {
    int p[2];
    pipe(p);
    pid_t c = fork();
    if (c == 0) { close(p[0]); blocked_sleeper(use_clock, 2000, p[1]); }
    close(p[1]);
    char ch;
    read(p[0], &ch, 1);
    for (int i = 0; i < 3; ++i) {
        usleep(450000);
        kill(c, signo);
    }
    int st = 0;
    waitpid(c, &st, 0);
    // exit 2 = slept right but SIGUSR1 not pending: right only when we sent
    // something else (SIGCONT, which is never left pending).
    if (!WIFEXITED(st)) return 0;
    return WEXITSTATUS(st) == 0 || (signo != SIGUSR1 && WEXITSTATUS(st) == 2);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);

    check(run_blocked(0, SIGUSR1), "nanosleep: blocked SIGUSR1 x3 does not end/stretch it");
    check(run_blocked(1, SIGUSR1), "clock_nanosleep: blocked SIGUSR1 x3 keeps its deadline");
    check(run_blocked(0, SIGCONT), "nanosleep: SIGCONT to a running sleeper is harmless");

    // Stop + continue in the middle of a sleep: it resumes to the same deadline.
    {
        int p[2];
        pipe(p);
        pid_t c = fork();
        if (c == 0) {
            close(p[0]);
            write(p[1], "R", 1);
            struct timespec req = {1, 500000000L};
            long t0 = now_ms();
            long r = syscall(SYS_nanosleep, &req, NULL);
            long el = now_ms() - t0;
            printf("    (stopped sleeper: r=%ld slept %ld ms)\n", r, el);
            _exit(r == 0 && el >= 1470 ? 0 : 1);
        }
        close(p[1]);
        char ch;
        read(p[0], &ch, 1);
        usleep(400000);
        kill(c, SIGSTOP);
        usleep(300000);
        kill(c, SIGCONT);
        int st = 0;
        waitpid(c, &st, 0);
        check(WIFEXITED(st) && WEXITSTATUS(st) == 0, "SIGSTOP/SIGCONT mid-sleep: sleep finishes, returns 0");
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_chld;
    sigaction(SIGCHLD, &sa, NULL);

    // A deliverable SIGCHLD interrupts: handler first, then EINTR.
    {
        g_chld = 0;
        pid_t c = fork();
        if (c == 0) { usleep(200000); _exit(0); }
        struct timespec req = {3, 0};
        long t0 = now_ms();
        long r = syscall(SYS_nanosleep, &req, NULL);
        int e = errno;
        long el = now_ms() - t0;
        int handled = g_chld;
        printf("    (SIGCHLD deliverable: r=%ld errno=%d handler=%d after %ld ms)\n", r, r ? e : 0, handled, el);
        check(r == -1 && e == EINTR && handled == 1 && el < 2500,
              "SIGCHLD with a handler: EINTR after the handler ran");
        waitpid(c, NULL, 0);
    }

    // A blocked SIGCHLD must not disturb the sleep at all.
    {
        g_chld = 0;
        sigset_t b, old;
        sigemptyset(&b);
        sigaddset(&b, SIGCHLD);
        sigprocmask(SIG_BLOCK, &b, &old);
        pid_t c = fork();
        if (c == 0) { usleep(100000); _exit(0); }
        struct timespec req = {0, 800000000L};
        long t0 = now_ms();
        long r = syscall(SYS_nanosleep, &req, NULL);
        long el = now_ms() - t0;
        printf("    (SIGCHLD blocked: r=%ld slept %ld/800 ms)\n", r, el);
        check(r == 0 && el >= 770 && g_chld == 0, "blocked SIGCHLD: the sleep completes in full");
        waitpid(c, NULL, 0);
        sigprocmask(SIG_SETMASK, &old, NULL);
    }

    if (g_fail) {
        printf("NSSLEEP FAIL\n");
        return 1;
    }
    printf("NSSLEEP PASS (sleeps keep their deadline; only deliverable signals interrupt)\n");
    return 0;
}
