// Signal dispositions without a handler to run (Linux get_signal / sig_ignored
// / do_sigaction semantics). Each line is one rule Index broke before:
//   * SIG_IGN, or SIG_DFL for SIGCHLD/SIGURG/SIGWINCH, discards the signal --
//     for raise() on oneself and for kill() from another process alike
//     (Index terminated the target);
//   * rt_sigaction refuses any action for SIGKILL/SIGSTOP (Index stored a
//     SIGKILL handler, and that handler then ran on kill -9);
//   * setting SIG_IGN discards an already-pending instance;
//   * a default-terminate signal held back by a handler's sa_mask takes its
//     default action once the handler returns (Index dropped it);
//   * raise(SIGTSTP) under SIG_DFL stops the caller (Index killed it).
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_fail = 0;

static void check(int ok, const char *what) {
    printf("  %-62s %s\n", what, ok ? "ok" : "WRONG");
    if (!ok) g_fail = 1;
}

static int exited_with(int st, int code) { return WIFEXITED(st) && WEXITSTATUS(st) == code; }

static void on_usr1_raise_term(int s) {
    (void)s;
    kill(getpid(), SIGTERM); // blocked by this handler's sa_mask -> pending
}

// Run fn() in a child; return its wait status.
static int in_child(void (*fn)(void)) {
    pid_t c = fork();
    if (c == 0) {
        fn();
        _exit(0);
    }
    int st = 0;
    waitpid(c, &st, 0);
    return st;
}

static void raise_default_ignored(void) {
    raise(SIGWINCH);
    raise(SIGCHLD);
    raise(SIGURG);
}

static void raise_ignored_usr1(void) {
    signal(SIGUSR1, SIG_IGN);
    raise(SIGUSR1);
    kill(getpid(), SIGUSR1);
    sigqueue(getpid(), SIGUSR1, (union sigval){.sival_int = 7});
}

static void pending_then_ignored(void) {
    sigset_t b, p;
    sigemptyset(&b);
    sigaddset(&b, SIGUSR2);
    sigprocmask(SIG_BLOCK, &b, NULL);
    raise(SIGUSR2);
    sigpending(&p);
    if (!sigismember(&p, SIGUSR2)) _exit(11);
    signal(SIGUSR2, SIG_IGN);
    sigpending(&p);
    if (sigismember(&p, SIGUSR2)) _exit(12); // must have been discarded
    signal(SIGUSR2, SIG_DFL);
    sigprocmask(SIG_UNBLOCK, &b, NULL); // nothing left to kill us
}

static void term_after_handler(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1_raise_term;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGTERM);
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    // Linux: SIGTERM was delivered (default action: terminate) as soon as the
    // handler returned and sa_mask dropped. Reaching here is the bug.
    _exit(13);
}

static void stop_self(void) {
    setpgid(0, 0);  // a job of its own: in a group that nobody could continue it does not stop
    raise(SIGTSTP); // SIG_DFL: stop until SIGCONT
    _exit(21);      // continued
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int st;

    st = in_child(raise_default_ignored);
    check(exited_with(st, 0), "raise(SIGWINCH/SIGCHLD/SIGURG) under SIG_DFL: ignored");

    st = in_child(raise_ignored_usr1);
    check(exited_with(st, 0), "raise/kill/sigqueue self SIGUSR1 under SIG_IGN: ignored");

    st = in_child(pending_then_ignored);
    check(exited_with(st, 0), "SIG_IGN discards an already-pending signal");

    st = in_child(term_after_handler);
    check(WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM,
          "SIGTERM held by sa_mask terminates after the handler");
    if (!(WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM))
        printf("    status=0x%x\n", st);

    {
        struct sigaction sa, old;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = SIG_IGN;
        errno = 0;
        int r1 = sigaction(SIGKILL, &sa, NULL);
        int e1 = errno;
        errno = 0;
        int r2 = sigaction(SIGSTOP, &sa, NULL);
        int e2 = errno;
        int r3 = sigaction(SIGKILL, NULL, &old);
        check(r1 == -1 && e1 == EINVAL && r2 == -1 && e2 == EINVAL && r3 == 0,
              "sigaction refuses SIGKILL/SIGSTOP actions, still reports them");
    }

    // Cross-process: ignored signals must not kill or wake the target.
    {
        int p[2];
        pipe(p);
        pid_t c = fork();
        if (c == 0) {
            close(p[0]);
            signal(SIGHUP, SIG_IGN); // like nohup
            signal(SIGUSR2, SIG_IGN);
            write(p[1], "R", 1);
            struct timespec t0, t1, d = {1, 0};
            clock_gettime(CLOCK_MONOTONIC, &t0);
            nanosleep(&d, NULL);
            clock_gettime(CLOCK_MONOTONIC, &t1);
            long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
            printf("    (child slept %ld ms for a 1000 ms nanosleep)\n", ms);
            _exit(0);
        }
        close(p[1]);
        char ch;
        read(p[0], &ch, 1);
        usleep(300000);
        kill(c, SIGHUP);
        kill(c, SIGUSR2);
        kill(c, SIGWINCH);
        kill(c, SIGCHLD);
        kill(c, SIGURG);
        waitpid(c, &st, 0);
        check(exited_with(st, 0), "kill() of ignored / default-ignore signals: target lives");
        if (!exited_with(st, 0)) printf("    status=0x%x\n", st);
    }

    // raise(SIGTSTP) under SIG_DFL stops the caller; SIGCONT resumes it.
    {
        pid_t c = fork();
        if (c == 0) stop_self();
        int r = waitpid(c, &st, WUNTRACED);
        int stopped = (r == c && WIFSTOPPED(st) && WSTOPSIG(st) == SIGTSTP);
        check(stopped, "raise(SIGTSTP) under SIG_DFL: caller stops");
        if (!stopped) printf("    r=%d status=0x%x\n", r, st);
        if (stopped) kill(c, SIGCONT);
        if (stopped) waitpid(c, &st, 0);
        check(stopped && exited_with(st, 21), "SIGCONT resumes the stopped caller");
    }

    if (g_fail) {
        printf("SIGDISP FAIL\n");
        return 1;
    }
    printf("SIGDISP PASS (ignore / default-ignore / stop / held-terminate dispositions)\n");
    return 0;
}
