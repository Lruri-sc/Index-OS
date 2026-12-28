// ppoll / pselect6 / epoll_pwait with a temporary sigmask that UNBLOCKS a
// signal the process mask BLOCKS -- the race-free SIGCHLD idiom OpenSSH uses
// in both sshd's accept loop and sshd-session's server_loop2:
//
//     sigprocmask(SIG_BLOCK, {SIGCHLD}, &old);
//     reap_children_if_flagged();
//     ppoll(fds, n, timeout, &old);          // SIGCHLD deliverable only here
//     sigprocmask(SIG_SETMASK, &old, NULL);
//
// Linux (set_user_sigmask + signal_delivered + sigmask_to_save): a SIGCHLD that
// arrives during the wait, or was already pending when the wait began, makes
// the call fail with EINTR AFTER the handler ran; the handler runs with
// (temporary mask | sa_mask | the signal); rt_sigreturn restores the ORIGINAL
// process mask (SIGCHLD blocked again).
//
// Pre-fix Index tested deliverability against the temporary mask but then
// "delivered" against the process mask, which queued the signal as blocked;
// the syscall consumed that pending bit and returned EINTR with no handler.
// SIGCHLD vanished: sshd never reaped, zombies piled up, and every
// `ssh host cmd` hung after printing its output.
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_chld = 0;
static volatile sig_atomic_t g_usr2_blocked_in_handler = -1;

static void on_chld(int s) {
    (void)s;
    ++g_chld;
    sigset_t m;
    sigprocmask(SIG_BLOCK, NULL, &m);
    g_usr2_blocked_in_handler = sigismember(&m, SIGUSR2);
}

static int g_fail = 0;

static void check(int ok, const char *what) {
    printf("  %-58s %s\n", what, ok ? "ok" : "WRONG");
    if (!ok) g_fail = 1;
}

static pid_t spawn_exit(int delay_us, int code) {
    pid_t c = fork();
    if (c == 0) {
        if (delay_us) usleep(delay_us);
        _exit(code);
    }
    return c;
}

static int sigchld_blocked_now(void) {
    sigset_t m;
    sigprocmask(SIG_BLOCK, NULL, &m);
    return sigismember(&m, SIGCHLD);
}

static int reaped(pid_t c, int code) {
    int st = 0;
    pid_t r = waitpid(c, &st, WNOHANG);
    return r == c && WIFEXITED(st) && WEXITSTATUS(st) == code;
}

enum { PPOLL, PSELECT, EPOLL };
static const char *const kName[] = {"ppoll", "pselect6", "epoll_pwait"};

// One wait with the temporary mask `wait_mask`. Returns the call's result,
// errno in *err.
static int wait_once(int kind, const sigset_t *wait_mask, int epfd, int *err) {
    int r;
    if (kind == PPOLL) {
        struct timespec ts = {5, 0};
        r = ppoll(NULL, 0, &ts, wait_mask);
    } else if (kind == PSELECT) {
        struct timespec ts = {5, 0};
        r = pselect(0, NULL, NULL, NULL, &ts, wait_mask);
    } else {
        struct epoll_event ev[2];
        r = epoll_pwait(epfd, ev, 2, 5000, wait_mask);
    }
    *err = errno;
    return r;
}

static void scenario(int kind, int pending_first, const sigset_t *wait_mask, int epfd) {
    char what[96];
    g_chld = 0;
    g_usr2_blocked_in_handler = -1;
    // pending_first: the child is already dead (SIGCHLD pending while blocked)
    // before the wait starts. Otherwise it exits 300 ms into the wait.
    pid_t c = spawn_exit(pending_first ? 0 : 300000, 40 + kind);
    if (pending_first) {
        usleep(300000);
        sigset_t p;
        sigpending(&p);
        snprintf(what, sizeof what, "%s: SIGCHLD pending while blocked", kName[kind]);
        check(sigismember(&p, SIGCHLD) == 1 && g_chld == 0, what);
    }
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int err = 0;
    int r = wait_once(kind, wait_mask, epfd, &err);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    const char *when = pending_first ? "already pending" : "arrives mid-wait";
    snprintf(what, sizeof what, "%s (%s): EINTR, handler ran once", kName[kind], when);
    check(r == -1 && err == EINTR && g_chld == 1, what);
    if (r != -1 || err != EINTR || g_chld != 1)
        printf("    r=%d errno=%d handler_runs=%d after %ld ms\n", r, err, (int)g_chld, ms);
    snprintf(what, sizeof what, "%s (%s): returned promptly", kName[kind], when);
    check(ms < 4000, what);
    snprintf(what, sizeof what, "%s (%s): handler mask = wait mask", kName[kind], when);
    check(g_usr2_blocked_in_handler == 0, what);
    snprintf(what, sizeof what, "%s (%s): process mask restored", kName[kind], when);
    check(sigchld_blocked_now() == 1, what);
    snprintf(what, sizeof what, "%s (%s): child reaped with its status", kName[kind], when);
    check(reaped(c, 40 + kind), what);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_chld;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; // no SA_RESTART: poll-family never restarts anyway
    sigaction(SIGCHLD, &sa, NULL);

    // Process mask: SIGCHLD and SIGUSR2 blocked. Wait mask: neither blocked.
    sigset_t blk, wait_mask;
    sigemptyset(&blk);
    sigaddset(&blk, SIGCHLD);
    sigaddset(&blk, SIGUSR2);
    sigprocmask(SIG_BLOCK, &blk, &wait_mask);
    sigdelset(&wait_mask, SIGCHLD);
    sigdelset(&wait_mask, SIGUSR2);

    int epfd = epoll_create1(0);
    if (epfd < 0) {
        printf("PPOLLMASK FAIL epoll_create1 errno=%d\n", errno);
        return 1;
    }

    for (int kind = PPOLL; kind <= EPOLL; ++kind) {
        scenario(kind, 0, &wait_mask, epfd);
        scenario(kind, 1, &wait_mask, epfd);
    }

    // A wait that ends WITHOUT a signal must leave the process mask as it was.
    {
        struct timespec ts = {0, 100 * 1000 * 1000};
        int r = ppoll(NULL, 0, &ts, &wait_mask);
        check(r == 0 && sigchld_blocked_now() == 1, "ppoll timeout: returns 0, mask unchanged");
    }

    if (g_fail) {
        printf("PPOLLMASK FAIL\n");
        return 1;
    }
    printf("PPOLLMASK PASS (SIGCHLD under a temporary wait mask: handler runs, EINTR, mask restored)\n");
    return 0;
}
