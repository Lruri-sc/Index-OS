// wait4/waitid/vfork semantics around a child's exit (Linux do_wait /
// wait_task_zombie / wait_for_vfork_done):
//   * a BLOCKING waitid(WEXITED|WNOWAIT) reports the exit but leaves the
//     zombie, so the following waitpid(pid) still collects it (Go os/exec);
//     Index reaped it in the waker and the waitpid failed with ECHILD;
//   * waitid with a NULL infop returns 0 (Index returned the pid);
//   * an interrupted waitid must not leave its siginfo mode behind: the next
//     waitpid(&int) got a 128-byte siginfo written over the int and
//     returned 0;
//   * a waitid for stops only returns ECHILD once its child has exited
//     instead of being completed by the exit (or hanging);
//   * a vfork parent is not resumed early by an unrelated child's SIGCHLD
//     (it shares the child's stack until the child execs or exits).
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_fail = 0;
static volatile sig_atomic_t g_chld = 0;
static void on_chld(int s) { (void)s; g_chld++; }
static void on_alrm(int s) { (void)s; }

static void check(int ok, const char *what) {
    printf("  %-62s %s\n", what, ok ? "ok" : "WRONG");
    if (!ok) g_fail = 1;
}

static volatile int g_vfork_child_done = 0;

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);

    // 1) blocking waitid(WNOWAIT), then waitpid on the same child.
    {
        pid_t c = fork();
        if (c == 0) { usleep(400000); _exit(7); }
        siginfo_t si;
        memset(&si, 0, sizeof si);
        int r = waitid(P_PID, c, &si, WEXITED | WNOWAIT);
        int st = 0;
        pid_t w = waitpid(c, &st, 0);
        int e = errno;
        check(r == 0 && si.si_pid == c && si.si_code == CLD_EXITED && si.si_status == 7,
              "blocking waitid(WNOWAIT) reports the exit");
        check(w == c && WIFEXITED(st) && WEXITSTATUS(st) == 7,
              "...and the zombie is still there for waitpid");
        if (w != c) printf("    waitpid=%d errno=%d\n", (int)w, e);
    }

    // 2) blocking waitid with a NULL infop returns 0.
    {
        pid_t c = fork();
        if (c == 0) { usleep(300000); _exit(3); }
        long r = syscall(95 /*waitid*/, P_PID, c, NULL, WEXITED, NULL);
        check(r == 0, "blocking waitid(infop=NULL) returns 0");
        if (r != 0) printf("    r=%ld\n", r);
        waitpid(c, NULL, WNOHANG); // reaped already if r==0
    }

    // 3) interrupted waitid, then a waitpid into an int with a canary behind it.
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_alrm; // no SA_RESTART
        sigaction(SIGALRM, &sa, NULL);
        pid_t c = fork();
        if (c == 0) { usleep(1500000); _exit(5); }
        alarm(1);
        siginfo_t si;
        int r = waitid(P_PID, c, &si, WEXITED);
        int e = errno;
        struct { int st; unsigned char canary[124]; } buf;
        memset(&buf, 0xAA, sizeof buf);
        buf.st = 0;
        pid_t w = waitpid(c, &buf.st, 0);
        int intact = 1;
        for (unsigned i = 0; i < sizeof buf.canary; ++i) if (buf.canary[i] != 0xAA) intact = 0;
        check(r == -1 && e == EINTR, "waitid interrupted by a handler: EINTR");
        check(w == c && WIFEXITED(buf.st) && WEXITSTATUS(buf.st) == 5 && intact,
              "next waitpid: right pid/status, nothing written past the int");
        if (!(w == c && intact)) printf("    waitpid=%d st=0x%x canary_intact=%d\n", (int)w, buf.st, intact);
    }

    // 4) waitid for stops only: the child's exit ends it with ECHILD.
    {
        pid_t c = fork();
        if (c == 0) { usleep(300000); _exit(0); }
        siginfo_t si;
        memset(&si, 0, sizeof si);
        errno = 0;
        int r = waitid(P_PID, c, &si, WSTOPPED);
        int e = errno;
        check(r == -1 && e == ECHILD, "waitid(WSTOPPED) only: ECHILD once the child exited");
        if (!(r == -1 && e == ECHILD)) printf("    r=%d errno=%d si_code=%d\n", r, e, si.si_code);
        int st = 0;
        pid_t w = waitpid(c, &st, 0);
        check(w == c && WIFEXITED(st), "...and the exit is still collected by waitpid");
    }

    // 5) vfork parent with a SIGCHLD handler; an earlier child exits mid-vfork.
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_chld;
        sigaction(SIGCHLD, &sa, NULL);
        g_chld = 0;
        pid_t a = fork();
        if (a == 0) { usleep(50000); _exit(0); }
        g_vfork_child_done = 0;
        pid_t v = vfork();
        if (v == 0) {
            // Shares the parent's memory and stack: spin past A's exit.
            volatile unsigned long spin = 0;
            struct timespec t0, t1;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            do {
                ++spin;
                clock_gettime(CLOCK_MONOTONIC, &t1);
            } while ((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000 < 400);
            g_vfork_child_done = 1;
            _exit(0);
        }
        int done = g_vfork_child_done;
        check(v > 0 && done == 1, "vfork parent resumes only after the child exits");
        int st;
        waitpid(v, &st, 0);
        waitpid(a, &st, 0);
    }

    if (g_fail) {
        printf("WAITSEM FAIL\n");
        return 1;
    }
    printf("WAITSEM PASS (WNOWAIT, NULL infop, no stale siginfo, WSTOPPED-only, vfork)\n");
    return 0;
}
