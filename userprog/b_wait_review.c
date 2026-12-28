/* Linux wait semantics review: run on Linux and Index with the same binary.
 * Reference: Linux v6.12 kernel/exit.c (kernel_waitid_prepare,
 * wait_task_stopped, wait_task_continued, kernel_wait4).
 * This deliberately exercises both pre-existing and deferred results.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
static void watchdog(int sig) { (void)sig; _exit(99); }
static void check(int ok, const char *name) {
    printf("  %s: %s\n", name, ok ? "ok" : "WRONG");
    failures += !ok;
}
static void collect(pid_t p) {
    if (p <= 0) return;
    kill(p, SIGKILL);
    while (waitpid(p, NULL, 0) < 0 && errno == EINTR) {}
}
static pid_t stopper(unsigned delay) {
    pid_t p = fork();
    if (!p) {
        usleep(delay);
        raise(SIGSTOP);
        for (;;) pause();
    }
    return p;
}
static pid_t exiter(unsigned delay) {
    pid_t p = fork();
    if (!p) { usleep(delay); _exit(7); }
    return p;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setpgid(0, 0);
    struct sigaction sa = {0};
    sa.sa_handler = watchdog;
    sigaction(SIGALRM, &sa, NULL);
    alarm(25);

    for (int use_waitid = 0; use_waitid < 2; ++use_waitid) {
        for (int deferred = 0; deferred < 2; ++deferred) {
            unsigned char *out = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (out == MAP_FAILED) { check(0, "read-only output mapping setup"); continue; }
            memset(out, 0x5a, 128);
            if (mprotect(out, 4096, PROT_READ)) {
                check(0, "read-only output protection setup"); munmap(out, 4096); continue;
            }
            pid_t c = exiter(deferred ? 150000 : 0);
            if (!deferred) {
                siginfo_t ready = {0};
                waitid(P_PID, c, &ready, WEXITED | WNOWAIT);
            }
            errno = 0;
            long r = use_waitid
                ? syscall(SYS_waitid, P_PID, c, out, WEXITED, NULL)
                : syscall(SYS_wait4, c, out, 0, NULL);
            int err = errno, intact = 1;
            for (unsigned i = 0; i < 128; ++i) if (out[i] != 0x5a) intact = 0;
            printf("    read-only output waitid=%d deferred=%d r=%ld errno=%d intact=%d\n",
                   use_waitid, deferred, r, err, intact);
            check(r == -1 && err == EFAULT && intact,
                  "wait copyout rejects read-only output and preserves its bytes");
            collect(c);
            munmap(out, 4096);
        }
    }

    {
        pid_t c = stopper(250000);
        siginfo_t first = {0}, again = {0};
        int r1 = waitid(P_PID, c, &first, WSTOPPED | WNOWAIT);
        int r2 = waitid(P_PID, c, &again, WSTOPPED | WNOWAIT | WNOHANG);
        check(r1 == 0 && first.si_pid == c && first.si_code == CLD_STOPPED,
              "blocking waitid reports stop");
        check(r2 == 0 && again.si_pid == c && again.si_code == CLD_STOPPED,
              "blocking WNOWAIT leaves stop report available");
        collect(c);
    }
    {
        pid_t a = stopper(600000), b = stopper(150000);
        int st = 0;
        pid_t got = waitpid(a, &st, WUNTRACED);
        printf("    waitpid wanted=%d other=%d got=%d\n", a, b, got);
        check(got == a && WIFSTOPPED(st), "another child's stop cannot satisfy waitpid(pid)");
        collect(a); collect(b);
    }
    {
        pid_t c = stopper(100000);
        int st = 0;
        waitpid(c, &st, WUNTRACED);
        pid_t helper = fork();
        if (!helper) { usleep(250000); kill(c, SIGCONT); _exit(0); }
        siginfo_t first = {0}, again = {0};
        int r1 = waitid(P_PID, c, &first, WCONTINUED | WNOWAIT);
        int r2 = waitid(P_PID, c, &again, WCONTINUED | WNOWAIT | WNOHANG);
        check(r1 == 0 && first.si_pid == c && first.si_code == CLD_CONTINUED,
              "blocking waitid reports continue");
        check(r2 == 0 && again.si_pid == c && again.si_code == CLD_CONTINUED,
              "blocking WNOWAIT leaves continue report available");
        collect(c); collect(helper);
    }
    for (int deferred = 0; deferred < 2; ++deferred) {
        pid_t c = exiter(deferred ? 250000 : 0);
        if (!deferred) {
            siginfo_t si = {0};
            waitid(P_PID, c, &si, WEXITED | WNOWAIT);
        }
        errno = 0;
        long r = syscall(SYS_wait4, c, (void *)(uintptr_t)1, 0, NULL);
        int e = errno;
        printf("    bad status deferred=%d return=%ld errno=%d\n", deferred, r, e);
        check(r == -1 && e == EFAULT, deferred ? "deferred wait4 bad status gives errno 14"
                                              : "ready wait4 bad status gives errno 14");
        collect(c);
    }
    for (int deferred = 0; deferred < 2; ++deferred) {
        pid_t c = exiter(deferred ? 250000 : 0);
        if (!deferred) {
            siginfo_t si = {0};
            waitid(P_PID, c, &si, WEXITED | WNOWAIT);
        }
        errno = 0;
        long r = syscall(SYS_waitid, P_PID, c, (void *)(uintptr_t)1, WEXITED, NULL);
        int e = errno;
        printf("    bad infop deferred=%d return=%ld errno=%d\n", deferred, r, e);
        check(r == -1 && e == EFAULT, deferred ? "deferred waitid bad infop gives errno 14"
                                              : "ready waitid bad infop gives errno 14");
        collect(c);
    }
    {
        pid_t c = exiter(2000000);
        siginfo_t si;
        errno = 0;
        long r = syscall(SYS_waitid, 99, 0, &si, WEXITED | WNOHANG, NULL);
        check(r == -1 && errno == EINVAL, "invalid waitid idtype rejected");
        errno = 0;
        r = syscall(SYS_waitid, P_PID, 0, &si, WEXITED | WNOHANG, NULL);
        check(r == -1 && errno == EINVAL, "waitid P_PID zero rejected");
        errno = 0;
        r = syscall(SYS_waitid, P_PID, c, &si, WNOHANG, NULL);
        check(r == -1 && errno == EINVAL, "waitid without event selection rejected");
        errno = 0;
        r = syscall(SYS_wait4, c, NULL, WNOWAIT | WNOHANG, NULL);
        check(r == -1 && errno == EINVAL, "wait4 WNOWAIT rejected");
        collect(c);
    }
    {
        pid_t a = fork();
        if (!a) { setpgid(0, 0); usleep(3000000); _exit(0); }
        setpgid(a, a);
        pid_t b = exiter(100000);
        siginfo_t ready = {0}, si = {0};
        waitid(P_PID, b, &ready, WEXITED | WNOWAIT);
        int r = waitid(P_PGID, a, &si, WEXITED | WNOWAIT | WNOHANG);
        check(r == 0 && si.si_pid == 0, "waitid P_PGID excludes unrelated zombie");
        int st;
        pid_t got = waitpid(-a, &st, WNOHANG);
        check(got == 0, "waitpid negative pgrp excludes unrelated zombie");
        collect(a); collect(b);
    }
    {
        pid_t a = fork();
        if (!a) { setpgid(0, 0); usleep(600000); _exit(11); }
        setpgid(a, a);
        pid_t b = exiter(100000);
        int st = 0;
        pid_t got = waitpid(-a, &st, 0);
        check(got == a && WIFEXITED(st) && WEXITSTATUS(st) == 11,
              "blocked process-group wait ignores earlier unrelated exit");
        collect(a); collect(b);
    }
    {
        pid_t a = fork();
        if (!a) { setpgid(0, 0); _exit(0); }
        setpgid(a, a);
        pid_t b = exiter(2000000);
        siginfo_t ready = {0}, si = {0};
        waitid(P_PID, a, &ready, WEXITED | WNOWAIT);
        int r = waitid(P_PGID, 0, &si, WEXITED | WNOWAIT | WNOHANG);
        check(r == 0 && si.si_pid == 0, "waitid P_PGID zero means caller's group");
        int st;
        pid_t got = waitpid(0, &st, WNOHANG);
        check(got == 0, "waitpid zero means caller's group");
        collect(a); collect(b);
    }
    alarm(0);
    printf("B_WAIT_REVIEW %s failures=%d\n", failures ? "FAIL" : "PASS", failures);
    return failures != 0;
}
