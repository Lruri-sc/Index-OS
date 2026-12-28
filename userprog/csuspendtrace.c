// Ordinary ptrace + sigsuspend diagnostic for AArch64 Linux / Index.
// Uses TRACEME, signal delivery stops and read-only GETREGSET. No register or
// signal-frame modification. Each scenario has an 8-second parent deadline;
// cleanup sends SIGKILL only to recorded, unreaped child pids and polls reap.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct result { int returned, error, handled, restored_mask; };
struct gpregs { uint64_t regs[31], sp, pc, pstate; };
static pid_t children[2];
static int failures, checks, handler_fd = -1;
static volatile sig_atomic_t handled;

static long now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return -1;
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}
static int time_left(long deadline) {
    long now = now_ms();
    return now >= 0 && now < deadline;
}
static void check(int ok, const char *name, const char *what) {
    ++checks;
    failures += !ok;
    printf("  %s / %s: %s\n", name, what, ok ? "ok" : "WRONG");
}
static void forget(pid_t pid) {
    for (unsigned i = 0; i < 2; ++i)
        if (children[i] == pid) children[i] = 0;
}
static void caught(int sig) {
    int saved = errno;
    (void)sig;
    ++handled;
    (void)write(handler_fd, "H", 1);
    errno = saved;
}
static int send_bytes(int fd, const void *data, size_t size) {
    const char *p = data;
    while (size) {
        ssize_t n = write(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return 0;
        p += n;
        size -= (size_t)n;
    }
    return 1;
}
static void child_body(int out) {
    handler_fd = out;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = caught;
    sa.sa_flags = SA_RESTART; // sigsuspend must still finish with EINTR
    if (sigaction(SIGUSR1, &sa, NULL) != 0) _exit(90);
    sa.sa_handler = SIG_IGN;
    sa.sa_flags = 0;
    if (sigaction(SIGUSR2, &sa, NULL) != 0) _exit(91);
    sigset_t original, temporary, after;
    sigemptyset(&original);
    sigaddset(&original, SIGUSR1);
    sigaddset(&original, SIGUSR2);
    if (sigprocmask(SIG_SETMASK, &original, NULL) != 0) _exit(92);
    sigemptyset(&temporary);
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) _exit(93);
    if (raise(SIGSTOP) != 0 || !send_bytes(out, "A", 1)) _exit(94);
    errno = 0;
    int r = sigsuspend(&temporary);
    int e = errno;
    int restored = sigprocmask(SIG_BLOCK, NULL, &after) == 0 &&
                   sigismember(&after, SIGUSR1) == 1 &&
                   sigismember(&after, SIGUSR2) == 1;
    struct result result = {r, e, (int)handled, restored};
    if (!send_bytes(out, "R", 1) || !send_bytes(out, &result, sizeof result))
        _exit(95);
    _exit(r == -1 && e == EINTR && handled == 1 && restored ? 0 : 96);
}
static int wait_event(pid_t pid, int *status, long deadline) {
    while (time_left(deadline)) {
        pid_t r = waitpid(pid, status, WNOHANG | WUNTRACED);
        if (r == pid) {
            if (WIFEXITED(*status) || WIFSIGNALED(*status)) forget(pid);
            return 1;
        }
        if (r < 0 && errno != EINTR) return 0;
        usleep(2000);
    }
    return 0;
}
static int expect_stop(pid_t pid, int sig, long deadline) {
    int status = 0;
    if (wait_event(pid, &status, deadline) &&
        WIFSTOPPED(status) && WSTOPSIG(status) == sig) return 1;
    printf("    expected stop=%d status=0x%x errno=%d\n", sig, status, errno);
    return 0;
}
static int resume(pid_t pid, int sig) {
    return ptrace(PTRACE_CONT, pid, 0, (void *)(intptr_t)sig) == 0;
}
static int receive_bytes(int fd, void *data, size_t size, long deadline) {
    char *p = data;
    while (size && time_left(deadline)) {
        ssize_t n = read(fd, p, size);
        if (n > 0) { p += n; size -= (size_t)n; continue; }
        if (n == 0 || (errno != EAGAIN && errno != EINTR)) return 0;
        usleep(2000);
    }
    return size == 0;
}
// No handler/result byte and no wait event may appear after suppression or
// ignored reinjection. The parent sleeps between probes so the child can run.
static int remains_waiting(pid_t pid, int fd, long deadline) {
    long begin = now_ms();
    if (begin < 0) return 0;
    long until = begin + 120;
    if (until > deadline) return 0;
    while (time_left(until)) {
        char b = 0;
        ssize_t n = read(fd, &b, 1);
        if (n >= 0 || (errno != EAGAIN && errno != EINTR)) {
            printf("    premature pipe event n=%ld byte=%u\n", (long)n, (unsigned char)b);
            return 0;
        }
        int status = 0;
        pid_t r = waitpid(pid, &status, WNOHANG | WUNTRACED);
        if (r == pid) {
            if (WIFEXITED(status) || WIFSIGNALED(status)) forget(pid);
            printf("    premature wait event status=0x%x\n", status);
            return 0;
        }
        if (r < 0 && errno != EINTR) return 0;
        usleep(2000);
    }
    return now_ms() >= until;
}
static int run_to_suspend_entry(pid_t pid, long deadline) {
#if defined(__aarch64__)
    for (unsigned stops = 0; stops < 128 && time_left(deadline); ++stops) {
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0 ||
            !expect_stop(pid, SIGTRAP | 0x80, deadline)) return 0;
        struct gpregs regs;
        memset(&regs, 0, sizeof regs);
        struct iovec iov = {&regs, sizeof regs};
        if (ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)1, &iov) != 0 ||
            iov.iov_len != sizeof regs) return 0;
        if (regs.regs[8] == SYS_rt_sigsuspend)
            return regs.regs[0] != 0 && regs.regs[1] == 8 && resume(pid, 0);
    }
#else
    (void)pid;
    (void)deadline;
#endif
    return 0;
}
static int cleanup(void) {
    int ok = 1;
    for (unsigned i = 0; i < 2; ++i)
        if (children[i] > 0) (void)kill(children[i], SIGKILL);
    // Bound cleanup independently of the scenario clock/deadline. No blocking
    // waitpid, process-group signal, or unrecorded pid is used.
    for (unsigned attempt = 0; attempt < 500; ++attempt) {
        int remaining = 0;
        for (unsigned i = 0; i < 2; ++i) {
            pid_t pid = children[i];
            if (pid <= 0) continue;
            int status = 0;
            pid_t r = waitpid(pid, &status, WNOHANG | WUNTRACED);
            if ((r == pid && (WIFEXITED(status) || WIFSIGNALED(status))) ||
                (r < 0 && errno == ECHILD)) children[i] = 0;
            else {
                ++remaining;
                if (r == pid && WIFSTOPPED(status)) (void)kill(pid, SIGKILL);
            }
        }
        if (!remaining) return ok;
        usleep(2000);
    }
    for (unsigned i = 0; i < 2; ++i)
        if (children[i] > 0) {
            printf("    cleanup timeout pid=%d\n", children[i]);
            ok = 0;
        }
    return ok;
}
static void scenario(unsigned index, int through_entry) {
    const char *name = through_entry ? "syscall-entry replay" : "direct suspend";
    int fds[2] = {-1, -1};
    long start = now_ms();
    if (start < 0 || pipe(fds) != 0) { check(0, name, "setup"); return; }
    int flags = fcntl(fds[0], F_GETFL);
    if (flags < 0 || fcntl(fds[0], F_SETFL, flags | O_NONBLOCK) != 0) {
        check(0, name, "nonblocking monitor");
        close(fds[0]); close(fds[1]); return;
    }
    pid_t pid = fork();
    if (pid == 0) { close(fds[0]); child_body(fds[1]); }
    close(fds[1]);
    if (pid < 0) { check(0, name, "fork"); close(fds[0]); return; }
    children[index] = pid;
    long deadline = start + 8000;
    int ready = expect_stop(pid, SIGSTOP, deadline) &&
        ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(uintptr_t)PTRACE_O_TRACESYSGOOD) == 0;
    if (ready) ready = through_entry ? run_to_suspend_entry(pid, deadline) : resume(pid, 0);
    char b = 0;
    ready = ready && receive_bytes(fds[0], &b, 1, deadline) && b == 'A';
    ready = ready && remains_waiting(pid, fds[0], deadline);
    check(ready, name, "entered wait with intact arguments");
    if (!ready) goto done;

    int ok = kill(pid, SIGUSR1) == 0 && expect_stop(pid, SIGUSR1, deadline) &&
             resume(pid, 0) && remains_waiting(pid, fds[0], deadline);
    check(ok, name, "suppressed delivery continues waiting");
    if (!ok) goto done;

    ok = kill(pid, SIGUSR2) == 0 && expect_stop(pid, SIGUSR2, deadline) &&
         resume(pid, SIGUSR2) && remains_waiting(pid, fds[0], deadline);
    check(ok, name, "ignored reinjection continues waiting");
    if (!ok) goto done;
    ok = kill(pid, SIGUSR2) == 0 && expect_stop(pid, SIGUSR2, deadline) && resume(pid, 0);
    check(ok, name, "same ignored signal produces a second delivery stop");
    if (!ok) goto done;

    ok = kill(pid, SIGUSR1) == 0 && expect_stop(pid, SIGUSR1, deadline) && resume(pid, SIGUSR1);
    char events[2] = {0, 0};
    struct result result = {0, 0, 0, 0};
    ok = ok && receive_bytes(fds[0], events, sizeof events, deadline) &&
         events[0] == 'H' && events[1] == 'R' &&
         receive_bytes(fds[0], &result, sizeof result, deadline);
    printf("    events=%u,%u return=%d errno=%d handled=%d mask=%d\n",
           (unsigned char)events[0], (unsigned char)events[1], result.returned,
           result.error, result.handled, result.restored_mask);
    ok = ok && result.returned == -1 && result.error == EINTR &&
         result.handled == 1 && result.restored_mask == 1;
    check(ok, name, "caught handler precedes EINTR and restores mask");
    if (ok) {
        int status = 0;
        ok = wait_event(pid, &status, deadline) && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        check(ok, name, "tracee exits cleanly");
    }
done:
    check(cleanup(), name, "all recorded children reaped");
    close(fds[0]);
}
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    scenario(0, 0);
#if defined(__aarch64__)
    if (children[0] == 0) scenario(1, 1);
#else
    puts("  syscall-entry replay: SKIP (AArch64 register layout required)");
#endif
    printf("CSUSPENDTRACE %s checks=%d failures=%d\n", failures ? "FAIL" : "PASS", checks, failures);
    return failures != 0;
}
