// Ordinary ptrace + rt_sigtimedwait checks for AArch64 Linux v6.12 / Index.
// Build suggestion only; not executed while preparing this source:
// zig cc -target aarch64-linux-musl -static -Os -Wall -Wextra -o ctimedtrace.elf ctimedtrace.c
// TRACEME, delivery stops, CONT and read-only GETREGSET only. No register or
// signal-frame modification. Four behaviors each run directly and after a
// syscall-entry stop. Optional argv[1] selects a scenario by its printed name.
// Parent monitoring is nonblocking, with a 6-second scenario deadline and
// independently bounded cleanup of its recorded, unreaped tracee PID.
// Not covered: thread groups, ptrace attach/seize, ignored reinjection, signal
// 64, full siginfo metadata, job-control stops, exec or exceptional frames.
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

#define BIT(sig) (UINT64_C(1) << ((sig) - 1))
enum behavior { MEMBER, SUPPRESSED, CAUGHT, BLOCKED_REINJECT };
struct gpregs { uint64_t regs[31], sp, pc, pstate; };
struct result {
    long first, second;
    int first_errno, second_errno, first_signo, second_signo;
    int usr1_handled, usr2_handled, last_handled;
    int mask_ok, input_unchanged;
    uint64_t pending_after_first, handler_mask;
};

static pid_t owned_child;
static int failures, checks, handler_fd = -1;
static volatile sig_atomic_t usr1_handled, usr2_handled, last_handled;
static volatile uint64_t observed_handler_mask;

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

static uint64_t low_word(const sigset_t *set) {
    uint64_t word = 0;
    memcpy(&word, set, sizeof word);
    return word;
}

static void caught(int sig) {
    const int saved_errno = errno;
    if (sig == SIGUSR1) ++usr1_handled;
    if (sig == SIGUSR2) ++usr2_handled;
    last_handled = sig;
    sigset_t mask;
    memset(&mask, 0, sizeof mask);
    if (sigprocmask(SIG_BLOCK, NULL, &mask) == 0)
        observed_handler_mask = low_word(&mask);
    (void)write(handler_fd, "H", 1);
    errno = saved_errno;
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

static void child_body(int out, enum behavior mode) {
    handler_fd = out;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = caught;
    sa.sa_flags = SA_RESTART; // rt_sigtimedwait still returns ordinary EINTR.
    if (sigaction(SIGUSR1, &sa, NULL) != 0 ||
        sigaction(SIGUSR2, &sa, NULL) != 0) _exit(90);
    sigset_t original;
    sigemptyset(&original);
    sigaddset(&original, SIGUSR1);
    if (sigprocmask(SIG_SETMASK, &original, NULL) != 0) _exit(91);
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) _exit(92);
    if (raise(SIGSTOP) != 0 || !send_bytes(out, "A", 1)) _exit(93);

    uint64_t set = BIT(SIGUSR1);
    struct timespec timeout = {3, 0}, zero = {0, 0};
    siginfo_t first_info, second_info;
    memset(&first_info, 0, sizeof first_info);
    memset(&second_info, 0, sizeof second_info);
    struct result result;
    memset(&result, 0, sizeof result);
    errno = 0;
    result.first = syscall(SYS_rt_sigtimedwait, &set, &first_info, &timeout, 8UL);
    result.first_errno = errno;
    result.first_signo = first_info.si_signo;
    result.usr1_handled = usr1_handled;
    result.usr2_handled = usr2_handled;
    result.last_handled = last_handled;
    result.handler_mask = observed_handler_mask;
    sigset_t pending, after;
    memset(&pending, 0, sizeof pending);
    memset(&after, 0, sizeof after);
    if (sigpending(&pending) != 0) _exit(94);
    result.pending_after_first = low_word(&pending);
    result.mask_ok = sigprocmask(SIG_BLOCK, NULL, &after) == 0 &&
                     low_word(&after) == BIT(SIGUSR1);
    result.input_unchanged = timeout.tv_sec == 3 && timeout.tv_nsec == 0 &&
                            set == BIT(SIGUSR1);
    result.second = -2;
    if (mode == BLOCKED_REINJECT) {
        // The original interrupted call has already completed. A signal the
        // tracer substituted into its blocked wait-set is received only here.
        errno = 0;
        result.second = syscall(SYS_rt_sigtimedwait, &set, &second_info, &zero, 8UL);
        result.second_errno = errno;
        result.second_signo = second_info.si_signo;
    }
    if (!send_bytes(out, "R", 1) || !send_bytes(out, &result, sizeof result)) _exit(95);
    _exit(0); // The parent checks the recorded return values and event order.
}

static int wait_event(pid_t pid, int *status, long deadline) {
    while (time_left(deadline)) {
        pid_t r = waitpid(pid, status, WNOHANG | WUNTRACED);
        if (r == pid) {
            if (WIFEXITED(*status) || WIFSIGNALED(*status)) owned_child = 0;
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

static int remains_waiting(pid_t pid, int fd, long deadline) {
    long begin = now_ms();
    if (begin < 0 || begin + 120 > deadline) return 0;
    long until = begin + 120;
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
            if (WIFEXITED(status) || WIFSIGNALED(status)) owned_child = 0;
            printf("    premature wait event status=0x%x\n", status);
            return 0;
        }
        if (r < 0 && errno != EINTR) return 0;
        usleep(2000);
    }
    return now_ms() >= until;
}

static int run_to_wait_entry(pid_t pid, long deadline) {
#if defined(__aarch64__)
    for (unsigned stops = 0; stops < 128 && time_left(deadline); ++stops) {
        if (ptrace(PTRACE_SYSCALL, pid, 0, 0) != 0 ||
            !expect_stop(pid, SIGTRAP | 0x80, deadline)) return 0;
        struct gpregs regs;
        memset(&regs, 0, sizeof regs);
        struct iovec iov = {&regs, sizeof regs};
        if (ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)1, &iov) != 0 ||
            iov.iov_len != sizeof regs) return 0;
        if (regs.regs[8] == SYS_rt_sigtimedwait)
            return regs.regs[0] != 0 && regs.regs[1] != 0 && regs.regs[2] != 0 &&
                   regs.regs[3] == 8 && resume(pid, 0);
    }
#else
    (void)pid;
    (void)deadline;
#endif
    return 0;
}

// While waiting for the report, an additional ptrace stop is always wrong:
// wait-set members must be dequeued synchronously, including the second call
// after blocked reinjection. Exit can precede draining the pipe, so remember
// its status while continuing to collect already-written report bytes.
static int receive_report(pid_t pid, int fd, int wants_handler, struct result *result,
                          int *have_exit, int *exit_status, long deadline) {
    unsigned char packet[2 + sizeof *result];
    const size_t prefix = wants_handler ? 2 : 1;
    const size_t size = prefix + sizeof *result;
    size_t used = 0;
    memset(packet, 0, sizeof packet);
    while (used < size && time_left(deadline)) {
        ssize_t n = read(fd, packet + used, size - used);
        if (n > 0) {
            used += (size_t)n;
            continue;
        }
        if (n == 0 || (errno != EAGAIN && errno != EINTR)) break;
        if (!*have_exit) {
            int status = 0;
            pid_t r = waitpid(pid, &status, WNOHANG | WUNTRACED);
            if (r == pid) {
                if (WIFSTOPPED(status)) {
                    printf("    unexpected delivery stop=%d status=0x%x\n", WSTOPSIG(status), status);
                    return 0;
                }
                if (WIFEXITED(status) || WIFSIGNALED(status)) {
                    owned_child = 0;
                    *have_exit = 1;
                    *exit_status = status;
                }
            } else if (r < 0 && errno != EINTR) {
                return 0;
            }
        }
        usleep(2000);
    }
    if (used != size) {
        printf("    report bytes=%lu expected=%lu\n", (unsigned long)used, (unsigned long)size);
        return 0;
    }
    printf("    event prefix=%u,%u\n", packet[0], prefix == 2 ? packet[1] : 0);
    if ((wants_handler && (packet[0] != 'H' || packet[1] != 'R')) ||
        (!wants_handler && packet[0] != 'R')) return 0;
    memcpy(result, packet + prefix, sizeof *result);
    return 1;
}

static int cleanup(void) {
    if (owned_child <= 0) return 1;
    int ok = 1;
    if (kill(owned_child, SIGKILL) != 0 && errno != ESRCH) {
        printf("    cleanup kill pid=%ld errno=%d\n", (long)owned_child, errno);
        ok = 0;
    }
    for (unsigned attempt = 0; attempt < 500; ++attempt) {
        int status = 0;
        pid_t r = waitpid(owned_child, &status, WNOHANG | WUNTRACED);
        if ((r == owned_child && (WIFEXITED(status) || WIFSIGNALED(status))) ||
            (r < 0 && errno == ECHILD)) {
            owned_child = 0;
            return ok;
        }
        if (r == owned_child && WIFSTOPPED(status) &&
            kill(owned_child, SIGKILL) != 0 && errno != ESRCH) ok = 0;
        if (r < 0 && errno != EINTR) {
            printf("    cleanup wait pid=%ld errno=%d\n", (long)owned_child, errno);
            return 0;
        }
        usleep(2000);
    }
    printf("    cleanup timeout pid=%ld\n", (long)owned_child);
    return 0;
}

static void scenario(const char *name, enum behavior mode, int through_entry) {
    int fds[2] = {-1, -1};
    long start = now_ms();
    if (start < 0 || pipe(fds) != 0) { check(0, name, "setup"); return; }
    int flags = fcntl(fds[0], F_GETFL);
    if (flags < 0 || fcntl(fds[0], F_SETFL, flags | O_NONBLOCK) != 0) {
        check(0, name, "nonblocking monitor");
        close(fds[0]); close(fds[1]); return;
    }
    pid_t pid = fork();
    if (pid == 0) { close(fds[0]); child_body(fds[1], mode); }
    close(fds[1]);
    if (pid < 0) { check(0, name, "fork"); close(fds[0]); return; }
    owned_child = pid;
    const long deadline = start + 6000;
    int ready = expect_stop(pid, SIGSTOP, deadline) &&
        ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(uintptr_t)PTRACE_O_TRACESYSGOOD) == 0;
    if (ready) ready = through_entry ? run_to_wait_entry(pid, deadline) : resume(pid, 0);
    char b = 0;
    ready = ready && receive_bytes(fds[0], &b, 1, deadline) && b == 'A';
    ready = ready && remains_waiting(pid, fds[0], deadline);
    check(ready, name, "entered wait with intact arguments");
    if (!ready) goto done;

    int ok = kill(pid, mode == MEMBER ? SIGUSR1 : SIGUSR2) == 0;
    if (mode != MEMBER) {
        int reinject = mode == CAUGHT ? SIGUSR2 : mode == BLOCKED_REINJECT ? SIGUSR1 : 0;
        ok = ok && expect_stop(pid, SIGUSR2, deadline) && resume(pid, reinject);
    }
    check(ok, name, mode == MEMBER ? "send blocked wait-set member" : "outside delivery stop and tracer decision");
    if (!ok) goto done;

    struct result result;
    memset(&result, 0, sizeof result);
    int have_exit = 0, exit_status = 0;
    ok = receive_report(pid, fds[0], mode == CAUGHT, &result, &have_exit, &exit_status, deadline);
    check(ok, name, "report order without an extra delivery stop");
    if (!ok) goto done;
    printf("    first=%ld/%d signo=%d second=%ld/%d signo=%d handlers=%d/%d last=%d pending=0x%llx handler_mask=0x%llx mask=%d input=%d\n",
           result.first, result.first_errno, result.first_signo, result.second,
           result.second_errno, result.second_signo, result.usr1_handled,
           result.usr2_handled, result.last_handled,
           (unsigned long long)result.pending_after_first,
           (unsigned long long)result.handler_mask, result.mask_ok, result.input_unchanged);
    ok = result.mask_ok && result.input_unchanged && result.usr1_handled == 0;
    if (mode == MEMBER) {
        ok = ok && result.first == SIGUSR1 && result.first_signo == SIGUSR1 &&
             result.usr2_handled == 0 && !(result.pending_after_first & BIT(SIGUSR1));
    } else {
        ok = ok && result.first == -1 && result.first_errno == EINTR;
        if (mode == CAUGHT)
            ok = ok && result.usr2_handled == 1 && result.last_handled == SIGUSR2 &&
                 result.handler_mask == (BIT(SIGUSR1) | BIT(SIGUSR2));
        else
            ok = ok && result.usr2_handled == 0;
        if (mode == BLOCKED_REINJECT)
            ok = ok && (result.pending_after_first & BIT(SIGUSR1)) &&
                 result.second == SIGUSR1 && result.second_signo == SIGUSR1;
        else
            ok = ok && !(result.pending_after_first & BIT(SIGUSR1));
    }
    check(ok, name, "synchronous receive or final EINTR semantics");
    if (!have_exit) have_exit = wait_event(pid, &exit_status, deadline);
    check(have_exit && WIFEXITED(exit_status) && WEXITSTATUS(exit_status) == 0,
          name, "tracee exits cleanly");
done:
    check(cleanup(), name, "recorded tracee reaped");
    close(fds[0]);
}

struct test { const char *name; enum behavior mode; int entry; };
static const struct test tests[] = {
    {"member-direct", MEMBER, 0},
    {"suppressed-direct", SUPPRESSED, 0},
    {"caught-direct", CAUGHT, 0},
    {"blocked-reinject-direct", BLOCKED_REINJECT, 0},
#if defined(__aarch64__)
    {"member-entry", MEMBER, 1},
    {"suppressed-entry", SUPPRESSED, 1},
    {"caught-entry", CAUGHT, 1},
    {"blocked-reinject-entry", BLOCKED_REINJECT, 1},
#endif
};

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = SIG_DFL;
    sigset_t empty;
    sigemptyset(&empty);
    if (sigaction(SIGCHLD, &sa, NULL) != 0 ||
        sigprocmask(SIG_SETMASK, &empty, NULL) != 0) return 2;
    int ran = 0;
    for (unsigned i = 0; i < sizeof tests / sizeof tests[0]; ++i) {
        if (argc > 1 && strcmp(argv[1], tests[i].name) != 0) continue;
        ++ran;
        printf("CASE %s\n", tests[i].name);
        scenario(tests[i].name, tests[i].mode, tests[i].entry);
        if (owned_child > 0) break; // Do not accumulate unreaped failed tracees.
    }
    if (!ran) { puts("unknown test scenario"); return 2; }
    printf("CTIMEDTRACE %s checks=%d failures=%d\n", failures ? "FAIL" : "PASS", checks, failures);
    return failures != 0;
}
