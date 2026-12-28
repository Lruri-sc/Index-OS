// Completed-syscall ptrace return checks for AArch64 Linux / Index.
// Build suggestion (not run while preparing this test):
// zig cc -target aarch64-linux-musl -static -Os -Wall -Wextra -o cptracereturn.elf cptracereturn.c
// Linux v6.12 include/linux/ptrace.h: ptrace_report_syscall_exit reports a
// completed call before pending-signal processing; ptrace_report_syscall posts
// a signal supplied on resume. kernel/ptrace.c: ptrace_detach resumes the task.
// https://raw.githubusercontent.com/torvalds/linux/v6.12/include/linux/ptrace.h
// https://raw.githubusercontent.com/torvalds/linux/v6.12/kernel/ptrace.c
// GETREGSET is read-only. No register/frame writes, attach, exec or threads.
// Each scenario has a 6-second parent deadline, 128-event cap and a separate
// 1-second cleanup bound. Only the recorded, unreaped child PID is signalled.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if !defined(__aarch64__)
#error This test reads the AArch64 NT_PRSTATUS register layout.
#endif

enum mode { CONTINUOUS, CAUGHT_AT_EXIT, DETACH_AT_EXIT };
enum operation { OP_WRITE, OP_READ, OP_CLOSE_OUT, OP_CLOSE_IN, OP_COUNT };
struct gpregs { uint64_t regs[31], sp, pc, pstate; };
struct report {
    long result[OP_COUNT];
    int error[OP_COUNT];
    char read_bytes[4];
    volatile sig_atomic_t handled, handler_saw_returned, handler_at_write;
    volatile sig_atomic_t write_returned, done;
};
static struct report *shared;
static pid_t owned_child;
static int failures, checks;
static const long expected[OP_COUNT] = {4, 4, 0, 0};
static const char *const operation_names[OP_COUNT] = {
    "write", "read", "close output", "close input"
};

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
static void caught(int sig) {
    (void)sig;
    shared->handler_saw_returned = shared->write_returned;
    ++shared->handled;
}
static void close_fd(int *fd) {
    if (*fd >= 0) { (void)close(*fd); *fd = -1; }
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
static int resume(pid_t pid, int request, int sig) {
    return ptrace(request, pid, 0, (void *)(intptr_t)sig) == 0;
}
static int get_regs(pid_t pid, struct gpregs *regs) {
    memset(regs, 0, sizeof *regs);
    struct iovec iov = {regs, sizeof *regs};
    return ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)1, &iov) == 0 &&
           iov.iov_len == sizeof *regs;
}
static int cleanup(void) {
    if (owned_child <= 0) return 1;
    (void)kill(owned_child, SIGKILL);
    const long start = now_ms();
    if (start < 0) return 0;
    for (unsigned i = 0; i < 500 && time_left(start + 1000); ++i) {
        int status = 0;
        pid_t r = waitpid(owned_child, &status, WNOHANG | WUNTRACED);
        if ((r == owned_child && (WIFEXITED(status) || WIFSIGNALED(status))) ||
            (r < 0 && errno == ECHILD)) {
            owned_child = 0;
            return 1;
        }
        if (r == owned_child && WIFSTOPPED(status))
            (void)kill(owned_child, SIGKILL);
        if (r < 0 && errno != EINTR) break;
        usleep(2000);
    }
    return 0;
}
static void child_body(int input, int output, int unused_output_read) {
    (void)close(unused_output_read);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = caught;
    sa.sa_flags = SA_RESTART; // A completed write must still never be repeated.
    sigset_t empty;
    sigemptyset(&empty);
    if (sigaction(SIGUSR1, &sa, NULL) != 0 ||
        sigprocmask(SIG_SETMASK, &empty, NULL) != 0) _exit(90);
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0 || raise(SIGSTOP) != 0) _exit(91);

    errno = 0;
    shared->result[OP_WRITE] = syscall(SYS_write, output, "ONCE", 4UL);
    shared->error[OP_WRITE] = errno;
    shared->handler_at_write = shared->handled;
    shared->write_returned = 1;
    errno = 0;
    shared->result[OP_READ] = syscall(SYS_read, input, shared->read_bytes, 4UL);
    shared->error[OP_READ] = errno;
    errno = 0;
    shared->result[OP_CLOSE_OUT] = syscall(SYS_close, output);
    shared->error[OP_CLOSE_OUT] = errno;
    errno = 0;
    shared->result[OP_CLOSE_IN] = syscall(SYS_close, input);
    shared->error[OP_CLOSE_IN] = errno;
    __atomic_store_n(&shared->done, 1, __ATOMIC_RELEASE);
    _exit(0);
}
static int target_operation(uint64_t nr, uint64_t fd, int input, int output) {
    if (nr == SYS_write && fd == (uint64_t)output) return OP_WRITE;
    if (nr == SYS_read && fd == (uint64_t)input) return OP_READ;
    if (nr == SYS_close && fd == (uint64_t)output) return OP_CLOSE_OUT;
    if (nr == SYS_close && fd == (uint64_t)input) return OP_CLOSE_IN;
    return -1;
}
// Both pipes are nonblocking. After reaping the child, read to EOF with a
// finite iteration/capacity bound; duplicated output cannot hang the parent.
static int drain(int fd, char *bytes, size_t capacity, size_t *size) {
    *size = 0;
    for (unsigned i = 0; i < 32; ++i) {
        char extra;
        void *p = *size < capacity ? bytes + *size : &extra;
        size_t room = *size < capacity ? capacity - *size : 1;
        ssize_t n = read(fd, p, room);
        if (n == 0) return 1;
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 || *size == capacity) return 0;
        *size += (size_t)n;
    }
    return 0;
}

static void scenario(const char *name, enum mode mode) {
    int input[2] = {-1, -1}, output[2] = {-1, -1};
    int entries[OP_COUNT] = {0}, exits[OP_COUNT] = {0};
    int setup_ok = 0, trace_ok = 0, exited = 0, exit_status = 0;
    int intervened = 0, user_still_stopped = 0, extra_signal_stops = 0;
    long start = now_ms(), deadline = start + 6000;
    shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (start < 0 || shared == MAP_FAILED) goto finish;
    memset(shared, 0, sizeof *shared);
    for (int i = 0; i < OP_COUNT; ++i) shared->result[i] = -999;
    if (pipe2(input, O_NONBLOCK | O_CLOEXEC) != 0 ||
        pipe2(output, O_NONBLOCK | O_CLOEXEC) != 0 ||
        write(input[1], "ABCDWXYZ", 8) != 8) goto finish;
    close_fd(&input[1]); // EOF after eight bytes, even if a broken read repeats.
    const int output_fd = output[1];
    pid_t pid = fork();
    if (pid == 0) child_body(input[0], output[1], output[0]);
    if (pid < 0) goto finish;
    owned_child = pid;
    close_fd(&output[1]);
    int status = 0;
    if (!wait_event(pid, &status, deadline) || !WIFSTOPPED(status) ||
        WSTOPSIG(status) != SIGSTOP ||
        ptrace(PTRACE_SETOPTIONS, pid, 0,
               (void *)(uintptr_t)PTRACE_O_TRACESYSGOOD) != 0 ||
        !resume(pid, PTRACE_SYSCALL, 0)) goto finish;
    setup_ok = 1;
    trace_ok = 1;
    int in_syscall = 0, operation = -1, tracing_syscalls = 1, aligned = 0;
    uint64_t entry_nr = 0;
    for (unsigned event = 0; event < 128 && time_left(deadline); ++event) {
        if (!wait_event(pid, &status, deadline)) { trace_ok = 0; break; }
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            exited = 1;
            exit_status = status;
            break;
        }
        if (!WIFSTOPPED(status)) { trace_ok = 0; break; }
        const int sig = WSTOPSIG(status);
        if (tracing_syscalls && sig == (SIGTRAP | 0x80)) {
            struct gpregs regs;
            if (!get_regs(pid, &regs)) { trace_ok = 0; break; }
            // Bootstrap raise(SIGSTOP) may still be completing libc's mask
            // restoration. Start pairing at our first target write entry.
            if (!aligned) {
                if (regs.regs[8] != SYS_write || regs.regs[0] != (uint64_t)output_fd) {
                    if (!resume(pid, PTRACE_SYSCALL, 0)) { trace_ok = 0; break; }
                    continue;
                }
                aligned = 1;
            }
            if (!in_syscall) {
                entry_nr = regs.regs[8];
                operation = target_operation(entry_nr, regs.regs[0], input[0], output_fd);
                if (operation >= 0) {
                    ++entries[operation];
                    if (entries[operation] > 1 ||
                        (operation <= OP_READ && regs.regs[2] != 4)) {
                        trace_ok = 0;
                        break;
                    }
                }
                in_syscall = 1;
            } else {
                in_syscall = 0;
                if (regs.regs[8] != entry_nr) { trace_ok = 0; break; }
                if (operation >= 0) {
                    ++exits[operation];
                    if ((int64_t)regs.regs[0] != expected[operation]) {
                        printf("    %s exit x0=%lld expected=%ld\n", operation_names[operation],
                               (long long)(int64_t)regs.regs[0], expected[operation]);
                        trace_ok = 0;
                        break;
                    }
                }
                if (operation == OP_WRITE && mode != CONTINUOUS) {
                    user_still_stopped = shared->write_returned == 0 && shared->handled == 0;
                    tracing_syscalls = 0;
                    if (mode == CAUGHT_AT_EXIT) {
                        intervened = resume(pid, PTRACE_CONT, SIGUSR1);
                    } else {
                        // Queue while stopped, then detach with signal zero:
                        // pending delivery must precede the completed return.
                        intervened = kill(pid, SIGUSR1) == 0 &&
                                     resume(pid, PTRACE_DETACH, 0);
                    }
                    if (!intervened) { trace_ok = 0; break; }
                    continue;
                }
            }
            if (!resume(pid, PTRACE_SYSCALL, 0)) { trace_ok = 0; break; }
        } else if (mode == CAUGHT_AT_EXIT && intervened && sig == SIGUSR1 &&
                   ++extra_signal_stops == 1) {
            // Linux posts the injected signal after syscall-exit tracing; it
            // can therefore report one signal-delivery-stop before handling it.
            if (!resume(pid, PTRACE_CONT, SIGUSR1)) { trace_ok = 0; break; }
        } else {
            printf("    unexpected stop=%d status=0x%x\n", sig, status);
            trace_ok = 0;
            break;
        }
    }
    check(trace_ok && exited && WIFEXITED(exit_status) && WEXITSTATUS(exit_status) == 0,
          name, "bounded trace completes with correct syscall-exit x0");
    if (mode == CONTINUOUS) {
        for (int i = 0; i < OP_COUNT; ++i) {
            printf("    %s entry=%d exit=%d\n", operation_names[i], entries[i], exits[i]);
            check(entries[i] == 1 && exits[i] == 1, name, operation_names[i]);
        }
    } else {
        check(intervened && user_still_stopped && entries[OP_WRITE] == 1 &&
              exits[OP_WRITE] == 1, name, "action occurs after one completed write");
    }
    if (exited) {
        int values_ok = __atomic_load_n(&shared->done, __ATOMIC_ACQUIRE) == 1;
        for (int i = 0; i < OP_COUNT; ++i)
            values_ok &= shared->result[i] == expected[i] && shared->error[i] == 0;
        check(values_ok, name, "user observes write/read/close results once");
        char out_bytes[32] = {0}, remaining[16] = {0};
        size_t out_size = 0, remaining_size = 0;
        int output_ok = drain(output[0], out_bytes, sizeof out_bytes, &out_size);
        int input_ok = drain(input[0], remaining, sizeof remaining, &remaining_size);
        printf("    output=%zu input_remaining=%zu handler_at_write=%d handled=%d\n",
               out_size, remaining_size, (int)shared->handler_at_write, (int)shared->handled);
        check(output_ok && out_size == 4 && memcmp(out_bytes, "ONCE", 4) == 0,
              name, "pipe contains exactly one write");
        check(input_ok && remaining_size == 4 && memcmp(remaining, "WXYZ", 4) == 0 &&
              memcmp(shared->read_bytes, "ABCD", 4) == 0,
              name, "read consumes exactly the first record");
        const int wanted = mode == CONTINUOUS ? 0 : 1;
        check(shared->handled == wanted && shared->handler_at_write == wanted &&
              shared->handler_saw_returned == 0,
              name, "caught handler precedes user write return");
    }
finish:
    check(setup_ok, name, "tracee setup");
    check(cleanup(), name, "recorded child reaped within cleanup bound");
    close_fd(&input[0]); close_fd(&input[1]);
    close_fd(&output[0]); close_fd(&output[1]);
    if (shared != MAP_FAILED) (void)munmap(shared, 4096);
    shared = NULL;
}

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
    static const struct { const char *name; enum mode mode; } tests[] = {
        {"continuous", CONTINUOUS},
        {"caught-exit", CAUGHT_AT_EXIT},
        {"detach-exit", DETACH_AT_EXIT}
    };
    int ran = 0;
    for (unsigned i = 0; i < sizeof tests / sizeof tests[0]; ++i) {
        if (argc > 1 && strcmp(argv[1], tests[i].name) != 0) continue;
        ++ran;
        printf("CASE %s\n", tests[i].name);
        scenario(tests[i].name, tests[i].mode);
        if (owned_child > 0) break;
    }
    if (!ran) { puts("unknown scenario"); return 2; }
    printf("CPTRACERETURN %s checks=%d failures=%d\n", failures ? "FAIL" : "PASS", checks, failures);
    return failures != 0;
}
