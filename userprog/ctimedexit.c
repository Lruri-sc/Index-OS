// AArch64 rt_sigtimedwait syscall-exit and blocked-reinjection checks.
// Build suggestion only; not executed while preparing this source:
// zig cc -target aarch64-linux-musl -static -Os -Wall -Wextra -o ctimedexit.elf ctimedexit.c
// All tracer resumes use PTRACE_SYSCALL, including signal reinjection. Access
// is read-only GETREGSET/PEEKTEXT; no register writes or signal-frame editing.
// Each scenario has a 6-second parent deadline and bounded exact-PID cleanup.
// Optional argv[1] selects one scenario. Shared reports use fork + MAP_SHARED.
// Official Linux v6.12 bases:
// https://github.com/torvalds/linux/blob/v6.12/kernel/signal.c#L3412
// do_sigtimedwait returns signo, EAGAIN, EINVAL or ordinary EINTR as applicable.
// https://github.com/torvalds/linux/blob/v6.12/arch/arm64/kernel/syscall.c#L91
// el0_svc_common calls syscall_trace_exit after invoke_syscall, with the return
// register committed at the post-SVC PC for these nonrestart cases. The test
// reads the instruction to normalize native Linux's post-SVC entry PC and
// Index's pre-SVC entry PC, rather than assuming the two stop PCs are equal.
// https://github.com/torvalds/linux/blob/v6.12/arch/arm64/kernel/ptrace.c#L2172
// syscall_trace_exit reports the exit stop before user-return signal delivery.
// https://github.com/torvalds/linux/blob/v6.12/kernel/signal.c#L2455
// ptrace_signal requeues a substituted blocked signal. get_signal dequeues it
// after unblocking, and consequently reports a fresh signal-delivery stop.
// Boundaries: no thread groups, attach/seize, signal 64, signal metadata changes,
// job-control experiments, exec, timing benchmarking, or exceptional frames.
#define _GNU_SOURCE
#include <errno.h>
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

#define BIT(sig) (UINT64_C(1) << ((sig) - 1))
enum behavior { ZERO, INVALID, SUCCESS, INTERRUPTED, BLOCKED_UNBLOCK, MULTI_REINJECT };
struct gpregs { uint64_t regs[31], sp, pc, pstate; };
struct report {
    int first_done, done;
    long first;
    int error, first_usr1, first_usr2, final_usr1, final_usr2;
    int mask_ok, input_ok, unblock_ok;
    uint64_t pending_before_unblock, pending_after;
};
static pid_t owned_child;
static int checks, failures;
static volatile sig_atomic_t usr1_handled, usr2_handled;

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
    uint64_t word;
    memcpy(&word, set, sizeof word);
    return word;
}
static void caught(int sig) {
    if (sig == SIGUSR1) ++usr1_handled;
    if (sig == SIGUSR2) ++usr2_handled;
}

static void child_body(enum behavior mode, struct report *report) {
    const int wait_signal = mode == MULTI_REINJECT ? SIGTERM : SIGUSR1;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = caught;
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGUSR1, &sa, NULL) != 0 ||
        sigaction(SIGUSR2, &sa, NULL) != 0) _exit(90);
    sigset_t blocked;
    sigemptyset(&blocked);
    sigaddset(&blocked, wait_signal);
    if (sigprocmask(SIG_SETMASK, &blocked, NULL) != 0) _exit(91);
    if ((mode == INVALID || mode == SUCCESS) && kill(getpid(), SIGUSR1) != 0) _exit(92);
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0 || raise(SIGSTOP) != 0) _exit(93);

    uint64_t set = BIT(wait_signal);
    struct timespec timeout = {mode >= INTERRUPTED ? 3 : 0, 0};
    errno = 0;
    report->first = syscall(SYS_rt_sigtimedwait, &set, NULL, &timeout,
                            mode == INVALID ? 0UL : 8UL);
    report->error = errno;
    report->first_usr1 = usr1_handled;
    report->first_usr2 = usr2_handled;
    sigset_t pending, after;
    memset(&pending, 0, sizeof pending);
    memset(&after, 0, sizeof after);
    if (sigpending(&pending) != 0 || sigprocmask(SIG_BLOCK, NULL, &after) != 0) _exit(94);
    report->pending_before_unblock = low_word(&pending);
    report->mask_ok = low_word(&after) == BIT(wait_signal);
    report->input_ok = timeout.tv_sec == (mode >= INTERRUPTED ? 3 : 0) &&
                       timeout.tv_nsec == 0 && set == BIT(wait_signal);
    __atomic_store_n(&report->first_done, 1, __ATOMIC_RELEASE);

    report->unblock_ok = 1;
    if (mode == BLOCKED_UNBLOCK) {
        // No synchronous receive follows the interrupted call. The substituted
        // blocked signal must go through normal delivery after this unblock.
        report->unblock_ok = sigprocmask(SIG_UNBLOCK, &blocked, NULL) == 0;
    }
    report->final_usr1 = usr1_handled;
    report->final_usr2 = usr2_handled;
    memset(&pending, 0, sizeof pending);
    if (sigpending(&pending) != 0) _exit(95);
    report->pending_after = low_word(&pending);
    __atomic_store_n(&report->done, 1, __ATOMIC_RELEASE);
    _exit(0);
}

static int resume_syscall(pid_t pid, int sig) {
    return ptrace(PTRACE_SYSCALL, pid, 0, (void *)(intptr_t)sig) == 0;
}
static int read_regs(pid_t pid, struct gpregs *regs) {
    memset(regs, 0, sizeof *regs);
    struct iovec iov = {regs, sizeof *regs};
    return ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)1, &iov) == 0 &&
           iov.iov_len == sizeof *regs;
}
static int read_instruction(pid_t pid, uint64_t pc, uint32_t *instruction) {
    uint64_t aligned = pc & ~UINT64_C(7);
    errno = 0;
    long word = ptrace(PTRACE_PEEKTEXT, pid, (void *)(uintptr_t)aligned, 0);
    if (word == -1 && errno != 0) return 0;
    *instruction = (uint32_t)((uint64_t)word >> ((pc & 7) * 8));
    return 1;
}
static int post_svc_pc(pid_t pid, uint64_t entry_pc, uint64_t *expected_pc) {
    uint32_t at = 0, before = 0;
    if (entry_pc < 4 || (entry_pc & 3) ||
        !read_instruction(pid, entry_pc, &at) ||
        !read_instruction(pid, entry_pc - 4, &before)) return 0;
    const uint32_t svc_zero = UINT32_C(0xd4000001);
    int at_svc = at == svc_zero, before_svc = before == svc_zero;
    printf("    entry instructions before=0x%08x at=0x%08x\n", before, at);
    if (at_svc == before_svc) return 0; // Require one unambiguous SVC #0.
    *expected_pc = at_svc ? entry_pc + 4 : entry_pc;
    return 1;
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

// Tracing begins before the only nr137 call. Therefore the first observed
// nr137 syscall stop is entry, without relying on x0 or an implementation's x7
// entry/exit decoration. Every resume stays in PTRACE_SYSCALL mode.
static int find_wait_entry(pid_t pid, struct gpregs *entry, long deadline) {
    for (unsigned stop = 0; stop < 128 && time_left(deadline); ++stop) {
        if (!resume_syscall(pid, 0) || !expect_stop(pid, SIGTRAP | 0x80, deadline) ||
            !read_regs(pid, entry)) return 0;
        if (entry->regs[8] == SYS_rt_sigtimedwait) return 1;
    }
    return 0;
}

static int quiet_wait(pid_t pid, long deadline) {
    long now = now_ms();
    if (now < 0 || now + 120 > deadline) return 0;
    long until = now + 120;
    while (time_left(until)) {
        int status = 0;
        pid_t r = waitpid(pid, &status, WNOHANG | WUNTRACED);
        if (r == pid) {
            if (WIFEXITED(status) || WIFSIGNALED(status)) owned_child = 0;
            printf("    wait completed before interrupt status=0x%x\n", status);
            return 0;
        }
        if (r < 0 && errno != EINTR) return 0;
        usleep(2000);
    }
    return now_ms() >= until;
}

// Called with the tracee running. Pass ordinary syscall stops, but return at
// the next real delivery stop so the caller controls exactly one reinjection.
static int next_delivery(pid_t pid, int wanted, long deadline) {
    for (unsigned stop = 0; stop < 128 && time_left(deadline); ++stop) {
        int status = 0;
        if (!wait_event(pid, &status, deadline) || !WIFSTOPPED(status)) return 0;
        int sig = WSTOPSIG(status);
        if (sig != (SIGTRAP | 0x80)) {
            if (sig != wanted) printf("    delivery expected=%d actual=%d\n", wanted, sig);
            return sig == wanted;
        }
        if (!resume_syscall(pid, 0)) return 0;
    }
    return 0;
}

// Continue through handlers and result-reporting syscalls without accepting an
// extra delivery stop. In particular, do not mistake a restored x8 after
// rt_sigreturn for another nr137 entry; the target entry/exit pair is complete.
static int run_to_exit(pid_t pid, int *exit_status, long deadline) {
    for (unsigned stop = 0; stop < 128 && time_left(deadline); ++stop) {
        int status = 0;
        if (!wait_event(pid, &status, deadline)) return 0;
        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            *exit_status = status;
            return 1;
        }
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != (SIGTRAP | 0x80)) {
            printf("    unexpected final wait event status=0x%x\n", status);
            return 0;
        }
        if (!resume_syscall(pid, 0)) return 0;
    }
    return 0;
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
        if (r < 0 && errno != EINTR) return 0;
        usleep(2000);
    }
    printf("    cleanup timeout pid=%ld\n", (long)owned_child);
    return 0;
}

static void scenario(const char *name, enum behavior mode) {
    struct report *report = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    long start = now_ms();
    if (report == MAP_FAILED || start < 0) {
        check(0, name, "setup");
        if (report != MAP_FAILED) munmap(report, 4096);
        return;
    }
    memset(report, 0, sizeof *report);
    pid_t pid = fork();
    if (pid == 0) child_body(mode, report);
    if (pid < 0) { check(0, name, "fork"); munmap(report, 4096); return; }
    owned_child = pid;
    const long deadline = start + 6000;
    int ok = expect_stop(pid, SIGSTOP, deadline) &&
             ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(uintptr_t)PTRACE_O_TRACESYSGOOD) == 0;
    check(ok, name, "initial stop and syscall tracing");
    if (!ok) goto done;

    struct gpregs entry, leave;
    uint64_t expected_pc = 0;
    ok = find_wait_entry(pid, &entry, deadline) && entry.regs[0] != 0 &&
         entry.regs[1] == 0 && entry.regs[2] != 0 &&
         entry.regs[3] == (mode == INVALID ? 0UL : 8UL) &&
         post_svc_pc(pid, entry.pc, &expected_pc);
    check(ok, name, "nr137 entry has intact arguments and a verified SVC PC");
    if (!ok) goto done;

    ok = resume_syscall(pid, 0);
    if (mode >= INTERRUPTED) ok = ok && quiet_wait(pid, deadline) && kill(pid, SIGUSR2) == 0;
    check(ok, name, "execute syscall in tracing mode and apply planned wakeup");
    if (!ok) goto done;

    // The syscall-exit stop must precede the outside signal-delivery stop.
    long expected = mode == ZERO ? -EAGAIN : mode == INVALID ? -EINVAL :
                    mode == SUCCESS ? SIGUSR1 : -EINTR;
    ok = expect_stop(pid, SIGTRAP | 0x80, deadline) && read_regs(pid, &leave);
    if (ok) {
        printf("    exit x0=%ld expected=%ld pc=0x%llx expected_pc=0x%llx entry_pc=0x%llx sp=0x%llx entry_sp=0x%llx nr=%llu\n",
               (long)(int64_t)leave.regs[0], expected, (unsigned long long)leave.pc,
               (unsigned long long)expected_pc, (unsigned long long)entry.pc, (unsigned long long)leave.sp,
               (unsigned long long)entry.sp, (unsigned long long)leave.regs[8]);
        ok = leave.regs[8] == SYS_rt_sigtimedwait &&
             (int64_t)leave.regs[0] == expected && leave.pc == expected_pc && leave.sp == entry.sp;
    }
    check(ok, name, "nr137 exit x0 and PC are final before signal delivery");
    if (!ok) goto done;

    if (mode >= INTERRUPTED) {
        ok = resume_syscall(pid, 0) && expect_stop(pid, SIGUSR2, deadline);
        check(ok, name, "outside delivery stop follows syscall exit");
        if (!ok) goto done;
        if (mode == MULTI_REINJECT) {
            // Both USR signals are unblocked in this scenario; SIGTERM is the
            // blocked wait-set member. Queue USR1 while the USR2 delivery-stop
            // still owns the tracee, then make the two independent decisions.
            // Handler execution may interleave with the second stop; neither
            // the original USR2 decision nor its one-shot pass may be lost.
            ok = kill(pid, SIGUSR1) == 0 && resume_syscall(pid, SIGUSR2) &&
                 next_delivery(pid, SIGUSR1, deadline);
            check(ok, name, "queued USR1 has exactly the second delivery stop");
            if (!ok) goto done;
            ok = resume_syscall(pid, SIGUSR1);
        } else {
            ok = resume_syscall(pid, mode == BLOCKED_UNBLOCK ? SIGUSR1 : SIGUSR2);
        }
        if (mode == BLOCKED_UNBLOCK) {
            ok = ok && next_delivery(pid, SIGUSR1, deadline);
            if (ok) {
                int first_done = __atomic_load_n(&report->first_done, __ATOMIC_ACQUIRE);
                printf("    renewed delivery first_done=%d first=%ld/%d pending=0x%llx handlers=%d/%d\n",
                       first_done, report->first, report->error,
                       (unsigned long long)report->pending_before_unblock,
                       report->first_usr1, report->first_usr2);
                ok = first_done && report->first == -1 && report->error == EINTR &&
                     (report->pending_before_unblock & BIT(SIGUSR1)) &&
                     report->first_usr1 == 0 && report->first_usr2 == 0;
            }
            check(ok, name, "unblocking substituted member creates a fresh delivery stop");
            if (!ok) goto done;
            ok = resume_syscall(pid, SIGUSR1);
        }
    } else {
        ok = resume_syscall(pid, 0);
    }
    int exit_status = 0;
    ok = ok && run_to_exit(pid, &exit_status, deadline) &&
         WIFEXITED(exit_status) && WEXITSTATUS(exit_status) == 0;
    check(ok, name, "tracee exits without an extra delivery stop");
    if (!ok) goto done;

    int reported = __atomic_load_n(&report->done, __ATOMIC_ACQUIRE);
    ok = reported && report->mask_ok && report->input_ok && report->unblock_ok;
    if (mode == SUCCESS) ok = ok && report->first == SIGUSR1;
    else ok = ok && report->first == -1 && report->error == -expected;
    if (mode == INTERRUPTED)
        ok = ok && report->first_usr1 == 0 && report->first_usr2 == 1 &&
             report->final_usr1 == 0 && report->final_usr2 == 1;
    else if (mode == BLOCKED_UNBLOCK)
        ok = ok && report->first_usr1 == 0 && report->first_usr2 == 0 &&
             report->final_usr1 == 1 && report->final_usr2 == 0;
    else if (mode == MULTI_REINJECT)
        ok = ok && report->final_usr1 == 1 && report->final_usr2 == 1;
    else
        ok = ok && report->first_usr1 == 0 && report->first_usr2 == 0 &&
             report->final_usr1 == 0 && report->final_usr2 == 0;
    if (mode == MULTI_REINJECT)
        ok = ok && !(report->pending_after & (BIT(SIGUSR1) | BIT(SIGUSR2)));
    else if (mode == INVALID) ok = ok && (report->pending_after & BIT(SIGUSR1));
    else ok = ok && !(report->pending_after & BIT(SIGUSR1));
    printf("    result=%ld/%d first_handlers=%d/%d final_handlers=%d/%d pending=0x%llx mask=%d input=%d done=%d\n",
           report->first, report->error, report->first_usr1, report->first_usr2,
           report->final_usr1, report->final_usr2, (unsigned long long)report->pending_after,
           report->mask_ok, report->input_ok, reported);
    check(ok, name, "userspace observes the same result and required handler order");
done:
    check(cleanup(), name, "recorded tracee reaped");
    munmap(report, 4096);
}

struct test { const char *name; enum behavior mode; };
static const struct test tests[] = {
    {"zero-exit", ZERO},
    {"invalid-exit", INVALID},
    {"success-exit", SUCCESS},
    {"interrupted-exit", INTERRUPTED},
    {"blocked-unblock", BLOCKED_UNBLOCK},
    {"multi-reinject", MULTI_REINJECT},
};

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
#if !defined(__aarch64__)
    (void)argc;
    (void)argv;
    puts("CTIMEDEXIT SKIP (AArch64 GETREGSET layout required)");
    return 77;
#else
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
        scenario(tests[i].name, tests[i].mode);
        if (owned_child > 0) break;
    }
    if (!ran) { puts("unknown test scenario"); return 2; }
    printf("CTIMEDEXIT %s checks=%d failures=%d\n", failures ? "FAIL" : "PASS", checks, failures);
    return failures != 0;
#endif
}
