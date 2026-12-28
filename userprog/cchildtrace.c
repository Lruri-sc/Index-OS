// AArch64 ptrace child events and completed wait4/waitid returns.
// zig cc -target aarch64-linux-musl -static -Os -Wall -Wextra -o cchildtrace.elf cchildtrace.c
// Optional argv[1] selects one printed scenario. Each scenario is fork-isolated
// under a seven-second supervisor. Cleanup targets only recorded owned PIDs.
// GETREGSET and PEEKTEXT are read-only; no register or signal-frame editing.
// Linux v6.12 references:
// kernel/exit.c: wait_task_stopped(), wait_consider_task(), do_wait(): selectors,
// CLD_TRAPPED, WNOWAIT, one report per stop, and event-before-interruption.
// arch/arm64/kernel/syscall.c: el0_svc_common(): syscall exit before delivery.
// kernel/signal.c: ptrace_signal(): suppression and replacement at delivery.
// kernel/ptrace.c: exit_ptrace(): automatic detach when the tracer exits.
// Scope: one-task processes, TRACEME, ordinary child exit and ptrace stops.
// No attach/seize, threads, exec, metadata rewriting, natural-parent handoff,
// full SIGCHLD siginfo, exceptional frames, or register writes are tested.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum mode { DELIVER, SUPPRESS, REPLACE, DETACH_EXIT, DETACH_DELIVERY, TRACER_EXIT };
enum kind { SELECT_PID, SELECT_PGRP, STOP_ONCE, STOP_WNOWAIT, WAIT4_RETURN, WAITID_RETURN };
struct scenario { const char *name; enum kind kind; enum mode mode; };
struct regs { uint64_t x[31], sp, pc, pstate; };
struct shared {
    int checks, failures;
    pid_t owned[2];
    int child_ready, start, tracee_done, first_done;
    int chld, usr1, at_return_chld, at_return_usr1;
    long result;
    int error, status;
    siginfo_t info;
};
static struct shared *sh;
static const char *case_name;

static long now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}
static int before(long deadline) {
    long now = now_ms();
    return now >= 0 && now < deadline;
}
static void short_pause(void) {
    struct timespec ts = {0, 2000000};
    nanosleep(&ts, NULL);
}
static void check(int ok, const char *what) {
    __atomic_add_fetch(&sh->checks, 1, __ATOMIC_RELAXED);
    if (!ok) __atomic_add_fetch(&sh->failures, 1, __ATOMIC_RELAXED);
    printf("  %s / %s: %s\n", case_name, what, ok ? "ok" : "WRONG");
}
static int loaded(const int *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
static void saved(int *p, int v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }
static pid_t record(int slot, pid_t pid) {
    __atomic_store_n(&sh->owned[slot], pid, __ATOMIC_RELEASE);
    return pid;
}
static void forget(pid_t pid) {
    for (int i = 0; i < 2; ++i) {
        pid_t expected = pid;
        __atomic_compare_exchange_n(&sh->owned[i], &expected, 0, 0,
                                    __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    }
}
static int wait_event(pid_t pid, int *status, long deadline) {
    while (before(deadline)) {
        pid_t r = waitpid(pid, status, WNOHANG | WUNTRACED);
        if (r == pid) {
            if (WIFEXITED(*status) || WIFSIGNALED(*status)) forget(pid);
            return 1;
        }
        if (r < 0 && errno != EINTR) return 0;
        short_pause();
    }
    return 0;
}
static int stopped(pid_t pid, int sig, long deadline) {
    int status = 0;
    if (wait_event(pid, &status, deadline) && WIFSTOPPED(status) &&
        WSTOPSIG(status) == sig) return 1;
    printf("    expected stop=%d status=0x%x errno=%d\n", sig, status, errno);
    return 0;
}
static int resume(pid_t pid, int request, int sig) {
    return ptrace(request, pid, 0, (void *)(intptr_t)sig) == 0;
}
static int read_regs(pid_t pid, struct regs *r) {
    struct iovec iov = {r, sizeof *r};
    memset(r, 0, sizeof *r);
    return ptrace(PTRACE_GETREGSET, pid, (void *)(uintptr_t)1, &iov) == 0 &&
           iov.iov_len == sizeof *r;
}
static int instruction(pid_t pid, uint64_t pc, uint32_t *out) {
    errno = 0;
    long word = ptrace(PTRACE_PEEKTEXT, pid, (void *)(uintptr_t)(pc & ~UINT64_C(7)), 0);
    if (word == -1 && errno) return 0;
    *out = (uint32_t)((uint64_t)word >> ((pc & 7) * 8));
    return 1;
}
static int post_svc(pid_t pid, uint64_t pc, uint64_t *out) {
    uint32_t at, prev;
    if (pc < 4 || (pc & 3) || !instruction(pid, pc, &at) ||
        !instruction(pid, pc - 4, &prev)) return 0;
    int a = at == UINT32_C(0xd4000001), b = prev == UINT32_C(0xd4000001);
    if (a == b) return 0;
    *out = a ? pc + 4 : pc;
    return 1;
}
static int find_entry(pid_t pid, long nr, struct regs *r, long deadline) {
    for (int i = 0; i < 128 && before(deadline); ++i) {
        if (!resume(pid, PTRACE_SYSCALL, 0) ||
            !stopped(pid, SIGTRAP | 0x80, deadline) || !read_regs(pid, r)) return 0;
        if (r->x[8] == (uint64_t)nr) return 1;
    }
    return 0;
}
static int quiet(pid_t pid, int ms, long deadline) {
    long end = now_ms() + ms;
    if (end >= deadline) return 0;
    while (before(end)) {
        int status = 0;
        pid_t r = waitpid(pid, &status, WNOHANG | WUNTRACED);
        if (r == pid) {
            if (WIFEXITED(status) || WIFSIGNALED(status)) forget(pid);
            printf("    early event status=0x%x\n", status);
            return 0;
        }
        if (r < 0 && errno != EINTR) return 0;
        short_pause();
    }
    return 1;
}
static int run_to_exit(pid_t pid, int traced, long deadline) {
    for (int i = 0; i < 256 && before(deadline); ++i) {
        int status = 0;
        if (!wait_event(pid, &status, deadline)) return 0;
        if (WIFEXITED(status)) return WEXITSTATUS(status) == 0;
        if (WIFSIGNALED(status)) return 0;
        if (!traced || !WIFSTOPPED(status) || WSTOPSIG(status) != (SIGTRAP | 0x80)) {
            printf("    unexpected return event status=0x%x\n", status);
            return 0;
        }
        if (!resume(pid, PTRACE_SYSCALL, 0)) return 0;
    }
    return 0;
}

// Invoked only by a supervisor/tracer, never from a signal handler. Reap direct
// children, and allow init to reap an orphan after an intentional tracer exit.
static int cleanup_owned(void) {
    int ok = 1;
    for (int i = 1; i >= 0; --i) {
        pid_t pid = __atomic_load_n(&sh->owned[i], __ATOMIC_ACQUIRE);
        if (pid > 0 && kill(pid, SIGKILL) != 0 && errno != ESRCH) {
            printf("    cleanup kill pid=%ld errno=%d\n", (long)pid, errno);
            ok = 0;
        }
    }
    long deadline = now_ms() + 1000;
    while (before(deadline)) {
        int remaining = 0;
        for (int i = 0; i < 2; ++i) {
            pid_t pid = __atomic_load_n(&sh->owned[i], __ATOMIC_ACQUIRE);
            if (pid <= 0) continue;
            int status = 0;
            pid_t r = waitpid(pid, &status, WNOHANG | WUNTRACED);
            if (r == pid && (WIFEXITED(status) || WIFSIGNALED(status))) { forget(pid); continue; }
            if (r < 0 && errno != ECHILD && errno != EINTR) ok = 0;
            if (kill(pid, 0) < 0 && errno == ESRCH) { forget(pid); continue; }
            if (r == pid && WIFSTOPPED(status)) resume(pid, PTRACE_CONT, SIGKILL);
            ++remaining;
        }
        if (!remaining) return ok;
        short_pause();
    }
    printf("    owned process cleanup deadline\n");
    return 0;
}
static void block_chld(void) {
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGCHLD);
    if (sigprocmask(SIG_SETMASK, &mask, NULL) != 0) _exit(90);
}
static void pause_ms(int ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}
static void wait_start(void) {
    long deadline = now_ms() + 4000;
    while (!loaded(&sh->start) && before(deadline)) short_pause();
    if (!loaded(&sh->start)) _exit(91);
}
static void selector_case(int pgrp) {
    block_chld();
    pid_t a = fork();
    if (a == 0) {
        if (pgrp && setpgid(0, 0) != 0) _exit(92);
        saved(&sh->child_ready, 1);
        wait_start();
        pause_ms(300);
        _exit(31);
    }
    check(a > 0, "create selected child A");
    if (a <= 0) return;
    record(0, a);
    long deadline = now_ms() + 4500;
    while (!loaded(&sh->child_ready) && before(deadline)) short_pause();
    check(loaded(&sh->child_ready) && (!pgrp || getpgid(a) == a), "selected child group ready");
    pid_t b = fork();
    if (b == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) _exit(93);
        wait_start();
        pause_ms(80);
        raise(SIGSTOP);
        _exit(0);
    }
    check(b > 0, "create unrelated traced child B");
    if (b <= 0) return;
    record(1, b);
    saved(&sh->start, 1);
    int status = 0;
    long result = syscall(SYS_wait4, pgrp ? -a : a, &status, 0, NULL);
    if (result == a && (WIFEXITED(status) || WIFSIGNALED(status))) forget(a);
    check(result == a && WIFEXITED(status) && WEXITSTATUS(status) == 31,
          "B ptrace stop cannot complete wait for A");
    status = 0;
    pid_t got = waitpid(b, &status, WNOHANG);
    check(got == b && WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP,
          "B report remains available without WUNTRACED");
    int again = 0;
    check(waitpid(b, &again, WNOHANG) == 0, "B report is consumed exactly once");
    int resumed = got == b && resume(b, PTRACE_CONT, 0);
    check(resumed && run_to_exit(b, 0, deadline), "B resumes and exits");
}
static void stop_case(int nowait) {
    block_chld();
    pid_t pid = fork();
    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) _exit(93);
        pause_ms(80);
        raise(SIGSTOP);
        _exit(0);
    }
    check(pid > 0, "create delayed traced child");
    if (pid <= 0) return;
    record(0, pid);
    long deadline = now_ms() + 4500;
    if (nowait) {
        siginfo_t info;
        memset(&info, 0, sizeof info);
        long r = syscall(SYS_waitid, P_PID, pid, &info, WSTOPPED | WNOWAIT, NULL);
        check(r == 0 && info.si_pid == pid && info.si_code == CLD_TRAPPED &&
              info.si_status == SIGSTOP, "blocking waitid returns CLD_TRAPPED");
        memset(&info, 0, sizeof info);
        r = syscall(SYS_waitid, P_PID, pid, &info, WSTOPPED | WNOWAIT | WNOHANG, NULL);
        check(r == 0 && info.si_pid == pid && info.si_code == CLD_TRAPPED &&
              info.si_status == SIGSTOP, "WNOWAIT preserves ptrace report");
        memset(&info, 0, sizeof info);
        r = syscall(SYS_waitid, P_PID, pid, &info, WSTOPPED | WNOHANG, NULL);
        check(r == 0 && info.si_pid == pid && info.si_code == CLD_TRAPPED &&
              info.si_status == SIGSTOP, "waitid consumes retained report");
        memset(&info, 0x33, sizeof info);
        r = syscall(SYS_waitid, P_PID, pid, &info, WSTOPPED | WNOHANG, NULL);
        check(r == 0 && info.si_pid == 0, "consumed ptrace report does not repeat");
    } else {
        int status = 0;
        long r = syscall(SYS_wait4, pid, &status, 0, NULL);
        check(r == pid && WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP,
              "blocking wait4 reports ptrace stop without WUNTRACED");
        check(waitpid(pid, &status, WNOHANG) == 0, "directly completed stop does not repeat");
    }
    check(resume(pid, PTRACE_CONT, 0) && run_to_exit(pid, 0, deadline), "traced child resumes and exits");
}
static void caught(int sig) {
    if (sig == SIGCHLD) __atomic_add_fetch(&sh->chld, 1, __ATOMIC_RELAXED);
    if (sig == SIGUSR1) __atomic_add_fetch(&sh->usr1, 1, __ATOMIC_RELAXED);
}
static void waiter_body(int use_waitid) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = caught;
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGCHLD, &sa, NULL) || sigaction(SIGUSR1, &sa, NULL)) _exit(94);
    sigset_t mask;
    sigemptyset(&mask);
    if (sigprocmask(SIG_SETMASK, &mask, NULL) != 0) _exit(94);
    pid_t leaf = fork();
    if (leaf == 0) { wait_start(); _exit(41); }
    if (leaf < 0) _exit(95);
    record(1, leaf);
    saved(&sh->child_ready, 1);
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0 || raise(SIGSTOP) != 0) _exit(96);
    errno = 0;
    sh->result = use_waitid ? syscall(SYS_waitid, P_PID, leaf, &sh->info, WEXITED, NULL)
                            : syscall(SYS_wait4, leaf, &sh->status, 0, NULL);
    sh->error = errno;
    sh->at_return_chld = loaded(&sh->chld);
    sh->at_return_usr1 = loaded(&sh->usr1);
    saved(&sh->first_done, 1);
    if (sh->result == (use_waitid ? 0 : leaf)) forget(leaf);
    saved(&sh->tracee_done, 1);
    _exit(0);
}
static void verify_report(int use_waitid, enum mode mode, pid_t leaf) {
    int chld = mode == SUPPRESS || mode == REPLACE ? 0 : 1;
    int usr1 = mode == REPLACE ? 1 : 0;
    check(loaded(&sh->tracee_done) && sh->result == (use_waitid ? 0 : leaf) && sh->error == 0,
          "completed wait result survives return processing");
    check(sh->at_return_chld == chld && sh->at_return_usr1 == usr1,
          "chosen handler finishes before wait returns");
    check(loaded(&sh->chld) == chld && loaded(&sh->usr1) == usr1,
          "signal is handled exactly once or suppressed");
    check(use_waitid ? sh->info.si_status == 73 : sh->status == 0x13572468,
          "completed output is not copied a second time");
}
static void return_case(int use_waitid, enum mode mode) {
    pid_t pid = fork();
    if (pid == 0) waiter_body(use_waitid);
    check(pid > 0, "create traced waiter");
    if (pid <= 0) return;
    record(0, pid);
    long deadline = now_ms() + 4500;
    int ok = stopped(pid, SIGSTOP, deadline) && loaded(&sh->child_ready);
    check(ok, "waiter and its child are ready");
    if (!ok) return;
    pid_t leaf = __atomic_load_n(&sh->owned[1], __ATOMIC_ACQUIRE);
    ok = ptrace(PTRACE_SETOPTIONS, pid, 0, (void *)(uintptr_t)PTRACE_O_TRACESYSGOOD) == 0;
    struct regs entry, exit_regs;
    long nr = use_waitid ? SYS_waitid : SYS_wait4;
    uint64_t expected_pc = 0;
    ok = ok && find_entry(pid, nr, &entry, deadline) && post_svc(pid, entry.pc, &expected_pc);
    check(ok, "identify wait entry and its SVC return address");
    if (!ok) return;
    ok = resume(pid, PTRACE_SYSCALL, 0) && quiet(pid, 80, deadline);
    check(ok, "wait stays blocked before child exit");
    if (!ok) return;
    saved(&sh->start, 1);
    ok = stopped(pid, SIGTRAP | 0x80, deadline) && read_regs(pid, &exit_regs);
    check(ok, "completed wait has one exit stop before delivery");
    if (!ok) return;
    check(exit_regs.x[8] == (uint64_t)nr && (int64_t)exit_regs.x[0] == (use_waitid ? 0 : leaf) &&
          exit_regs.pc == expected_pc && exit_regs.sp == entry.sp,
          "exit GETREGSET has completed result and post-SVC PC/SP");
    check(use_waitid ? sh->info.si_pid == leaf && sh->info.si_code == CLD_EXITED && sh->info.si_status == 41
                     : WIFEXITED(sh->status) && WEXITSTATUS(sh->status) == 41,
          "child event output is committed at exit stop");
    check(!loaded(&sh->first_done) && loaded(&sh->chld) == 0 && loaded(&sh->usr1) == 0,
          "exit stop precedes handler and user return");
    // A tracer may inspect/edit ordinary shared memory. An already committed
    // wait output must not be overwritten by an internal return continuation.
    if (use_waitid) sh->info.si_status = 73; else sh->status = 0x13572468;
    if (mode == TRACER_EXIT) {
        // No EXITKILL: Linux detaches and resumes the stopped tracee. The outer
        // supervisor checks the shared report after this tracer has exited.
        _exit(sh->failures ? 1 : 0);
    }
    if (mode == DETACH_EXIT) {
        ok = resume(pid, PTRACE_DETACH, 0);
        check(ok && run_to_exit(pid, 0, deadline), "detach at completed exit resumes pending handler");
    } else {
        ok = resume(pid, PTRACE_SYSCALL, 0) && stopped(pid, SIGCHLD, deadline);
        check(ok, "SIGCHLD delivery stop follows wait exit stop");
        if (!ok) return;
        struct regs delivery;
        check(read_regs(pid, &delivery) && delivery.x[8] == (uint64_t)nr &&
              (int64_t)delivery.x[0] == (use_waitid ? 0 : leaf) &&
              delivery.pc == expected_pc && delivery.sp == entry.sp && !loaded(&sh->first_done),
              "delivery stop preserves completed wait context");
        int sig = mode == SUPPRESS ? 0 : mode == REPLACE ? SIGUSR1 : SIGCHLD;
        int request = mode == DETACH_DELIVERY ? PTRACE_DETACH : PTRACE_SYSCALL;
        ok = resume(pid, request, sig) && run_to_exit(pid, request == PTRACE_SYSCALL, deadline);
        check(ok, "return finishes without extra delivery stop");
    }
    verify_report(use_waitid, mode, leaf);
}

static const struct scenario scenarios[] = {
    {"select-pid", SELECT_PID, DELIVER},
    {"select-pgrp", SELECT_PGRP, DELIVER},
    {"stop-once", STOP_ONCE, DELIVER},
    {"stop-wnowait", STOP_WNOWAIT, DELIVER},
    {"wait4-deliver", WAIT4_RETURN, DELIVER},
    {"waitid-deliver", WAITID_RETURN, DELIVER},
    {"wait4-suppress", WAIT4_RETURN, SUPPRESS},
    {"waitid-suppress", WAITID_RETURN, SUPPRESS},
    {"wait4-replace", WAIT4_RETURN, REPLACE},
    {"waitid-replace", WAITID_RETURN, REPLACE},
    {"wait4-detach-exit", WAIT4_RETURN, DETACH_EXIT},
    {"waitid-detach-exit", WAITID_RETURN, DETACH_EXIT},
    {"wait4-detach-delivery", WAIT4_RETURN, DETACH_DELIVERY},
    {"wait4-tracer-exit", WAIT4_RETURN, TRACER_EXIT},
};
static int supervise(const struct scenario *s, int *nchecks) {
    sh = mmap(NULL, sizeof *sh, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) return 0;
    memset(sh, 0, sizeof *sh);
    case_name = s->name;
    pid_t worker = fork();
    if (worker == 0) {
        if (s->kind == SELECT_PID || s->kind == SELECT_PGRP) selector_case(s->kind == SELECT_PGRP);
        else if (s->kind == STOP_ONCE || s->kind == STOP_WNOWAIT) stop_case(s->kind == STOP_WNOWAIT);
        else return_case(s->kind == WAITID_RETURN, s->mode);
        check(cleanup_owned(), "owned children cleaned up");
        _exit(sh->failures ? 1 : 0);
    }
    int status = 0, finished = 0;
    long deadline = now_ms() + 7000;
    while (worker > 0 && before(deadline)) {
        pid_t got = waitpid(worker, &status, WNOHANG);
        if (got == worker) { finished = 1; break; }
        if (got < 0 && errno != EINTR) break;
        short_pause();
    }
    check(worker > 0 && finished && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "supervised case exits successfully");
    if (worker > 0 && !finished) {
        int k = kill(worker, SIGKILL);
        if (k != 0 && errno != ESRCH) printf("    worker cleanup errno=%d\n", errno);
        long end = now_ms() + 1000;
        while (before(end)) {
            pid_t r = waitpid(worker, &status, WNOHANG);
            if (r == worker || (r < 0 && errno == ECHILD)) { finished = 1; break; }
            if (r < 0 && errno != EINTR) break;
            short_pause();
        }
        check(finished, "timed out worker is reaped within bound");
    }
    if (s->mode == TRACER_EXIT && finished && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        long end = now_ms() + 1500;
        pid_t leaf = __atomic_load_n(&sh->owned[1], __ATOMIC_ACQUIRE);
        while (!loaded(&sh->tracee_done) && before(end)) short_pause();
        // A completed waiter already removed its leaf from the ownership table.
        if (leaf == 0) leaf = sh->result > 0 ? (pid_t)sh->result : -1;
        verify_report(0, TRACER_EXIT, leaf);
        pid_t tracee = __atomic_load_n(&sh->owned[0], __ATOMIC_ACQUIRE);
        while (tracee > 0 && before(end)) {
            if (kill(tracee, 0) < 0 && errno == ESRCH) { forget(tracee); tracee = 0; break; }
            short_pause();
        }
        check(tracee == 0, "tracer exit resumes tracee through normal exit");
    }
    check(cleanup_owned(), "supervisor leaves no recorded live children");
    *nchecks = sh->checks;
    int ok = sh->failures == 0;
    munmap(sh, sizeof *sh);
    sh = NULL;
    return ok;
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int ran = 0, passed = 0, checks = 0;
    for (unsigned i = 0; i < sizeof scenarios / sizeof scenarios[0]; ++i) {
        if (argc > 1 && strcmp(argv[1], scenarios[i].name)) continue;
        printf("CCHILDTRACE case %s\n", scenarios[i].name);
        int count = 0;
        int ok = supervise(&scenarios[i], &count);
        checks += count;
        ++ran;
        passed += ok;
        printf("CCHILDTRACE case %s %s checks=%d\n", scenarios[i].name, ok ? "PASS" : "FAIL", count);
    }
    printf("CCHILDTRACE %s (%d/%d cases) checks=%d\n", ran && passed == ran ? "PASS" : "FAIL", passed, ran, checks);
    return ran && passed == ran ? 0 : 1;
}
