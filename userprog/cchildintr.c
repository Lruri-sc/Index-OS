// Interrupted wait4/waitid: ARM64 exit vs delivery context and restart policy.
// Ordinary ptrace debugger operations only; no signal-frame or PSTATE edits.
// Contract: Linux v6.12 arch/arm64/kernel/signal.c do_signal().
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

enum mode { EINTR_CASE, RESTART_CASE, SUPPRESS_CASE, REPLACE_EINTR, REPLACE_RESTART,
            DETACH_EXIT, DETACH_DELIVERY, ARGS_EXIT, ARGS_DELIVERY, RESULT_EXIT, PC_DELIVERY, NR_DELIVERY, RESULT_NR_EXIT };
struct scenario { const char *name; int waitid; enum mode mode; };
struct regs { uint64_t x[31], sp, pc, pstate; };
struct shared {
    int checks, failures;
    pid_t owned[2];
    pid_t leaf_pid;
    int leaf_go, leaf_ready, done, usr1, usr2;
    long result;
    int error, at_usr1, at_usr2, status[2];
    siginfo_t info[2];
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
static int write_regs(pid_t pid, struct regs *r) {
    // Exclude pstate from the write; every edited address remains in this test.
    struct iovec iov = {r, sizeof *r - sizeof r->pstate};
    return ptrace(PTRACE_SETREGSET, pid, (void *)(uintptr_t)1, &iov) == 0;
}
static void handler(int sig) {
    if (sig == SIGUSR1) saved(&sh->usr1, loaded(&sh->usr1) + 1);
    if (sig == SIGUSR2) saved(&sh->usr2, loaded(&sh->usr2) + 1);
}
static int wait_flag(const int *p, long deadline) {
    while (!loaded(p) && before(deadline)) short_pause();
    return loaded(p) != 0;
}
static int initial_restart(enum mode m) {
    return m == RESTART_CASE || m == REPLACE_EINTR || m == DETACH_EXIT || m == DETACH_DELIVERY;
}
static void tracee(int is_waitid, enum mode m) {
    block_chld();
    struct sigaction a = {.sa_handler = handler};
    sigemptyset(&a.sa_mask);
    a.sa_flags = initial_restart(m) ? SA_RESTART : 0;
    if (sigaction(SIGUSR1, &a, NULL)) _exit(81);
    a.sa_flags = m == REPLACE_RESTART ? SA_RESTART : 0;
    if (sigaction(SIGUSR2, &a, NULL)) _exit(82);
    pid_t leaf = fork();
    if (leaf == 0) {
        saved(&sh->leaf_ready, 1);
        if (!wait_flag(&sh->leaf_go, now_ms() + 5000)) _exit(83);
        _exit(37);
    }
    if (leaf < 0) _exit(84);
    record(1, leaf);
    sh->leaf_pid = leaf;
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) || raise(SIGSTOP)) _exit(85);
    errno = 0;
    long result = is_waitid ? syscall(SYS_waitid, P_PID, leaf, &sh->info[0], WEXITED, NULL) :
                            syscall(SYS_wait4, leaf, &sh->status[0], 0, NULL);
    sh->result = result;
    sh->error = errno;
    sh->at_usr1 = loaded(&sh->usr1);
    sh->at_usr2 = loaded(&sh->usr2);
    saved(&sh->done, 1);
    if (!wait_flag(&sh->leaf_go, now_ms() + 4500)) _exit(86);
    int status;
    pid_t got;
    do { got = waitpid(leaf, &status, 0); } while (got < 0 && errno == EINTR);
    if (got == leaf || (got < 0 && errno == ECHILD)) forget(leaf);
    _exit(0);
}
static void edit_arguments(struct regs *r, int is_waitid) {
    if (is_waitid) {
        r->x[2] = (uintptr_t)&sh->info[1];
        r->x[3] = WEXITED | WNOHANG;
    } else {
        r->x[1] = (uintptr_t)&sh->status[1];
        r->x[2] = WNOHANG;
    }
}
static void run_case(const struct scenario *s) {
    block_chld();
    sh->status[0] = sh->status[1] = 0x4141;
    memset(sh->info, 0x41, sizeof sh->info);
    pid_t t = fork();
    if (!t) tracee(s->waitid, s->mode);
    check(t > 0, "create tracee");
    if (t <= 0) return;
    record(0, t);
    long deadline = now_ms() + 4500;
    int ok = stopped(t, SIGSTOP, deadline) && wait_flag(&sh->leaf_ready, deadline) &&
        ptrace(PTRACE_SETOPTIONS, t, 0, (void *)(uintptr_t)PTRACE_O_TRACESYSGOOD) == 0;
    check(ok, "tracee and live child ready");
    if (!ok) return;
    struct regs entry, r;
    uint64_t post = 0;
    ok = find_entry(t, s->waitid ? SYS_waitid : SYS_wait4, &entry, deadline) &&
         post_svc(t, entry.pc, &post);
    check(ok, "observe wait entry and SVC address");
    if (!ok) return;
    ok = resume(t, PTRACE_SYSCALL, 0) && quiet(t, 20, deadline) && kill(t, SIGUSR1) == 0 &&
         stopped(t, SIGTRAP | 0x80, deadline) && read_regs(t, &r);
    check(ok, "signal interrupts parked wait at syscall exit");
    if (!ok) return;
    ok = (int64_t)r.x[0] == -512 && r.pc == post && r.x[8] == entry.x[8];
    check(ok, "exit exposes ERESTARTSYS and post-SVC PC");
    if (!ok) return; // Never edit registers at an unexpected stop.
    check(!loaded(&sh->done) && !loaded(&sh->usr1), "no handler or user return before exit stop");
    if (s->mode == ARGS_EXIT) { edit_arguments(&r, s->waitid); check(write_regs(t, &r), "edit live wait arguments at exit"); }
    if (s->mode == RESULT_EXIT || s->mode == RESULT_NR_EXIT) {
        r.x[0] = 123;
        if (s->mode == RESULT_NR_EXIT) r.x[8] = SYS_getpid;
        check(write_regs(t, &r), "debugger overrides completed result");
    }
    int inject = SIGUSR1;
    int request = PTRACE_CONT;
    if (s->mode == DETACH_EXIT) {
        check(resume(t, PTRACE_DETACH, 0), "detach at syscall exit");
    } else {
        ok = resume(t, PTRACE_CONT, 0) && stopped(t, SIGUSR1, deadline) && read_regs(t, &r);
        check(ok, "signal delivery stop follows syscall exit");
        if (!ok) return;
        if (s->mode == RESULT_EXIT || s->mode == RESULT_NR_EXIT)
            check(r.x[0] == 123 && r.pc == post && r.x[8] == (s->mode == RESULT_NR_EXIT ? SYS_getpid : entry.x[8]), "overridden result disables restart preparation");
        else
            check(r.x[0] == entry.x[0] && r.pc == post - 4, "delivery sees original x0 and restart SVC PC");
        if (s->mode == ARGS_EXIT) {
            check(r.x[s->waitid ? 2 : 1] == (uintptr_t)(s->waitid ? (void *)&sh->info[1] : (void *)&sh->status[1]) &&
                  r.x[s->waitid ? 3 : 2] == (uint64_t)(s->waitid ? WEXITED | WNOHANG : WNOHANG),
                  "restart preserves debugger x1-x4 edits");
        }
        if (s->mode == ARGS_DELIVERY) { edit_arguments(&r, s->waitid); check(write_regs(t, &r), "edit live wait arguments at delivery"); }
        if (s->mode == PC_DELIVERY) { r.pc = post; r.x[0] = 123; check(write_regs(t, &r), "debugger skips interrupted SVC"); }
        if (s->mode == NR_DELIVERY) { r.x[8] = SYS_getpid; check(write_regs(t, &r), "debugger selects getpid for restart"); }
        if (s->mode == SUPPRESS_CASE || s->mode == ARGS_EXIT || s->mode == ARGS_DELIVERY ||
            s->mode == RESULT_EXIT || s->mode == RESULT_NR_EXIT || s->mode == NR_DELIVERY) inject = 0;
        if (s->mode == REPLACE_EINTR || s->mode == REPLACE_RESTART) inject = SIGUSR2;
        if (s->mode == DETACH_DELIVERY) request = PTRACE_DETACH;
        check(resume(t, request, inject), "continue with selected signal");
    }
    int restarting = s->mode == RESTART_CASE || s->mode == SUPPRESS_CASE ||
        s->mode == REPLACE_RESTART || s->mode == DETACH_EXIT || s->mode == DETACH_DELIVERY;
    int h1 = s->mode == EINTR_CASE || s->mode == RESTART_CASE || s->mode == DETACH_EXIT ||
        s->mode == DETACH_DELIVERY || s->mode == PC_DELIVERY;
    int h2 = s->mode == REPLACE_EINTR || s->mode == REPLACE_RESTART;
    if (restarting) {
        if (h1 || h2) check(wait_flag(h1 ? &sh->usr1 : &sh->usr2, deadline), "handler runs before restarted wait completes");
        check(quiet(t, 30, deadline) && !loaded(&sh->done), "unfinished wait remains blocked");
        saved(&sh->leaf_go, 1);
    }
    check(wait_flag(&sh->done, deadline), "wait returns within bound");
    check(sh->at_usr1 == h1 && sh->at_usr2 == h2, "selected handler runs once before return");
    pid_t leaf = sh->leaf_pid;
    if (restarting) {
        check(sh->result == (s->waitid ? 0 : leaf) &&
              (s->waitid ? sh->info[0].si_code == CLD_EXITED && sh->info[0].si_status == 37 :
               WIFEXITED(sh->status[0]) && WEXITSTATUS(sh->status[0]) == 37), "restarted wait consumes child exit");
    } else if (s->mode == ARGS_EXIT || s->mode == ARGS_DELIVERY) {
        check(sh->result == 0 && sh->status[0] == 0x4141 &&
              (s->waitid ? sh->info[1].si_pid == 0 && sh->info[0].si_pid == 0x41414141 : sh->status[1] == 0x4141),
              "edited WNOHANG and valid output pointer take effect");
    } else if (s->mode == RESULT_EXIT || s->mode == RESULT_NR_EXIT || s->mode == PC_DELIVERY || s->mode == NR_DELIVERY) {
        check(sh->result == (s->mode == NR_DELIVERY ? t : 123), "debugger-selected return context survives");
    } else {
        check(sh->result == -1 && sh->error == EINTR, "non-restart handler returns EINTR");
    }
    saved(&sh->leaf_go, 1);
    int status = 0;
    check(wait_event(t, &status, deadline) && WIFEXITED(status) && WEXITSTATUS(status) == 0, "tracee cleans up and exits");
}
static int supervise(const struct scenario *s) {
    sh = mmap(NULL, sizeof *sh, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) return 0;
    memset(sh, 0, sizeof *sh);
    case_name = s->name;
    pid_t worker = fork();
    if (!worker) {
        run_case(s);
        check(cleanup_owned(), "owned children cleaned up");
        _exit(sh->failures ? 1 : 0);
    }
    int status = 0, finished = 0;
    long deadline = now_ms() + 6500;
    while (worker > 0 && before(deadline)) {
        pid_t r = waitpid(worker, &status, WNOHANG);
        if (r == worker) { finished = 1; break; }
        if (r < 0 && errno != EINTR) break;
        short_pause();
    }
    check(finished && WIFEXITED(status) && WEXITSTATUS(status) == 0, "supervised case exits successfully");
    if (worker > 0 && !finished) {
        kill(worker, SIGKILL);
        long end = now_ms() + 1000;
        while (before(end)) {
            pid_t r = waitpid(worker, &status, WNOHANG);
            if (r == worker || (r < 0 && errno == ECHILD)) break;
            short_pause();
        }
    }
    check(cleanup_owned(), "supervisor leaves no owned children");
    int ok = !sh->failures;
    munmap(sh, sizeof *sh);
    return ok;
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *names[] = {"eintr", "restart", "suppress", "replace-eintr", "replace-restart", "detach-exit",
        "detach-delivery", "args-exit", "args-delivery", "result-exit", "pc-delivery", "nr-delivery", "result-nr-exit"};
    int ran = 0, passed = 0;
    for (int w = 0; w < 2; ++w) for (int m = 0; m < 13; ++m) {
        char name[64];
        snprintf(name, sizeof name, "%s-%s", w ? "waitid" : "wait4", names[m]);
        if (argc > 1 && strcmp(argv[1], name)) continue;
        struct scenario s = {name, w, m};
        printf("CCHILDINTR case %s\n", name);
        int ok = supervise(&s);
        ++ran; passed += ok;
        printf("CCHILDINTR case %s %s\n", name, ok ? "PASS" : "FAIL");
    }
    printf("CCHILDINTR %s (%d/%d cases)\n", ran && ran == passed ? "PASS" : "FAIL", passed, ran);
    return ran && ran == passed ? 0 : 1;
}
