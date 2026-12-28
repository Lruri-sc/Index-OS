// traps: what an instruction that cannot be carried out does to the program that ran into it: the signal, its siginfo,
// the way on behind it; and what a debugger sees of it (breakpoints, single steps, a crash before it is one).
//     traps [part of a name]
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

static int cases, wrong, bad;
static const char *only, *now_at;
#define WRONG(...) do { if (!bad++) { printf("  %-52s WRONG: ", now_at); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define CASE(name) if ((!only || strstr(name, only)) && (now_at = name, bad = 0, ++cases, alarm(20), 1))
#define DONE do { if (bad) ++wrong; else printf("  %-52s ok\n", now_at); alarm(0); fflush(stdout); } while (0)

static volatile int hits, thread_of;
static siginfo_t seen;
static uint64_t seen_pc, seen_address;
static int to_caller; // go on where x30 points, not behind the instruction
static void step_over(int s, siginfo_t *si, void *u) {
    ucontext_t *uc = u;
    (void)s;
    ++hits;
    seen = *si;
    seen_pc = uc->uc_mcontext.pc;
    seen_address = uc->uc_mcontext.fault_address;
    thread_of = (int)syscall(SYS_gettid);
    if (to_caller) uc->uc_mcontext.pc = uc->uc_mcontext.regs[30];
    else uc->uc_mcontext.pc += 4;
}
static void on(int sig, void (*f)(int, siginfo_t *, void *), int flags) {
    struct sigaction a;
    memset(&a, 0, sizeof a);
    a.sa_sigaction = f;
    a.sa_flags = SA_SIGINFO | flags;
    sigaction(sig, &a, NULL);
    hits = 0;
    memset(&seen, 0, sizeof seen);
}
static void off(int sig) { signal(sig, SIG_DFL); }

// Functions of one instruction each: their address is that of the instruction.
#define ONE(name, what) extern char name[]; __asm__(".text\n.p2align 2\n" #name ":\n" what "\nret\n")
ONE(i_udf, ".inst 0x00000000");
ONE(i_brk, "brk #0x3e8");
ONE(i_sctlr, "mrs x0, sctlr_el1");
ONE(i_physical, "mrs x0, cntpct_el0");
ONE(i_mask, "msr daifset, #2");
ONE(i_crooked, "ldr x1, [sp]"); // called with sp off by 8
ONE(i_plain, "add x0, x0, #1");
ONE(i_store, "str x0, [x1]");
static void run(char *f) { ((void (*)(void))f)(); }
static long add_one(long x) { return ((long (*)(long))i_plain)(x); }
static void store(long x, long *p) { ((void (*)(long, long *))i_store)(x, p); }

static void raised(char *f, int sig, int code, const char *what) {
    on(sig, step_over, 0);
    run(f);
    if (hits != 1) WRONG("%s: %d signals", what, hits);
    else if (seen.si_signo != sig || seen.si_code != code) WRONG("%s: signal %d with si_code %d, want %d with %d", what, seen.si_signo, seen.si_code, sig, code);
    else if (seen.si_addr != f || seen_pc != (uint64_t)f) WRONG("%s: si_addr %p, pc %#lx, it is at %p", what, seen.si_addr, (long)seen_pc, f);
    off(sig);
}

// A child that does this; how it ended.
static int ends(void (*f)(void)) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) { f(); _exit(77); }
    int st = -1;
    if (waitpid(p, &st, 0) != p) WRONG("waitpid: %s", strerror(errno));
    return st;
}
static void dies(void (*f)(void), int sig, const char *what) {
    int st = ends(f);
    if (!WIFSIGNALED(st) || WTERMSIG(st) != sig) WRONG("%s: ended with status %#x, want signal %d", what, st, sig);
}
static void c_udf(void) { run(i_udf); }
static void c_brk(void) { run(i_brk); }
static void c_trap(void) { __builtin_trap(); }
static void c_odd(void) { run(i_plain + 2); }
static void c_ignored(void) { signal(SIGILL, SIG_IGN); run(i_udf); }
static void c_blocked(void) { sigset_t s; sigfillset(&s); sigprocmask(SIG_BLOCK, &s, NULL); run(i_brk); }
static void again(int s, siginfo_t *si, void *u) { (void)s; (void)si; (void)u; run(i_udf); }
static void c_nested(void) { on(SIGILL, again, 0); run(i_udf); }

static void *in_a_thread(void *p) { *(int *)p = (int)syscall(SYS_gettid); run(i_udf); return NULL; }

// ---- a debugger
struct regs { uint64_t regs[31], sp, pc, pstate; }; // NT_PRSTATUS
static int get_regs(pid_t p, struct regs *r) { struct iovec v = {r, sizeof *r}; return (int)ptrace(PTRACE_GETREGSET, p, (void *)1, &v); }
static int set_regs(pid_t p, struct regs *r) { struct iovec v = {r, sizeof *r}; return (int)ptrace(PTRACE_SETREGSET, p, (void *)1, &v); }
static pid_t traced(void (*f)(void)) {
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);
        f();
        _exit(77);
    }
    int st = 0;
    if (waitpid(p, &st, 0) != p || !WIFSTOPPED(st) || WSTOPSIG(st) != SIGSTOP) WRONG("the child did not stop: %#x", st);
    return p;
}
static int goes_on(pid_t p, int how, int sig) { // the status of its next stop, or its end
    int st = -1;
    if (ptrace(how, p, 0, (void *)(long)sig) != 0) WRONG("going on: %s", strerror(errno));
    if (waitpid(p, &st, 0) != p) WRONG("waitpid: %s", strerror(errno));
    return st;
}
static siginfo_t info_of(pid_t p) { siginfo_t s; memset(&s, 0xee, sizeof s); if (ptrace(PTRACE_GETSIGINFO, p, 0, &s) != 0) WRONG("PTRACE_GETSIGINFO: %s", strerror(errno)); return s; }
static void gone(pid_t p) { kill(p, SIGKILL); waitpid(p, NULL, 0); }
#define STOPPED(st, sig) (WIFSTOPPED(st) && WSTOPSIG(st) == (sig))

enum { ROUNDS = 200 }; // (an instruction cache that was not told of a breakpoint lets it pass now and then)
static void t_count(void) { long x = 0; for (int i = 0; i < ROUNDS; ++i) x = add_one(x); _exit(x == ROUNDS ? 33 : 44); }
static void t_store(void) { store(5, (long *)8); _exit(34); }
static void h_store(int s, siginfo_t *si, void *u) { (void)u; _exit(s == SIGSEGV && si->si_code == SEGV_MAPERR && si->si_addr == (void *)8 ? 35 : 45); }
static void t_handles(void) { on(SIGSEGV, h_store, 0); store(5, (long *)8); _exit(46); }
static void t_core(void) {
    struct rlimit l = {RLIM_INFINITY, RLIM_INFINITY};
    char d[] = "/tmp/traps.XXXXXX";
    setrlimit(RLIMIT_CORE, &l);
    if (!mkdtemp(d) || chdir(d) != 0) _exit(47);
    store(5, (long *)8);
    _exit(48);
}
static void h_usr(int s, siginfo_t *si, void *u) { (void)u; _exit(s == SIGUSR1 && si->si_code == SI_QUEUE && si->si_value.sival_int == 4711 ? 36 : 49); }
static void t_usr(void) { on(SIGUSR1, h_usr, 0); for (;;) pause(); }

static uint64_t counter(void) { uint64_t v; __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v)); return v; }

int main(int argc, char **argv) {
    only = argc > 1 ? argv[1] : NULL;
    CASE("an undefined instruction: SIGILL") { raised(i_udf, SIGILL, ILL_ILLOPC, "udf"); DONE; }
    CASE("a breakpoint instruction: SIGTRAP") { raised(i_brk, SIGTRAP, TRAP_BRKPT, "brk"); DONE; }
    CASE("what only the kernel may do: SIGILL") {
        raised(i_sctlr, SIGILL, ILL_ILLOPC, "reading sctlr_el1");
        raised(i_physical, SIGILL, ILL_ILLOPC, "reading cntpct_el0");
        raised(i_mask, SIGILL, ILL_ILLOPC, "masking interrupts");
        DONE;
    }
    CASE("the counter can be read") {
        uint64_t f, a, b;
        struct timespec x, y, nap = {0, 50000000};
        __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(f));
        clock_gettime(CLOCK_MONOTONIC, &x); a = counter();
        nanosleep(&nap, NULL);
        b = counter(); clock_gettime(CLOCK_MONOTONIC, &y);
        double by_clock = (double)(y.tv_sec - x.tv_sec) + (double)(y.tv_nsec - x.tv_nsec) / 1e9, by_counter = (double)(b - a) / (double)f;
        if (f < 1000000 || b <= a || by_counter > by_clock * 1.001 || by_counter < by_clock * 0.9) WRONG("%lu Hz, %lu to %lu: %.6f s; the clock says %.6f s", (long)f, (long)a, (long)b, by_counter, by_clock);
        DONE;
    }
    CASE("a stack pointer off by eight: SIGBUS") {
        static char other[65536] __attribute__((aligned(16)));
        stack_t s = {.ss_sp = other, .ss_size = sizeof other}, none = {.ss_flags = SS_DISABLE};
        uint64_t sp = 0;
        sigaltstack(&s, NULL);
        on(SIGBUS, step_over, SA_ONSTACK);
        __asm__ volatile("mov x19, x30\n sub sp, sp, #40\n mov %0, sp\n blr %1\n add sp, sp, #40\n mov x30, x19\n"
                         : "=&r"(sp) : "r"(i_crooked) : "x1", "x19", "x30", "memory");
        // (QEMU's own CPU does not look at the stack pointer; a real one does.)
        if (hits == 0) printf("    this CPU does not mind\n");
        else if (hits != 1 || seen.si_signo != SIGBUS || seen.si_code != BUS_ADRALN) WRONG("%d signals, the last %d with si_code %d", hits, seen.si_signo, seen.si_code);
        else if (seen.si_addr != (void *)sp || seen_pc != (uint64_t)i_crooked) WRONG("si_addr %p, sp was %#lx; pc %#lx", seen.si_addr, (long)sp, (long)seen_pc);
        off(SIGBUS);
        sigaltstack(&none, NULL);
        DONE;
    }
    CASE("a jump between two instructions: SIGBUS") {
        on(SIGBUS, step_over, 0);
        to_caller = 1;
        run(i_plain + 2);
        to_caller = 0;
        if (hits != 1 || seen.si_signo != SIGBUS || seen.si_code != BUS_ADRALN) WRONG("%d signals, the last %d with si_code %d", hits, seen.si_signo, seen.si_code);
        else if (seen.si_addr != i_plain + 2 || seen_pc != (uint64_t)(i_plain + 2)) WRONG("si_addr %p, pc %#lx, want %p", seen.si_addr, (long)seen_pc, i_plain + 2);
        off(SIGBUS);
        DONE;
    }
    CASE("a store to nothing says where") {
        on(SIGSEGV, step_over, 0);
        store(1, (long *)0x18);
        if (hits != 1 || seen.si_code != SEGV_MAPERR || seen.si_addr != (void *)0x18 || seen_address != 0x18) WRONG("%d signals, si_code %d, si_addr %p, fault_address %#lx", hits, seen.si_code, seen.si_addr, (long)seen_address);
        off(SIGSEGV);
        DONE;
    }
    CASE("wfi and wfe do not hold a program up") {
        time_t t = time(NULL);
        for (int i = 0; i < 20; ++i) __asm__ volatile("wfi\n wfe\n sevl\n wfe\n yield");
        if (time(NULL) > t + 5) WRONG("%ld s", (long)(time(NULL) - t));
        DONE;
    }
    CASE("in a thread: the thread gets it") {
        pthread_t t;
        int its = 0;
        on(SIGILL, step_over, 0);
        pthread_create(&t, NULL, in_a_thread, &its);
        pthread_join(t, NULL);
        if (hits != 1 || thread_of != its || its == getpid()) WRONG("%d signals, in thread %d, it was thread %d", hits, thread_of, its);
        off(SIGILL);
        DONE;
    }
    CASE("without a handler it is the end") {
        dies(c_udf, SIGILL, "an undefined instruction");
        dies(c_brk, SIGTRAP, "brk");
        dies(c_trap, SIGTRAP, "__builtin_trap()");
        dies(c_odd, SIGBUS, "a crooked jump");
        DONE;
    }
    CASE("ignored or blocked: the end all the same") {
        dies(c_ignored, SIGILL, "ignored");
        dies(c_blocked, SIGTRAP, "blocked");
        dies(c_nested, SIGILL, "in its own handler");
        DONE;
    }
    CASE("debugger: a breakpoint, a step, and on") {
        pid_t p = traced(t_count);
        struct regs r;
        siginfo_t si;
        errno = 0;
        long was = ptrace(PTRACE_PEEKTEXT, p, i_plain, 0);
        if (errno) WRONG("PTRACE_PEEKTEXT: %s", strerror(errno));
        long with = (was & ~0xffffffffL) | 0xd4200000L; // brk #0
        for (int i = 0; i < ROUNDS && !bad; ++i) {
            if (ptrace(PTRACE_POKETEXT, p, i_plain, (void *)with) != 0) WRONG("PTRACE_POKETEXT: %s", strerror(errno));
            int st = goes_on(p, PTRACE_CONT, 0);
            if (!STOPPED(st, SIGTRAP)) { WRONG("round %d: status %#x, not a stop at the breakpoint", i, st); break; }
            si = info_of(p);
            if (si.si_signo != SIGTRAP || si.si_code != TRAP_BRKPT || si.si_addr != i_plain) WRONG("the stop says signal %d, si_code %d, si_addr %p", si.si_signo, si.si_code, si.si_addr);
            get_regs(p, &r);
            if (r.pc != (uint64_t)i_plain || r.regs[0] != (uint64_t)i) WRONG("pc %#llx, x0 %llu, want %p, %d", (long long)r.pc, (long long)r.regs[0], i_plain, i);
            ptrace(PTRACE_POKETEXT, p, i_plain, (void *)was);
            st = goes_on(p, PTRACE_SINGLESTEP, 0);
            if (!STOPPED(st, SIGTRAP)) { WRONG("round %d: status %#x, not a stop behind the step", i, st); break; }
            si = info_of(p);
            if (si.si_signo != SIGTRAP || si.si_code != TRAP_TRACE) WRONG("the step says signal %d, si_code %d", si.si_signo, si.si_code);
            get_regs(p, &r);
            if (r.pc != (uint64_t)i_plain + 4 || r.regs[0] != (uint64_t)i + 1) WRONG("behind the step pc %#llx, x0 %llu", (long long)r.pc, (long long)r.regs[0]);
        }
        if (bad) gone(p);
        else { int st = goes_on(p, PTRACE_CONT, 0); if (!WIFEXITED(st) || WEXITSTATUS(st) != 33) WRONG("it ended with %#x", st); }
        DONE;
    }
    CASE("debugger: hears of a crash before it is one") {
        pid_t p = traced(t_store);
        int st = goes_on(p, PTRACE_CONT, 0);
        if (!STOPPED(st, SIGSEGV)) WRONG("status %#x, not a stop with SIGSEGV", st);
        else {
            siginfo_t si = info_of(p);
            struct regs r;
            if (si.si_signo != SIGSEGV || si.si_code != SEGV_MAPERR || si.si_addr != (void *)8) WRONG("signal %d, si_code %d, si_addr %p", si.si_signo, si.si_code, si.si_addr);
            get_regs(p, &r);
            if (r.pc != (uint64_t)i_store) WRONG("pc %#llx, it is at %p", (long long)r.pc, i_store);
            r.pc += 4;
            set_regs(p, &r);
            st = goes_on(p, PTRACE_CONT, 0);
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 34) WRONG("led past it, it ended with %#x", st);
        }
        DONE;
    }
    CASE("debugger: passes it on to the handler") {
        pid_t p = traced(t_handles);
        int st = goes_on(p, PTRACE_CONT, 0);
        if (!STOPPED(st, SIGSEGV)) WRONG("status %#x, not a stop with SIGSEGV", st);
        else { st = goes_on(p, PTRACE_CONT, SIGSEGV); if (!WIFEXITED(st) || WEXITSTATUS(st) != 35) WRONG("the handler was not told the same: %#x", st); }
        DONE;
    }
    CASE("debugger: or lets it die, with a core file") {
        pid_t p = traced(t_core);
        int st = goes_on(p, PTRACE_CONT, 0);
        char d[64], n[80];
        if (!STOPPED(st, SIGSEGV)) WRONG("status %#x, not a stop with SIGSEGV", st);
        else {
            snprintf(n, sizeof n, "/proc/%d/cwd", p);
            ssize_t k = readlink(n, d, sizeof d - 1);
            d[k > 0 ? k : 0] = 0;
            st = goes_on(p, PTRACE_CONT, SIGSEGV);
            if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGSEGV || !WCOREDUMP(st)) WRONG("it ended with %#x", st);
            snprintf(n, sizeof n, "%s/core", d);
            if (access(n, F_OK) != 0) WRONG("no core file: %s: %s", n, strerror(errno));
            unlink(n);
            if (d[0]) rmdir(d);
        }
        DONE;
    }
    CASE("debugger: what came with somebody's signal") {
        pid_t p = traced(t_usr);
        union sigval v = {.sival_int = 4711};
        if (ptrace(PTRACE_CONT, p, 0, 0) != 0) WRONG("going on: %s", strerror(errno));
        usleep(20000);
        sigqueue(p, SIGUSR1, v);
        int st = 0;
        waitpid(p, &st, 0);
        siginfo_t si = info_of(p);
        if (!STOPPED(st, SIGUSR1) || si.si_signo != SIGUSR1 || si.si_code != SI_QUEUE || si.si_pid != getpid() || si.si_value.sival_int != 4711)
            WRONG("status %#x: signal %d, si_code %d, from %d, value %d", st, si.si_signo, si.si_code, si.si_pid, si.si_value.sival_int);
        st = goes_on(p, PTRACE_CONT, SIGUSR1);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 36) WRONG("the handler was not told the same: %#x", st);
        DONE;
    }
    CASE("debugger: gives a signal other contents") {
        pid_t p = traced(t_usr);
        siginfo_t si;
        ptrace(PTRACE_CONT, p, 0, 0);
        usleep(20000);
        kill(p, SIGUSR1);
        int st = 0;
        waitpid(p, &st, 0);
        si = info_of(p);
        if (si.si_code != SI_USER || si.si_pid != getpid()) WRONG("kill(): si_code %d from %d", si.si_code, si.si_pid);
        si.si_code = SI_QUEUE;
        si.si_value.sival_int = 4711;
        if (ptrace(PTRACE_SETSIGINFO, p, 0, &si) != 0) WRONG("PTRACE_SETSIGINFO: %s", strerror(errno));
        st = goes_on(p, PTRACE_CONT, SIGUSR1);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 36) WRONG("the handler was told something else: %#x", st);
        DONE;
    }
    printf("TRAPS %s cases=%d wrong=%d\n", wrong || !cases ? "FAIL" : "PASS", cases, wrong);
    return wrong || !cases;
}
