// A traced program is asleep in a system call when a signal arrives. Its tracer sees what it
// sees on Linux: the call ends with one of the numbers that say "begin again"; then the signal,
// with the program already back at the svc; and if the tracer keeps the signal to itself, or
// the handler has SA_RESTART, the call goes on as if nothing had been, to the same deadline.
// Also: every call has an end, futex() and clone() as well.
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct regs { uint64_t x[31], sp, pc, pstate; };
#define SYSGOOD (SIGTRAP | 0x80)
#define LONG_MS 260  // what the timed ones wait for
#define FIRST_MS 60  // when the signal comes

__asm__(".text\n.globl one_call\n.type one_call,%function\none_call:\n mov x8, x0\n mov x0, x1\n mov x1, x2\n"
        " mov x2, x3\n mov x3, x4\n mov x4, x5\n mov x5, x6\n.globl one_svc\none_svc:\n svc #0\n ret\n");
extern long one_call(long nr, long a, long b, long c, long d, long e, long f);
extern char one_svc[];

static struct shared {
    volatile int handled, step;
    volatile long result, began, took_us;
    volatile uint32_t word;
} *sh;

static int bad;
static char said[2048];
static void wrong(const char *form, ...) {
    va_list a;
    const size_t n = strlen(said);
    va_start(a, form);
    if (n < sizeof said - 200) {
        if (n) strcat(said, "; ");
        vsnprintf(said + strlen(said), 190, form, a);
    }
    va_end(a);
    bad++;
}
#define OK(is, ...) do { if (!(is)) wrong(__VA_ARGS__); } while (0)
static long now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}
static void nap(long us) {
    struct timespec t = {us / 1000000, us % 1000000 * 1000};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}

enum kind { READ, SLEEP, POLL, SELECT, FUTEX, TIMED_FUTEX, EPOLL };
static const struct { const char *name; long nr; int ends; } kinds[] = {
    {"read", SYS_read, -512}, {"nanosleep", SYS_nanosleep, -516}, {"ppoll", SYS_ppoll, -514},
    {"pselect6", SYS_pselect6, -514}, {"futex", SYS_futex, -512}, {"futex with a timeout", SYS_futex, -516},
    {"epoll_pwait", SYS_epoll_pwait, -EINTR},
};

static void handler(int sig) { (void)sig; sh->handled++; }

static void traced(enum kind k, int from, int restart) {
    struct sigaction a;
    memset(&a, 0, sizeof a);
    a.sa_handler = handler;
    a.sa_flags = restart ? SA_RESTART : 0;
    sigaction(SIGUSR1, &a, 0);
    char c;
    struct timespec t = {LONG_MS / 1000, LONG_MS % 1000 * 1000000};
    struct pollfd p = {from, POLLIN, 0};
    const int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN};
    epoll_ctl(ep, EPOLL_CTL_ADD, from, &ev);
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    syscall(SYS_kill, getpid(), SIGSTOP);
    long r = 0; // (no other system call before this one: the tracer would be a pair off)
    switch (k) {
    case READ: r = one_call(SYS_read, from, (long)&c, 1, 0, 0, 0); break;
    case SLEEP: r = one_call(SYS_nanosleep, (long)&t, 0, 0, 0, 0, 0); break;
    case POLL: r = one_call(SYS_ppoll, (long)&p, 1, (long)&t, 0, 8, 0); break;
    case SELECT: r = one_call(SYS_pselect6, 0, 0, 0, 0, (long)&t, 0); break;
    case FUTEX: r = one_call(SYS_futex, (long)&sh->word, 0 /*FUTEX_WAIT*/, 0, 0, 0, 0); break;
    case TIMED_FUTEX: r = one_call(SYS_futex, (long)&sh->word, 0, 0, (long)&t, 0, 0); break;
    case EPOLL: r = one_call(SYS_epoll_pwait, ep, (long)&ev, 1, LONG_MS, 0, 8); break;
    }
    sh->took_us = now_us() - sh->began;
    sh->result = r;
    _exit(5);
}

static int wait_for(pid_t p, int *status, long ms) {
    const long till = now_us() + ms * 1000;
    pid_t r;
    while ((r = waitpid(p, status, WNOHANG)) == 0 && now_us() < till) nap(300);
    return r == p;
}
static int asleep(pid_t p) {
    char name[64], line[256];
    snprintf(name, sizeof name, "/proc/%d/stat", p);
    FILE *f = fopen(name, "r");
    if (!f) return 0;
    const size_t n = fread(line, 1, sizeof line - 1, f);
    fclose(f);
    line[n] = 0;
    const char *at = strrchr(line, ')');
    return at && at[1] == ' ' && at[2] == 'S';
}
static struct regs r;
static int regs_of(pid_t p) {
    struct iovec v = {&r, sizeof r};
    memset(&r, 0, sizeof r);
    return ptrace(PTRACE_GETREGSET, p, (void *)NT_PRSTATUS, &v) == 0;
}
// Go on, and stop at the next call's begin or end (0x85), or for a signal.
static int next(pid_t p, int sig, int want, const char *what) {
    int st = 0;
    if (ptrace(PTRACE_SYSCALL, p, 0, sig) != 0) { wrong("%s: ptrace: %s", what, strerror(errno)); return 0; }
    if (!wait_for(p, &st, 3000)) { wrong("%s: it does not stop", what); return 0; }
    if (!WIFSTOPPED(st) || WSTOPSIG(st) != want) { wrong("%s: status %x", what, st); return 0; }
    return regs_of(p);
}

enum how { SUPPRESS, HANDLE, RESTART };
static void interrupted(enum kind k, enum how how) {
    int to[2], st = 0;
    if (pipe(to) != 0) return;
    memset((void *)sh, 0, sizeof *sh);
    const pid_t p = fork();
    if (p == 0) { prctl(PR_SET_PDEATHSIG, SIGKILL); alarm(20); traced(k, to[0], how == RESTART); }
    if (!wait_for(p, &st, 3000) || !WIFSTOPPED(st)) { wrong("it does not begin: %x", st); goto out; }
    ptrace(PTRACE_SETOPTIONS, p, 0, PTRACE_O_TRACESYSGOOD);
    const uint64_t svc = (uint64_t)(uintptr_t)one_svc;
    if (!next(p, 0, SYSGOOD, "begin")) goto out;
    const uint64_t x0 = r.x[0];
    OK(r.x[8] == (uint64_t)kinds[k].nr && r.pc == svc + 4, "begin: x8=%d pc=svc%+ld", (int)r.x[8], (long)(r.pc - svc));
    const long began = sh->began = now_us();
    if (ptrace(PTRACE_SYSCALL, p, 0, 0) != 0) goto out;
    // (Whoever naps wakes up together with everybody who polls: let it go to sleep again first.)
    while (!asleep(p) && now_us() < began + 2000000) { nap(300); sched_yield(); }
    while (now_us() < began + FIRST_MS * 1000) nap(300);
    kill(p, SIGUSR1);
    if (!wait_for(p, &st, 3000) || !WIFSTOPPED(st) || WSTOPSIG(st) != SYSGOOD || !regs_of(p)) {
        wrong("the call has no end: %x", st);
        goto out;
    }
    OK((int64_t)r.x[0] == kinds[k].ends && r.pc == svc + 4, "it ends with %ld, not %d, pc=svc%+ld", (long)r.x[0], kinds[k].ends,
       (long)(r.pc - svc));
    if (!next(p, 0, SIGUSR1, "the signal")) goto out;
    const int again = kinds[k].ends != -EINTR;
    OK(r.x[0] == (again ? x0 : (uint64_t)-EINTR) && r.pc == svc + (again ? 0 : 4), "the signal: x0=%lx pc=svc%+ld", (long)r.x[0],
       (long)(r.pc - svc));
    OK(sh->handled == 0, "the handler has run already");
    const int goes_on = again && (how == SUPPRESS || (how == RESTART && kinds[k].ends == -512));
    if (how == SUPPRESS && again) {
        // It begins again: a further pair, and the time it was given has not changed.
        if (!next(p, 0, SYSGOOD, "again")) goto out;
        OK(r.pc == svc + 4, "again: pc=svc%+ld", (long)(r.pc - svc));
    }
    if (ptrace(PTRACE_CONT, p, 0, how == SUPPRESS ? 0 : SIGUSR1) != 0) goto out;
    if (goes_on && (k == READ || k == FUTEX)) {
        nap(30000);
        OK(sh->result == 0 && waitpid(p, &st, WNOHANG) == 0, "it does not go on waiting: %ld", sh->result);
        if (k == READ) (void)!write(to[1], "y", 1);
        else for (int i = 0; i < 1000 && syscall(SYS_futex, &sh->word, 1 /*FUTEX_WAKE*/, 1, 0, 0, 0) == 0; i++) nap(1000);
    }
    st = 0;
    if (!wait_for(p, &st, 3000) || !WIFEXITED(st) || WEXITSTATUS(st) != 5) { wrong("it ends with %x", st); goto out; }
    OK(sh->handled == (how != SUPPRESS), "the handler has run %d times", sh->handled);
    const long want = !goes_on ? -EINTR : k == READ ? 1 : k == TIMED_FUTEX ? -ETIMEDOUT : 0;
    OK(sh->result == want, "result %ld, not %ld", sh->result, want);
    if (goes_on && k != READ && k != FUTEX)
        OK(sh->took_us >= LONG_MS * 1000 - 2000 && sh->took_us < (LONG_MS + FIRST_MS - 10) * 1000, "it has waited %ld us of %d", sh->took_us,
           LONG_MS * 1000);
    if (!goes_on) OK(sh->took_us < (LONG_MS - 10) * 1000, "it has waited %ld us though it was cut short", sh->took_us);
out:
    kill(p, SIGKILL);
    while (waitpid(p, &st, 0) == p && !WIFEXITED(st) && !WIFSIGNALED(st)) {}
    close(to[0]);
    close(to[1]);
}

// On to the next begin or end of a call; the news that its child has ended may come before it.
static int on_to(pid_t p, int i, const char *what) {
    int st = 0;
    for (int more = 0; more < 2; more++) {
        if (ptrace(PTRACE_SYSCALL, p, 0, 0) != 0 || !wait_for(p, &st, 3000) || !WIFSTOPPED(st)) break;
        if (WSTOPSIG(st) == SYSGOOD) return regs_of(p);
        if (WSTOPSIG(st) != SIGCHLD) break;
    }
    wrong("call %d, %s: status %x", i, what, st);
    return 0;
}

// Every call begins and ends.
static void pairs(void) {
    static const long nr[] = {SYS_getppid, SYS_futex, SYS_clone, SYS_wait4, SYS_getppid};
    int st = 0;
    memset((void *)sh, 0, sizeof *sh);
    const pid_t me = getpid(), p = fork();
    if (p == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        alarm(20);
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        syscall(SYS_kill, getpid(), SIGSTOP);
        one_call(SYS_getppid, 0, 0, 0, 0, 0, 0);
        one_call(SYS_futex, (long)&sh->word, 1 /*FUTEX_WAKE*/, 1, 0, 0, 0);
        const long c = one_call(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
        if (c == 0) syscall(SYS_exit_group, 3);
        sh->result = c;
        one_call(SYS_wait4, c, (long)&sh->step, 0, 0, 0, 0);
        one_call(SYS_getppid, 0, 0, 0, 0, 0, 0);
        _exit(5);
    }
    if (!wait_for(p, &st, 3000) || !WIFSTOPPED(st)) { wrong("it does not begin: %x", st); return; }
    ptrace(PTRACE_SETOPTIONS, p, 0, PTRACE_O_TRACESYSGOOD);
    long child = 0;
    for (int i = 0; i < 5 && !bad; i++) {
        if (!on_to(p, i, "begin")) break;
        if (i == 3 && r.x[8] == SYS_wait4) child = (long)r.x[0];
        OK(r.x[8] == (uint64_t)nr[i], "call %d begins as %d, not %d", i, (int)r.x[8], (int)nr[i]);
        if (bad || !on_to(p, i, "end")) break;
        const long x0 = (long)r.x[0];
        OK(i == 0 || i == 4 ? x0 == me : i == 1 ? x0 == 0 : i == 2 ? x0 > 0 : x0 == child, "call %d (%d) ends with %ld", i, (int)nr[i], x0);
    }
    kill(p, SIGKILL);
    waitpid(p, &st, 0);
}

int main(void) {
    static const char *const hows[] = {"kept back", "handled", "handled, SA_RESTART"};
    int cases = 0, failed = 0;
    setvbuf(stdout, 0, _IOLBF, 0);
    alarm(120);
    sh = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    for (int k = READ; k <= EPOLL + 1; k++)
        for (int how = SUPPRESS; how <= (k > EPOLL ? 0 : RESTART); how++) {
            bad = 0;
            said[0] = 0;
            if (k <= EPOLL) interrupted((enum kind)k, (enum how)how);
            else pairs();
            cases++;
            const char *name = k <= EPOLL ? kinds[k].name : "every call", *form = k <= EPOLL ? hows[how] : "has a begin and an end";
            if (bad) { failed++; printf("  WRONG %s, %s: %s\n", name, form, said); }
            else printf("  ok %s, %s\n", name, form);
        }
    printf("TRACEWAIT %s cases=%d wrong=%d\n", failed ? "FAIL" : "PASS", cases, failed);
    return failed != 0;
}
