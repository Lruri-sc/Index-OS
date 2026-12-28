/* ptrace(2) as gdb, strace and their relatives use it: every request, every kind of stop, every option.
 *
 * Until now a tracer got single steps, system calls and signals. What it asked for beyond that was granted and did not happen:
 * the options for fork(), exec() and exit() were taken and forgotten, there were no floating-point registers, PTRACE_SEIZE did not
 * exist, a program that had been stopped was found in the middle of a call, and of the threads of a program only one was ever seen to
 * its end; and there was no way to its memory but ptrace() itself, word by word. Here, one group each: attaching to a process that has stopped, and that in the middle of a call; whom a program makes, and what
 * it becomes; the stop of a whole process as its tracer sees it; a call that is looked at, changed, left out; signals, and what is known
 * of them; the registers; single steps; threads; the end of the tracer; a tracer that is not the father; /proc/<pid>/mem, process_vm_readv() and personality(); and how gdb and strace begin.
 * Linux 6.12: kernel/ptrace.c, kernel/signal.c, kernel/exit.c, arch/arm64/kernel/{ptrace,signal,syscall}.c, ptrace(2).
 * Every group runs in a process of its own.   puppet [group]
 * Success marker: PUPPET PASS. */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PG 4096L
static struct {
    atomic_int cases, wrong, told, go, there, heard;
    volatile long number[64];
} *S;
static void result(int is, int line, const char *form, ...) {
    atomic_fetch_add(&S->cases, 1);
    if (is) return;
    atomic_fetch_add(&S->wrong, 1);
    if (atomic_fetch_add(&S->told, 1) >= 8) return; /* (of one group) */
    char what[500];
    va_list l;
    va_start(l, form);
    vsnprintf(what, sizeof what, form, l);
    va_end(l);
    printf("    wrong (line %d): %s\n", line, what);
    fflush(stdout);
}
#define OK(is, ...) result(!!(is), __LINE__, __VA_ARGS__)
#define NO(call, error) do { errno = 0; const long r_ = (long)(call); const int e_ = errno; result(r_ == -1 && e_ == (error), __LINE__, "%s: %ld (%s), not %s", #call, r_, strerror(e_), #error); } while (0)
#define IS(call, value) do { errno = 0; const long r_ = (long)(call); const int e_ = errno; const long v_ = (long)(value); result(r_ == v_, __LINE__, "%s: %ld (%s), not %ld", #call, r_, strerror(e_), v_); } while (0)
/* What the rest of the group needs. */
#define NEED(is) do { const int i_ = !!(is); const int e_ = errno; result(i_, __LINE__, "%s: %s", #is, strerror(e_)); if (!i_) return; } while (0)
static long us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000 + t.tv_nsec / 1000; }
static void nap(long n) { struct timespec t = {n / 1000000, n % 1000000 * 1000}; nanosleep(&t, 0); }
#define SOON(is) do { const long end_ = us() + 20000000; int i_; while (!(i_ = !!(is)) && us() < end_) nap(300); result(i_, __LINE__, "%s: not even after 20 s", #is); } while (0)
static int number_in(const char *file, const char *what, int base) {
    char text[2000];
    const int fd = open(file, O_RDONLY);
    const ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof text - 1);
    if (fd >= 0) close(fd);
    if (n <= 0) return -1;
    text[n] = 0;
    const char *at = strstr(text, what);
    return at ? (int)strtol(at + strlen(what), 0, base) : -1;
}
static char state(pid_t p) {
    char name[64], text[400];
    snprintf(name, sizeof name, "/proc/%d/stat", p);
    const int fd = open(name, O_RDONLY);
    const ssize_t n = fd < 0 ? -1 : read(fd, text, sizeof text - 1);
    if (fd >= 0) close(fd);
    if (n <= 0) return 0;
    text[n] = 0;
    const char *at = strrchr(text, ')');
    return at ? at[2] : 0;
}
static int tracer_of(pid_t p) { char name[64]; snprintf(name, sizeof name, "/proc/%d/status", p); return number_in(name, "TracerPid:", 10); }

/* ---- the tracer's side */
#define SEIZE 0x4206
#define INTERRUPT 0x4207
#define LISTEN 0x4208
#define PEEKSIGINFO 0x4209
#define GETSIGMASK 0x420a
#define SETSIGMASK 0x420b
#define GETINFO 0x420e
#define SYSEMU 31
#define SYSEMU_STEP 32
#define WITH_SYSGOOD 1
#define WITH_FORK 2
#define WITH_VFORK 4
#define WITH_CLONE 8
#define WITH_EXEC 0x10
#define WITH_VDONE 0x20
#define WITH_EXIT 0x40
#define WITH_EXITKILL 0x100000
#define SIG_(s) ((s) << 8 | 0x7f)
#define CALL SIG_(SIGTRAP | 0x80)
#define EVENT(e) SIG_(SIGTRAP | (e) << 8)
#define GROUP(s) SIG_((s) | 128 << 8)
#define EXITED(n) ((n) << 8)
struct regs { uint64_t x[31], sp, pc, pstate; };
static long pt(long request, pid_t p, unsigned long addr, unsigned long data) { return syscall(SYS_ptrace, request, p, addr, data); }
static int regs_of(pid_t p, struct regs *r) {
    struct iovec v = {r, sizeof *r};
    memset(r, 0, sizeof *r);
    return pt(PTRACE_GETREGSET, p, NT_PRSTATUS, (unsigned long)&v) == 0 && v.iov_len == sizeof *r ? 0 : -1;
}
static int set_regs(pid_t p, const struct regs *r) { struct iovec v = {(void *)r, sizeof *r}; return (int)pt(PTRACE_SETREGSET, p, NT_PRSTATUS, (unsigned long)&v); }
/* What has become of it, within 20 seconds. */
static int hears(pid_t p) {
    for (const long till = us() + 20000000; us() < till; nap(200)) {
        int st = 0;
        const pid_t r = waitpid(p, &st, __WALL | WNOHANG);
        if (r == p) return st;
        if (r < 0) return -errno;
    }
    return -1000;
}
#define HEARS(p, want) do { const int s_ = hears(p), w_ = (want); result(s_ == w_, __LINE__, "%s: status %x, not %x", #p, (unsigned)s_, (unsigned)w_); } while (0)
/* The same, and nothing makes sense without it. */
#define MUST(p, want) do { const int s_ = hears(p), w_ = (want); result(s_ == w_, __LINE__, "%s: status %x, not %x", #p, (unsigned)s_, (unsigned)w_); if (s_ != w_) return; } while (0)
static int ended(pid_t p) { return hears(p); }
static void end(pid_t p) { kill(p, SIGKILL); for (int s; (s = hears(p)) >= 0 && WIFSTOPPED(s);) {} }

/* ---- the other side */
__asm__(".text\n.globl one_call\n.type one_call,%function\none_call:\n mov x8, x0\n mov x0, x1\n mov x1, x2\n"
        " mov x2, x3\n mov x3, x4\n mov x4, x5\n mov x5, x6\n.globl one_svc\none_svc:\n svc #0\n.globl behind_svc\nbehind_svc:\n nop\n ret\n"
        ".globl few_steps\nfew_steps:\n mov x0, #1\n add x0, x0, #2\n mov x8, #172\n svc #0\n mov x1, x0\n nop\nfew_end: b few_end\n"
        ".globl to_break\n.type to_break,%function\nto_break:\n mov x0, #40\n add x0, x0, #2\n ret\n"
        ".globl forks_here\n.type forks_here,%function\nforks_here:\n mov x8, #220\n mov x0, #17\n mov x1, xzr\n mov x2, xzr\n mov x3, xzr\n mov x4, xzr\n svc #0\n ret\n"
        ".globl forks_there\nforks_there:\n orr x0, x0, #0x100000000\n ret\n");
extern long one_call(long nr, long a, long b, long c, long d, long e, long f);
extern char one_svc[], few_steps[], to_break[], forks_there[];
extern long forks_here(void);
#define SVC ((uint64_t)one_svc)
extern long to_break_(void) __asm__("to_break");
static pid_t other(void (*what)(void)) {
    fflush(stdout);
    const pid_t p = fork();
    if (p == 0) { alarm(100); what(); _exit(0); }
    return p;
}
static void (*g_what)(void);
static void begins_traced(void) { ptrace(PTRACE_TRACEME, 0, 0, 0); syscall(SYS_kill, getpid(), SIGSTOP); g_what(); }
static pid_t traced(void (*what)(void)) { g_what = what; return other(begins_traced); }
static void idles(void) { for (;;) nap(10000); }

/* ==== a process that has stopped, and where that has been */
static int g_to[2];
static unsigned char g_big[200000];
static unsigned char nth(int i) { return (unsigned char)(i * 7 + (i >> 8) * 13 + (i >> 16)); }
static void writes(void) {
    close(g_to[0]);
    for (int i = 0; i < (int)sizeof g_big; i++) g_big[i] = nth(i);
    for (size_t at = 0; at < sizeof g_big;) {
        const long n = one_call(SYS_write, g_to[1], (long)(g_big + at), sizeof g_big - at, 0, 0, 0);
        if (n <= 0) _exit(1);
        const int k = atomic_fetch_add(&S->heard, 1);
        if (k < 60) S->number[k] = n;
        at += n;
    }
}
enum { ATTACHES, AS_GDB, SEIZES };
static void midwrite(int how) {
    int there = 0, st = 0;
    NEED(pipe(g_to) == 0);
    atomic_store(&S->heard, 0);
    const pid_t p = other(writes);
    close(g_to[1]);
    SOON(ioctl(g_to[0], FIONREAD, &there) == 0 && there == 65536 && state(p) == 'S');
    IS(kill(p, SIGSTOP), 0);
    IS(waitpid(p, &st, WUNTRACED), p);
    IS(st, SIG_(SIGSTOP));
    IS(pt(how == SEIZES ? SEIZE : PTRACE_ATTACH, p, 0, 0), 0);
    if (how == AS_GDB) { /* it is in its stop when PTRACE_ATTACH comes back, or this would find it running */
        IS(kill(p, SIGSTOP), 0);
        IS(pt(PTRACE_CONT, p, 0, 0), 0);
        MUST(p, SIG_(SIGSTOP));
    } else {
        IS(waitpid(p, &st, WNOHANG | __WALL), p);
        IS(st, how == SEIZES ? GROUP(SIGSTOP) : SIG_(SIGSTOP));
    }
    struct regs r;
    NEED(regs_of(p, &r) == 0);
    OK(r.pc == SVC + 4 && r.x[0] == 65536, "write(): x0 %ld, pc %+ld from its svc", (long)r.x[0], (long)(r.pc - SVC));
    IS(set_regs(p, &r), 0);
    IS(pt(PTRACE_DETACH, p, 0, 0), 0);
    SOON(state(p) == 'T'); /* nobody has continued it */
    IS(tracer_of(p), 0);
    IS(ioctl(g_to[0], FIONREAD, &there), 0);
    IS(there, 65536);
    IS(kill(p, SIGCONT), 0);
    int at = 0, first = -1;
    static unsigned char buf[8192];
    for (ssize_t n; (n = read(g_to[0], buf, sizeof buf)) > 0; at += n)
        for (int i = 0; i < n; i++)
            if (first < 0 && buf[i] != nth(at + i)) first = at + i;
    OK(at == (int)sizeof g_big && first < 0, "%d bytes of %d, the first wrong one %d", at, (int)sizeof g_big, first);
    IS(S->number[0], 65536);
    IS(ended(p), 0);
    close(g_to[0]);
}
#define NAP_MS 1000
static void sleeps(void) {
    const struct timespec t = {NAP_MS / 1000, NAP_MS % 1000 * 1000000L};
    S->number[0] = us();
    S->number[1] = one_call(SYS_nanosleep, (long)&t, 0, 0, 0, 0, 0);
}
static void midsleep(int how) {
    int st = 0;
    struct regs r;
    S->number[0] = 0;
    S->number[1] = -1;
    const pid_t p = other(sleeps);
    SOON(S->number[0] != 0 && state(p) == 'S');
    nap(NAP_MS / 2 * 1000);
    IS(kill(p, SIGSTOP), 0);
    IS(waitpid(p, &st, WUNTRACED), p);
    IS(pt(how == SEIZES ? SEIZE : PTRACE_ATTACH, p, 0, 0), 0);
    IS(waitpid(p, &st, WNOHANG | __WALL), p);
    IS(st, how == SEIZES ? GROUP(SIGSTOP) : SIG_(SIGSTOP));
    IS(pt(PTRACE_SETOPTIONS, p, 0, WITH_SYSGOOD), 0);
    NEED(regs_of(p, &r) == 0);
    OK(r.pc == SVC && r.x[8] == SYS_nanosleep, "asleep: pc %+ld, x8 %ld", (long)(r.pc - SVC), (long)r.x[8]);
    IS(set_regs(p, &r), 0);
    IS(pt(PTRACE_SYSCALL, p, 0, 0), 0);
    if (how != SEIZES) { /* that of PTRACE_ATTACH has been waiting for it */
        MUST(p, SIG_(SIGSTOP));
        IS(pt(PTRACE_SYSCALL, p, 0, 0), 0);
    }
    MUST(p, CALL); /* the first thing that it does is a call that begins */
    NEED(regs_of(p, &r) == 0);
    OK(r.pc == SVC + 4 && r.x[8] == SYS_restart_syscall && r.x[7] == 0, "it goes on: pc %+ld, x8 %ld, x7 %ld", (long)(r.pc - SVC), (long)r.x[8], (long)r.x[7]);
    IS(pt(PTRACE_SYSCALL, p, 0, 0), 0);
    MUST(p, CALL);
    const long took = us() - S->number[0];
    NEED(regs_of(p, &r) == 0);
    OK(r.pc == SVC + 4 && r.x[0] == 0 && r.x[7] == 1, "it is over: pc %+ld, x0 %ld, x7 %ld", (long)(r.pc - SVC), (long)r.x[0], (long)r.x[7]);
    OK(took >= NAP_MS * 1000L && took < NAP_MS * 1000L * 14 / 10, "%ld us for %d ms", took, NAP_MS);
    IS(pt(PTRACE_DETACH, p, 0, 0), 0);
    SOON(state(p) == 'T');
    IS(kill(p, SIGCONT), 0);
    IS(ended(p), 0);
    IS(S->number[1], 0);
}
static void stopped(void) {
    for (int how = ATTACHES; how <= SEIZES; how++) midwrite(how);
    midsleep(ATTACHES);
    midsleep(SEIZES);
}

/* ==== whom it makes, and what it becomes */
static struct log { pid_t p; char said[300]; } g_logs[24];
static int g_known;
static struct log *log_of(pid_t p) {
    for (int i = 0; i < g_known; i++)
        if (g_logs[i].p == p) return &g_logs[i];
    if (g_known == 24) return &g_logs[23];
    g_logs[g_known].p = p;
    g_logs[g_known].said[0] = 0;
    return &g_logs[g_known++];
}
static void note(pid_t p, const char *form, ...) {
    char *const s = log_of(p)->said;
    const size_t n = strlen(s);
    va_list l;
    va_start(l, form);
    vsnprintf(s + n, sizeof g_logs[0].said - n, form, l);
    va_end(l);
}
#define SAID(p, want) result(strcmp(log_of(p)->said, want) == 0, __LINE__, "%s: \"%s\", not \"%s\"", #p, log_of(p)->said, want)
static pid_t g_made[16];
static int g_makes;
/* Goes along with all of them to the end. */
static void follow(void) {
    static const char *const kNames[] = {0, "fork ", "vfork ", "clone ", "exec ", "done ", "exit"};
    for (const long till = us() + 40000000;;) {
        int st = 0;
        const pid_t p = waitpid(-1, &st, __WALL | WNOHANG);
        if (p < 0) return;
        if (p == 0) {
            if (us() > till) { OK(0, "they do not come to an end"); return; }
            nap(100);
            continue;
        }
        if (WIFEXITED(st)) { note(p, "exited%d", WEXITSTATUS(st)); continue; }
        if (WIFSIGNALED(st)) { note(p, "killed%d", WTERMSIG(st)); continue; }
        const int event = st >> 16, sig = st >> 8 & 0xff;
        unsigned long message = 0;
        int let = 0;
        if (event == 128) {
            note(p, "group%d ", sig);
        } else if (event >= 1 && event <= 6) {
            IS(pt(PTRACE_GETEVENTMSG, p, 0, (unsigned long)&message), 0);
            if (sig != SIGTRAP) note(p, "?%d ", sig);
            note(p, "%s", kNames[event]);
            if (event <= 3 && g_makes < 16) g_made[g_makes++] = (pid_t)message;
            if (event == 4 && message != (unsigned long)p) note(p, "was%s ", message == (unsigned long)S->number[20] ? "" : "?");
            if (event == 5) IS(message, g_made[g_makes - 1]);
            if (event == 6) note(p, "%04lx ", message);
        } else {
            note(p, "sig%d ", sig);
            if (sig != SIGSTOP && sig != SIGTRAP) let = sig;
        }
        if (event == 128 && sig != SIGTRAP) IS(pt(LISTEN, p, 0, 0), 0);
        else IS(pt(PTRACE_CONT, p, 0, let), 0);
    }
}
static void *nothing(void *a) { return a; }
static void family(void) {
    pid_t p = fork();
    if (p == 0) _exit(7);
    waitpid(p, 0, 0);
    if ((p = vfork()) == 0) _exit(3);
    waitpid(p, 0, 0);
    p = (pid_t)syscall(SYS_clone, 0x800000 /*CLONE_UNTRACED*/ | SIGCHLD, 0, 0, 0, 0);
    if (p == 0) _exit(5);
    waitpid(p, 0, 0);
    pthread_t t;
    pthread_create(&t, 0, nothing, 0);
    pthread_join(t, 0);
    execl("/proc/self/exe", "puppet", "-ends", "9", (char *)0);
    _exit(1);
}
/* CLONE_PTRACE: whoever traces the maker traces the new one, too. If nobody does it means nothing. */
static void makes_with_ptrace(void) {
    const pid_t p = (pid_t)syscall(SYS_clone, 0x2000 /*CLONE_PTRACE*/ | SIGCHLD, 0, 0, 0, 0);
    if (p == 0) _exit(7);
    int st = -1;
    for (const long till = us() + 3000000; us() < till && waitpid(p, &st, WNOHANG | WUNTRACED | __WALL) == 0;) nap(500);
    S->number[21] = st;
    kill(p, SIGKILL);
    _exit(0);
}
/* It waits for its vfork() child when its tracer comes. */
static void waits_in_vfork(void) {
    volatile pid_t p = vfork();
    if (p == 0) { for (const long till = us() + 30000000; !atomic_load(&S->go) && us() < till;) nap(500); _exit(3); }
    S->number[22] = p;
    waitpid(p, 0, 0);
    _exit(4);
}
static void waits_family(void) { while (!atomic_load(&S->go)) nap(500); family(); }
static void events(void) {
    const long all = WITH_FORK | WITH_VFORK | WITH_CLONE | WITH_EXEC | WITH_VDONE | WITH_EXIT;
    pid_t p = traced(family);
    MUST(p, SIG_(SIGSTOP));
    NO(pt(PTRACE_SETOPTIONS, p, 0, 1 << 22), EINVAL);
    IS(pt(PTRACE_SETOPTIONS, p, 0, all), 0);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    follow();
    SAID(p, "fork sig17 vfork done sig17 sig17 clone exec exit0900 exited9");
    IS(g_makes, 3);
    SAID(g_made[0], "sig19 exit0700 exited7");
    SAID(g_made[1], "sig19 exit0300 exited3");
    SAID(g_made[2], "sig19 exit0000 exited0");
    /* the same with PTRACE_SEIZE: the new ones begin with a stop of another kind */
    g_known = g_makes = 0;
    atomic_store(&S->go, 0);
    p = other(waits_family);
    IS(pt(SEIZE, p, 0, all), 0);
    atomic_store(&S->go, 1);
    follow();
    SAID(p, "fork sig17 vfork done sig17 sig17 clone exec exit0900 exited9");
    IS(g_makes, 3);
    SAID(g_made[0], "group5 exit0700 exited7");
    SAID(g_made[1], "group5 exit0300 exited3");
    SAID(g_made[2], "group5 exit0000 exited0");
    /* and without any option: nothing of its children, and SIGTRAP when it has another program */
    g_known = g_makes = 0;
    p = traced(family);
    MUST(p, SIG_(SIGSTOP));
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    follow();
    SAID(p, "sig17 sig17 sig17 sig5 exited9");
    IS(g_known, 1);
    /* one that comes only while it waits there: it hears of the end of that, and of whom */
    unsigned long message = 0;
    g_known = g_makes = 0;
    atomic_store(&S->go, 0);
    p = other(waits_in_vfork);
    SOON(state(p) == 'D' || state(p) == 'S');
    IS(pt(SEIZE, p, 0, all), 0);
    atomic_store(&S->go, 1);
    MUST(p, SIG_(SIGTRAP) | 5 << 16);
    IS(pt(PTRACE_GETEVENTMSG, p, 0, (unsigned long)&message), 0);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    follow();
    SAID(p, "sig17 exit0400 exited4");
    IS(message, S->number[22]);
    p = other(makes_with_ptrace);
    IS(ended(p), 0);
    IS(S->number[21], EXITED(7));
    g_known = g_makes = 0;
    p = traced(makes_with_ptrace);
    MUST(p, SIG_(SIGSTOP));
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    follow();
    IS(S->number[21], EXITED(7));
    IS(g_known, 2);
    SAID(p, "sig17 exited0");
    SAID(g_logs[g_logs[0].p == p].p, "sig19 exited7");
}

/* ==== the stop of a whole process */
static void groups(void) {
    siginfo_t si;
    pid_t p = other(idles);
    NO(pt(SEIZE, p, 1, 0), EIO);
    NO(pt(SEIZE, p, 0, 1 << 30), EIO);
    IS(pt(SEIZE, p, 0, WITH_SYSGOOD), 0);
    IS(waitpid(p, 0, WNOHANG | __WALL), 0); /* it goes on */
    IS(tracer_of(p), getpid());
    NO(pt(PTRACE_CONT, p, 0, 0), ESRCH);
    NO(pt(SEIZE, p, 0, 0), EPERM);
    IS(pt(INTERRUPT, p, 0, 0), 0);
    MUST(p, GROUP(SIGTRAP));
    IS(pt(PTRACE_GETSIGINFO, p, 0, (unsigned long)&si), 0);
    OK(si.si_signo == SIGTRAP && si.si_code == (SIGTRAP | 128 << 8) && si.si_pid == p, "signo %d code %x pid %d", si.si_signo, (unsigned)si.si_code, si.si_pid);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    IS(kill(p, SIGSTOP), 0);
    MUST(p, SIG_(SIGSTOP)); /* the signal, */
    NO(pt(LISTEN, p, 0, 0), EIO);
    IS(pt(PTRACE_CONT, p, 0, SIGSTOP), 0);
    MUST(p, GROUP(SIGSTOP)); /* and what it does */
    IS(pt(LISTEN, p, 0, 0), 0);
    IS(waitpid(p, 0, WNOHANG | __WALL), 0);
    NO(pt(PTRACE_CONT, p, 0, 0), ESRCH);
    IS(kill(p, SIGCONT), 0);
    MUST(p, GROUP(SIGTRAP)); /* it is no longer stopped */
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    MUST(p, SIG_(SIGCONT));
    IS(pt(PTRACE_CONT, p, 0, SIGCONT), 0);
    /* it is asked to stop while it has stopped already, and goes on while its process is stopped */
    IS(kill(p, SIGTSTP), 0);
    MUST(p, SIG_(SIGTSTP));
    IS(pt(PTRACE_CONT, p, 0, SIGTSTP), 0);
    MUST(p, GROUP(SIGTSTP));
    IS(pt(LISTEN, p, 0, 0), 0);
    IS(pt(INTERRUPT, p, 0, 0), 0);
    MUST(p, GROUP(SIGTSTP));
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    SOON(state(p) == 'S');
    IS(kill(p, SIGCONT), 0);
    MUST(p, GROUP(SIGTRAP));
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    MUST(p, SIG_(SIGCONT));
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    NO(pt(PTRACE_DETACH, p, 0, 0), ESRCH);
    IS(pt(INTERRUPT, p, 0, 0), 0);
    MUST(p, GROUP(SIGTRAP));
    IS(pt(PTRACE_DETACH, p, 0, 0), 0);
    IS(tracer_of(p), 0);
    IS(waitpid(p, 0, WNOHANG), 0);

    /* the old way: only PTRACE_GETSIGINFO tells the two stops from each other */
    IS(pt(PTRACE_ATTACH, p, 0, 0), 0);
    MUST(p, SIG_(SIGSTOP));
    IS(pt(PTRACE_GETSIGINFO, p, 0, (unsigned long)&si), 0);
    OK(si.si_signo == SIGSTOP && si.si_code == SI_KERNEL, "signo %d code %x", si.si_signo, (unsigned)si.si_code);
    NO(pt(INTERRUPT, p, 0, 0), EIO);
    NO(pt(LISTEN, p, 0, 0), EIO);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    IS(kill(p, SIGTSTP), 0);
    MUST(p, SIG_(SIGTSTP));
    IS(pt(PTRACE_CONT, p, 0, SIGTSTP), 0);
    MUST(p, SIG_(SIGTSTP));
    NO(pt(PTRACE_GETSIGINFO, p, 0, (unsigned long)&si), EINVAL);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    SOON(state(p) == 'S');
    IS(kill(p, SIGCONT), 0);
    MUST(p, SIG_(SIGCONT));
    /* it is let go with a signal that stops it: now the father hears what any father hears */
    IS(pt(PTRACE_DETACH, p, 0, SIGSTOP), 0);
    int st = 0;
    IS(waitpid(p, &st, WUNTRACED), p);
    IS(st, SIG_(SIGSTOP));
    IS(kill(p, SIGCONT), 0);
    IS(waitpid(p, &st, WCONTINUED), p);
    IS(st, 0xffff);
    end(p);
}

/* ==== a call that is looked at, changed, left out */
struct info {
    uint8_t op, pad[3];
    uint32_t arch;
    uint64_t pc, sp;
    union { struct { uint64_t nr, args[6]; } entry; struct { int64_t rval; uint8_t is_error; } exit; };
};
static void makes_calls(void) {
    S->number[0] = one_call(SYS_getppid, 1, 2, 3, 4, 5, 6);
    S->number[1] = one_call(SYS_getppid, 11, 0, 0, 0, 0, 0);
    S->number[2] = one_call(SYS_getppid, 0, 0, 0, 0, 0, 0);
    S->number[3] = one_call(SYS_write, g_to[1], (long)"abcdef", 6, 0, 0, 0);
    S->number[4] = one_call(-1, 77, 0, 0, 0, 0, 0);
    S->number[5] = one_call(-1, 78, 0, 0, 0, 0, 0);
    S->number[6] = one_call(SYS_getppid, 21, 0, 0, 0, 0, 0);
    S->number[7] = one_call(SYS_getppid, 22, 0, 0, 0, 0, 0);
    S->number[8] = one_call(SYS_close, 9999, 0, 0, 0, 0, 0);
    S->number[9] = one_call(SYS_getppid, 0, 0, 0, 0, 0, 0);
    _exit(6);
}
static int g_line;
static int call_stop(pid_t p, int request, struct regs *r) {
    if (pt(request, p, 0, 0) != 0) { result(0, g_line, "ptrace(%d): %s", request, strerror(errno)); return 0; }
    const int st = hears(p);
    result(st == CALL, g_line, "status %x, not the begin or end of a call", (unsigned)st);
    return st == CALL && regs_of(p, r) == 0;
}
#define TO(request) do { g_line = __LINE__; if (!call_stop(p, request, &r)) { end(p); return; } } while (0)
static int nr_of(pid_t p) { int nr = -99; struct iovec v = {&nr, sizeof nr}; return pt(PTRACE_GETREGSET, p, 0x404, (unsigned long)&v) == 0 ? nr : -98; }
static int set_nr(pid_t p, int nr) { struct iovec v = {&nr, sizeof nr}; return (int)pt(PTRACE_SETREGSET, p, 0x404, (unsigned long)&v); }
static void keeps(int sig, siginfo_t *si, void *c);
static void reads_nothing(void) {
    char c;
    (void)one_call(SYS_getppid, 0, 0, 0, 0, 0, 0);
    S->number[0] = one_call(SYS_read, g_to[0], (long)&c, 1, 0, 0, 0);
    _exit(4);
}
/* What it is told at a stop is of that stop, and a call can be called none when it has been made. */
static void no_call(void) {
    struct regs r;
    struct info i;
    unsigned long message = 99;
    /* (Before the fork: musl's first sigaction() makes two calls.) */
    struct sigaction a, old;
    memset(&a, 0, sizeof a);
    a.sa_sigaction = keeps;
    a.sa_flags = SA_SIGINFO | SA_RESTART;
    sigaction(SIGUSR1, &a, &old);
    pid_t p = traced(reads_nothing);
    sigaction(SIGUSR1, &old, 0);
    MUST(p, SIG_(SIGSTOP));
    IS(pt(PTRACE_SYSCALL, p, 0, 0), 0);
    MUST(p, SIG_(SIGTRAP)); /* without PTRACE_O_TRACESYSGOOD: like any other */
    IS(pt(GETINFO, p, sizeof i, (unsigned long)&i), 24);
    IS(i.op, 0);
    IS(pt(PTRACE_GETEVENTMSG, p, 0, (unsigned long)&message), 0);
    IS(message, 1);
    IS(pt(PTRACE_SETOPTIONS, p, 0, WITH_SYSGOOD), 0);
    TO(PTRACE_SYSCALL);
    IS(pt(PTRACE_GETEVENTMSG, p, 0, (unsigned long)&message), 0);
    IS(message, 2);
    TO(PTRACE_SYSCALL);
    IS(r.x[8], SYS_read);
    IS(pt(PTRACE_SYSCALL, p, 0, 0), 0);
    SOON(state(p) == 'S');
    IS(kill(p, SIGUSR1), 0);
    MUST(p, CALL);
    NEED(regs_of(p, &r) == 0);
    IS(r.x[0], -512);
    IS(set_nr(p, -1), 0);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    MUST(p, SIG_(SIGUSR1));
    IS(pt(PTRACE_GETEVENTMSG, p, 0, (unsigned long)&message), 0);
    IS(message, 0);
    NEED(regs_of(p, &r) == 0);
    OK(r.x[0] == (uint64_t)-512 && r.pc == SVC + 4, "it is not made again: x0 %ld, pc %+ld from its svc", (long)r.x[0], (long)(r.pc - SVC));
    IS(pt(PTRACE_CONT, p, 0, SIGUSR1), 0);
    IS(ended(p), EXITED(4));
    IS(S->number[0], -512);
}
/* Where a call is to go on can be said when it begins, and whoever it makes begins there, too. */
#define THERE (1l << 32)
static void makes_one(void) {
    const long r = forks_here(), p = r & (THERE - 1);
    S->number[p == 0] = r;
    if (p == 0) _exit(0);
    waitpid((pid_t)p, 0, 0);
}
static void elsewhere(void) {
    struct regs r;
    const pid_t p = traced(makes_one);
    MUST(p, SIG_(SIGSTOP));
    IS(pt(PTRACE_SETOPTIONS, p, 0, WITH_SYSGOOD), 0);
    TO(PTRACE_SYSCALL);
    IS(r.x[8], SYS_clone);
    r.pc = (uint64_t)forks_there;
    IS(set_regs(p, &r), 0);
    S->number[0] = S->number[1] = -1;
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    MUST(p, SIG_(SIGCHLD));
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    IS(ended(p), 0);
    OK(S->number[0] > THERE && S->number[1] == THERE, "who makes it comes out with %lx, and whom it makes with %lx", S->number[0], S->number[1]);
}
static void calls(void) {
    elsewhere();
    struct regs r;
    struct info i;
    NEED(pipe(g_to) == 0);
    const pid_t p = traced(makes_calls);
    MUST(p, SIG_(SIGSTOP));
    IS(pt(PTRACE_SETOPTIONS, p, 0, WITH_SYSGOOD), 0);
    IS(pt(GETINFO, p, sizeof i, (unsigned long)&i), 24);
    IS(i.op, 0);
    TO(PTRACE_SYSCALL); /* (kill() was over when it stopped) */
    /* what is told of it */
    memset(&i, 0, sizeof i);
    IS(pt(GETINFO, p, sizeof i, (unsigned long)&i), 80);
    OK(i.op == 1 && i.arch == 0xC00000B7u && i.pc == SVC + 4 && i.sp == r.sp && i.entry.nr == SYS_getppid && i.entry.args[0] == 1 && i.entry.args[5] == 6,
       "op %d arch %x nr %ld args %ld %ld", i.op, i.arch, (long)i.entry.nr, (long)i.entry.args[0], (long)i.entry.args[5]);
    OK(r.x[7] == 0 && r.x[8] == SYS_getppid && r.x[0] == 1, "x7 %ld x8 %ld x0 %ld", (long)r.x[7], (long)r.x[8], (long)r.x[0]);
    IS(nr_of(p), SYS_getppid);
    memset(&i, 0x55, sizeof i);
    IS(pt(GETINFO, p, 26, (unsigned long)&i), 80); /* (as much as there is room for) */
    OK((i.entry.nr & 0xffff) == SYS_getppid && i.entry.nr >> 16 == 0x555555555555, "nr %lx", (long)i.entry.nr);
    TO(PTRACE_SYSCALL);
    IS(pt(GETINFO, p, sizeof i, (unsigned long)&i), 33);
    OK(i.op == 2 && i.exit.rval == getpid() && i.exit.is_error == 0, "op %d rval %ld", i.op, (long)i.exit.rval);
    OK(r.x[7] == 1 && r.x[0] == (uint64_t)getpid(), "x7 %ld x0 %ld", (long)r.x[7], (long)r.x[0]);
    /* left out, and answered by the tracer */
    TO(PTRACE_SYSCALL);
    IS(set_nr(p, -1), 0);
    TO(PTRACE_SYSCALL);
    OK(r.x[0] == 11 && r.x[7] == 1, "left out: x0 %ld x7 %ld", (long)r.x[0], (long)r.x[7]);
    r.x[0] = 1234;
    r.x[7] = 99; /* (nobody ever sees that) */
    IS(set_regs(p, &r), 0);
    /* another one instead */
    TO(PTRACE_SYSCALL);
    IS(set_nr(p, SYS_getpid), 0);
    TO(PTRACE_SYSCALL);
    OK(r.x[0] == (uint64_t)p && r.x[8] == SYS_getppid, "another one: x0 %ld x8 %ld", (long)r.x[0], (long)r.x[8]);
    /* with something else */
    TO(PTRACE_SYSCALL);
    IS(r.x[8], SYS_write);
    r.x[2] = 3;
    IS(set_regs(p, &r), 0);
    TO(PTRACE_SYSCALL);
    IS(r.x[0], 3);
    /* one that there is not, and one that there is instead of it */
    TO(PTRACE_SYSCALL);
    OK(nr_of(p) == -1 && (int64_t)r.x[0] == -38, "syscall(-1): nr %d x0 %ld", nr_of(p), (long)r.x[0]);
    TO(PTRACE_SYSCALL);
    IS(r.x[0], -38);
    TO(PTRACE_SYSCALL);
    IS(set_nr(p, SYS_getpid), 0);
    TO(PTRACE_SYSCALL);
    IS(r.x[0], p);
    /* PTRACE_SYSEMU: only the begin of each, and none is made */
    TO(SYSEMU);
    OK(r.x[7] == 0 && r.x[0] == 21, "emulated: x7 %ld x0 %ld", (long)r.x[7], (long)r.x[0]);
    r.x[0] = 555;
    IS(set_regs(p, &r), 0);
    TO(SYSEMU);
    OK(r.x[7] == 0 && r.x[0] == 22, "the next one: x7 %ld x0 %ld", (long)r.x[7], (long)r.x[0]);
    r.x[0] = 556;
    IS(set_regs(p, &r), 0);
    TO(PTRACE_SYSCALL);
    /* (Whether this one was to be made was settled when it began: it has no end that anybody made. Linux tells of it all the same
     * if the end is asked for.) */
    OK(r.x[7] == 1 && r.x[0] == 556, "its end: x7 %ld x0 %ld", (long)r.x[7], (long)r.x[0]);
    TO(PTRACE_SYSCALL);
    IS(r.x[8], SYS_close);
    TO(PTRACE_SYSCALL);
    IS(pt(GETINFO, p, sizeof i, (unsigned long)&i), 33);
    OK(i.exit.rval == -EBADF && i.exit.is_error == 1, "rval %ld error %d", (long)i.exit.rval, i.exit.is_error);
    /* a signal at the begin of a call: a new one, which it sees to when that has been made */
    TO(PTRACE_SYSCALL);
    IS(r.x[8], SYS_getppid);
    IS(pt(PTRACE_CONT, p, 0, SIGUSR1), 0);
    MUST(p, SIG_(SIGUSR1));
    siginfo_t si;
    IS(pt(PTRACE_GETSIGINFO, p, 0, (unsigned long)&si), 0);
    IS(si.si_code, SI_KERNEL);
    NEED(regs_of(p, &r) == 0);
    IS(r.x[0], getpid());
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    IS(ended(p), EXITED(6));
    const long want[] = {getpid(), 1234, p, 3, -38, p, 555, 556, -EBADF, getpid()};
    for (int k = 0; k < 10; k++) OK(S->number[k] == want[k], "call %d: %ld, not %ld", k, S->number[k], want[k]);
    char b[8] = "";
    IS(read(g_to[0], b, 8), 3);
    no_call();
    close(g_to[0]);
    close(g_to[1]);
}

/* ==== signals, and what is known of them */
static void keeps(int sig, siginfo_t *si, void *c) {
    (void)c;
    const int k = atomic_fetch_add(&S->heard, 1) % 10 * 4;
    S->number[k] = sig;
    S->number[k + 1] = si->si_code;
    S->number[k + 2] = si->si_pid;
    S->number[k + 3] = si->si_value.sival_int;
}
static void with_handlers(void) {
    struct sigaction a;
    memset(&a, 0, sizeof a);
    a.sa_sigaction = keeps;
    a.sa_flags = SA_SIGINFO | SA_RESTART;
    sigaction(SIGUSR1, &a, 0);
    sigaction(SIGUSR2, &a, 0);
    sigaction(SIGRTMIN, &a, 0);
    atomic_store(&S->there, 1);
    idles();
}
static void *the_second(void *a) {
    S->number[41] = syscall(SYS_gettid);
    idles();
    return a;
}
static void two_with_handlers(void) {
    pthread_t t;
    S->number[41] = 0;
    pthread_create(&t, 0, the_second, 0);
    with_handlers();
}
#define HEARD(n, sig, code, from, value) do { SOON(atomic_load(&S->heard) == (n)); const int k_ = ((n) - 1) * 4; \
    OK(S->number[k_] == (sig) && S->number[k_ + 1] == (code) && S->number[k_ + 2] == (from) && S->number[k_ + 3] == (value), \
       "it was told %ld %ld %ld %ld", S->number[k_], S->number[k_ + 1], S->number[k_ + 2], S->number[k_ + 3]); } while (0)
static void signals(void) {
    siginfo_t si, many[4];
    struct regs r;
    uint64_t mask = 0;
    atomic_store(&S->there, 0);
    atomic_store(&S->heard, 0);
    pid_t p = other(with_handlers);
    SOON(atomic_load(&S->there) == 1);
    IS(pt(SEIZE, p, 0, 0), 0);
    /* as it was sent */
    IS(sigqueue(p, SIGUSR1, (union sigval){.sival_int = 42}), 0);
    MUST(p, SIG_(SIGUSR1));
    IS(pt(PTRACE_GETSIGINFO, p, 0, (unsigned long)&si), 0);
    OK(si.si_signo == SIGUSR1 && si.si_code == SI_QUEUE && si.si_pid == getpid() && si.si_value.sival_int == 42, "%d %d %d %d", si.si_signo, si.si_code, si.si_pid, si.si_value.sival_int);
    IS(pt(PTRACE_CONT, p, 0, SIGUSR1), 0);
    HEARD(1, SIGUSR1, SI_QUEUE, getpid(), 42);
    /* with something else that is told of it */
    IS(sigqueue(p, SIGUSR1, (union sigval){.sival_int = 43}), 0);
    MUST(p, SIG_(SIGUSR1));
    IS(pt(PTRACE_GETSIGINFO, p, 0, (unsigned long)&si), 0);
    si.si_value.sival_int = 44;
    IS(pt(PTRACE_SETSIGINFO, p, 0, (unsigned long)&si), 0);
    IS(pt(PTRACE_CONT, p, 0, SIGUSR1), 0);
    HEARD(2, SIGUSR1, SI_QUEUE, getpid(), 44);
    /* another one instead: that is the tracer's */
    IS(sigqueue(p, SIGUSR1, (union sigval){.sival_int = 45}), 0);
    MUST(p, SIG_(SIGUSR1));
    IS(pt(PTRACE_CONT, p, 0, SIGUSR2), 0);
    HEARD(3, SIGUSR2, SI_USER, getpid(), S->number[11]);
    /* none at all */
    IS(kill(p, SIGUSR1), 0);
    MUST(p, SIG_(SIGUSR1));
    NO(pt(PTRACE_CONT, p, 0, 65), EIO);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    /* blocked by its tracer, in whose hands it is: it waits again */
    IS(kill(p, SIGUSR1), 0);
    MUST(p, SIG_(SIGUSR1));
    IS(atomic_load(&S->heard), 3);
    NO(pt(GETSIGMASK, p, 4, (unsigned long)&mask), EINVAL);
    IS(pt(GETSIGMASK, p, 8, (unsigned long)&mask), 0);
    IS(mask, 0);
    mask = 1ull << (SIGUSR1 - 1) | 1ull << (SIGUSR2 - 1) | 1ull << (SIGRTMIN - 1);
    IS(pt(SETSIGMASK, p, 8, (unsigned long)&mask), 0);
    IS(pt(PTRACE_CONT, p, 0, SIGUSR1), 0);
    nap(20000);
    IS(waitpid(p, 0, WNOHANG | __WALL), 0);
    for (int k = 0; k < 3; k++) IS(sigqueue(p, SIGRTMIN, (union sigval){.sival_int = 100 + k}), 0);
    IS(syscall(SYS_tgkill, p, p, SIGUSR2), 0);
    nap(20000);
    IS(waitpid(p, 0, WNOHANG | __WALL), 0);
    IS(pt(INTERRUPT, p, 0, 0), 0);
    MUST(p, GROUP(SIGTRAP));
    /* what is waiting there: four for the process -- that one was sent to all of it, and is again where it was -- and one for the thread */
    struct { uint64_t off; uint32_t flags; int32_t nr; } ask = {0, 1, 4};
    memset(many, 0, sizeof many);
    IS(pt(PEEKSIGINFO, p, (unsigned long)&ask, (unsigned long)many), 4);
    OK(many[0].si_signo == SIGUSR1 && many[1].si_signo == SIGRTMIN && many[1].si_value.sival_int == 100 && many[3].si_value.sival_int == 102, "%d %d %d %d", many[0].si_signo, many[1].si_signo, many[1].si_value.sival_int, many[3].si_value.sival_int);
    ask.off = 3;
    IS(pt(PEEKSIGINFO, p, (unsigned long)&ask, (unsigned long)many), 1);
    IS(many[0].si_value.sival_int, 102);
    ask.off = 9;
    IS(pt(PEEKSIGINFO, p, (unsigned long)&ask, (unsigned long)many), 0);
    ask.off = 0;
    ask.flags = 0;
    IS(pt(PEEKSIGINFO, p, (unsigned long)&ask, (unsigned long)many), 1);
    IS(many[0].si_signo, SIGUSR2);
    ask.flags = 2;
    NO(pt(PEEKSIGINFO, p, (unsigned long)&ask, (unsigned long)many), EINVAL);
    IS(atomic_load(&S->heard), 3);
    mask = 0;
    IS(pt(SETSIGMASK, p, 8, (unsigned long)&mask), 0);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    MUST(p, SIG_(SIGUSR2)); /* (its own before those of the process) */
    IS(pt(PTRACE_CONT, p, 0, SIGUSR2), 0);
    MUST(p, SIG_(SIGUSR1));
    IS(pt(PTRACE_CONT, p, 0, SIGUSR1), 0);
    for (int k = 0; k < 3; k++) {
        MUST(p, SIG_(SIGRTMIN));
        IS(pt(PTRACE_CONT, p, 0, SIGRTMIN), 0);
    }
    SOON(atomic_load(&S->heard) == 8); /* (one handler runs on top of the other: the last one entered first) */
    /* it is to stop, and lies there with a signal: first comes what that one does, then the stop, which is where the handler begins */
    IS(kill(p, SIGUSR1), 0);
    MUST(p, SIG_(SIGUSR1));
    IS(pt(INTERRUPT, p, 0, 0), 0);
    IS(waitpid(p, 0, WNOHANG | __WALL), 0);
    IS(pt(PTRACE_CONT, p, 0, SIGUSR1), 0);
    MUST(p, GROUP(SIGTRAP));
    IS(regs_of(p, &r), 0);
    OK(r.pc == (uint64_t)keeps && r.x[0] == SIGUSR1, "it stands at %lx with %ld", (unsigned long)r.pc, (long)r.x[0]);
    IS(atomic_load(&S->heard), 8);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    SOON(atomic_load(&S->heard) == 9);
    /* it is ignored, or does nothing by itself: a tracer hears of it all the same; of SIGKILL nobody is asked */
    IS(kill(p, SIGWINCH), 0);
    MUST(p, SIG_(SIGWINCH));
    IS(kill(p, SIGKILL), 0);
    HEARS(p, SIGKILL);
    /* the same when another thread makes the whole process stop */
    atomic_store(&S->there, 0);
    p = other(two_with_handlers);
    SOON(atomic_load(&S->there) == 1 && S->number[41] != 0);
    const pid_t second = (pid_t)S->number[41];
    IS(pt(SEIZE, p, 0, 0), 0);
    IS(pt(SEIZE, second, 0, 0), 0);
    IS(syscall(SYS_tgkill, p, p, SIGUSR2), 0);
    MUST(p, SIG_(SIGUSR2));
    IS(syscall(SYS_tgkill, p, second, SIGSTOP), 0);
    MUST(second, SIG_(SIGSTOP));
    IS(pt(PTRACE_CONT, second, 0, SIGSTOP), 0);
    MUST(second, GROUP(SIGSTOP));
    IS(waitpid(p, 0, WNOHANG | __WALL), 0);
    IS(pt(PTRACE_CONT, p, 0, SIGUSR2), 0);
    MUST(p, GROUP(SIGSTOP));
    IS(regs_of(p, &r), 0);
    OK(r.pc == (uint64_t)keeps && r.x[0] == SIGUSR2, "it stands at %lx with %ld", (unsigned long)r.pc, (long)r.x[0]);
    end(p);
}

/* ==== the registers */
static void with_vectors(void) {
    static uint64_t in[4] __attribute__((aligned(16))) = {0x1111, 0x2222, 0x3333, 0x4444}, out[4] __attribute__((aligned(16)));
    register long x0 __asm__("x0") = getpid(), x1 __asm__("x1") = SIGUSR1, x8 __asm__("x8") = SYS_kill;
    register uint64_t *a __asm__("x10") = in, *b __asm__("x11") = out;
    __asm__ volatile("ldp q8, q31, [%3]\n svc #0\n stp q8, q31, [%4]" : "+r"(x0) : "r"(x1), "r"(x8), "r"(a), "r"(b) : "v8", "v31", "memory");
    for (int k = 0; k < 4; k++) S->number[k] = (long)out[k];
    uint64_t tls;
    __asm__("mrs %0, tpidr_el0" : "=r"(tls));
    S->number[4] = (long)tls;
}
static long set_of(int request, pid_t p, int kind, void *at, size_t *n) {
    struct iovec v = {at, *n};
    const long r = pt(request, p, (unsigned long)kind, (unsigned long)&v);
    *n = v.iov_len;
    return r;
}
/* The same rules for whoever gives them to itself, in the frame of a handler: not at another level, nor with the interrupts off. */
static void falls(int sig, siginfo_t *si, void *c) {
    ucontext_t *const u = c;
    if (sig == SIGSEGV) {
        S->number[1] = (long)si->si_addr;
        S->number[2] = si->si_code;
        S->number[3] = (long)(u->uc_mcontext.pstate & ~0xf0000000ull);
        _exit(9);
    }
    S->number[0] = (long)u->uc_mcontext.sp;
    u->uc_mcontext.pstate |= (unsigned long)S->number[4];
}
static void gives_itself(void) {
    struct sigaction a;
    memset(&a, 0, sizeof a);
    a.sa_sigaction = falls;
    a.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &a, 0);
    sigaction(SIGSEGV, &a, 0);
    kill(getpid(), SIGUSR1);
}
static void registers(void) {
    static const unsigned long bits[] = {5, 1, 0x10, 0x80, 0x3c0};
    for (int k = -1; k < 5; k++) {
        for (int i = 0; i < 4; i++) S->number[i] = -7;
        S->number[4] = k < 0 ? 0x20000000 /* a flag */ : (long)bits[k];
        IS(ended(other(gives_itself)), k < 0 ? 0 : EXITED(9));
        if (k < 0) continue;
        OK(S->number[1] == S->number[0] && (S->number[2] == SEGV_MAPERR || S->number[2] == SEGV_ACCERR) && (S->number[3] & 0x3df) == 0,
           "pstate %lx: address %lx (sp %lx), code %ld, pstate %lx", bits[k], S->number[1], S->number[0], S->number[2], S->number[3]);
    }
    struct { uint64_t v[32][2]; uint32_t fpsr, fpcr, pad[2]; } fp;
    uint64_t two[2] = {0, 0}, some[40];
    size_t n;
    struct regs r;
    const pid_t p = traced(with_vectors);
    MUST(p, SIG_(SIGSTOP));
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    MUST(p, SIG_(SIGUSR1));
    /* the general ones, or a part of them */
    n = 8;
    IS(set_of(PTRACE_GETREGSET, p, NT_PRSTATUS, some, &n), 0);
    IS(n, 8);
    n = 12;
    NO(set_of(PTRACE_GETREGSET, p, NT_PRSTATUS, some, &n), EINVAL);
    n = sizeof some;
    IS(set_of(PTRACE_GETREGSET, p, NT_PRSTATUS, some, &n), 0);
    IS(n, sizeof r);
    n = 8;
    NO(set_of(PTRACE_GETREGSET, p, 0x1234, some, &n), EINVAL);
    NEED(regs_of(p, &r) == 0);
    OK((r.pstate & ~0xf0000000ull) == 0 || (r.pstate & 0x3cf) == 0, "pstate %lx", (long)r.pstate);
    r.pstate |= 5; /* EL1h */
    NO(set_regs(p, &r), EINVAL);
    r.pstate &= ~5ull;
    IS(set_regs(p, &r), 0);
    /* the vectors */
    n = sizeof fp;
    IS(set_of(PTRACE_GETREGSET, p, NT_PRFPREG, &fp, &n), 0);
    IS(n, 528);
    OK(fp.v[8][0] == 0x1111 && fp.v[8][1] == 0x2222 && fp.v[31][0] == 0x3333 && fp.v[31][1] == 0x4444, "v8 %lx:%lx v31 %lx:%lx", (long)fp.v[8][1], (long)fp.v[8][0], (long)fp.v[31][1], (long)fp.v[31][0]);
    fp.v[8][1] = 0xabcdef0123456789ull;
    fp.v[31][0] = 0x55;
    n = sizeof fp;
    IS(set_of(PTRACE_SETREGSET, p, NT_PRFPREG, &fp, &n), 0);
    /* where its threads' own variables are */
    n = 8;
    IS(set_of(PTRACE_GETREGSET, p, 0x401 /*NT_ARM_TLS*/, two, &n), 0);
    IS(n, 8);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    IS(ended(p), 0);
    OK(S->number[0] == 0x1111 && S->number[1] == (long)0xabcdef0123456789ull && S->number[2] == 0x55 && S->number[3] == 0x4444, "it finds %lx %lx %lx %lx", S->number[0], S->number[1], S->number[2], S->number[3]);
    OK(two[0] == (uint64_t)S->number[4], "tls %lx, not %lx", (long)two[0], S->number[4]);
}

/* ==== single steps, and breakpoints */
static void steps(void) {
    struct regs r;
    siginfo_t si;
    pid_t p = traced(with_handlers);
    MUST(p, SIG_(SIGSTOP));
    IS(pt(PTRACE_SETOPTIONS, p, 0, WITH_SYSGOOD), 0);
    atomic_store(&S->there, 0);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    SOON(atomic_load(&S->there) == 1);
    IS(kill(p, SIGSTOP), 0);
    MUST(p, SIG_(SIGSTOP));
    struct regs was;
    NEED(regs_of(p, &was) == 0);
    r = was;
    r.pc = (uint64_t)few_steps;
    IS(set_regs(p, &r), 0);
    static const int kX0[] = {1, 3, 3, -1 /*its pid*/, -1, -1};
    for (int k = 0; k < 6; k++) {
        IS(pt(PTRACE_SINGLESTEP, p, 0, 0), 0);
        MUST(p, SIG_(SIGTRAP));
        NEED(regs_of(p, &r) == 0);
        OK(r.pc == (uint64_t)few_steps + 4 * (k + 1) && r.x[0] == (uint64_t)(kX0[k] < 0 ? p : kX0[k]), "step %d: pc %+ld x0 %ld", k, (long)(r.pc - (uint64_t)few_steps), (long)r.x[0]);
        IS(pt(PTRACE_GETSIGINFO, p, 0, (unsigned long)&si), 0);
        OK(si.si_signo == SIGTRAP && (si.si_code == TRAP_TRACE || (k == 3 && si.si_code == 0)), "step %d: code %d", k, si.si_code); /* (over an svc Linux says SI_USER) */
    }
    /* into a handler: it stops at the first instruction there */
    IS(pt(PTRACE_SINGLESTEP, p, 0, SIGUSR1), 0); /* (a step ends with a signal, and this comes instead of that) */
    MUST(p, SIG_(SIGTRAP));
    NEED(regs_of(p, &r) == 0);
    OK(r.pc == (uint64_t)keeps && r.x[0] == SIGUSR1, "into the handler: pc %+ld x0 %ld", (long)(r.pc - (uint64_t)keeps), (long)r.x[0]);
    /* and one on top of it */
    IS(kill(p, SIGUSR2), 0);
    IS(pt(PTRACE_SINGLESTEP, p, 0, 0), 0);
    MUST(p, SIG_(SIGUSR2));
    IS(pt(PTRACE_SINGLESTEP, p, 0, SIGUSR2), 0);
    MUST(p, SIG_(SIGTRAP));
    NEED(regs_of(p, &r) == 0);
    OK(r.pc == (uint64_t)keeps && r.x[0] == SIGUSR2, "into the next one: pc %+ld x0 %ld", (long)(r.pc - (uint64_t)keeps), (long)r.x[0]);
    IS(pt(PTRACE_SINGLESTEP, p, 0, 0), 0);
    MUST(p, SIG_(SIGTRAP));
    NEED(regs_of(p, &r) == 0);
    IS(r.pc, (uint64_t)keeps + 4);
    /* a breakpoint, the way gdb goes over one: stop, put the instruction back, one step, and in again */
    errno = 0;
    const long there = ptrace(PTRACE_PEEKTEXT, p, to_break + 4, 0);
    OK(errno == 0, "PEEKTEXT: %s", strerror(errno));
    const long with = (there & ~0xffffffffL) | 0xd4200000; /* brk #0 */
    IS(pt(PTRACE_POKETEXT, p, (unsigned long)(to_break + 4), (unsigned long)with), 0);
    r = was;
    for (int round = 0; round < 3; round++) {
        r.pc = (uint64_t)to_break;
        r.x[30] = (uint64_t)to_break;  /* and round again */
        IS(set_regs(p, &r), 0);
        IS(pt(PTRACE_CONT, p, 0, 0), 0);
        MUST(p, SIG_(SIGTRAP));
        NEED(regs_of(p, &r) == 0);
        OK(r.pc == (uint64_t)to_break + 4 && r.x[0] == 40, "at the breakpoint: pc %+ld x0 %ld", (long)(r.pc - (uint64_t)to_break), (long)r.x[0]);
        IS(pt(PTRACE_GETSIGINFO, p, 0, (unsigned long)&si), 0);
        OK(si.si_code == TRAP_BRKPT && si.si_addr == (void *)(to_break + 4), "code %d addr %p", si.si_code, si.si_addr);
        IS(pt(PTRACE_POKETEXT, p, (unsigned long)(to_break + 4), (unsigned long)there), 0);
        IS(pt(PTRACE_SINGLESTEP, p, 0, 0), 0);
        MUST(p, SIG_(SIGTRAP));
        NEED(regs_of(p, &r) == 0);
        OK(r.pc == (uint64_t)to_break + 8 && r.x[0] == 42, "over it: pc %+ld x0 %ld", (long)(r.pc - (uint64_t)to_break), (long)r.x[0]);
        IS(pt(PTRACE_POKETEXT, p, (unsigned long)(to_break + 4), (unsigned long)with), 0);
    }
    end(p);
}

/* ==== its threads */
#define CREW 4
static void *of_the_crew(void *a) {
    const long k = (long)a;
    S->number[20 + k] = syscall(SYS_gettid);
    atomic_fetch_add(&S->there, 1);
    for (;;) {
        const int go = atomic_load(&S->go);
        if (go == 10 + k) return 0;
        if (go == 20 + k) execl("/proc/self/exe", "puppet", "-ends", "4", (char *)0);
        if (go == 30 + k) syscall(SYS_exit_group, 6);
        nap(2000);
    }
}
static void crew(void) {
    pthread_t t;
    for (long k = 1; k < CREW; k++) pthread_create(&t, 0, of_the_crew, (void *)k);
    of_the_crew(0);
}
static pid_t whole_crew(long options) {
    for (int k = 0; k < CREW; k++) S->number[20 + k] = 0;
    atomic_store(&S->there, 0);
    atomic_store(&S->go, 0);
    const pid_t p = other(crew);
    SOON(atomic_load(&S->there) == CREW);
    for (int k = 0; k < CREW; k++) IS(pt(SEIZE, (pid_t)S->number[20 + k], 0, options), 0);
    return p;
}
#define TID(k) ((pid_t)S->number[20 + (k)])
static void threads(void) {
    /* each of them is stopped by itself */
    pid_t p = whole_crew(WITH_EXIT | WITH_CLONE);
    for (int k = 0; k < CREW; k++) IS(pt(INTERRUPT, TID(k), 0, 0), 0);
    for (int k = 0; k < CREW; k++) MUST(TID(k), GROUP(SIGTRAP));
    for (int k = 0; k < CREW; k++) IS(pt(PTRACE_CONT, TID(k), 0, 0), 0);
    /* one ends: only its tracer hears of that */
    pid_t one = TID(1);
    unsigned long message = 1;
    atomic_store(&S->go, 11);
    MUST(one, EVENT(6));
    IS(pt(PTRACE_GETEVENTMSG, one, 0, (unsigned long)&message), 0);
    IS(message, 0);
    IS(pt(PTRACE_CONT, one, 0, 0), 0);
    HEARS(one, EXITED(0));
    IS(waitpid(one, 0, __WALL | WNOHANG), -1);
    IS(waitpid(p, 0, __WALL | WNOHANG), 0);
    /* the whole process stops: each of them says so */
    IS(kill(p, SIGSTOP), 0);
    int who = 0;
    for (const long till = us() + 20000000; us() < till && who == 0; nap(200))
        for (int k = 0; k < CREW; k++) {
            int st = 0;
            if (k != 1 && waitpid(TID(k), &st, __WALL | WNOHANG) == TID(k)) { IS(st, SIG_(SIGSTOP)); who = TID(k); break; }
        }
    NEED(who != 0);
    IS(pt(PTRACE_CONT, who, 0, SIGSTOP), 0);
    for (int k = 0; k < CREW; k++)
        if (k != 1) MUST(TID(k), GROUP(SIGSTOP));
    for (int k = 0; k < CREW; k++)
        if (k != 1) IS(pt(LISTEN, TID(k), 0, 0), 0);
    IS(kill(p, SIGCONT), 0);
    for (int k = 0; k < CREW; k++)
        if (k != 1) MUST(TID(k), GROUP(SIGTRAP));
    for (int k = 0; k < CREW; k++)
        if (k != 1) IS(pt(PTRACE_CONT, TID(k), 0, 0), 0);
    who = 0; /* one of them takes SIGCONT */
    for (const long till = us() + 20000000; us() < till && who == 0; nap(200))
        for (int k = 0; k < CREW; k++) {
            int st = 0;
            if (k != 1 && waitpid(TID(k), &st, __WALL | WNOHANG) == TID(k)) { IS(st, SIG_(SIGCONT)); who = TID(k); break; }
        }
    NEED(who != 0);
    IS(pt(PTRACE_CONT, who, 0, SIGCONT), 0);
    /* one ends all of them */
    atomic_store(&S->go, 32);
    MUST(TID(2), EVENT(6));
    IS(pt(PTRACE_GETEVENTMSG, TID(2), 0, (unsigned long)&message), 0);
    IS(message, EXITED(6));
    IS(pt(PTRACE_CONT, TID(2), 0, 0), 0);
    for (int k = CREW - 1; k >= 0; k--) {
        if (k == 1) continue;
        int st = hears(TID(k));
        if (st == EVENT(6)) { /* (on Linux those that are ended by another one stop here as well) */
            IS(pt(PTRACE_CONT, TID(k), 0, 0), 0);
            st = hears(TID(k));
        }
        OK(st == EXITED(6), "thread %d: status %x", k, (unsigned)st);
    }
    NO(waitpid(p, 0, __WALL), ECHILD);

    /* another program, by one that is not the first: it goes by the number of the process from then on */
    p = whole_crew(WITH_EXEC);
    const pid_t old = TID(3);
    atomic_store(&S->go, 23);
    HEARS(TID(1), EXITED(0));
    HEARS(TID(2), EXITED(0));
    MUST(p, EVENT(4));
    IS(pt(PTRACE_GETEVENTMSG, p, 0, (unsigned long)&message), 0);
    IS(message, old);
    NO(waitpid(old, 0, __WALL | WNOHANG), ECHILD);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    IS(ended(p), EXITED(4));
}

/* ==== the end of the tracer, and one that is not the father */
static pid_t g_target;
static int g_kind;
static void traces_and_ends(void) {
    const pid_t p = g_target;
    if (pt(SEIZE, p, 0, g_kind == 1 ? WITH_EXITKILL : 0) != 0) _exit(1);
    if (g_kind == 2) {
        kill(p, SIGUSR1);
        while (state(p) != 't') nap(300); /* (nobody has asked what it has stopped for) */
    }
    if (g_kind == 3) {
        kill(p, SIGUSR1);
        if (hears(p) != SIG_(SIGUSR1)) _exit(2);
    }
    if (g_kind == 4) {
        kill(p, SIGSTOP);
        if (hears(p) != SIG_(SIGSTOP) || pt(PTRACE_CONT, p, 0, SIGSTOP) != 0 || hears(p) != GROUP(SIGSTOP)) _exit(3);
    }
    if (g_kind == 5) { /* what is said of a signal can be nonsense: it is that one all the same */
        siginfo_t si;
        kill(p, SIGUSR1);
        while (state(p) != 't') nap(300);
        if (pt(PTRACE_GETSIGINFO, p, 0, (unsigned long)&si) != 0) _exit(4);
        si.si_signo = 5000;
        if (pt(PTRACE_SETSIGINFO, p, 0, (unsigned long)&si) != 0) _exit(5);
    }
}
/* A whole process group is killed at once: who traces, and one that has ended and of which only its tracer has not heard. Its
 * father does not want to hear of it, so it is gone with that. */
static void one_group(void) {
    signal(SIGCHLD, SIG_IGN);
    atomic_store(&S->there, 0);
    const pid_t t = fork();
    if (t == 0) {
        signal(SIGCHLD, SIG_DFL);
        setpgid(0, 0);
        while (atomic_load(&S->there) == 0) nap(300);
        if (pt(SEIZE, (pid_t)S->number[0], 0, 0) != 0) _exit(1);
        atomic_store(&S->there, 2);
        idles();
    }
    setpgid(t, t);
    const pid_t p = fork();
    if (p == 0) {
        S->number[0] = getpid();
        if (setpgid(0, t) != 0) _exit(1);
        atomic_store(&S->there, 1);
        while (atomic_load(&S->there) != 2) nap(300);
        _exit(5);
    }
    SOON(state(p) == 'Z');
    IS(atomic_load(&S->there), 2);
    nap(5000);
    IS(state(p), 'Z');
    IS(kill(-t, SIGKILL), 0);
    SOON(kill(t, 0) != 0 && errno == ESRCH);
    SOON(kill(p, 0) != 0 && errno == ESRCH);
    NO(waitpid(-1, 0, 0), ECHILD);
}
/* One runs another program, its other thread has to go, and with that the first process of its world, for that one is traced and to
 * die with its tracer: then all in there end, it too, in the middle of its exec(). */
static void *traces_the_first(void *a) {
    S->number[0] = pt(SEIZE, 1, 0, WITH_EXITKILL);
    atomic_store(&S->there, 1);
    idles();
    return a;
}
static void the_first(void) {
    if (fork() == 0) {
        pthread_t t;
        pthread_create(&t, 0, traces_the_first, 0);
        while (!atomic_load(&S->there)) nap(300);
        execl("/proc/self/exe", "puppet", "-ends", "9", (char *)0);
        _exit(1);
    }
    for (;; nap(300)) if (wait(0) > 0) S->number[1] = 1; /* (the other one should not have ended before this one) */
}
static void a_world(void) {
    int st = 0;
    S->number[0] = -1;
    S->number[1] = 0;
    atomic_store(&S->there, 0);
    if (unshare(CLONE_NEWPID) != 0) _exit(1);
    const pid_t p = fork();
    if (p == 0) { alarm(100); the_first(); }
    _exit(waitpid(p, &st, 0) == p && st == SIGKILL ? 0 : 2);
}
static void ends(void) {
    IS(ended(other(one_group)), 0);
    IS(ended(other(a_world)), 0);
    IS(S->number[0], 0);
    IS(S->number[1], 0);
    for (g_kind = 0; g_kind < 6; g_kind++) {
        atomic_store(&S->there, 0);
        atomic_store(&S->heard, 0);
        g_target = other(with_handlers);
        SOON(atomic_load(&S->there) == 1);
        const pid_t t = other(traces_and_ends);
        IS(ended(t), 0);
        if (g_kind == 1) {
            IS(ended(g_target), SIGKILL);
            continue;
        }
        IS(tracer_of(g_target), 0);
        if (g_kind == 2 || g_kind == 5) { /* it is not lost, */
            SOON(atomic_load(&S->heard) == 1);
            OK(S->number[0] == SIGUSR1 && S->number[1] == SI_USER, "it was told %ld %ld", S->number[0], S->number[1]);
        }
        if (g_kind == 3) { nap(30000); IS(atomic_load(&S->heard), 0); } /* unless its tracer has had it in his hands */
        if (g_kind == 4) {
            int st = 0;
            IS(waitpid(g_target, &st, WUNTRACED), g_target);
            IS(st, SIG_(SIGSTOP));
            SOON(state(g_target) == 'T');
            IS(kill(g_target, SIGCONT), 0);
        }
        SOON(state(g_target) == 'S');
        IS(waitpid(g_target, 0, WNOHANG), 0);
        end(g_target);
    }
}
static void ends_when_told(void) { while (!atomic_load(&S->go)) nap(500); _exit(12); }
static void stands_by(void) {
    const pid_t p = g_target;
    if (pt(SEIZE, p, 0, 0) != 0) _exit(1);
    atomic_store(&S->there, 1);
    /* it stops: its father is to hear of that, too */
    if (hears(p) != SIG_(SIGSTOP) || pt(PTRACE_CONT, p, 0, SIGSTOP) != 0 || hears(p) != GROUP(SIGSTOP) || pt(LISTEN, p, 0, 0) != 0) _exit(2);
    if (hears(p) != GROUP(SIGTRAP) || pt(PTRACE_CONT, p, 0, 0) != 0 || hears(p) != SIG_(SIGCONT) || pt(PTRACE_CONT, p, 0, 0) != 0) _exit(3);
    atomic_store(&S->there, 2);
    while (atomic_load(&S->there) != 3) nap(300);
    if (hears(p) != EXITED(12)) _exit(4);
    /* it was somebody else's child: that was all */
    if (waitpid(p, 0, __WALL) != -1 || errno != ECHILD) _exit(5);
}
static void strangers(void) {
    int st = 0;
    atomic_store(&S->go, 0);
    atomic_store(&S->there, 0);
    g_target = other(ends_when_told);
    const pid_t t = other(stands_by);
    SOON(atomic_load(&S->there) == 1);
    IS(tracer_of(g_target), t);
    IS(kill(g_target, SIGSTOP), 0);
    IS(waitpid(g_target, &st, WUNTRACED), g_target);
    IS(st, SIG_(SIGSTOP));
    IS(kill(g_target, SIGCONT), 0);
    IS(waitpid(g_target, &st, WCONTINUED), g_target);
    IS(st, 0xffff);
    SOON(atomic_load(&S->there) == 2);
    /* its end: first who traces it */
    atomic_store(&S->go, 1);
    SOON(state(g_target) == 'Z');
    IS(waitpid(g_target, &st, WNOHANG), 0);
    atomic_store(&S->there, 3);
    IS(waitpid(g_target, &st, 0), g_target);
    IS(st, EXITED(12));
    IS(ended(t), 0);
}

/* ==== its memory without ptrace(), and a program that finds everything where it was the last time */
static unsigned char *g_area; /* pages: one to write, one to read, one for nothing, a hole; a file, private and shared; for others */
#define FILE_AT "/puppet-file"
static long vm(int nr, pid_t p, const struct iovec *mine, unsigned long m, const struct iovec *its, unsigned long n, unsigned long flags) { return syscall(nr, p, mine, m, its, n, flags); }
static int differs(const unsigned char *a, int from, int n) { for (int i = 0; i < n; i++) if (a[i] != nth(from + i)) return i + 1; return 0; }
static void holds(void) {
    for (int i = 0; i < 3 * PG; i++) g_area[i] = nth(i);
    mprotect(g_area + PG, PG, PROT_READ);
    mprotect(g_area + 2 * PG, PG, PROT_NONE);
    munmap(g_area + 3 * PG, PG);
    const int fd = open(FILE_AT, O_RDONLY);
    if (mmap(g_area + 4 * PG, PG, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0) == MAP_FAILED) _exit(1);
    if (mmap(g_area + 5 * PG, PG, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED) _exit(2);
    atomic_store(&S->there, 1);
    while (!atomic_load(&S->go)) nap(300);
    S->number[0] = to_break_();
    S->number[1] = g_area[PG + 7];
    S->number[2] = g_area[4 * PG];
    S->number[3] = g_area[5 * PG];
    S->number[4] = g_area[9];
    atomic_store(&S->there, 2);
    idles();
}
static void as_another(void) { /* (it is root's, and is not to be looked into) */
    char name[64];
    unsigned char c;
    const struct iovec mine = {&c, 1}, its = {g_area, 1};
    snprintf(name, sizeof name, "/proc/%d/mem", g_target);
    if (setgid(1000) != 0 || setuid(1000) != 0) _exit(1);
    NO(open(name, O_RDONLY), EACCES);
    NO(vm(SYS_process_vm_readv, g_target, &mine, 1, &its, 1, 0), EPERM);
    NO(vm(SYS_process_vm_writev, g_target, &mine, 1, &its, 1, 0), EPERM);
}
static void where(void) { /* what `puppet -where` says */
    int here;
    char *const heap = sbrk(0);
    printf("%lx stack %p map %p heap %p\n", syscall(SYS_personality, 0xffffffff), (void *)&here, mmap(0, PG, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), heap);
    fflush(stdout);
    _exit(0);
}
/* It is run as that, with this personality: what it says. */
static void runs_as(const char *program, long persona, int uid, char *said, size_t room) {
    int to[2];
    said[0] = 0;
    NEED(pipe(to) == 0);
    fflush(stdout);
    const pid_t p = fork();
    if (p == 0) {
        dup2(to[1], 1);
        close(to[0]);
        close(to[1]);
        if (uid != 0 && (setgid(uid) != 0 || setuid(uid) != 0)) _exit(1);
        syscall(SYS_personality, persona);
        if (fork() == 0) { execl(program, "puppet", "-where", (char *)0); _exit(2); } /* (a child has it, too) */
        wait(0);
        _exit(0);
    }
    close(to[1]);
    size_t n = 0;
    for (ssize_t k; n + 1 < room && (k = read(to[0], said + n, room - 1 - n)) > 0;) n += (size_t)k;
    said[n] = 0;
    close(to[0]);
    IS(ended(p), 0);
}
static char kind_of(const void *at) { /* of the mapping there: x if it can be executed */
    char line[300], is = '?';
    FILE *const f = fopen("/proc/self/maps", "r");
    for (unsigned long from, to; f && fgets(line, sizeof line, f);)
        if (sscanf(line, "%lx-%lx", &from, &to) == 2 && from <= (unsigned long)at && (unsigned long)at < to) { const char *const sp = strchr(line, ' '); is = sp ? sp[3] : '?'; }
    if (f) fclose(f);
    return is;
}
static void *its_persona(void *a) { *(long *)a = syscall(SYS_personality, 0xffffffff); return 0; }
static void habits(void) {
    char said[5][200], old[40];
    struct utsname u;
    long other_one = -1;
    pthread_t t;
    IS(syscall(SYS_personality, 0xffffffff), 0);
    NO(syscall(SYS_personality, 8 /*PER_LINUX32*/), EINVAL);
    IS(syscall(SYS_personality, 0x0040000 /*ADDR_NO_RANDOMIZE*/), 0);
    IS(syscall(SYS_personality, 0xffffffff), 0x0040000);
    pthread_create(&t, 0, its_persona, &other_one);
    pthread_join(t, 0);
    IS(other_one, 0x0040000);
    IS(number_in("/proc/self/personality", "", 16), 0x0040000);
    IS(syscall(SYS_personality, 0), 0x0040000);
    /* the same addresses every time, or not */
    int same = 0;
    for (int k = 0; k < 5; k++) { runs_as("/proc/self/exe", 0x0040000, 0, said[k], sizeof said[k]); same += k > 0 && strcmp(said[k], said[0]) == 0; }
    OK(same == 4 && strncmp(said[0], "40000 stack", 11) == 0, "%d of 4 are the same as the first: %s", same, said[0]);
    same = 0;
    for (int k = 0; k < 5; k++) { runs_as("/proc/self/exe", 0, 0, said[k], sizeof said[k]); same += k > 0 && strcmp(said[k], said[0]) == 0; }
    OK(same < 4 && strncmp(said[0], "0 stack", 7) == 0, "%d of 4 are the same as the first: %s", same, said[0]);
    /* a program that is somebody else's does not let itself be told */
    unlink("/puppet-suid");
    const int from = open("/proc/self/exe", O_RDONLY), to = open("/puppet-suid", O_WRONLY | O_CREAT | O_EXCL, 0755);
    static char block[65536];
    for (ssize_t n; (n = read(from, block, sizeof block)) > 0;) IS(write(to, block, (size_t)n), n);
    close(from);
    IS(fchmod(to, 04755), 0);
    close(to);
    same = 0;
    for (int k = 0; k < 5; k++) { runs_as("/puppet-suid", 0x4440000, 1000, said[k], sizeof said[k]); same += k > 0 && strcmp(said[k], said[0]) == 0; }
    OK(same < 4 && strncmp(said[0], "4000000 stack", 13) == 0, "%d of 4 are the same as the first: %s", same, said[0]);
    unlink("/puppet-suid");
    /* what is mapped to be read can be executed; but a new program begins without that */
    runs_as("/proc/self/exe", 0x0400000, 0, said[0], sizeof said[0]);
    OK(strncmp(said[0], "0 stack", 7) == 0, "%s", said[0]);
    IS(syscall(SYS_personality, 0x0400000 /*READ_IMPLIES_EXEC*/), 0);
    char *const page = mmap(0, PG, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), *const none = mmap(0, PG, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    OK(kind_of(page) == 'x' && kind_of(none) == '-', "%c %c", kind_of(page), kind_of(none));
    IS(mprotect(none, PG, PROT_READ | PROT_WRITE), 0);
    IS(kind_of(none), 'x');
    IS(syscall(SYS_personality, 0), 0x0400000);
    IS(mprotect(none, PG, PROT_READ | PROT_WRITE), 0);
    IS(kind_of(none), '-');
    munmap(page, PG);
    munmap(none, PG);
    /* how much time is left it is not told */
    struct timespec left = {0, 2000000};
    IS(syscall(SYS_personality, 0x4000000 /*STICKY_TIMEOUTS*/), 0);
    IS(syscall(SYS_ppoll, 0, 0, &left, 0, 0), 0);
    IS(left.tv_nsec, 2000000);
    IS(syscall(SYS_pselect6, 0, 0, 0, 0, &left, 0), 0);
    IS(left.tv_nsec, 2000000);
    IS(syscall(SYS_personality, 0), 0x4000000);
    IS(syscall(SYS_ppoll, 0, 0, &left, 0, 0), 0);
    IS(left.tv_nsec, 0);
    IS(uname(&u), 0);
    snprintf(old, sizeof old, "%.30s", u.release);
    IS(syscall(SYS_personality, 0x0020000 /*UNAME26*/), 0);
    IS(uname(&u), 0);
    OK(strncmp(u.release, "2.6.", 4) == 0 && strcmp(u.release, old), "%s, and before %s", u.release, old);
    IS(syscall(SYS_personality, 0), 0x0020000);
}
static void memory(void) {
    static unsigned char buf[4 * PG], back[4 * PG];
    char name[64];
    habits();
    unlink(FILE_AT);
    int fd = open(FILE_AT, O_RDWR | O_CREAT | O_EXCL, 0644);
    memset(buf, 'f', PG);
    IS(write(fd, buf, PG), PG);
    g_area = mmap(0, 6 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    atomic_store(&S->there, 0);
    atomic_store(&S->go, 0);
    const pid_t p = g_target = other(holds);
    SOON(atomic_load(&S->there) == 1);
    const uint64_t at = (uint64_t)g_area;

    /* ---- /proc/<pid>/mem: the position is the address, and what the process may do with it makes no difference */
    snprintf(name, sizeof name, "/proc/%d/mem", p);
    const int m = open(name, O_RDWR);
    NEED(m >= 0);
    IS(pread(m, buf, 2 * PG, (off_t)at), 2 * PG);
    IS(differs(buf, 0, 2 * PG), 0);
    IS(pread(m, buf, PG, (off_t)(at + 2 * PG)), PG);
    IS(differs(buf, 2 * PG, PG), 0);
    IS(pread(m, buf, 4 * PG, (off_t)at), 3 * PG);       /* as far as it goes, */
    IS(pread(m, buf, 100, (off_t)(at + 3 * PG - 10)), 10);
    NO(pread(m, buf, 1, (off_t)(at + 3 * PG)), EIO);    /* but there has to be something */
    NO(pread(m, buf, 1, 16), EIO);
    IS(lseek(m, (off_t)(at + 5), SEEK_SET), at + 5);
    IS(read(m, buf, 3), 3);
    IS(differs(buf, 5, 3), 0);
    IS(lseek(m, 0, SEEK_CUR), at + 8);
    IS(write(m, "ab", 2), 2);
    IS(lseek(m, 0, SEEK_CUR), at + 10);
    NO(lseek(m, 0, SEEK_END), EINVAL);
    IS(pread(m, buf, 0, (off_t)(at + 3 * PG)), 0);
    snprintf(name, sizeof name, "/proc/%d/task/%d/mem", p, p);
    const int m2 = open(name, O_RDONLY);
    IS(pread(m2, buf, 12, (off_t)at), 12);
    OK(differs(buf, 0, 8) == 0 && buf[8] == 'a' && buf[9] == 'b' && buf[10] == nth(10), "%x %x %x", buf[8], buf[9], buf[10]);
    NO(pwrite(m2, "x", 1, (off_t)at), EBADF);
    /* into what it can only read: its own copy. Into a file that it shares with others: no. */
    IS(pwrite(m, "R", 1, (off_t)(at + PG + 7)), 1);
    IS(pwrite(m, "P", 1, (off_t)(at + 4 * PG)), 1);
    NO(pwrite(m, "S", 1, (off_t)(at + 5 * PG)), EIO);
    IS(pread(fd, buf, 1, 0), 1);
    IS(buf[0], 'f');
    /* and into its code, as a debugger puts in a breakpoint: mov x0, #40; add x0, x0, #2 becomes add x0, x0, #3 */
    uint32_t code[2] = {0, 0};
    IS(pread(m, code, 8, (off_t)to_break), 8);
    IS(code[1], 0x91000800);
    code[1] = 0x91000c00;
    IS(pwrite(m, &code[1], 4, (off_t)(to_break + 4)), 4);

    /* ---- process_vm_readv(), process_vm_writev(): what it could do itself */
    struct iovec mine[3] = {{buf, 10}, {buf + 10, 0}, {buf + 10, 2 * PG}}, its[3] = {{(void *)at, 4}, {(void *)(at + 4), PG}, {(void *)(at + PG + 4), 1000}};
    static struct iovec many[1025];
    memset(buf, 0, sizeof buf);
    IS(vm(SYS_process_vm_readv, p, mine, 3, its, 3, 0), PG + 1004);
    IS(differs(buf, 0, 8), 0);
    IS(memcmp(buf + 8, "ab", 2), 0);
    IS(differs(buf + 10, 10, PG - 3), 0);
    OK(buf[PG + 7] == 'R' && differs(buf + PG + 8, PG + 8, 996) == 0 && buf[PG + 1004] == 0, "%x %d %x", buf[PG + 7], differs(buf + PG + 8, PG + 8, 996), buf[PG + 1004]);
    mine[2].iov_len = 5; /* the caller's are shorter */
    IS(vm(SYS_process_vm_readv, p, mine, 3, its, 3, 0), 15);
    its[0] = (struct iovec){(void *)(at + 2 * PG - 6), 100};
    NO(vm(SYS_process_vm_readv, p, mine, 3, (struct iovec[]){{(void *)(at + 2 * PG), 1}}, 1, 0), EFAULT);
    IS(vm(SYS_process_vm_readv, p, mine, 3, its, 1, 0), 6);
    mine[0] = (struct iovec){"wxyz", 4};
    its[0] = (struct iovec){(void *)(at + 9), 1};
    its[1] = (struct iovec){(void *)(at + PG + 7), 3};
    IS(vm(SYS_process_vm_writev, p, mine, 1, its, 2, 0), 1); /* (the second one is only to be read) */
    NO(vm(SYS_process_vm_writev, p, mine, 1, its + 1, 1, 0), EFAULT);
    IS(vm(SYS_process_vm_readv, p, mine, 0, its, 1, 0), 0);
    IS(vm(SYS_process_vm_readv, p, mine, 1, its, 0, 0), 0);
    NO(vm(SYS_process_vm_readv, p, mine, 1, its, 1, 1), EINVAL);
    NO(vm(SYS_process_vm_readv, p, many, 1025, its, 1, 0), EINVAL);
    mine[0] = (struct iovec){back, 4};
    NO(vm(SYS_process_vm_readv, p, mine, 1, many, 1025, 0), EINVAL);
    its[2].iov_len = (size_t)-1;
    NO(vm(SYS_process_vm_readv, p, mine, 1, its, 3, 0), EINVAL);
    NO(vm(SYS_process_vm_readv, p, mine, 1, (struct iovec *)8, 1, 0), EFAULT);
    NO(vm(SYS_process_vm_readv, p, &(struct iovec){(void *)16, 4}, 1, its, 1, 0), EFAULT);
    NO(vm(SYS_process_vm_readv, 0x7ffffff0, mine, 1, its, 1, 0), ESRCH);
    IS(vm(SYS_process_vm_readv, getpid(), mine, 1, &(struct iovec){many, 4}, 1, 0), 4);
    IS(ended(other(as_another)), 0);

    atomic_store(&S->go, 1);
    SOON(atomic_load(&S->there) == 2);
    IS(S->number[0], 43);
    OK(S->number[1] == 'R' && S->number[2] == 'P' && S->number[3] == 'f' && S->number[4] == 'w', "it finds %lx %lx %lx %lx", S->number[1], S->number[2], S->number[3], S->number[4]);
    IS(to_break_(), 42); /* (its own copy of that) */
    kill(p, SIGKILL);
    SOON(state(p) == 'Z');
    IS(pread(m, buf, 1, (off_t)at), 0);
    NO(vm(SYS_process_vm_readv, p, mine, 1, its, 1, 0), ESRCH);
    IS(ended(p), SIGKILL);
    IS(pread(m, buf, 1, (off_t)at), 0);
    close(m);
    close(m2);
    close(fd);
    unlink(FILE_AT);
}

/* ==== how they begin */
static void forks_once(void) { /* gdb: linux_fork_to_function(), linux_child_function() */
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    kill(getpid(), SIGSTOP);
    const pid_t p = fork();
    (void)p;
    _exit(0);
}
static void pauses(void) { for (;;) pause(); }
static void three_calls(void) {
    ptrace(PTRACE_TRACEME, 0, 0, 0);
    kill(getpid(), SIGSTOP);
    syscall(SYS_gettid, 1, 2, 3, 4, 5, 6);
    syscall(SYS_chdir, "");
    syscall(SYS_exit_group, 21);
}
static void runs_another(void) { kill(getpid(), SIGSTOP); execl("/proc/self/exe", "puppet", "-family", (char *)0); _exit(1); }
static void beginnings(void) {
    /* gdb looks whether there are events: linux_test_for_tracefork() and its neighbours */
    int st = 0;
    unsigned long second = 0;
    pid_t p = other(forks_once);
    IS(waitpid(p, &st, 0), p);
    IS(st, SIG_(SIGSTOP));
    IS(pt(PTRACE_SETOPTIONS, p, 0, WITH_EXITKILL), 0);
    IS(pt(PTRACE_SETOPTIONS, p, 0, WITH_SYSGOOD), 0);
    IS(pt(PTRACE_SETOPTIONS, p, 0, WITH_FORK | WITH_VDONE), 0);
    IS(pt(PTRACE_SETOPTIONS, p, 0, WITH_FORK), 0);
    IS(pt(PTRACE_CONT, p, 0, 0), 0);
    IS(waitpid(p, &st, 0), p);
    IS(st, EVENT(1));
    IS(pt(PTRACE_GETEVENTMSG, p, 0, (unsigned long)&second), 0);
    NEED(second != 0);
    IS(waitpid((pid_t)second, &st, 0), second);
    IS(pt(PTRACE_KILL, (pid_t)second, 0, 0), 0);
    IS(waitpid((pid_t)second, &st, 0), second);
    IS(st, SIGKILL);
    IS(pt(PTRACE_KILL, p, 0, 0), 0);
    IS(waitpid(p, &st, 0), p);
    IS(st, SIGKILL);
    IS(pt(PTRACE_KILL, p, 0, 0), -1);
    /* strace: test_ptrace_seize() */
    p = other(pauses);
    IS(pt(SEIZE, p, 0, 0), 0);
    IS(kill(p, SIGKILL), 0);
    HEARS(p, SIGKILL);
    /* test_ptrace_get_syscall_info() */
    struct info i;
    p = other(three_calls);
    MUST(p, SIG_(SIGSTOP));
    IS(pt(PTRACE_SETOPTIONS, p, 0, WITH_SYSGOOD), 0);
    int seen = 0, bad = 0;
    for (;;) {
        IS(pt(PTRACE_SYSCALL, p, 0, 0), 0);
        st = hears(p);
        if (st != CALL) break;
        memset(&i, 0, sizeof i);
        const long n = pt(GETINFO, p, sizeof i, (unsigned long)&i);
        ++seen;
        if (seen == 1) bad += n != 80 || i.op != 1 || i.entry.nr != SYS_gettid || i.entry.args[5] != 6;
        if (seen == 2) bad += n != 33 || i.op != 2 || i.exit.rval != p || i.exit.is_error;
        if (seen == 3) bad += i.op != 1 || i.entry.nr != SYS_chdir;
        if (seen == 4) bad += i.op != 2 || i.exit.rval != -ENOENT || !i.exit.is_error;
        if (seen == 5) bad += i.op != 1 || i.entry.nr != SYS_exit_group || i.entry.args[0] != 21;
        if (bad) { OK(0, "the stop %d: %ld op %d nr %ld", seen, n, i.op, (long)i.entry.nr); break; }
    }
    IS(st, EXITED(21));
    IS(seen, 5);
    /* and then `strace -f program`: it is stopped before it has become that, seized there, and every call of all
     * of them is looked at to the end */
    p = other(runs_another);
    IS(waitpid(p, &st, WUNTRACED), p);
    IS(st, SIG_(SIGSTOP));
    IS(pt(SEIZE, p, 0, WITH_SYSGOOD | WITH_EXEC | WITH_EXIT | WITH_CLONE | WITH_FORK | WITH_VFORK), 0);
    IS(kill(p, SIGCONT), 0);
    struct { pid_t p; int in, begun, ended, over; } all[16];
    int known = 0, execs = 0, exits = 0, made = 0, odd = 0;
    memset(all, 0, sizeof all);
    for (const long till = us() + 60000000;;) {
        const pid_t q = waitpid(-1, &st, __WALL | WNOHANG);
        if (q < 0) break;
        if (q == 0) {
            if (us() > till) { OK(0, "they do not come to an end"); break; }
            nap(100);
            continue;
        }
        int k = 0;
        while (k < known && all[k].p != q) k++;
        if (k == known && known < 16) all[known++].p = q;
        if (k == 16) { odd++; break; }
        if (!WIFSTOPPED(st)) { all[k].over = 1; continue; }
        int let = 0;
        const int event = st >> 16;
        if (st == CALL) {
            const long n = pt(GETINFO, q, sizeof i, (unsigned long)&i);
            if (n < 33 || i.op != (all[k].in ? 2 : 1)) odd++;
            all[k].in ? all[k].ended++ : all[k].begun++;
            all[k].in = !all[k].in;
        } else if (event == 128) {
            if ((st >> 8 & 0xff) != SIGTRAP) { IS(pt(LISTEN, q, 0, 0), 0); continue; }
        } else if (event == 4) {
            execs++;
        } else if (event == 6) {
            exits++;
        } else if (event != 0) {
            made++;
        } else {
            let = st >> 8 & 0xff;
        }
        if (pt(PTRACE_SYSCALL, q, 0, let) != 0) odd++;
    }
    int alive = 0;
    for (int k = 0; k < known; k++) {
        alive += !all[k].over;
        /* (its last one, exit(), has no end) */
        OK(all[k].begun == all[k].ended + 1, "one of them has begun %d calls and ended %d", all[k].begun, all[k].ended);
    }
    OK(known == 4 && alive == 0 && odd == 0 && execs == 2 && exits == 4 && made == 3, "%d of them, %d alive, %d odd; %d exec, %d exit, %d made", known, alive, odd, execs, exits, made);
}

static const struct { const char *name; void (*what)(void); } kGroups[] = {
    {"stopped", stopped}, {"events", events}, {"groups", groups}, {"calls", calls}, {"signals", signals}, {"registers", registers},
    {"steps", steps}, {"threads", threads}, {"ends", ends}, {"strangers", strangers}, {"memory", memory}, {"beginnings", beginnings},
};
int main(int argc, char **argv) {
    if (argc > 2 && strcmp(argv[1], "-ends") == 0) return atoi(argv[2]);
    if (argc > 1 && strcmp(argv[1], "-family") == 0) family();
    if (argc > 1 && strcmp(argv[1], "-where") == 0) where();
    setvbuf(stdout, 0, _IOLBF, 0);
    S = mmap(0, (sizeof *S + PG - 1) / PG * PG, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int groups_ = 0, wrong = 0;
    for (unsigned i = 0; i < sizeof kGroups / sizeof *kGroups; i++) {
        if (argc > 1 && strcmp(argv[1], kGroups[i].name)) continue;
        const long from = us();
        const int before = S->wrong;
        atomic_store(&S->told, 0);
        fflush(stdout);
        const pid_t p = fork();
        if (p == 0) { setpgid(0, 0); alarm(200); kGroups[i].what(); fflush(stdout); _exit(0); }
        setpgid(p, p);
        int status = -1;
        while (waitpid(p, &status, 0) < 0 && errno == EINTR) {}
        kill(-p, SIGKILL);
        while (waitpid(-1, 0, WNOHANG | __WALL) > 0) {}
        const int is = status == 0 && S->wrong == before;
        printf("  %-10s %s (%ld ms)", kGroups[i].name, is ? "ok" : "WRONG", (us() - from) / 1000);
        if (status != 0) printf(" ended with %x", (unsigned)status);
        printf("\n");
        groups_++;
        wrong += !is;
    }
    printf("PUPPET %s cases=%d wrong=%d (groups %d wrong %d)\n", wrong ? "FAIL" : "PASS", S->cases, S->wrong, groups_, wrong);
    return wrong != 0;
}
