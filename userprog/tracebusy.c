// A task that is traced call by call, as strace does, and sleeps in its calls while others
// want the CPU. What its tracer sees at every stop is the task's own, with the PC behind the
// svc at the begin of a call as well as at its end, the call goes on where it was, and nobody
// who runs in the meantime loses the CPU for good.
//
// (When it went to sleep, the registers of the task that ran next were already where the end
// of the call looked for its own: the tracer was shown another process's registers, the task
// went on with them, and that process never ran again. With an idle CPU nothing of this shows,
// so there is one busy process more than there are CPUs.)
//
// And one whose time is up in the moment it lies down, so that the next one to run is itself:
// its call has one begin and one end, too. (Its tracer was told of an end, with the arguments
// for a result, and then of another begin.) The times go up in small steps, some of them are
// up just then.
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <poll.h>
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

#define ROUNDS 40
#define SHORT 200
#define KINDS 3 // read(), nanosleep() and ppoll()
#define MARK 0x7ace5eed7ace5eedL
#define BUSY 0xb5L

struct regs { uint64_t x[31], sp, pc, pstate; };

// marked_call(nr, a, b, c, d, e, mark): the call, with the mark in x19 all the time.
__asm__(".text\n.globl marked_call\n.type marked_call,%function\nmarked_call:\n"
        " stp x19, x30, [sp, #-16]!\n mov x19, x6\n mov x8, x0\n mov x0, x1\n mov x1, x2\n"
        " mov x2, x3\n mov x3, x4\n mov x4, x5\n svc #0\n.globl marked_back\nmarked_back:\n"
        " ldp x19, x30, [sp], #16\n ret\n"
        ".globl count_on\n.type count_on,%function\ncount_on:\n mov x19, #0xb5\n"
        "1: ldr x1, [x0]\n add x1, x1, #1\n str x1, [x0]\n cmp x19, #0xb5\n b.eq 1b\n str xzr, [x0, #8]\n"
        "2: b 2b\n");
extern long marked_call(long nr, long a, long b, long c, long d, long e, long mark);
extern char marked_back[];
extern void count_on(volatile uint64_t *n);

static pid_t child[72];
static int children;
static volatile uint64_t *busy; // of each: how far it has counted, and 1 while its x19 is its own

static void end(int code) {
    for (int i = 0; i < children; i++) if (child[i] > 0) kill(child[i], SIGKILL);
    _exit(code);
}
static void too_long(int sig) {
    static const char text[] = "tracebusy: it does not come to an end\n";
    (void)!write(1, text, sizeof text - 1);
    (void)sig;
    end(1);
}
static void nap(long us) {
    struct timespec t = {us / 1000000, us % 1000000 * 1000};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}

static int traced(int from) {
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) return 90;
    syscall(SYS_kill, getpid(), SIGSTOP); // (raise() makes other calls behind it)
    for (int i = 0; i < ROUNDS; i++) {
        unsigned char c = 0xff;
        struct timespec t = {0, 1000000};
        struct pollfd none = {-1, POLLIN, 0};
        if (marked_call(63 /*read*/, from, (long)&c, 1, 0, 0, MARK) != 1) return 91;
        if (c != (unsigned char)i) return 92;
#if KINDS == 3
        if (marked_call(101 /*nanosleep*/, (long)&t, 0, 0, 0, 0, MARK) != 0) return 93;
#endif
        t.tv_nsec = 1000000;
        if (marked_call(73 /*ppoll*/, (long)&none, 1, (long)&t, 0, 8, MARK) != 0) return 94;
    }
    return 7;
}

static int traced_briefly(void) {
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) return 90;
    syscall(SYS_kill, getpid(), SIGSTOP);
    for (int i = 0; i < SHORT; i++) {
        struct timespec t = {0, i < SHORT / 2 ? i * 50 : (i - SHORT / 2) * 1000};
        if (marked_call(73 /*ppoll*/, 0, 0, (long)&t, 0, 8, MARK) != 0) return 94;
    }
    return 7;
}

struct kind { long nr, result; const char *name; };

// It has just been made: up to its first stop. 0: there it is.
static int first_stop(pid_t t) {
    int status = 0;
    if (waitpid(t, &status, 0) != t || !WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP) {
        printf("tracebusy: the first stop is %x\n", status);
        return -1;
    }
    ptrace(PTRACE_SETOPTIONS, t, 0, PTRACE_O_TRACESYSGOOD);
    return 0;
}

// `rounds` times these calls, one after the other, and then its end. How much of it is wrong.
static int follow(pid_t t, const struct kind *kinds, int count, int rounds) {
    int wrong = 0, stops = 0, on_svc = 0, status = 0;
    for (; stops < 2 * count * rounds; stops++) {
        const int k = stops / 2 % count, out = stops & 1;
        if (ptrace(PTRACE_SYSCALL, t, 0, 0) != 0 || waitpid(t, &status, 0) != t) {
            printf("tracebusy: stop %d: %s\n", stops, strerror(errno));
            wrong++;
            break;
        }
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != (SIGTRAP | 0x80)) {
            printf("tracebusy: stop %d (%s, %s): status %x\n", stops, kinds[k].name, out ? "end" : "begin", status);
            wrong++;
            break;
        }
        struct regs r;
        struct iovec v = {&r, sizeof r};
        memset(&r, 0, sizeof r);
        if (ptrace(PTRACE_GETREGSET, t, (void *)NT_PRSTATUS, &v) != 0) { wrong++; break; }
        if (!out && r.pc == (uint64_t)(uintptr_t)marked_back - 4) { on_svc++; r.pc += 4; }
        if (r.x[19] == (uint64_t)MARK && r.x[8] == (uint64_t)kinds[k].nr && r.pc == (uint64_t)(uintptr_t)marked_back &&
            (!out || r.x[0] == (uint64_t)kinds[k].result)) continue;
        printf("tracebusy: stop %d (%s, %s): x19=%llx%s x8=%llu x0=%llx pc=%llx (its own: %llx)\n", stops, kinds[k].name,
               out ? "end" : "begin", (unsigned long long)r.x[19], r.x[19] == BUSY ? " (a busy process's)" : "",
               (unsigned long long)r.x[8], (unsigned long long)r.x[0], (unsigned long long)r.pc,
               (unsigned long long)(uintptr_t)marked_back);
        if (++wrong >= 3) break;
    }
    if (wrong == 0) {
        ptrace(PTRACE_CONT, t, 0, 0);
        if (waitpid(t, &status, 0) != t || !WIFEXITED(status) || WEXITSTATUS(status) != 7) {
            printf("tracebusy: the traced one ends with %x\n", status);
            wrong++;
        }
    }
    printf("tracebusy: %d stops\n", stops);
    if (on_svc) { printf("tracebusy: at the begin of a call the PC is on the svc, not behind it (%d times)\n", on_svc); wrong++; }
    return wrong;
}

int main(void) {
    static const struct kind kinds[KINDS] = {
        {63, 1, "read"},
#if KINDS == 3
        {101, 0, "nanosleep"},
#endif
        {73, 0, "ppoll"},
    }, brief = {73, 0, "short ppoll"};
    int wrong = 0, to[2], status = 0;
    setvbuf(stdout, 0, _IOLBF, 0);
    signal(SIGALRM, too_long);
    alarm(150);
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    if (cpus < 1) cpus = 1;
    if (cpus > 64) cpus = 64;
    busy = mmap(0, 65536, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (busy == MAP_FAILED || pipe(to) != 0) { puts("tracebusy: no memory or pipe"); return 1; }

    pid_t t = fork();
    if (t == 0) { close(to[1]); _exit(traced(to[0])); }
    child[children++] = t;
    if (first_stop(t) != 0) end(1);
    for (long i = 0; i <= cpus; i++) {
        busy[2 * i + 1] = 1;
        const pid_t p = fork();
        if (p == 0) { alarm(200); count_on(busy + 2 * i); }
        child[children++] = p;
    }
    const pid_t w = fork();
    if (w == 0) {
        alarm(200);
        for (int i = 0; i < ROUNDS; i++) {
            const unsigned char c = (unsigned char)i;
            nap(4000);
            if (write(to[1], &c, 1) != 1) _exit(1);
        }
        for (;;) pause();
    }
    child[children++] = w;
    close(to[0]);
    close(to[1]);

    wrong += follow(t, kinds, KINDS, ROUNDS);
    if (wrong == 0) {
        const pid_t s = fork();
        if (s == 0) _exit(traced_briefly());
        child[children++] = s;
        if (first_stop(s) != 0) end(1);
        wrong += follow(s, &brief, 1, SHORT);
    }

    // Everybody else still runs, with its own registers.
    int lost = 0;
    for (long i = 0; i <= cpus; i++) {
        const uint64_t before = busy[2 * i];
        int waited = 0;
        while (busy[2 * i] == before && waited < 3000) { nap(10000); waited += 10; }
        if (busy[2 * i] == before || busy[2 * i + 1] != 1) lost++;
    }
    printf("tracebusy: %d of %ld busy processes lost\n", lost, cpus + 1);
    wrong += lost;
    for (int i = 0; i < children; i++) kill(child[i], SIGKILL);
    for (int i = 0; i < children; i++) waitpid(child[i], &status, __WALL);
    if (wrong == 0) printf("TRACEBUSY PASS cases=%d wrong=0\n", KINDS + 1);
    else printf("TRACEBUSY FAIL wrong=%d\n", wrong);
    return wrong != 0;
}
