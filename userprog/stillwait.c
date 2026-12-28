// Who has gone to sleep for one reason is not woken by the deadline of an earlier one.
//
// A poll() with a timeout that ends early, because there is something to read, used to leave
// its deadline behind. When the task then stood still for somebody else -- the parent of a
// vfork(), a program stopped for its tracer -- that deadline put it back on a CPU: the parent
// ran on the stack its child was still using, the traced program went on behind its tracer's
// back, and the stop was lost.
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define EARLY_MS 150 // the timeout of the poll() that ends early
#define STAND_MS 260 // how long nobody may move

static struct shared {
    volatile long count;
    volatile int now, polled, child_done;
} *sh;

static int bad;
static void wrong(const char *form, ...) {
    va_list a;
    va_start(a, form);
    printf("    ");
    vprintf(form, a);
    printf("\n");
    va_end(a);
    bad++;
}
static long now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}
static void nap(long us) {
    struct timespec t = {us / 1000000, us % 1000000 * 1000};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}

// Somebody who is no child of the caller (whose SIGCHLD would come at the wrong moment)
// writes to `fd` as soon as the caller has said `now` and is asleep.
static void writes_soon(int fd) {
    const pid_t who = getpid(), c = fork();
    if (c == 0) {
        if (fork() == 0) {
            char name[64], line[256];
            alarm(10);
            snprintf(name, sizeof name, "/proc/%d/stat", who);
            // (Whoever naps wakes up together with everybody who polls: let them go to sleep again first.)
            for (;; nap(300), sched_yield()) {
                if (!sh->now) continue;
                FILE *f = fopen(name, "r");
                if (!f) _exit(1);
                const size_t n = fread(line, 1, sizeof line - 1, f);
                fclose(f);
                line[n] = 0;
                const char *at = strrchr(line, ')');
                if (at && at[1] == ' ' && at[2] == 'S') break;
            }
            nap(2000);
            (void)!write(fd, "x", 1);
        }
        _exit(0);
    }
    waitpid(c, 0, 0);
}
// Sleeps in poll() until that one writes, long before the timeout. (Once more if the machine
// was too slow for it.)
static void ends_early(void) {
    for (int i = 0; i < 10 && sh->polled != 1; i++) {
        int p[2];
        if (pipe(p) != 0) _exit(90);
        struct pollfd f = {p[0], POLLIN, 0};
        sh->now = 0;
        writes_soon(p[1]);
        sh->now = 1;
        sh->polled = poll(&f, 1, EARLY_MS);
    }
}
static void counts(void) { for (;;) sh->count++; }

static pid_t begin(void) {
    memset((void *)sh, 0, sizeof *sh);
    fflush(stdout);
    const pid_t p = fork();
    if (p == 0) { prctl(PR_SET_PDEATHSIG, SIGKILL); alarm(20); }
    return p;
}
static int stops(pid_t p, int sig, const char *where) {
    int st = 0;
    if (waitpid(p, &st, WUNTRACED) == p && WIFSTOPPED(st) && WSTOPSIG(st) == sig) return 1;
    wrong("%s: status %x, not a stop for %d", where, st, sig);
    return 0;
}
static void stands_still(const char *where) {
    if (sh->polled != 1) wrong("the poll() before it says %d", sh->polled);
    nap(STAND_MS * 1000);
    if (sh->count != 0) wrong("%s: it has gone on by itself", where);
}
static void ends(pid_t p) {
    int st;
    kill(p, SIGKILL);
    while (waitpid(p, &st, 0) == p && !WIFEXITED(st) && !WIFSIGNALED(st)) {}
}

static void parent_of_vfork(void) {
    const pid_t p = begin();
    if (p == 0) {
        ends_early();
        const long began = now_us();
        const pid_t c = vfork();
        if (c == 0) {
            while (now_us() < began + STAND_MS * 1000) {}
            sh->child_done = 1;
            _exit(0);
        }
        _exit(sh->polled != 1 ? 2 : sh->child_done ? 0 : 1);
    }
    int st = 0;
    waitpid(p, &st, 0);
    if (st == 1 << 8) wrong("the parent goes on while its child still runs on its stack");
    else if (st != 0) wrong("status %x", st);
    nap(STAND_MS * 1000); // (the child may still be at it)
}

static void end_of_a_call(void) {
    const pid_t p = begin();
    if (p == 0) {
        int to[2];
        if (pipe(to) != 0) _exit(90);
        struct pollfd f = {to[0], POLLIN, 0};
        struct timespec t = {0, EARLY_MS * 1000000};
        writes_soon(to[1]);
        sh->now = 1;
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        syscall(SYS_kill, getpid(), SIGSTOP); // (no other call between this one and the next)
        sh->polled = (int)syscall(SYS_ppoll, &f, 1, &t, 0, 8);
        counts();
    }
    if (stops(p, SIGSTOP, "at first")) {
        ptrace(PTRACE_SETOPTIONS, p, 0, PTRACE_O_TRACESYSGOOD);
        ptrace(PTRACE_SYSCALL, p, 0, 0);
        if (stops(p, SIGTRAP | 0x80, "the begin of ppoll()")) {
            ptrace(PTRACE_SYSCALL, p, 0, 0);
            if (stops(p, SIGTRAP | 0x80, "the end of ppoll()")) {
                nap(STAND_MS * 1000);
                if (sh->count != 0) wrong("at the end of ppoll(): it has gone on by itself");
                ptrace(PTRACE_CONT, p, 0, 0);
                for (int i = 0; i < 500 && sh->count == 0; i++) nap(10000);
                if (sh->count == 0 || sh->polled != 1) wrong("it does not go on: ppoll() says %d", sh->polled);
            }
        }
    }
    ends(p);
}

static void stop_for_a_signal(void) {
    const pid_t p = begin();
    if (p == 0) {
        ends_early();
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        syscall(SYS_kill, getpid(), SIGUSR1);
        counts();
    }
    if (stops(p, SIGUSR1, "a signal")) stands_still("stopped for a signal");
    ends(p);
}

static void job_stop(void) {
    const pid_t p = begin();
    if (p == 0) {
        ends_early();
        syscall(SYS_kill, getpid(), SIGSTOP);
        counts();
    }
    if (stops(p, SIGSTOP, "SIGSTOP")) stands_still("stopped");
    ends(p);
}

int main(void) {
    static const struct { const char *name; void (*run)(void); } cases[] = {
        {"the parent of a vfork()", parent_of_vfork}, {"a stop at the end of a call", end_of_a_call},
        {"a stop for a signal", stop_for_a_signal}, {"SIGSTOP", job_stop},
    };
    const int n = sizeof cases / sizeof cases[0];
    int failed = 0;
    setvbuf(stdout, 0, _IOLBF, 0);
    alarm(60);
    sh = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < n; i++) {
        bad = 0;
        cases[i].run();
        printf("  %s %s\n", bad ? "WRONG" : "ok", cases[i].name);
        failed += bad != 0;
    }
    printf("STILLWAIT %s cases=%d wrong=%d\n", failed ? "FAIL" : "PASS", n, failed);
    return failed != 0;
}
