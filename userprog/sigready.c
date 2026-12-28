/* A signal pending when a wait completes belongs to that return. It must
 * never cancel the next ready operation. No system call separates the wait
 * from the sample of the handler count and the first I/O.
 * Success marker: SIGREADY PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

static int wrong;
#define CHECK(cond, ...) do { if (!(cond)) { wrong = 1; \
    printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static volatile sig_atomic_t hits, writer = -1, sent, at_read, after_wait;
extern const char read_svc[], after_read[], after_ppoll[];
extern long masked_wait(void *, long, struct timespec *, sigset_t *, long);
extern long one_read(int fd, char *c, long n);
__asm__(".text\n.balign 4\n.globl one_read\n.type one_read, %function\n"
        "one_read:\n mov x8, #63\n.globl read_svc\nread_svc:\n svc #0\n"
        ".globl after_read\nafter_read:\n ret\n.size one_read, .-one_read\n");

__asm__(".text\n.balign 4\n.globl masked_wait\n.type masked_wait, %function\n"
        "masked_wait:\n mov x8, #73\n svc #0\n.globl after_ppoll\nafter_ppoll:\n"
        " ret\n.size masked_wait, .-masked_wait\n");

static void caught(int sig, siginfo_t *info, void *p) {
    (void)sig; (void)info;
    int saved = errno;
    ++hits;
    const ucontext_t *uc = p;
    after_wait = uc->uc_mcontext.pc == (uintptr_t)after_ppoll && uc->uc_mcontext.regs[0] == 0;
    if (writer >= 0) {
        uintptr_t pc = ((ucontext_t *)p)->uc_mcontext.pc;
        at_read = pc == (uintptr_t)after_read ? 1 : pc == (uintptr_t)read_svc ? 2 : 0;
        sent = write(writer, "b", 1);
    }
    errno = saved;
}

static int setup(timer_t *t, int restart) {
    struct sigaction sa = {.sa_sigaction = caught,
                           .sa_flags = SA_SIGINFO | (restart ? SA_RESTART : 0)};
    struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR1};
    return sigaction(SIGUSR1, &sa, NULL) || timer_create(CLOCK_MONOTONIC, &ev, t);
}
static int arm(timer_t t) {
    struct itimerspec it = {.it_value = {0, 25000000L}};
    return timer_settime(t, 0, &it, NULL);
}

enum op { PUT, GET, EMPTY, MASKED };
static int ready(enum op op, int restart) {
    timer_t t;
    int p[2];
    if (pipe2(p, O_NONBLOCK) || setup(&t, restart)) return 1;
    int intr = 0, late = 0, refused = 0, good = 0, once = 0;
    const int rounds = 18;
    for (int i = 0; i < rounds; ++i) {
        struct timespec wait = {0, (25L + i % 3) * 1000000L};
        char c = 0;
        if (op == GET && write(p[1], "a", 1) != 1) return 1;
        hits = 0;
        if (arm(t)) return 1;
        int r = nanosleep(&wait, NULL);
        int e = errno, before = hits;
        ssize_t n = op == PUT ? write(p[1], "a", 1) : read(p[0], &c, 1);
        int err = errno;
        if (r == -1 && e == EINTR) ++intr;
        else CHECK(r == 0, "round %d wait %d errno %d", i, r, e);
        if (before != 1) ++late;
        if (n < 0 && err == EINTR) ++refused;
        if (op == PUT && n == 1) n = read(p[0], &c, 1);
        if (op == EMPTY ? n == -1 && err == EAGAIN : n == 1 && c == 'a') ++good;
        if (op == GET && n != 1) (void)read(p[0], &c, 1);
        if (hits == 1) ++once;
    }
    printf("    rounds=%d interrupted=%d late=%d refused=%d correct=%d once=%d\n",
           rounds, intr, late, refused, good, once);
    CHECK(late == 0 && once == rounds, "signal delivery on return");
    CHECK(!refused && good == rounds, "unexpected I/O result");
    return timer_delete(t) || wrong;
}
static int put(void) { return ready(PUT, 0); }
static int get(void) { return ready(GET, 0); }
static int empty(void) { return ready(EMPTY, 0); }
static int restart_put(void) { return ready(PUT, 1); }

/* The handler itself supplies the byte. A real interrupted read gets EINTR
 * and leaves the byte for the next call, or consumes it on restart. Only
 * count signals which reached this particular read (see eintrsure). */
static int blocked(int restart) {
    timer_t t;
    int p[2], seen = 0;
    if (pipe(p) || setup(&t, restart)) return 1;
    writer = p[1];
    for (int i = 0; i < 6; ++i) {
        char c = 0;
        hits = sent = at_read = 0;
        if (arm(t)) return 1;
        long r = one_read(p[0], &c, 1);
        CHECK(hits == 1 && sent == 1, "handler count=%d sent=%d", hits, sent);
        if (!at_read) {
            CHECK(r == 1 && c == 'b', "early signal, read=%ld", r);
            continue;
        }
        ++seen;
        if (restart) {
            CHECK(at_read == 2 && r == 1 && c == 'b', "restart pc=%d result=%ld", at_read, r);
        } else {
            CHECK(at_read == 1 && r == -EINTR, "interrupt pc=%d result=%ld", at_read, r);
            if (r == -EINTR) CHECK(read(p[0], &c, 1) == 1 && c == 'b', "missing byte");
        }
    }
    CHECK(seen > 0, "never reached read");
    return timer_delete(t) || wrong;
}
static int interrupt_read(void) { return blocked(0); }
static int restart_read(void) { return blocked(1); }

/* Pin the signal to a *fresh* syscall entry without depending on timing.
 * The tracer queues it at the entry stop and detaches (see cptracereturn).
 * Resuming at a svc alone does not mean the tracee ever had to wait. */
static int at_entry(enum op op, int round) {
    int p[2], st = 0;
    if (pipe2(p, O_NONBLOCK)) return 1;
    if (op == GET && write(p[1], "d", 1) != 1) return 1;
    const int fd = p[op == PUT];
    const int nr = op == MASKED ? SYS_ppoll : op == PUT ? SYS_write : SYS_read;
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) {
        struct sigaction sa = {.sa_sigaction = caught, .sa_flags = SA_SIGINFO};
        if (sigaction(SIGUSR1, &sa, NULL) ||
            ptrace(PTRACE_TRACEME, 0, 0, 0) || raise(SIGSTOP)) _exit(11);
        if (op == MASKED) {
            sigset_t mask;
            sigemptyset(&mask);
            sigaddset(&mask, SIGUSR1);
            struct timespec delay = {0, (25L + round % 3) * 1000000L};
            long r = masked_wait(NULL, 0, &delay, &mask, 8);
            int before = hits;
            ssize_t n = write(p[1], "d", 1);
            if (r != 0) _exit(15);
            if (n != 1) _exit(16);
            if (before != 1 || hits != 1 || !after_wait) _exit(17);
            _exit(0);
        }
        char c = op == PUT ? 'd' : 0;
        long r = syscall(nr, fd, &c, 1UL);
        if (r == -1 && errno == EINTR) _exit(12);
        if (hits != 1) _exit(13);
        _exit((op == EMPTY ? r == -1 && errno == EAGAIN : r == 1 && c == 'd') ? 0 : 14);
    }
    int detached = 0, reaped = 0;
    for (;;) {
        if (waitpid(child, &st, WUNTRACED) != child) break;
        if (WIFEXITED(st) || WIFSIGNALED(st)) { reaped = 1; break; }
        if (detached || !WIFSTOPPED(st)) break;
        if (WSTOPSIG(st) == SIGTRAP) {
            struct { uint64_t x[31], sp, pc, pstate; } regs;
            struct iovec io = {&regs, sizeof regs};
            if (ptrace(PTRACE_GETREGSET, child, (void *)1, &io) || io.iov_len != sizeof regs)
                break;
            int match = op == MASKED
                ? regs.x[0] == 0 && regs.x[1] == 0 && regs.x[2] && regs.x[3] && regs.x[4] == 8
                : regs.x[0] == (uint64_t)fd && regs.x[2] == 1;
            if (regs.x[8] == (uint64_t)nr && match) {
                if (kill(child, SIGUSR1) || ptrace(PTRACE_DETACH, child, 0, 0)) break;
                detached = 1;
                continue;
            }
        } else if (WSTOPSIG(st) != SIGSTOP) break;
        if (ptrace(PTRACE_SYSCALL, child, 0, 0)) break;
    }
    if (!reaped) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
        return 1;
    }
    CHECK(detached && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "entry reached=%d status=%x", detached, st);
    char buf[2];
    ssize_t n = read(p[0], buf, sizeof buf);
    CHECK((op == PUT || op == MASKED) ? n == 1 && buf[0] == 'd' : n == -1 && errno == EAGAIN,
          "bytes left=%ld", (long)n);
    close(p[0]);
    close(p[1]);
    return wrong;
}
static int enter_put(void) { return at_entry(PUT, 0); }
static int enter_get(void) { return at_entry(GET, 0); }
static int enter_empty(void) { return at_entry(EMPTY, 0); }

/* A timer can expire on the counter before CPU 0 posts the signal.
 * Queue it while the tracee is stopped at ppoll, before the temporary
 * mask takes effect. Validate the saved PC and x0 as well as the byte. */
static int temporary_mask(void) {
    int failed = 0;
    for (int i = 0; i < 18; ++i) {
        wrong = 0;
        failed += at_entry(MASKED, i) != 0;
    }
    printf("    queued at ppoll entry: 18 rounds, %d wrong\n", failed);
    return failed != 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct { const char *name; int (*run)(void); } cases[] = {
        {"ready write", put}, {"ready read", get}, {"empty read", empty},
        {"ready with restart", restart_put}, {"temporary mask", temporary_mask},
        {"entry write", enter_put}, {"entry read", enter_get}, {"entry empty", enter_empty},
        {"blocked interrupt", interrupt_read}, {"blocked restart", restart_read},
    };
    int failures = 0;
    const int count = sizeof cases / sizeof *cases;
    for (int i = 0; i < count; ++i) {
        pid_t pid = fork();
        if (pid == 0) {
            alarm(90);
            _exit(cases[i].run());
        }
        int st = 0;
        int ok = pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0;
        printf("  %s: %s status=%x\n", cases[i].name, ok ? "ok" : "WRONG", st);
        failures += !ok;
    }
    printf("SIGREADY %s cases=%d failures=%d\n", failures ? "FAIL" : "PASS", count, failures);
    return failures != 0;
}
