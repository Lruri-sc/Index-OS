/* A handler ends a blocked call with EINTR -- every time.
 *
 * A signal whose handler was installed without SA_RESTART arrives while a
 * thread sleeps in a system call: the handler runs, and the call fails with
 * EINTR. Index wakes the sleeper by rewinding it to its svc -- the replayed
 * call runs the handler from its entry gate and then decides between EINTR
 * and a restart. That decision was skipped whenever a timer tick reached the
 * woken task first (a tick that was already pending when the task was put back
 * on a CPU -- an idle core's first tick, typically): the tick path built the
 * handler frame itself, the handler returned to the svc, and the call simply
 * ran again. FUTEX_WAIT went back to sleep (sem_wait never returned EINTR),
 * read() went on waiting for data, nanosleep() slept on. About four signals in
 * a hundred at eight CPUs.
 *
 * Each round a child sends SIGUSR1 at a slightly different moment around the
 * parent's entry into the blocking call; a watchdog child ends the call with
 * SIGUSR2 after half a second if SIGUSR1 did not. A round is wrong when
 * SIGUSR1's handler interrupted the call -- or found the thread standing at
 * the call's svc -- and the call was still asleep afterwards.
 *
 * "Interrupted the call" is read off the handler's own frame: the blocking
 * call is made through one svc at a known address (eintrsure_call below), and
 * the handler records the PC it will return to. Behind the svc: the kernel
 * ended the call for this handler. On the svc: the call is about to be made
 * (again) -- the signature of the fault above. Anywhere else: the signal was
 * delivered in plain user code, before the call was entered; the call then
 * sleeps, rightly, and the watchdog ends it. That last case used to be told
 * apart by "the handler had already run when we looked, one system call
 * earlier" alone, which leaves the few instructions between that look and the
 * svc: with inter-processor interrupts arriving a signal does get
 * delivered there once in some hundreds of rounds, as it would on any system,
 * and the round was counted as the fault.
 *  - "futex":     an untimed FUTEX_WAIT
 *  - "read":      read() on an empty pipe
 *  - "nanosleep": a two-second nanosleep
 *  - "restart":   with SA_RESTART the read() must NOT fail: it goes on and
 *                 returns the byte that is written a moment later
 * Linux kernel/signal.c (get_signal / handle_signal: the restart decision is
 * made once, when the handler frame is set up), arch/arm64/kernel/signal.c
 * (do_signal).
 * Success marker: EINTRSURE PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

/* The blocking call's one svc, at an address the handler can recognise.
 * Returns the kernel's raw result (a negative errno). */
__asm__(
    "    .text\n"
    "    .balign 4\n"
    "    .globl eintrsure_call\n"
    "    .type eintrsure_call, %function\n"
    "eintrsure_call:\n"
    "    mov x8, x0\n"
    "    mov x0, x1\n"
    "    mov x1, x2\n"
    "    mov x2, x3\n"
    "    mov x3, x4\n"
    "    mov x4, x5\n"
    "    mov x5, x6\n"
    "    .globl eintrsure_svc\n"
    "eintrsure_svc:\n"
    "    svc #0\n"
    "    .globl eintrsure_svc_end\n"
    "eintrsure_svc_end:\n"
    "    ret\n"
    "    .size eintrsure_call, .-eintrsure_call\n");
extern long eintrsure_call(long nr, long a0, long a1, long a2, long a3, long a4, long a5);
extern const char eintrsure_svc[], eintrsure_svc_end[];

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static volatile sig_atomic_t g_handled, g_rescued;
static volatile long g_handled_at;
static volatile uintptr_t g_handled_pc;
static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}
static void nap_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}
static void on_usr1(int s, siginfo_t *si, void *ctx) {
    (void)s; (void)si;
    g_handled_pc = (uintptr_t)((ucontext_t *)ctx)->uc_mcontext.pc;
    g_handled_at = now_ms();
    ++g_handled;
}
static void on_usr2(int s) { (void)s; ++g_rescued; }
static void handlers(int usr1_flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_usr1;
    sa.sa_flags = SA_SIGINFO | usr1_flags;
    sigaction(SIGUSR1, &sa, NULL);
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr2;
    sa.sa_flags = 0;
    sigaction(SIGUSR2, &sa, NULL);
}
/* Where SIGUSR1's handler found the thread (see the top of the file). */
enum { IN_CALL, AT_SVC, ELSEWHERE };
static int handled_where(void) {
    const uintptr_t pc = g_handled_pc;
    if (pc == (uintptr_t)eintrsure_svc_end) return IN_CALL;
    if (pc == (uintptr_t)eintrsure_svc) return AT_SVC;
    return ELSEWHERE;
}

static uint32_t g_word;
static int g_pipe[2];
static long block_futex(void) { return eintrsure_call(SYS_futex, (long)&g_word, FUTEX_WAIT, 0, 0, 0, 0); }
static long block_read(void) { char b; return eintrsure_call(SYS_read, g_pipe[0], (long)&b, 1, 0, 0, 0); }
static long block_nanosleep(void) { struct timespec ts = {2, 0}; return eintrsure_call(SYS_nanosleep, (long)&ts, 0, 0, 0, 0, 0); }

/* One blocking call per round, raced against SIGUSR1. */
static void rounds_eintr(const char *what, long (*block)(void), int rounds) {
    handlers(0);
    const pid_t me = getpid();
    long ended = 0, early = 0, just_before = 0, lost = 0, slept_on = 0, odd = 0, slowest = 0;
    for (int round = 0; round < rounds; ++round) {
        g_handled = 0; g_rescued = 0; g_handled_at = 0; g_handled_pc = 0;
        const pid_t dog = fork();
        if (dog == 0) {
            nap_ms(500);
            kill(me, SIGUSR2);
            _exit(0);
        }
        const pid_t sig = fork();
        if (sig == 0) {
            for (volatile long i = 0; i < (long)(round % 96) * 400; ++i) { }
            kill(me, SIGUSR1);
            _exit(0);
        }
        const long t0 = now_ms(); /* a system call: a signal pending by now is handled on its way out */
        const int before = g_handled;
        long r = -EINTR;
        if (!before) r = block(); /* a signal that is already here cannot end a call that has not begun */
        const long took = now_ms() - t0;
        const int where = g_handled ? handled_where() : ELSEWHERE;
        if (before) {
            ++early;
        } else if (g_rescued) {
            if (g_handled && where == ELSEWHERE) {
                /* delivered between the look above and the svc: nothing was
                 * asleep yet, and the call that followed had no signal left
                 * to end it */
                ++just_before;
            } else if (g_handled) {
                if (slept_on++ < 4)
                    printf("    %s, round %d: SIGUSR1's handler ran %ld ms into the call, %s, and the call slept on "
                           "(%ld ms, until the watchdog)\n", what, round, g_handled_at - t0,
                           where == AT_SVC ? "with the thread standing at the call's svc" : "ending the call", took);
            } else {
                if (lost++ < 4) printf("    %s, round %d: SIGUSR1's handler never ran in %ld ms\n", what, round, took);
            }
        } else if (r == -EINTR && g_handled == 1 && where == IN_CALL) {
            ++ended;
            if (took > slowest) slowest = took;
        } else {
            if (odd++ < 4)
                printf("    %s, round %d: returned %ld, handler ran %d time(s) %s\n", what, round, r, (int)g_handled,
                       !g_handled ? "" : where == IN_CALL ? "(ending the call)" : where == AT_SVC ? "(at the call's svc)" : "(in plain user code)");
        }
        kill(dog, SIGKILL);
        int st;
        waitpid(sig, &st, 0);
        waitpid(dog, &st, 0);
    }
    printf("    %s: %d rounds -- %ld ended with EINTR (slowest %ld ms), %ld signals came before the call (%ld of them in its last instructions); "
           "%ld slept on after the handler, %ld handlers never ran, %ld other\n",
           what, rounds, ended, slowest, early + just_before, just_before, slept_on, lost, odd);
    CHECK(slept_on == 0, "%s: %ld of %d calls were still asleep after the handler had run", what, slept_on, rounds);
    CHECK(lost == 0 && odd == 0, "%s: %ld signals lost, %ld unexpected results", what, lost, odd);
    CHECK(ended > rounds / 2, "%s: only %ld of %d rounds interrupted a sleeping call", what, ended, rounds);
}

static int case_futex(void) { rounds_eintr("FUTEX_WAIT", block_futex, 400); return g_wrong; }
static int case_read(void) {
    if (pipe(g_pipe)) { CHECK(0, "pipe: %d", errno); return 1; }
    rounds_eintr("read()", block_read, 400);
    return g_wrong;
}
static int case_nanosleep(void) { rounds_eintr("nanosleep()", block_nanosleep, 400); return g_wrong; }

/* SA_RESTART: the handler runs and the read carries on. */
static int case_restart(void) {
    if (pipe(g_pipe)) { CHECK(0, "pipe: %d", errno); return 1; }
    handlers(SA_RESTART);
    const pid_t me = getpid();
    const int rounds = 150;
    long carried_on = 0, failed = 0, handled = 0;
    for (int round = 0; round < rounds; ++round) {
        g_handled = 0; g_rescued = 0;
        const pid_t sig = fork();
        if (sig == 0) {
            for (volatile long i = 0; i < (long)(round % 96) * 400; ++i) { }
            kill(me, SIGUSR1);
            nap_ms(15);
            const char b = 'r';
            _exit(write(g_pipe[1], &b, 1) == 1 ? 0 : 1); /* what the read is really waiting for */
        }
        char b = 0;
        errno = 0;
        const long r = read(g_pipe[0], &b, 1);
        const int e = errno;
        if (r == 1 && b == 'r') ++carried_on;
        else if (failed++ < 4) printf("    restart, round %d: read returned %ld errno %d\n", round, r, e);
        int st;
        waitpid(sig, &st, 0);
        handled += g_handled;
    }
    printf("    read() under a handler with SA_RESTART: %ld of %d returned the byte, %ld failed; the handler ran %ld times\n",
           carried_on, rounds, failed, handled);
    CHECK(failed == 0, "%ld of %d restartable reads failed", failed, rounds);
    CHECK(handled == rounds, "the handler ran %ld times in %d rounds", handled, rounds);
    return g_wrong;
}

struct tcase { const char *name; int (*run)(void); };
static int run_case(const struct tcase *t) {
    const pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) {
        const int r = t->run();
        fflush(stdout);
        _exit(r);
    }
    int st = 0;
    waitpid(c, &st, 0);
    const int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    printf("  %s: %s status=%x\n", t->name, ok ? "ok" : "WRONG", st);
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct tcase cases[] = {
        {"futex", case_futex},
        {"read", case_read},
        {"nanosleep", case_nanosleep},
        {"restart", case_restart},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("EINTRSURE %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
