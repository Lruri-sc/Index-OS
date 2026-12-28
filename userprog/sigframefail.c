/* A signal handler frame that cannot be written.
 *
 * To run a handler the kernel writes a frame on the user stack (or the
 * alternate stack). When that memory is missing or not writable the handler
 * cannot run: Linux then forces SIGSEGV on the task (arch/arm64/kernel/
 * signal.c setup_rt_frame -> force_sigsegv, kernel/signal.c force_sigsegv /
 * force_sig_info_to_task) -- a SIGSEGV handler on a usable alternate stack may
 * still catch it, otherwise the process dies with SIGSEGV. The kernel must
 * never write the frame through a mapping the process itself cannot write,
 * and must never sit in a loop retrying the delivery.
 * https://github.com/torvalds/linux/blob/v6.12/arch/arm64/kernel/signal.c
 * https://github.com/torvalds/linux/blob/v6.12/kernel/signal.c
 *
 * Every case runs in its own forked process under an external deadline. The
 * last two cases are the ones an unfixed kernel answers by spinning in kernel
 * mode with interrupts masked; they are ordered last on purpose.
 * Success marker: SIGFRAMEFAIL PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long sc(long n, long a, long b, long c, long d, long e) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
                     : "memory", "cc");
    return x0;
}

/* x0=fn x1=stack_top x2=flags x3=arg x4=ptid x5=tls x6=ctid; the child runs
 * fn(arg) on the new stack and leaves through a raw SYS_exit. */
long raw_clone(int (*fn)(void *), void *stack_top, unsigned long flags, void *arg,
               int *ptid, void *tls, int *ctid);
__asm__(".text\n"
        ".global raw_clone\n"
        ".type raw_clone,%function\n"
        "raw_clone:\n"
        "  and x1, x1, #-16\n"
        "  stp x0, x3, [x1, #-16]!\n"
        "  mov x0, x2\n"
        "  mov x2, x4\n"
        "  mov x3, x5\n"
        "  mov x4, x6\n"
        "  mov x8, #220\n"
        "  svc #0\n"
        "  cbz x0, 1f\n"
        "  ret\n"
        "1: mov x29, #0\n"
        "  ldp x1, x0, [sp], #16\n"
        "  blr x1\n"
        "  mov x8, #93\n"
        "  svc #0\n"
        "  brk #1\n");

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

enum { ALT_SIZE = 64 * 1024 };
static atomic_int g_ran;
static atomic_uintptr_t g_handler_sp;
static void on_usr1(int sig) {
    (void)sig;
    int marker;
    atomic_store(&g_handler_sp, (uintptr_t)&marker);
    atomic_fetch_add(&g_ran, 1);
}
static void exit42(int sig) { (void)sig; sc(SYS_exit_group, 42, 0, 0, 0, 0); }

static void *map_rw(size_t n) {
    void *p = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}
static void use_altstack(void *base) {
    stack_t ss;
    memset(&ss, 0, sizeof ss);
    ss.ss_sp = base;
    ss.ss_size = ALT_SIZE;
    if (sigaltstack(&ss, NULL) != 0) _exit(70);
}
static void handle(int sig, void (*fn)(int), int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = fn;
    sa.sa_flags = flags;
    if (sigaction(sig, &sa, NULL) != 0) _exit(71);
}

/* ---- child bodies: each ends the process itself or is ended by a signal ---- */

/* 1. Control: a handler on a usable alternate stack runs there. */
static void body_altstack_ok(void) {
    char *alt = map_rw(ALT_SIZE);
    if (alt == NULL) _exit(72);
    use_altstack(alt);
    handle(SIGUSR1, on_usr1, SA_ONSTACK);
    raise(SIGUSR1);
    const uintptr_t sp = atomic_load(&g_handler_sp);
    _exit(atomic_load(&g_ran) == 1 && sp >= (uintptr_t)alt && sp < (uintptr_t)alt + ALT_SIZE ? 0 : 1);
}

/* 2. The alternate stack was unmapped: no frame, so SIGSEGV. */
static void body_altstack_unmapped(void) {
    char *alt = map_rw(ALT_SIZE);
    if (alt == NULL) _exit(72);
    use_altstack(alt);
    handle(SIGUSR1, on_usr1, SA_ONSTACK);
    munmap(alt, ALT_SIZE);
    raise(SIGUSR1);
    _exit(atomic_load(&g_ran) ? 2 : 3); /* the handler must not have run; we must not be here */
}

/* 3. The alternate stack is read-only shared memory: the kernel must not write
 *    its frame through it. The parent looks at the same page afterwards. */
static unsigned char *g_shared;
static void body_altstack_readonly(void) {
    if (mprotect(g_shared, ALT_SIZE, PROT_READ) != 0) _exit(73);
    use_altstack(g_shared);
    handle(SIGUSR1, on_usr1, SA_ONSTACK);
    raise(SIGUSR1);
    _exit(atomic_load(&g_ran) ? 2 : 3);
}

/* 4. SIGSEGV's own frame cannot be written either: a plain fatal SIGSEGV. */
static void body_segv_frame_unwritable(void) {
    char *alt = map_rw(ALT_SIZE);
    if (alt == NULL) _exit(72);
    use_altstack(alt);
    handle(SIGSEGV, exit42, SA_ONSTACK);
    munmap(alt, ALT_SIZE);
    raise(SIGSEGV); /* sent, not faulted: the kernel logs every real EL0 fault */
    _exit(4);
}

/* 5. The forced SIGSEGV is an ordinary one: a handler on a usable alternate
 *    stack catches it. A raw thread runs on a sliver of stack whose lower
 *    neighbour is unmapped, so its SIGUSR1 frame cannot be written; its
 *    SIGSEGV handler has a good alternate stack and ends the process with 42. */
static char *g_thread_alt;
static int sliver_thread(void *arg) {
    (void)arg;
    long ss[3] = {(long)g_thread_alt, 0, ALT_SIZE}; /* stack_t: ss_sp, ss_flags, ss_size */
    sc(SYS_sigaltstack, (long)ss, 0, 0, 0, 0);
    sc(SYS_tkill, sc(SYS_gettid, 0, 0, 0, 0, 0), SIGUSR1, 0, 0, 0);
    sc(SYS_exit_group, 5, 0, 0, 0, 0); /* the SIGUSR1 handler must not have run */
    return 0;
}
static void body_forced_segv_caught(void) {
    g_thread_alt = map_rw(ALT_SIZE);
    char *region = map_rw(3 * 4096);
    if (g_thread_alt == NULL || region == NULL) _exit(72);
    munmap(region, 4096);                       /* the hole below the sliver */
    handle(SIGSEGV, exit42, SA_ONSTACK);
    handle(SIGUSR1, on_usr1, 0);                /* on the interrupted stack */
    const long t = raw_clone(sliver_thread, region + 4096 + 512,
                             CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD, NULL,
                             NULL, NULL, NULL);
    if (t <= 0) _exit(74);
    for (;;) { struct timespec n = {1, 0}; nanosleep(&n, NULL); } /* ended by the thread */
}

/* 6/7. A caught signal becomes deliverable while its frame cannot be written,
 *      then the task enters a blocking call. Linux kills it at the unblock. */
static void pend_then_unblock(void) {
    char *alt = map_rw(ALT_SIZE);
    if (alt == NULL) _exit(72);
    use_altstack(alt);
    handle(SIGUSR1, on_usr1, SA_ONSTACK);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    sigprocmask(SIG_BLOCK, &s, NULL);
    raise(SIGUSR1);
    munmap(alt, ALT_SIZE);
    sigprocmask(SIG_UNBLOCK, &s, NULL);
}
static void body_pending_then_read(void) {
    int p[2];
    if (pipe(p) != 0) _exit(75);
    pend_then_unblock();
    char b;
    const long r = sc(SYS_read, p[0], (long)&b, 1, 0, 0); /* nothing will ever arrive */
    _exit(r == -EINTR ? 6 : 7);
}
static void body_pending_then_futex(void) {
    static int word;
    pend_then_unblock();
    const long r = sc(SYS_futex, (long)&word, 0 /*FUTEX_WAIT*/, 0, 0, 0);
    _exit(r == -EINTR ? 6 : 7);
}

struct tcase { const char *name; void (*body)(void); int want_signal, want_exit; };

static int run_case(const struct tcase *t) {
    if (g_shared != NULL) memset(g_shared, 0, ALT_SIZE);
    pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) { t->body(); _exit(99); }
    const long deadline = now_ms() + 10000;
    int st = 0, hung = 0;
    for (;;) {
        const pid_t r = waitpid(c, &st, WNOHANG);
        if (r == c) break;
        if (now_ms() > deadline) {
            kill(c, SIGKILL);
            waitpid(c, &st, 0);
            hung = 1;
            break;
        }
        struct timespec nap = {0, 10 * 1000000L};
        nanosleep(&nap, NULL);
    }
    int ok = !hung;
    if (t->want_signal) ok = ok && WIFSIGNALED(st) && WTERMSIG(st) == t->want_signal;
    else ok = ok && WIFEXITED(st) && WEXITSTATUS(st) == t->want_exit;
    int dirty = 0;
    if (t->body == body_altstack_readonly)
        for (size_t i = 0; i < ALT_SIZE; ++i) dirty |= g_shared[i];
    if (dirty) {
        printf("    WRONG: the kernel wrote a signal frame through a read-only mapping\n");
        ok = 0;
    }
    printf("  %s: %s status=%x%s\n", t->name, ok ? "ok" : "WRONG", st, hung ? " (hung)" : "");
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    g_shared = mmap(NULL, ALT_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g_shared == MAP_FAILED) { printf("SIGFRAMEFAIL FAIL mmap\n"); return 1; }
    static const struct tcase cases[] = {
        {"handler runs on a usable alternate stack", body_altstack_ok, 0, 0},
        {"unmapped alternate stack: SIGSEGV", body_altstack_unmapped, SIGSEGV, 0},
        {"read-only alternate stack: SIGSEGV and no write", body_altstack_readonly, SIGSEGV, 0},
        {"SIGSEGV with an unwritable frame is fatal", body_segv_frame_unwritable, SIGSEGV, 0},
        {"forced SIGSEGV reaches a handler on a good alternate stack", body_forced_segv_caught, 0, 42},
        {"pending caught signal, bad frame, then read: no spin", body_pending_then_read, SIGSEGV, 0},
        {"pending caught signal, bad frame, then futex: no spin", body_pending_then_futex, SIGSEGV, 0},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("SIGFRAMEFAIL %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
