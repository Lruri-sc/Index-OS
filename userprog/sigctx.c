/* What a signal handler sees in its ucontext, and what it may change there.
 * Linux arch/arm64/kernel/signal.c (setup_sigframe / restore_sigframe) and
 * arch/arm64/include/uapi/asm/sigcontext.h:
 *  - uc_mcontext holds the interrupted fault_address, x0..x30, sp, pc, pstate;
 *    whatever the handler stores there is what the thread resumes with (a
 *    runtime steps over a faulting instruction, or sends the thread somewhere
 *    else, by changing pc);
 *  - uc_mcontext.__reserved starts with an fpsimd_context record holding the
 *    FP/SIMD registers; they are restored from it on return, so a handler may
 *    use vector registers freely -- and may change the interrupted ones;
 *  - a fault inside a handler that has unblocked the signal is delivered again;
 *  - SA_NODEFER leaves the signal unblocked in its own handler, SA_RESETHAND
 *    resets the action to the default on entry.
 * Every case runs in its own process under a deadline: a kernel that ignores a
 * changed pc re-executes the faulting instruction for ever.
 * Success marker: SIGCTX PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

/* x0 = an address that faults, x1 = where to note sp. Returns x0 as the
 * handler left it. */
unsigned long probe_regs(void *bad, unsigned long *sp_out);
extern char probe_regs_load[];
/* x0 = an address that faults, x1 = 32 vectors to load, x2 = where to store
 * the 32 vectors afterwards. */
void probe_vec(void *bad, const void *in, void *out);
extern char probe_vec_load[];
void clobber_vectors(void);
__asm__(".text\n"
        ".global probe_regs\n.type probe_regs,%function\n"
        "probe_regs:\n"
        "  mov x16, sp\n"
        "  str x16, [x1]\n"
        "  mov x1, x0\n"
        "  mov x9,  #0x9009\n"
        "  mov x10, #0xa00a\n"
        "  mov x11, #0xb00b\n"
        "  mov x12, #0xc00c\n"
        "  mov x13, #0xd00d\n"
        "  mov x14, #0xe00e\n"
        "  mov x15, #0xf00f\n"
        "  cmp x9, x9\n" /* Z and C set, N and V clear */
        ".global probe_regs_load\n"
        "probe_regs_load:\n"
        "  ldr x0, [x1]\n"
        "  ret\n"
        ".global probe_vec\n.type probe_vec,%function\n"
        "probe_vec:\n"
        "  stp d8, d9, [sp, #-64]!\n"
        "  stp d10, d11, [sp, #16]\n"
        "  stp d12, d13, [sp, #32]\n"
        "  stp d14, d15, [sp, #48]\n"
        "  ldp q0, q1, [x1, #0]\n"
        "  ldp q2, q3, [x1, #32]\n"
        "  ldp q4, q5, [x1, #64]\n"
        "  ldp q6, q7, [x1, #96]\n"
        "  ldp q8, q9, [x1, #128]\n"
        "  ldp q10, q11, [x1, #160]\n"
        "  ldp q12, q13, [x1, #192]\n"
        "  ldp q14, q15, [x1, #224]\n"
        "  ldp q16, q17, [x1, #256]\n"
        "  ldp q18, q19, [x1, #288]\n"
        "  ldp q20, q21, [x1, #320]\n"
        "  ldp q22, q23, [x1, #352]\n"
        "  ldp q24, q25, [x1, #384]\n"
        "  ldp q26, q27, [x1, #416]\n"
        "  ldp q28, q29, [x1, #448]\n"
        "  ldp q30, q31, [x1, #480]\n"
        ".global probe_vec_load\n"
        "probe_vec_load:\n"
        "  ldr x9, [x0]\n"
        "  stp q0, q1, [x2, #0]\n"
        "  stp q2, q3, [x2, #32]\n"
        "  stp q4, q5, [x2, #64]\n"
        "  stp q6, q7, [x2, #96]\n"
        "  stp q8, q9, [x2, #128]\n"
        "  stp q10, q11, [x2, #160]\n"
        "  stp q12, q13, [x2, #192]\n"
        "  stp q14, q15, [x2, #224]\n"
        "  stp q16, q17, [x2, #256]\n"
        "  stp q18, q19, [x2, #288]\n"
        "  stp q20, q21, [x2, #320]\n"
        "  stp q22, q23, [x2, #352]\n"
        "  stp q24, q25, [x2, #384]\n"
        "  stp q26, q27, [x2, #416]\n"
        "  stp q28, q29, [x2, #448]\n"
        "  stp q30, q31, [x2, #480]\n"
        "  ldp d10, d11, [sp, #16]\n"
        "  ldp d12, d13, [sp, #32]\n"
        "  ldp d14, d15, [sp, #48]\n"
        "  ldp d8, d9, [sp], #64\n"
        "  ret\n"
        ".global clobber_vectors\n.type clobber_vectors,%function\n"
        "clobber_vectors:\n"
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31\n"
        "  movi v\\n\\().16b, #0xee\n"
        ".endr\n"
        "  ret\n");

struct fpsimd_record { /* struct fpsimd_context */
    uint32_t magic, size, fpsr, fpcr;
    unsigned __int128 vregs[32];
};
#define FPSIMD_MAGIC_ 0x46508001u

static void *const g_bad = (void *)0x80000340UL; /* nothing is mapped here */

static void install(int sig, void (*fn)(int, siginfo_t *, void *), int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = fn;
    sa.sa_flags = SA_SIGINFO | flags;
    sigfillset(&sa.sa_mask);
    sigaction(sig, &sa, NULL);
}

/* ---- 1. the interrupted registers, and changing them ------------------------- */
static struct {
    unsigned long pc, sp, x1, x9, x12, x15, pstate, fault_address;
    void *info_addr;
    int info_code;
} g_seen;
static void on_regs(int sig, siginfo_t *si, void *ucv) {
    (void)sig;
    ucontext_t *uc = ucv;
    g_seen.pc = uc->uc_mcontext.pc;
    g_seen.sp = uc->uc_mcontext.sp;
    g_seen.x1 = uc->uc_mcontext.regs[1];
    g_seen.x9 = uc->uc_mcontext.regs[9];
    g_seen.x12 = uc->uc_mcontext.regs[12];
    g_seen.x15 = uc->uc_mcontext.regs[15];
    g_seen.pstate = uc->uc_mcontext.pstate;
    g_seen.fault_address = uc->uc_mcontext.fault_address;
    g_seen.info_addr = si->si_addr;
    g_seen.info_code = si->si_code;
    uc->uc_mcontext.regs[0] = 0xabcdef; /* what the interrupted code "loaded" */
    uc->uc_mcontext.pc += 4;            /* step over the load */
}
static int case_registers(void) {
    install(SIGSEGV, on_regs, 0);
    unsigned long sp_at_call = 0;
    const unsigned long r = probe_regs(g_bad, &sp_at_call);
    printf("    handler saw pc %#lx (the load is at %p), sp %#lx (was %#lx), x1 %#lx, x9 %#lx, x12 %#lx,\n"
           "    x15 %#lx, flags %#lx, fault_address %#lx; the call returned %#lx\n", g_seen.pc,
           (void *)probe_regs_load, g_seen.sp, sp_at_call, g_seen.x1, g_seen.x9, g_seen.x12, g_seen.x15,
           g_seen.pstate >> 28, g_seen.fault_address, r);
    CHECK(g_seen.pc == (unsigned long)probe_regs_load, "uc_mcontext.pc");
    CHECK(g_seen.sp == sp_at_call, "uc_mcontext.sp");
    CHECK(g_seen.x1 == (unsigned long)g_bad, "uc_mcontext.regs[1]");
    CHECK(g_seen.x9 == 0x9009 && g_seen.x12 == 0xc00c && g_seen.x15 == 0xf00f, "uc_mcontext.regs[9..15]");
    CHECK((g_seen.pstate >> 28) == 0x6, "the condition flags in uc_mcontext.pstate");
    CHECK(g_seen.fault_address == (unsigned long)g_bad, "uc_mcontext.fault_address");
    CHECK(g_seen.info_addr == g_bad && g_seen.info_code == 1 /*SEGV_MAPERR*/, "siginfo: si_addr %p si_code %d",
          g_seen.info_addr, g_seen.info_code);
    CHECK(r == 0xabcdef, "the handler's changes to x0 and pc were not applied (returned %#lx)", r);
    return g_wrong;
}

/* ---- 2. vector registers ------------------------------------------------------- */
static unsigned __int128 g_vin[32], g_vout[32];
static int g_record_ok, g_record_matches;
static void on_vec(int sig, siginfo_t *si, void *ucv) {
    (void)sig;
    (void)si;
    ucontext_t *uc = ucv;
    struct fpsimd_record *rec = (struct fpsimd_record *)uc->uc_mcontext.__reserved;
    g_record_ok = rec->magic == FPSIMD_MAGIC_ && rec->size == sizeof *rec;
    if (g_record_ok) {
        g_record_matches = memcmp(rec->vregs, g_vin, sizeof g_vin) == 0;
        rec->vregs[5] = ((unsigned __int128)0x5555aaaa5555aaaaULL << 64) | 0x1234567890abcdefULL;
    }
    clobber_vectors(); /* whatever a handler may do with them */
    uc->uc_mcontext.pc += 4;
}
static int case_vectors(void) {
    install(SIGSEGV, on_vec, 0);
    for (int i = 0; i < 32; ++i)
        g_vin[i] = ((unsigned __int128)(0x1111111111111111ULL * (unsigned)(i % 15 + 1)) << 64) |
                   (0x0101010101010101ULL * (unsigned)(i + 1));
    probe_vec(g_bad, g_vin, g_vout);
    int kept = 0;
    for (int i = 0; i < 32; ++i) kept += i != 5 && g_vout[i] == g_vin[i];
    const int changed = g_vout[5] == (((unsigned __int128)0x5555aaaa5555aaaaULL << 64) | 0x1234567890abcdefULL);
    printf("    fpsimd_context record present %d, holds the interrupted vectors %d; after the handler "
           "%d of 31 vectors intact, v5 as the handler set it %d\n", g_record_ok, g_record_matches, kept,
           changed);
    CHECK(g_record_ok, "no fpsimd_context record at the start of uc_mcontext.__reserved");
    CHECK(g_record_matches, "the record does not hold the interrupted vector registers");
    CHECK(kept == 31, "the handler's use of vector registers leaked into the interrupted code");
    CHECK(changed, "a vector changed in the record was not restored from it");
    return g_wrong;
}

/* ---- 3. a fault inside a handler ------------------------------------------------ */
static volatile sig_atomic_t g_depth, g_entered, g_inner_done;
static void on_nested(int sig, siginfo_t *si, void *ucv) {
    (void)sig;
    (void)si;
    ucontext_t *uc = ucv;
    ++g_entered;
    if (++g_depth == 1) {
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, SIGSEGV);
        sigprocmask(SIG_UNBLOCK, &s, NULL);
        unsigned long sp;
        if (probe_regs(g_bad, &sp) == 0x77) g_inner_done = 1; /* the inner handler supplies 0x77 */
    } else {
        uc->uc_mcontext.regs[0] = 0x77;
    }
    uc->uc_mcontext.pc += 4;
    --g_depth;
}
static int case_nested(void) {
    install(SIGSEGV, on_nested, 0);
    unsigned long sp;
    probe_regs((void *)0x12340, &sp);
    printf("    handler entered %d time(s); the probe inside it completed %d\n", (int)g_entered,
           (int)g_inner_done);
    CHECK(g_entered == 2 && g_inner_done == 1, "a fault inside the handler was not handled by it");
    return g_wrong;
}

/* ---- 4. SA_NODEFER and SA_RESETHAND ---------------------------------------------- */
static volatile sig_atomic_t g_usr_depth, g_usr_max, g_usr_count;
static void on_usr(int sig, siginfo_t *si, void *ucv) {
    (void)si;
    (void)ucv;
    ++g_usr_count;
    if (++g_usr_depth > g_usr_max) g_usr_max = g_usr_depth;
    if (g_usr_count == 1) raise(sig);
    --g_usr_depth;
}
static int case_flags(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_usr;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    const int plain_max = g_usr_max, plain_count = g_usr_count;
    g_usr_max = g_usr_count = 0;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGUSR1, &sa, NULL);
    raise(SIGUSR1);
    const int nodefer_max = g_usr_max, nodefer_count = g_usr_count;

    g_usr_count = 1; /* no re-raise */
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
    sigaction(SIGUSR2, &sa, NULL);
    raise(SIGUSR2);
    struct sigaction now;
    sigaction(SIGUSR2, NULL, &now);
    const int reset = now.sa_handler == SIG_DFL, ran = g_usr_count == 2;
    printf("    raised in its own handler: plain depth %d (%d runs), SA_NODEFER depth %d (%d runs); "
           "SA_RESETHAND ran %d, action reset %d\n", plain_max, plain_count, nodefer_max, nodefer_count, ran,
           reset);
    CHECK(plain_max == 1 && plain_count == 2, "without SA_NODEFER the signal nested (or was lost)");
    CHECK(nodefer_max == 2 && nodefer_count == 2, "SA_NODEFER did not let the signal nest");
    CHECK(ran && reset, "SA_RESETHAND");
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
    const long deadline = now_ms() + 8000;
    int st = 0, done = 0;
    while (now_ms() < deadline) {
        if (waitpid(c, &st, WNOHANG) == c) { done = 1; break; }
        struct timespec nap = {0, 10 * 1000000L};
        nanosleep(&nap, NULL);
    }
    if (!done) {
        kill(c, SIGKILL);
        waitpid(c, &st, 0);
    }
    const int ok = done && WIFEXITED(st) && WEXITSTATUS(st) == 0;
    printf("  %s: %s status=%x%s\n", t->name, ok ? "ok" : "WRONG", st, done ? "" : " (hung)");
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct tcase cases[] = {
        {"the handler sees and can change the interrupted registers", case_registers},
        {"vector registers are saved in the frame and restored from it", case_vectors},
        {"a fault inside a handler is delivered to it again", case_nested},
        {"SA_NODEFER and SA_RESETHAND", case_flags},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("SIGCTX %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
