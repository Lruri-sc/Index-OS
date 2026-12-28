/* AArch64 rt_sigaction signal-return A/B regression.
 * Control: SA_RESTORER selects our real, stack-neutral rt_sigreturn stub.
 * Default: flags=0 makes restorer=1 an ignored field; the kernel supplies LR.
 * Run the control first. A fault/timeout before SIGREST PASS is a failure.
 * Exit codes: 0=PASS, 10..12=setup, 20..24=control, 30..34=default.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(__aarch64__)
#error "sigrest requires the Linux AArch64 syscall ABI"
#endif

#define K_SA_RESTORER 0x04000000UL
#define K_SIGSET_SIZE 8UL

/* Kernel wire format, not libc's larger public struct sigaction. */
struct kernel_sigaction {
    unsigned long handler;
    unsigned long flags;
    unsigned long restorer;
    unsigned long mask;
};
_Static_assert(sizeof(struct kernel_sigaction) == 32, "AArch64 action layout");

static volatile sig_atomic_t caught;
volatile sig_atomic_t sigrest_custom_restored;

/* No libc, allocation, FP/SIMD or ucontext access in the leaf handler. */
static void on_usr1(int sig) { caught = sig; }

extern void sigrest_restore(void);
/* The handler's ret arrives with SP still pointing at its rt_sigframe.
 * Mark the explicit-restorer branch without changing SP, then restore it.
 * x9/x10 are scratch: rt_sigreturn restores the interrupted register set.
 */
__asm__(
    ".text\n"
    ".balign 4\n"
    ".global sigrest_restore\n"
    ".hidden sigrest_restore\n"
    ".type sigrest_restore, %function\n"
    "sigrest_restore:\n"
    "adrp x9, sigrest_custom_restored\n"
    "add x9, x9, :lo12:sigrest_custom_restored\n"
    "mov w10, #1\n"
    "str w10, [x9]\n"
    "mov x8, #139\n"
    "svc #0\n"
    "brk #0\n" /* A successful rt_sigreturn never resumes the stub. */
    ".size sigrest_restore, .-sigrest_restore\n"
);

static int fail(const char *name, const char *what, int code) {
    printf("SIGREST FAIL case=%s step=%s code=%d errno=%d caught=%d custom=%d\n",
           name, what, code, errno, (int)caught,
           (int)sigrest_custom_restored);
    return code;
}

static int run_case(const char *name, int explicit_restorer, long pid, long tid) {
    const int base = explicit_restorer ? 20 : 30;
    const struct kernel_sigaction act = {
        .handler = (unsigned long)(uintptr_t)on_usr1,
        .flags = explicit_restorer ? K_SA_RESTORER : 0,
        .restorer = explicit_restorer
                        ? (unsigned long)(uintptr_t)sigrest_restore : 1UL,
        .mask = 0
    };
    caught = 0;
    sigrest_custom_restored = 0;
    printf("SIGREST START case=%s\n", name);
    if (syscall(SYS_rt_sigaction, SIGUSR1, &act, (void *)0,
                K_SIGSET_SIZE) != 0)
        return fail(name, "rt_sigaction", base);
    if (syscall(SYS_tgkill, pid, tid, SIGUSR1) != 0)
        return fail(name, "tgkill-return", base + 1);
    if (caught != SIGUSR1)
        return fail(name, "handler", base + 2);
    if (sigrest_custom_restored != explicit_restorer)
        return fail(name, "restorer-selection", base + 3);

    /* Signal entry blocks SIGUSR1; sigreturn must undo that temporary mask. */
    unsigned long mask = 0;
    if (syscall(SYS_rt_sigprocmask, SIG_BLOCK, (void *)0, &mask,
                K_SIGSET_SIZE) != 0 || (mask & (1UL << (SIGUSR1 - 1))))
        return fail(name, "mask-restore", base + 4);
    printf("SIGREST CASE PASS case=%s\n", name);
    return 0;
}

int main(void) {
    /* Preserve progress markers even when the pre-fix default case faults. */
    setvbuf(stdout, (void *)0, _IONBF, 0);
    const long pid = syscall(SYS_getpid);
    const long tid = syscall(SYS_gettid);
    if (pid <= 0 || tid <= 0) return fail("setup", "identity", 10);

    const unsigned long bit = 1UL << (SIGUSR1 - 1);
    unsigned long original_mask = 0;
    if (syscall(SYS_rt_sigprocmask, SIG_UNBLOCK, &bit, &original_mask,
                K_SIGSET_SIZE) != 0)
        return fail("setup", "unblock", 11);

    int rc = run_case("explicit-restorer", 1, pid, tid);
    if (rc != 0) return rc;
    rc = run_case("default-restorer", 0, pid, tid);
    if (rc != 0) return rc;

    if (syscall(SYS_rt_sigprocmask, SIG_SETMASK, &original_mask, (void *)0,
                K_SIGSET_SIZE) != 0)
        return fail("setup", "restore-original-mask", 12);
    puts("SIGREST PASS");
    return 0;
}
