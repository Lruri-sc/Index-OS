/* Page protections as programs rely on them.
 *  - PROT_NONE memory can be neither read nor written (guard pages, reserved
 *    address space, a JIT's safepoint polling page);
 *  - a store to read-only memory and a jump into non-executable memory fault;
 *  - the fault arrives as SIGSEGV with si_code SEGV_ACCERR (the mapping forbids
 *    it) or SEGV_MAPERR (nothing is mapped) and si_addr = the address touched
 *    -- a runtime's handler decides what happened from exactly these;
 *  - a handler that repairs the mapping and returns resumes the access;
 *  - the kernel itself does not read a system call's input through PROT_NONE.
 * Linux: arch/arm64/mm/fault.c (do_page_fault, __do_user_fault), mm/mprotect.c.
 * Every fault here is caught by a handler: an uncaught one makes the kernel
 * print its crash report, which the test harness counts as a kernel failure.
 * Success marker: PAGEPROT PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGE 4096
#define SEGV_MAPERR_ 1
#define SEGV_ACCERR_ 2

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

/* ---- catching one access ---------------------------------------------------- */
static sigjmp_buf g_jump;
static volatile sig_atomic_t g_signo, g_code;
static void *volatile g_addr;
static void on_fault(int sig, siginfo_t *si, void *uc) {
    (void)uc;
    g_signo = sig;
    g_code = si->si_code;
    g_addr = si->si_addr;
    siglongjmp(g_jump, 1);
}
static void catch_faults(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_fault;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
}
enum { DO_READ, DO_WRITE, DO_CALL };
/* 0 = the access went through; otherwise the signal number that stopped it. */
static int try_access(int kind, void *p) {
    g_signo = 0;
    g_code = 0;
    g_addr = NULL;
    if (sigsetjmp(g_jump, 1) != 0) return g_signo;
    volatile unsigned char *b = p;
    if (kind == DO_READ) {
        volatile unsigned char sink = *b;
        (void)sink;
    } else if (kind == DO_WRITE) {
        *b = 0x77;
    } else {
        ((void (*)(void))p)();
    }
    return 0;
}
static void expect_fault(const char *what, int kind, void *p, int want_code) {
    const long t0 = now_ms();
    const int sig = try_access(kind, p);
    const long dt = now_ms() - t0;
    CHECK(sig == SIGSEGV, "%s: %s", what, sig == 0 ? "the access went through" : "another signal arrived");
    if (sig == SIGSEGV) {
        CHECK(g_code == want_code, "%s: si_code %d, want %d", what, (int)g_code, want_code);
        CHECK(g_addr == p, "%s: si_addr %p, want %p", what, g_addr, p);
        CHECK(dt < 1000, "%s: the signal took %ld ms", what, dt);
    }
}
static void expect_ok(const char *what, int kind, void *p) {
    const int sig = try_access(kind, p);
    CHECK(sig == 0, "%s: stopped by signal %d (si_code %d)", what, sig, (int)g_code);
}

/* ---- 1. PROT_NONE ------------------------------------------------------------ */
static int case_prot_none(void) {
    catch_faults();
    unsigned char *p = mmap(NULL, 2 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 2;
    expect_fault("read of a fresh PROT_NONE page", DO_READ, p + 123, SEGV_ACCERR_);
    expect_fault("write to a fresh PROT_NONE page", DO_WRITE, p + PAGE + 7, SEGV_ACCERR_);
    CHECK(mprotect(p, 2 * PAGE, PROT_READ | PROT_WRITE) == 0, "mprotect to read-write failed");
    expect_ok("write after mprotect(PROT_READ|PROT_WRITE)", DO_WRITE, p);
    memset(p, 0xc3, 2 * PAGE);
    CHECK(mprotect(p, PAGE, PROT_NONE) == 0, "mprotect to PROT_NONE failed");
    expect_fault("read after mprotect(PROT_NONE)", DO_READ, p + 5, SEGV_ACCERR_);
    expect_fault("write after mprotect(PROT_NONE)", DO_WRITE, p + 6, SEGV_ACCERR_);
    expect_ok("the neighbouring page is untouched", DO_READ, p + PAGE);
    CHECK(mprotect(p, PAGE, PROT_READ) == 0, "mprotect to read-only failed");
    expect_ok("read after mprotect(PROT_READ)", DO_READ, p);
    int kept = 1;
    for (int i = 0; i < PAGE; ++i) kept &= p[i] == 0xc3;
    CHECK(kept, "the page lost its contents across PROT_NONE");
    expect_fault("write to the page while it is read-only", DO_WRITE, p + 9, SEGV_ACCERR_);
    return g_wrong;
}

/* ---- 2. read-only and non-executable memory ------------------------------------ */
static const char g_constant[] = "in the read-only data of the program";
static int case_read_only_and_noexec(void) {
    catch_faults();
    unsigned char *ro = mmap(NULL, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint32_t *code = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ro == MAP_FAILED || code == MAP_FAILED) return 2;
    expect_ok("read of a PROT_READ page", DO_READ, ro);
    expect_fault("write to a PROT_READ page", DO_WRITE, ro + 100, SEGV_ACCERR_);
    expect_fault("write to the program's constants", DO_WRITE, (void *)g_constant, SEGV_ACCERR_);
    code[0] = 0xd65f03c0u; /* ret */
    expect_fault("jump into a page without PROT_EXEC", DO_CALL, code, SEGV_ACCERR_);
    CHECK(mprotect(code, PAGE, PROT_READ | PROT_EXEC) == 0, "mprotect to executable failed");
    __builtin___clear_cache((char *)code, (char *)code + 4);
    expect_ok("the same jump once the page is executable", DO_CALL, code);
    return g_wrong;
}

/* ---- 3. nothing mapped ---------------------------------------------------------- */
static int case_unmapped(void) {
    catch_faults();
    unsigned char *p = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 2;
    p[0] = 1;
    munmap(p, PAGE);
    expect_fault("read of an unmapped page", DO_READ, p + 40, SEGV_MAPERR_);
    expect_fault("write to an unmapped page", DO_WRITE, p + 41, SEGV_MAPERR_);
    expect_fault("read through a null pointer", DO_READ, (void *)0x10, SEGV_MAPERR_);
    return g_wrong;
}

/* ---- 4. a handler that repairs the mapping and returns --------------------------- */
static unsigned char *g_lazy;
static volatile sig_atomic_t g_repairs;
static void repair(int sig, siginfo_t *si, void *uc) {
    (void)sig;
    (void)uc;
    if ((unsigned char *)si->si_addr >= g_lazy && (unsigned char *)si->si_addr < g_lazy + PAGE) {
        ++g_repairs;
        mprotect(g_lazy, PAGE, PROT_READ | PROT_WRITE);
        return; /* the store runs again */
    }
    _exit(60); /* a fault somewhere else, or with the wrong address */
}
static int case_handler_repairs(void) {
    g_lazy = mmap(NULL, PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_lazy == MAP_FAILED) return 2;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = repair;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    volatile unsigned char *b = g_lazy;
    b[17] = 0x5a;
    const int seen = g_repairs, value = b[17];
    printf("    the store completed after %d repair(s); the byte reads %#x\n", seen, value);
    CHECK(seen == 1, "the handler ran %d times", seen);
    CHECK(value == 0x5a, "the store was lost");
    return g_wrong;
}

/* ---- 5. the kernel and PROT_NONE ------------------------------------------------- */
static long sc(long n, long a, long b, long c) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory", "cc");
    return x0;
}
static int case_kernel_input(void) {
    unsigned char *p = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int pipefd[2];
    if (p == MAP_FAILED || pipe(pipefd)) return 2;
    memcpy(p, "/bin/busybox", 13);
    CHECK(mprotect(p, PAGE, PROT_NONE) == 0, "mprotect to PROT_NONE failed");
    const long w = sc(SYS_write, pipefd[1], (long)p, 13);
    const long o = sc(SYS_openat, AT_FDCWD, (long)p, O_RDONLY);
    sc(SYS_write, pipefd[1], (long)"data", 4);
    const long r = sc(SYS_read, pipefd[0], (long)p, 4);
    char left[8] = {0};
    const long rest = read(pipefd[0], left, sizeof left);
    printf("    write from PROT_NONE %ld; open of a PROT_NONE path %ld; read into PROT_NONE %ld; "
           "then %ld byte(s) still in the pipe\n", w, o, r, rest);
    CHECK(w == -14, "write() read %ld bytes out of PROT_NONE memory", w);
    CHECK(o == -14, "openat() took a path from PROT_NONE memory: %ld", o);
    CHECK(r == -14, "read() stored into PROT_NONE memory: %ld", r);
    CHECK(rest == 4 && memcmp(left, "data", 4) == 0, "the refused read consumed the data");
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
    const long deadline = now_ms() + 15000;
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
        {"PROT_NONE can be neither read nor written", case_prot_none},
        {"read-only and non-executable memory", case_read_only_and_noexec},
        {"an address with nothing mapped", case_unmapped},
        {"a handler repairs the mapping and the access resumes", case_handler_repairs},
        {"the kernel does not read or write through PROT_NONE", case_kernel_input},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("PAGEPROT %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
