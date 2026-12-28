// Ordinary AArch64 rt_sigsuspend checks, against Linux v6.12 kernel/signal.c
// and arch/arm64/kernel/signal.c. No kernel or signal-frame layout assumptions.
// Build suggestion, not executed while preparing this source:
// zig cc -target aarch64-linux-musl -static -Os -Wall -Wextra -o csigsuspend.elf csigsuspend.c
// Optional argv[1] selects one case. Each case has a separate process and a
// 5-second supervisor deadline. Only the supervisor's own case PID is killed.
// Helpers send finite sequences; the stop cases have a finite CONT helper.
// The mask-memory case uses fork + shared anonymous memory, not threads.
// Not covered: ptrace, thread-group pending, signal 64, full siginfo payload,
// SA_NODEFER/SA_RESETHAND, child-continued SIGCHLD generation, exec lifecycle,
// alternate signal stacks, or exceptional signal-frame handling.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define BIT(sig) (1ULL << ((sig) - 1))

static volatile sig_atomic_t counts[65];
static volatile sig_atomic_t sequence[8];
static volatile sig_atomic_t sequence_count;
static volatile sig_atomic_t mask_errors;
static volatile uint64_t masks[65];
static volatile sig_atomic_t nested_r;
static volatile sig_atomic_t nested_e;
static volatile sig_atomic_t nested_seen_at_return;
static volatile uint64_t nested_before;
static volatile uint64_t nested_after;

static void finish(int code) __attribute__((noreturn));
static void finish(int code) {
    syscall(SYS_exit, code);
    __builtin_unreachable();
}

static long now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) finish(90);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static void delay_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&t, &t) != 0) {
        if (errno != EINTR) finish(91);
    }
}

static void make_set(sigset_t *set, uint64_t word) {
    sigemptyset(set);
    for (int sig = 1; sig <= 63; ++sig)
        if (word & BIT(sig)) sigaddset(set, sig);
}

static uint64_t low_word(const sigset_t *set) {
    uint64_t word = 0;
    memcpy(&word, set, sizeof word);
    return word;
}

static uint64_t current_mask(void) {
    sigset_t set;
    memset(&set, 0, sizeof set);
    if (sigprocmask(SIG_BLOCK, NULL, &set) != 0) ++mask_errors;
    return low_word(&set);
}

static uint64_t pending_mask(void) {
    sigset_t set;
    memset(&set, 0, sizeof set);
    if (sigpending(&set) != 0) ++mask_errors;
    return low_word(&set);
}

static int set_mask(uint64_t word) {
    sigset_t set;
    make_set(&set, word);
    return sigprocmask(SIG_SETMASK, &set, NULL) == 0;
}

static void record_handler(int sig) {
    const int saved_errno = errno;
    if (sig > 0 && sig < 65) {
        ++counts[sig];
        masks[sig] = current_mask();
    }
    sig_atomic_t i = sequence_count;
    if (i < 8) sequence[i] = sig;
    ++sequence_count;
    errno = saved_errno;
}

static int handler(int sig, int restart, uint64_t extra_mask) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    make_set(&sa.sa_mask, extra_mask);
    sa.sa_handler = record_handler;
    sa.sa_flags = restart ? SA_RESTART : 0;
    return sigaction(sig, &sa, NULL) == 0;
}

static int disposition(int sig, void (*fn)(int)) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = fn;
    return sigaction(sig, &sa, NULL) == 0;
}

static int reap(pid_t child) {
    int status = 0;
    pid_t r;
    do { r = waitpid(child, &status, 0); } while (r < 0 && errno == EINTR);
    int ok = r == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (!ok) printf("    helper pid=%ld wait=%ld status=0x%x errno=%d\n",
                    (long)child, (long)r, status, errno);
    return ok;
}

static pid_t sender(int first, long first_ms, int second, long second_ms) {
    const pid_t target = getpid();
    pid_t child = fork();
    if (child == 0) {
        delay_ms(first_ms);
        if (kill(target, first) != 0) finish(92);
        if (second != 0) {
            delay_ms(second_ms);
            if (kill(target, second) != 0) finish(93);
        }
        finish(0);
    }
    return child;
}

static int rejected_call(const void *ptr, size_t size, int wanted_errno) {
    const uint64_t original = BIT(SIGUSR1) | BIT(SIGUSR2);
    if (!handler(SIGUSR1, 0, 0) || !set_mask(original) ||
        kill(getpid(), SIGUSR1) != 0) return 0;
    errno = 0;
    long r = syscall(SYS_rt_sigsuspend, ptr, size);
    int e = errno;
    int seen_at_return = counts[SIGUSR1];
    uint64_t after = current_mask();
    uint64_t pending = pending_mask();
    printf("    rejected size=%lu return=%ld errno=%d expected=%d seen=%d mask=0x%llx pending=0x%llx\n",
           (unsigned long)size, r, e, wanted_errno, seen_at_return,
           (unsigned long long)after, (unsigned long long)pending);
    return r == -1 && e == wanted_errno && seen_at_return == 0 &&
           after == original && (pending & BIT(SIGUSR1)) && !mask_errors;
}

static int size_zero(void) { uint64_t word = 0; return rejected_call(&word, 0, EINVAL); }
static int size_seven(void) { uint64_t word = 0; return rejected_call(&word, 7, EINVAL); }
static int size_sixteen(void) {
    uint64_t word[2] = {0, 0};
    return rejected_call(word, sizeof word, EINVAL);
}
static int null_mask(void) { return rejected_call(NULL, 8, EFAULT); }

static int unreadable_mask(void) {
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) return 0;
    void *page = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return 0;
    memset(page, 0, (size_t)page_size);
    if (mprotect(page, (size_t)page_size, PROT_NONE) != 0) return 0;
    int ok = rejected_call(page, 8, EFAULT);
    munmap(page, (size_t)page_size);
    return ok;
}

static int delivery_case(int pending_first, int restart) {
    const uint64_t original = BIT(SIGUSR1) | BIT(SIGUSR2);
    const uint64_t temporary = BIT(SIGWINCH);
    const uint64_t during = temporary | BIT(SIGUSR1) | BIT(SIGTERM);
    if (!handler(SIGUSR1, restart, BIT(SIGTERM)) || !set_mask(original)) return 0;
    pid_t child = -1;
    if (pending_first) {
        if (kill(getpid(), SIGUSR1) != 0) return 0;
    } else {
        child = sender(SIGUSR1, 180, 0, 0);
        if (child < 0) return 0;
    }
    sigset_t set;
    make_set(&set, temporary);
    long start = now_ms();
    errno = 0;
    int r = sigsuspend(&set);
    int e = errno;
    int seen_at_return = counts[SIGUSR1];
    uint64_t handler_mask = masks[SIGUSR1];
    uint64_t after = current_mask();
    long elapsed = now_ms() - start;
    int helper_ok = child < 0 || reap(child);
    printf("    %s restart=%d return=%d/%d seen=%d handler_mask=0x%llx restored=0x%llx elapsed=%ldms helper=%d\n",
           pending_first ? "pending" : "delayed", restart, r, e, seen_at_return,
           (unsigned long long)handler_mask, (unsigned long long)after, elapsed, helper_ok);
    return helper_ok && r == -1 && e == EINTR && seen_at_return == 1 &&
           handler_mask == during && after == original && !mask_errors &&
           (pending_first || elapsed >= 100);
}

static int pending_plain(void) { return delivery_case(1, 0); }
static int pending_restart(void) { return delivery_case(1, 1); }
static int delayed_plain(void) { return delivery_case(0, 0); }
static int delayed_restart(void) { return delivery_case(0, 1); }

static int blocked_signal(void) {
    const uint64_t original = BIT(SIGUSR1) | BIT(SIGUSR2);
    if (!handler(SIGUSR1, 0, 0) || !handler(SIGUSR2, 0, 0) ||
        !set_mask(original)) return 0;
    pid_t child = sender(SIGUSR2, 150, SIGUSR1, 200);
    if (child < 0) return 0;
    sigset_t temporary;
    make_set(&temporary, BIT(SIGUSR2));
    long start = now_ms();
    errno = 0;
    int r = sigsuspend(&temporary);
    int e = errno;
    int usr1 = counts[SIGUSR1], usr2 = counts[SIGUSR2];
    uint64_t after = current_mask(), pending = pending_mask();
    long elapsed = now_ms() - start;
    int helper_ok = reap(child);
    printf("    blocked signal return=%d/%d usr1=%d usr2=%d pending=0x%llx elapsed=%ldms helper=%d\n",
           r, e, usr1, usr2, (unsigned long long)pending, elapsed, helper_ok);
    return helper_ok && r == -1 && e == EINTR && usr1 == 1 && usr2 == 0 &&
           (pending & BIT(SIGUSR2)) && after == original && elapsed >= 250 && !mask_errors;
}

static int ignored_case(int pending_first, int default_ignore) {
    const int ignored = default_ignore ? SIGWINCH : SIGUSR2;
    const uint64_t original = BIT(SIGUSR1) | BIT(ignored);
    if (!handler(SIGUSR1, 0, 0) ||
        !disposition(ignored, default_ignore ? SIG_DFL : SIG_IGN) ||
        !set_mask(original)) return 0;
    pid_t child;
    if (pending_first) {
        if (kill(getpid(), ignored) != 0) return 0;
        child = sender(SIGUSR1, 180, 0, 0);
    } else child = sender(ignored, 150, SIGUSR1, 200);
    if (child < 0) return 0;
    sigset_t temporary;
    sigemptyset(&temporary);
    long start = now_ms();
    errno = 0;
    int r = sigsuspend(&temporary);
    int e = errno;
    int seen_at_return = counts[SIGUSR1];
    uint64_t after = current_mask();
    long elapsed = now_ms() - start;
    int helper_ok = reap(child);
    printf("    ignored pending=%d default=%d return=%d/%d seen=%d elapsed=%ldms restored=0x%llx helper=%d\n",
           pending_first, default_ignore, r, e, seen_at_return, elapsed,
           (unsigned long long)after, helper_ok);
    return helper_ok && r == -1 && e == EINTR && seen_at_return == 1 &&
           after == original && elapsed >= (pending_first ? 100 : 250) && !mask_errors;
}

static int ignored_delayed(void) { return ignored_case(0, 0); }
static int ignored_pending(void) { return ignored_case(1, 0); }
static int default_ignored(void) { return ignored_case(0, 1); }

static int pending_order(void) {
    const uint64_t original = BIT(SIGUSR1) | BIT(SIGUSR2);
    if (!handler(SIGUSR1, 0, BIT(SIGUSR2)) || !handler(SIGUSR2, 0, 0) ||
        !set_mask(original)) return 0;
    if (kill(getpid(), SIGUSR2) != 0 || kill(getpid(), SIGUSR1) != 0) return 0;
    sigset_t temporary;
    sigemptyset(&temporary);
    errno = 0;
    int r1 = sigsuspend(&temporary);
    int e1 = errno;
    int first_count = sequence_count;
    int first = sequence[0];
    uint64_t after1 = current_mask(), pending1 = pending_mask();
    errno = 0;
    int r2 = sigsuspend(&temporary);
    int e2 = errno;
    uint64_t after2 = current_mask(), pending2 = pending_mask();
    printf("    pending order returns=%d/%d:%d/%d first_count=%d sequence=%d/%d remaining=0x%llx/0x%llx\n",
           r1, e1, r2, e2, first_count, first, (int)sequence[1],
           (unsigned long long)pending1, (unsigned long long)pending2);
    return r1 == -1 && e1 == EINTR && r2 == -1 && e2 == EINTR &&
           first_count == 1 && first == SIGUSR1 && sequence_count == 2 &&
           sequence[1] == SIGUSR2 && (pending1 & original) == BIT(SIGUSR2) &&
           !(pending2 & original) && after1 == original && after2 == original && !mask_errors;
}

static void nested_outer_handler(int sig) {
    const int saved_errno = errno;
    record_handler(sig);
    nested_before = current_mask();
    sigset_t temporary;
    make_set(&temporary, BIT(SIGUSR1) | BIT(SIGWINCH));
    errno = 0;
    nested_r = sigsuspend(&temporary);
    nested_e = errno;
    nested_seen_at_return = counts[SIGUSR2];
    nested_after = current_mask();
    errno = saved_errno;
}

static int nested_suspend(void) {
    const uint64_t original = BIT(SIGUSR1) | BIT(SIGUSR2);
    const uint64_t outer_mask = BIT(SIGWINCH) | BIT(SIGUSR1) | BIT(SIGUSR2) | BIT(SIGTERM);
    const uint64_t inner_mask = BIT(SIGWINCH) | BIT(SIGUSR1) | BIT(SIGUSR2) | BIT(SIGINT);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    make_set(&sa.sa_mask, BIT(SIGUSR2) | BIT(SIGTERM));
    sa.sa_handler = nested_outer_handler;
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGUSR1, &sa, NULL) != 0 ||
        !handler(SIGUSR2, 1, BIT(SIGINT)) || !set_mask(original)) return 0;
    pid_t child = sender(SIGUSR1, 150, SIGUSR2, 200);
    if (child < 0) return 0;
    sigset_t temporary;
    make_set(&temporary, BIT(SIGWINCH));
    errno = 0;
    int r = sigsuspend(&temporary);
    int e = errno;
    int outer_seen = counts[SIGUSR1], inner_seen = counts[SIGUSR2];
    uint64_t after = current_mask();
    int helper_ok = reap(child);
    printf("    nested outer=%d/%d inner=%d/%d seen=%d/%d inner_at_return=%d outer_mask=0x%llx/0x%llx inner_mask=0x%llx restored=0x%llx helper=%d\n",
           r, e, (int)nested_r, (int)nested_e, outer_seen, inner_seen,
           (int)nested_seen_at_return, (unsigned long long)nested_before,
           (unsigned long long)nested_after, (unsigned long long)masks[SIGUSR2],
           (unsigned long long)after, helper_ok);
    return helper_ok && r == -1 && e == EINTR && nested_r == -1 && nested_e == EINTR &&
           outer_seen == 1 && inner_seen == 1 && nested_seen_at_return == 1 &&
           nested_before == outer_mask && nested_after == outer_mask &&
           masks[SIGUSR2] == inner_mask && after == original && !mask_errors;
}

static int child_exit_case(int block_chld) {
    const uint64_t original = BIT(SIGCHLD) | BIT(SIGUSR1);
    if (!handler(SIGCHLD, 0, 0) || !handler(SIGUSR1, 0, 0) ||
        !set_mask(original)) return 0;
    pid_t exiting = fork();
    if (exiting == 0) { delay_ms(150); finish(0); }
    if (exiting < 0) return 0;
    pid_t waker = -1;
    if (block_chld) {
        waker = sender(SIGUSR1, 400, 0, 0);
        if (waker < 0) { reap(exiting); return 0; }
    }
    sigset_t temporary;
    make_set(&temporary, block_chld ? BIT(SIGCHLD) : 0);
    long start = now_ms();
    errno = 0;
    int r = sigsuspend(&temporary);
    int e = errno;
    int chld = counts[SIGCHLD], usr1 = counts[SIGUSR1];
    uint64_t after = current_mask(), pending = pending_mask();
    long elapsed = now_ms() - start;
    int child_ok = reap(exiting);
    int waker_ok = waker < 0 || reap(waker);
    printf("    child exit blocked=%d return=%d/%d chld=%d usr1=%d pending=0x%llx elapsed=%ldms children=%d/%d\n",
           block_chld, r, e, chld, usr1, (unsigned long long)pending,
           elapsed, child_ok, waker_ok);
    int delivery_ok = block_chld ? (chld == 0 && usr1 == 1 && (pending & BIT(SIGCHLD)) && elapsed >= 300)
                                 : (chld == 1 && usr1 == 0 && elapsed >= 100);
    return child_ok && waker_ok && r == -1 && e == EINTR && delivery_ok &&
           after == original && !mask_errors;
}

static int child_exit_allowed(void) { return child_exit_case(0); }
static int child_exit_blocked(void) { return child_exit_case(1); }

static int child_stop_case(int block_chld) {
    const uint64_t original = BIT(SIGCHLD) | BIT(SIGUSR1);
    if (!handler(SIGCHLD, 0, 0) || !handler(SIGUSR1, 0, 0) ||
        !set_mask(original)) return 0;
    pid_t stopped = fork();
    if (stopped == 0) {
        delay_ms(150);
        if (kill(getpid(), SIGSTOP) != 0) finish(94);
        finish(0);
    }
    if (stopped < 0) return 0;
    // A separate helper resumes the stopped child even if sigsuspend is wrong.
    // Keep that child unreaped until the helper finishes, so its PID cannot be
    // recycled before the delayed CONT. No process-group signal is used.
    pid_t continuer = fork();
    if (continuer == 0) {
        delay_ms(800);
        finish(kill(stopped, SIGCONT) == 0 ? 0 : 95);
    }
    if (continuer < 0) {
        kill(stopped, SIGKILL);
        int status;
        while (waitpid(stopped, &status, 0) < 0 && errno == EINTR) {}
        return 0;
    }
    pid_t waker = -1;
    if (block_chld) {
        waker = sender(SIGUSR1, 400, 0, 0);
        if (waker < 0) { reap(continuer); reap(stopped); return 0; }
    }
    sigset_t temporary;
    make_set(&temporary, block_chld ? BIT(SIGCHLD) : 0);
    errno = 0;
    int r = sigsuspend(&temporary);
    int e = errno;
    int chld = counts[SIGCHLD], usr1 = counts[SIGUSR1];
    uint64_t after = current_mask(), pending = pending_mask();
    siginfo_t report;
    memset(&report, 0, sizeof report);
    int reported;
    do { reported = waitid(P_PID, stopped, &report, WSTOPPED | WEXITED | WNOHANG | WNOWAIT); }
    while (reported < 0 && errno == EINTR);
    int stop_seen = reported == 0 && report.si_pid == stopped &&
                    report.si_code == CLD_STOPPED && report.si_status == SIGSTOP;
    // WNOWAIT also preserves a prematurely exited child's PID until the
    // independent continuer finishes. This uses the already-verified B waitid.
    int continue_ok = reap(continuer);
    int stopped_ok = reap(stopped);
    int waker_ok = waker < 0 || reap(waker);
    printf("    child stop blocked=%d return=%d/%d chld=%d usr1=%d stopped=%d pending=0x%llx children=%d/%d/%d\n",
           block_chld, r, e, chld, usr1, stop_seen, (unsigned long long)pending,
           continue_ok, stopped_ok, waker_ok);
    int delivery_ok = block_chld ? (chld == 0 && usr1 == 1 && (pending & BIT(SIGCHLD)))
                                 : (chld == 1 && usr1 == 0);
    return continue_ok && stopped_ok && waker_ok && stop_seen && r == -1 && e == EINTR &&
           delivery_ok && after == original && !mask_errors;
}

static int child_stop_allowed(void) { return child_stop_case(0); }
static int child_stop_blocked(void) { return child_stop_case(1); }

static int stop_continue_waiter(void) {
    const uint64_t original = BIT(SIGUSR1) | BIT(SIGUSR2);
    if (!handler(SIGUSR1, 1, 0) || !set_mask(original)) return 0;
    const pid_t target = getpid();
    pid_t child = fork();
    if (child == 0) {
        delay_ms(150);
        if (kill(target, SIGSTOP) != 0) finish(96);
        delay_ms(150);
        if (kill(target, SIGCONT) != 0) finish(97);
        delay_ms(180);
        finish(kill(target, SIGUSR1) == 0 ? 0 : 98);
    }
    if (child < 0) return 0;
    sigset_t temporary;
    sigemptyset(&temporary);
    long start = now_ms();
    errno = 0;
    int r = sigsuspend(&temporary);
    int e = errno;
    int seen_at_return = counts[SIGUSR1];
    uint64_t after = current_mask();
    long elapsed = now_ms() - start;
    int helper_ok = reap(child);
    printf("    waiter stop/continue return=%d/%d seen=%d restored=0x%llx elapsed=%ldms helper=%d\n",
           r, e, seen_at_return, (unsigned long long)after, elapsed, helper_ok);
    return helper_ok && r == -1 && e == EINTR && seen_at_return == 1 &&
           after == original && elapsed >= 350 && !mask_errors;
}

static int mask_memory_copy(void) {
    const uint64_t original = BIT(SIGUSR1) | BIT(SIGUSR2);
    const uint64_t first_mask = BIT(SIGUSR2);
    const uint64_t changed_mask = BIT(SIGUSR1) | BIT(SIGUSR2) | BIT(SIGTERM);
    if (!handler(SIGUSR1, 0, 0) || !set_mask(original)) return 0;
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size < (long)sizeof(uint64_t)) return 0;
    uint64_t *shared = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) return 0;
    __atomic_store_n(shared, first_mask, __ATOMIC_RELEASE);
    const pid_t target = getpid();
    pid_t child = fork();
    if (child == 0) {
        delay_ms(150);
        __atomic_store_n(shared, changed_mask, __ATOMIC_RELEASE);
        // STOP/CONT forces the ordinary replay path after the user mask changes.
        if (kill(target, SIGSTOP) != 0) finish(99);
        delay_ms(150);
        if (kill(target, SIGCONT) != 0) finish(100);
        delay_ms(180);
        finish(kill(target, SIGUSR1) == 0 ? 0 : 101);
    }
    if (child < 0) return 0;
    long start = now_ms();
    errno = 0;
    long r = syscall(SYS_rt_sigsuspend, shared, 8UL);
    int e = errno;
    int seen_at_return = counts[SIGUSR1];
    uint64_t during = masks[SIGUSR1], after = current_mask();
    uint64_t memory_after = __atomic_load_n(shared, __ATOMIC_ACQUIRE);
    long elapsed = now_ms() - start;
    int helper_ok = reap(child);
    munmap(shared, (size_t)page_size);
    printf("    copied mask return=%ld/%d seen=%d handler_mask=0x%llx memory=0x%llx restored=0x%llx elapsed=%ldms helper=%d\n",
           r, e, seen_at_return, (unsigned long long)during, (unsigned long long)memory_after,
           (unsigned long long)after, elapsed, helper_ok);
    return helper_ok && r == -1 && e == EINTR && seen_at_return == 1 &&
           during == (first_mask | BIT(SIGUSR1)) && after == original &&
           memory_after == changed_mask && elapsed >= 350 && !mask_errors;
}

struct testcase { const char *name; int (*fn)(void); };
static const struct testcase cases[] = {
    {"size-0", size_zero},
    {"size-7", size_seven},
    {"size-16", size_sixteen},
    {"null-mask", null_mask},
    {"unreadable-mask", unreadable_mask},
    {"pending", pending_plain},
    {"pending-restart", pending_restart},
    {"delayed", delayed_plain},
    {"delayed-restart", delayed_restart},
    {"blocked-signal", blocked_signal},
    {"ignored-delayed", ignored_delayed},
    {"ignored-pending", ignored_pending},
    {"default-ignored", default_ignored},
    {"pending-order", pending_order},
    {"nested", nested_suspend},
    {"child-exit", child_exit_allowed},
    {"child-exit-blocked", child_exit_blocked},
    {"child-stop", child_stop_allowed},
    {"child-stop-blocked", child_stop_blocked},
    {"stop-continue", stop_continue_waiter},
    {"mask-memory-copy", mask_memory_copy},
};

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!disposition(SIGCHLD, SIG_DFL)) return 2;
    int failed = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(argv[1], cases[i].name) != 0) continue;
        ++ran;
        printf("CASE %s\n", cases[i].name);
        pid_t child = fork();
        if (child == 0) {
            if (!set_mask(0)) finish(102);
            finish(cases[i].fn() ? 0 : 1);
        }
        if (child < 0) {
            printf("  %s WRONG fork errno=%d\n", cases[i].name, errno);
            ++failed;
            continue;
        }
        const long limit = now_ms() + 5000;
        int status = 0, timeout = 0, wait_error = 0;
        for (;;) {
            pid_t r = waitpid(child, &status, WNOHANG);
            if (r == child) break;
            if (r < 0 && errno != EINTR) { wait_error = errno; break; }
            if (now_ms() >= limit) {
                timeout = 1;
                kill(child, SIGKILL);
                do { r = waitpid(child, &status, 0); } while (r < 0 && errno == EINTR);
                if (r != child) wait_error = errno;
                break;
            }
            delay_ms(10);
        }
        int ok = !timeout && !wait_error && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        printf("  %s %s status=0x%x timeout=%d wait_error=%d\n", cases[i].name,
               ok ? "ok" : "WRONG", status, timeout, wait_error);
        if (!ok) ++failed;
    }
    if (!ran) { printf("unknown test case\n"); return 2; }
    printf("CSIGSUSPEND %s (%d/%d cases)\n", failed ? "FAIL" : "PASS", ran - failed, ran);
    return failed ? 1 : 0;
}
