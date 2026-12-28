// Ordinary AArch64 rt_sigtimedwait checks against Linux v6.12 kernel/signal.c.
// Build suggestion only; not executed while preparing this source:
// zig cc -target aarch64-linux-musl -static -Os -Wall -Wextra -o csigtimedwait.elf csigtimedwait.c
// Optional argv[1] selects a case. Every case runs in a separate process with
// a 5-second supervisor deadline; only the recorded case PID is terminated.
// Senders have finite sequences. The stop controller owns both child PIDs and
// retains the waiter's PID until its finite recovery helper has completed.
// Shared input changes use fork + MAP_SHARED, never a thread-group dependency.
// Not covered: ptrace, shared thread pending, signal 64, unblocked wait-set
// members, sender pid/uid, pointer-width sigval, exec, or exceptional frames.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define BIT(sig) (UINT64_C(1) << ((sig) - 1))
static const struct timespec zero_time = {0, 0};
static volatile sig_atomic_t seen[65];
static volatile sig_atomic_t mask_errors;
static volatile sig_atomic_t nested_r, nested_e, nested_value, nested_code;
static volatile uint64_t nested_before, nested_after;
static volatile sig_atomic_t nested_timeout_unchanged;
static int nested_signal;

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
    while (nanosleep(&t, &t) != 0)
        if (errno != EINTR) finish(91);
}

static void make_set(sigset_t *set, uint64_t word) {
    sigemptyset(set);
    for (int sig = 1; sig <= 63; ++sig)
        if (word & BIT(sig)) sigaddset(set, sig);
}

static uint64_t low_word(const sigset_t *set) {
    uint64_t word;
    memcpy(&word, set, sizeof word);
    return word;
}

static int set_mask(uint64_t word) {
    sigset_t set;
    make_set(&set, word);
    return sigprocmask(SIG_SETMASK, &set, NULL) == 0;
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

static void caught(int sig) {
    const int saved_errno = errno;
    if (sig > 0 && sig < 65) ++seen[sig];
    errno = saved_errno;
}

static int disposition(int sig, void (*fn)(int), int restart) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = fn;
    sa.sa_flags = restart ? SA_RESTART : 0;
    return sigaction(sig, &sa, NULL) == 0;
}

static long wait_signal(const void *set, void *info, const void *timeout, size_t size) {
    return syscall(SYS_rt_sigtimedwait, set, info, timeout, size);
}

static int send_value(pid_t target, int sig, int value) {
    union sigval v;
    v.sival_int = value;
    return sigqueue(target, sig, v) == 0;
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
        if (second) {
            delay_ms(second_ms);
            if (kill(target, second) != 0) finish(93);
        }
        finish(0);
    }
    return child;
}

static void *page_with_protection(int protection, size_t *length) {
    long n = sysconf(_SC_PAGESIZE);
    if (n < (long)sizeof(siginfo_t)) return MAP_FAILED;
    *length = (size_t)n;
    void *page = mmap(NULL, *length, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return page;
    memset(page, 0, *length);
    if (mprotect(page, *length, protection) != 0) {
        munmap(page, *length);
        return MAP_FAILED;
    }
    return page;
}

// Every rejection starts with a real pending member. Even invalid timeout
// arguments must be checked before dequeue. The following valid call drains
// the pending signal and also verifies that rejected input left no wait state.
static int rejected_call(const void *set, const void *timeout, size_t size, int wanted) {
    uint64_t valid = BIT(SIGUSR1);
    if (!disposition(SIGUSR1, caught, 0) || !set_mask(valid) ||
        kill(getpid(), SIGUSR1) != 0) return 0;
    siginfo_t info;
    memset(&info, 0, sizeof info);
    errno = 0;
    long r = wait_signal(set, &info, timeout, size);
    int e = errno;
    uint64_t pending = pending_mask(), mask = current_mask();
    int handled = seen[SIGUSR1];
    errno = 0;
    long next = wait_signal(&valid, &info, &zero_time, 8);
    int next_e = errno;
    printf("    rejected size=%lu return=%ld/%d expected=%d pending=0x%llx next=%ld/%d handler=%d\n",
           (unsigned long)size, r, e, wanted, (unsigned long long)pending,
           next, next_e, handled);
    return r == -1 && e == wanted && (pending & valid) && mask == valid &&
           handled == 0 && next == SIGUSR1 && info.si_signo == SIGUSR1 && !mask_errors;
}

static int size_zero(void) {
    uint64_t set = BIT(SIGUSR1);
    return rejected_call(&set, &zero_time, 0, EINVAL);
}
static int size_seven(void) {
    uint64_t set = BIT(SIGUSR1);
    return rejected_call(&set, &zero_time, 7, EINVAL);
}
static int size_sixteen(void) {
    uint64_t set[2] = {BIT(SIGUSR1), 0};
    return rejected_call(set, &zero_time, sizeof set, EINVAL);
}
static int null_set(void) { return rejected_call(NULL, &zero_time, 8, EFAULT); }
static int unreadable_set(void) {
    size_t length;
    void *page = page_with_protection(PROT_NONE, &length);
    if (page == MAP_FAILED) return 0;
    int ok = rejected_call(page, &zero_time, 8, EFAULT);
    munmap(page, length);
    return ok;
}
static int unreadable_timeout(void) {
    uint64_t set = BIT(SIGUSR1);
    size_t length;
    void *page = page_with_protection(PROT_NONE, &length);
    if (page == MAP_FAILED) return 0;
    int ok = rejected_call(&set, page, 8, EFAULT);
    munmap(page, length);
    return ok;
}
static int negative_sec(void) {
    uint64_t set = BIT(SIGUSR1);
    struct timespec t = {-1, 0};
    return rejected_call(&set, &t, 8, EINVAL);
}
static int negative_nsec(void) {
    uint64_t set = BIT(SIGUSR1);
    struct timespec t = {0, -1};
    return rejected_call(&set, &t, 8, EINVAL);
}
static int billion_nsec(void) {
    uint64_t set = BIT(SIGUSR1);
    struct timespec t = {0, 1000000000L};
    return rejected_call(&set, &t, 8, EINVAL);
}

static int pending_standard(void) {
    uint64_t set = BIT(SIGUSR1);
    if (!disposition(SIGUSR1, caught, 0) || !set_mask(set) ||
        kill(getpid(), SIGUSR1) != 0) return 0;
    siginfo_t info;
    memset(&info, 0, sizeof info);
    errno = 0;
    long r = wait_signal(&set, &info, &zero_time, 8);
    int e = errno;
    uint64_t pending = pending_mask();
    printf("    pending return=%ld/%d signo=%d code=%d handler=%d pending=0x%llx\n",
           r, e, info.si_signo, info.si_code, (int)seen[SIGUSR1],
           (unsigned long long)pending);
    return r == SIGUSR1 && info.si_signo == SIGUSR1 && info.si_code == SI_USER &&
           seen[SIGUSR1] == 0 && !(pending & set) && current_mask() == set && !mask_errors;
}

static int null_info(void) {
    uint64_t set = BIT(SIGUSR1);
    if (!set_mask(set) || kill(getpid(), SIGUSR1) != 0) return 0;
    errno = 0;
    long r = wait_signal(&set, NULL, &zero_time, 8);
    int e = errno;
    errno = 0;
    long next = wait_signal(&set, NULL, &zero_time, 8);
    int next_e = errno;
    printf("    null info return=%ld/%d next=%ld/%d\n", r, e, next, next_e);
    return r == SIGUSR1 && next == -1 && next_e == EAGAIN;
}

static int readonly_info_consumes(void) {
    const int rt = SIGRTMIN + 1;
    uint64_t standard = BIT(SIGUSR1), realtime = BIT(rt);
    if (!set_mask(standard | realtime)) return 0;
    size_t length;
    void *page = page_with_protection(PROT_READ, &length);
    if (page == MAP_FAILED) return 0;
    if (kill(getpid(), SIGUSR1) != 0 || !send_value(getpid(), rt, 101) ||
        !send_value(getpid(), rt, 202)) return 0;
    errno = 0;
    long sr = wait_signal(&standard, page, &zero_time, 8);
    int se = errno;
    errno = 0;
    long sn = wait_signal(&standard, NULL, &zero_time, 8);
    int sne = errno;
    errno = 0;
    long rr = wait_signal(&realtime, page, &zero_time, 8);
    int re = errno;
    siginfo_t info;
    memset(&info, 0, sizeof info);
    errno = 0;
    long rn = wait_signal(&realtime, &info, &zero_time, 8);
    int rne = errno;
    errno = 0;
    long empty = wait_signal(&realtime, NULL, &zero_time, 8);
    int empty_e = errno;
    int unchanged = 1;
    for (size_t i = 0; i < sizeof(siginfo_t); ++i)
        if (((const unsigned char *)page)[i]) unchanged = 0;
    munmap(page, length);
    printf("    readonly standard=%ld/%d next=%ld/%d RT=%ld/%d next=%ld/%d value=%d empty=%ld/%d unchanged=%d\n",
           sr, se, sn, sne, rr, re, rn, rne, info.si_value.sival_int,
           empty, empty_e, unchanged);
    return sr == -1 && se == EFAULT && sn == -1 && sne == EAGAIN &&
           rr == -1 && re == EFAULT && rn == rt && info.si_signo == rt &&
           info.si_code == SI_QUEUE && info.si_value.sival_int == 202 &&
           empty == -1 && empty_e == EAGAIN && unchanged;
}

static int unused_info(void) {
    uint64_t set = BIT(SIGUSR1);
    if (!set_mask(set)) return 0;
    size_t length;
    void *page = page_with_protection(PROT_NONE, &length);
    if (page == MAP_FAILED) return 0;
    errno = 0;
    long r = wait_signal(&set, page, &zero_time, 8);
    int e = errno;
    munmap(page, length);
    printf("    unused result page return=%ld/%d\n", r, e);
    return r == -1 && e == EAGAIN;
}

static int standard_queue_reuse(void) {
    uint64_t set = BIT(SIGUSR1);
    if (!set_mask(set)) return 0;
    for (int i = 0; i < 48; ++i) {
        int first = 1000 + i;
        if (!send_value(getpid(), SIGUSR1, first) ||
            !send_value(getpid(), SIGUSR1, 2000 + i)) {
            printf("    standard enqueue round=%d errno=%d\n", i, errno);
            return 0;
        }
        siginfo_t info;
        memset(&info, 0, sizeof info);
        errno = 0;
        long r = wait_signal(&set, &info, &zero_time, 8);
        int e = errno;
        errno = 0;
        long empty = wait_signal(&set, NULL, &zero_time, 8);
        int empty_e = errno;
        if (r != SIGUSR1 || info.si_signo != SIGUSR1 || info.si_code != SI_QUEUE ||
            info.si_value.sival_int != first || empty != -1 || empty_e != EAGAIN) {
            printf("    standard round=%d return=%ld/%d signo=%d code=%d value=%d empty=%ld/%d\n",
                   i, r, e, info.si_signo, info.si_code, info.si_value.sival_int,
                   empty, empty_e);
            return 0;
        }
    }
    printf("    standard first-value coalescing and record reuse rounds=48\n");
    return 1;
}

static int rt_fifo_case(int remote) {
    const int sig = SIGRTMIN + 1;
    uint64_t set = BIT(sig);
    if (!set_mask(set)) return 0;
    int sender_ok = 1;
    if (remote) {
        const pid_t target = getpid();
        pid_t child = fork();
        if (child == 0)
            finish(send_value(target, sig, 303) && send_value(target, sig, 404) ? 0 : 94);
        if (child < 0) return 0;
        sender_ok = reap(child); // Both records must exist before the first receive.
    } else if (!send_value(getpid(), sig, 303) || !send_value(getpid(), sig, 404)) return 0;
    siginfo_t first, second;
    memset(&first, 0, sizeof first);
    memset(&second, 0, sizeof second);
    long r1 = wait_signal(&set, &first, &zero_time, 8);
    uint64_t p1 = pending_mask();
    long r2 = wait_signal(&set, &second, &zero_time, 8);
    uint64_t p2 = pending_mask();
    errno = 0;
    long empty = wait_signal(&set, NULL, &zero_time, 8);
    int empty_e = errno;
    printf("    RT remote=%d return=%ld/%ld values=%d/%d code=%d/%d pending=0x%llx/0x%llx empty=%ld/%d helper=%d\n",
           remote, r1, r2, first.si_value.sival_int, second.si_value.sival_int,
           first.si_code, second.si_code, (unsigned long long)p1,
           (unsigned long long)p2, empty, empty_e, sender_ok);
    return sender_ok && r1 == sig && r2 == sig && first.si_signo == sig &&
           second.si_signo == sig && first.si_code == SI_QUEUE && second.si_code == SI_QUEUE &&
           first.si_value.sival_int == 303 && second.si_value.sival_int == 404 &&
           (p1 & set) && !(p2 & set) && empty == -1 && empty_e == EAGAIN && !mask_errors;
}
static int self_rt_fifo(void) { return rt_fifo_case(0); }
static int remote_rt_fifo(void) { return rt_fifo_case(1); }

static int rt_priority(void) {
    const int lower = SIGRTMIN + 1, higher = SIGRTMIN + 2;
    uint64_t set = BIT(lower) | BIT(higher);
    if (!set_mask(set) || !send_value(getpid(), higher, 52) ||
        !send_value(getpid(), lower, 41)) return 0;
    siginfo_t first, second;
    memset(&first, 0, sizeof first);
    memset(&second, 0, sizeof second);
    long r1 = wait_signal(&set, &first, &zero_time, 8);
    long r2 = wait_signal(&set, &second, &zero_time, 8);
    printf("    RT priority return=%ld/%ld values=%d/%d\n",
           r1, r2, first.si_value.sival_int, second.si_value.sival_int);
    return r1 == lower && r2 == higher && first.si_value.sival_int == 41 &&
           second.si_value.sival_int == 52 && first.si_code == SI_QUEUE && second.si_code == SI_QUEUE;
}

static int zero_empty(void) {
    uint64_t sets[] = {BIT(SIGUSR1), 0, BIT(SIGKILL) | BIT(SIGSTOP)};
    if (!set_mask(BIT(SIGUSR1))) return 0;
    for (unsigned i = 0; i < sizeof sets / sizeof sets[0]; ++i) {
        errno = 0;
        long r = wait_signal(&sets[i], NULL, &zero_time, 8);
        int e = errno;
        printf("    zero set=0x%llx return=%ld/%d\n", (unsigned long long)sets[i], r, e);
        if (r != -1 || e != EAGAIN) return 0;
    }
    return 1;
}

static int finite_deadlines(void) {
    uint64_t set = BIT(SIGUSR1);
    if (!set_mask(set)) return 0;
    const long durations[] = {20, 100};
    for (unsigned i = 0; i < sizeof durations / sizeof durations[0]; ++i) {
        struct timespec t = {0, durations[i] * 1000000L}, saved = t;
        long start = now_ms();
        errno = 0;
        long r = wait_signal(&set, NULL, &t, 8);
        int e = errno;
        long elapsed = now_ms() - start;
        int unchanged = t.tv_sec == saved.tv_sec && t.tv_nsec == saved.tv_nsec;
        printf("    finite requested=%ldms return=%ld/%d elapsed=%ldms unchanged=%d\n",
               durations[i], r, e, elapsed, unchanged);
        if (r != -1 || e != EAGAIN || elapsed < durations[i] - 2 ||
            elapsed > 1200 || !unchanged) return 0;
    }
    return 1;
}

// Linux v6.12 kernel/signal.c:do_sigtimedwait completes its own wait before
// kernel/time/hrtimer.c:hrtimer_nanosleep starts the subsequent relative sleep.
// Scheduler wakeups belonging to the old wait must not finish that new sleep.
static int timeout_then_sleep(void) {
    uint64_t set = BIT(SIGUSR1);
    if (!set_mask(set)) return 0;
    for (unsigned round = 0; round < 3; ++round) {
        struct timespec timeout = {0, 40000000L};
        long wait_start = now_ms();
        errno = 0;
        long r = wait_signal(&set, NULL, &timeout, 8);
        int e = errno;
        long waited = now_ms() - wait_start;
        struct timespec requested = {0, 200000000L};
        long sleep_start = now_ms();
        errno = 0;
        int sr = nanosleep(&requested, NULL);
        int se = errno;
        long slept = now_ms() - sleep_start;
        printf("    timeout then sleep round=%u wait=%ld/%d waited=%ldms sleep=%d/%d slept=%ldms\n",
               round, r, e, waited, sr, se, slept);
        if (r != -1 || e != EAGAIN || waited < 38 || waited > 1200 ||
            sr != 0 || slept < 198 || slept > 1500) return 0;
    }
    return 1;
}

static int interrupt_case(int restart, int huge) {
    uint64_t set = BIT(SIGUSR1);
    if (!set_mask(set) || !disposition(SIGUSR2, caught, restart)) return 0;
    struct timespec t = {huge ? INT64_MAX : 1, 1234567}, saved = t;
    pid_t child = sender(SIGUSR2, 150, 0, 0);
    if (child < 0) return 0;
    long start = now_ms();
    errno = 0;
    long r = wait_signal(&set, NULL, &t, 8);
    int e = errno, handled = seen[SIGUSR2];
    long elapsed = now_ms() - start;
    uint64_t after = current_mask();
    int unchanged = t.tv_sec == saved.tv_sec && t.tv_nsec == saved.tv_nsec;
    int helper_ok = reap(child);
    printf("    interrupt restart=%d huge=%d return=%ld/%d handler_at_return=%d elapsed=%ldms unchanged=%d helper=%d\n",
           restart, huge, r, e, handled, elapsed, unchanged, helper_ok);
    return helper_ok && r == -1 && e == EINTR && handled == 1 &&
           elapsed >= 80 && elapsed < 850 && unchanged && after == set && !mask_errors;
}
static int interrupt_plain(void) { return interrupt_case(0, 0); }
static int interrupt_restart(void) { return interrupt_case(1, 0); }
static int huge_deadline(void) { return interrupt_case(0, 1); }

static int infinite_delayed(void) {
    uint64_t set = BIT(SIGUSR1);
    if (!set_mask(set) || !disposition(SIGUSR1, caught, 0)) return 0;
    pid_t child = sender(SIGUSR1, 150, 0, 0);
    if (child < 0) return 0;
    siginfo_t info;
    memset(&info, 0, sizeof info);
    long start = now_ms();
    errno = 0;
    long r = wait_signal(&set, &info, NULL, 8);
    int e = errno;
    long elapsed = now_ms() - start;
    int helper_ok = reap(child);
    printf("    null timeout return=%ld/%d signo=%d handler=%d elapsed=%ldms helper=%d\n",
           r, e, info.si_signo, (int)seen[SIGUSR1], elapsed, helper_ok);
    return helper_ok && r == SIGUSR1 && info.si_signo == SIGUSR1 &&
           seen[SIGUSR1] == 0 && elapsed >= 80;
}

static int unrelated_case(int ignored) {
    uint64_t set = BIT(SIGUSR1);
    uint64_t original = set | (ignored ? 0 : BIT(SIGUSR2));
    if (!set_mask(original) || !disposition(SIGUSR1, caught, 0) ||
        !disposition(SIGUSR2, ignored ? SIG_IGN : caught, 0)) return 0;
    pid_t child = sender(SIGUSR2, 150, SIGUSR1, 200);
    if (child < 0) return 0;
    struct timespec t = {1, 0};
    errno = 0;
    long start = now_ms();
    long r = wait_signal(&set, NULL, &t, 8);
    int e = errno;
    long elapsed = now_ms() - start;
    uint64_t pending = pending_mask(), after = current_mask();
    int helper_ok = reap(child);
    printf("    unrelated ignored=%d return=%ld/%d handlers=%d/%d pending=0x%llx elapsed=%ldms helper=%d\n",
           ignored, r, e, (int)seen[SIGUSR1], (int)seen[SIGUSR2],
           (unsigned long long)pending, elapsed, helper_ok);
    return helper_ok && r == SIGUSR1 && seen[SIGUSR1] == 0 && seen[SIGUSR2] == 0 &&
           elapsed >= 250 && after == original &&
           (ignored ? !(pending & BIT(SIGUSR2)) : !!(pending & BIT(SIGUSR2))) && !mask_errors;
}
static int unrelated_blocked(void) { return unrelated_case(0); }
static int unrelated_ignored(void) { return unrelated_case(1); }

static int copied_set(void) {
    const uint64_t original = BIT(SIGUSR1) | BIT(SIGUSR2);
    if (!set_mask(original)) return 0;
    uint64_t *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) return 0;
    __atomic_store_n(shared, BIT(SIGUSR1), __ATOMIC_RELEASE);
    const pid_t target = getpid();
    pid_t child = fork();
    if (child == 0) {
        delay_ms(150);
        __atomic_store_n(shared, BIT(SIGUSR2), __ATOMIC_RELEASE);
        if (kill(target, SIGUSR2) != 0) finish(95);
        delay_ms(200);
        finish(kill(target, SIGUSR1) == 0 ? 0 : 96);
    }
    if (child < 0) return 0;
    struct timespec t = {1, 0};
    long start = now_ms();
    errno = 0;
    long r = wait_signal(shared, NULL, &t, 8);
    int e = errno;
    long elapsed = now_ms() - start;
    uint64_t pending = pending_mask();
    errno = 0;
    long next = wait_signal(shared, NULL, &zero_time, 8);
    int next_e = errno;
    int helper_ok = reap(child);
    uint64_t changed = __atomic_load_n(shared, __ATOMIC_ACQUIRE);
    munmap(shared, 4096);
    printf("    copied set return=%ld/%d elapsed=%ldms pending=0x%llx changed=0x%llx next=%ld/%d helper=%d\n",
           r, e, elapsed, (unsigned long long)pending, (unsigned long long)changed,
           next, next_e, helper_ok);
    return helper_ok && r == SIGUSR1 && elapsed >= 250 &&
           (pending & BIT(SIGUSR2)) && !(pending & BIT(SIGUSR1)) &&
           changed == BIT(SIGUSR2) && next == SIGUSR2 && !mask_errors;
}

static int copied_timeout(void) {
    uint64_t set = BIT(SIGUSR1);
    if (!set_mask(set | BIT(SIGUSR2))) return 0;
    struct timespec *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) return 0;
    shared->tv_sec = 0;
    shared->tv_nsec = 300000000L;
    const pid_t target = getpid();
    pid_t child = fork();
    if (child == 0) {
        delay_ms(100);
        __atomic_store_n(&shared->tv_nsec, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&shared->tv_sec, 5, __ATOMIC_RELEASE);
        for (int i = 0; i < 3; ++i) {
            if (kill(target, SIGUSR2) != 0) finish(97);
            delay_ms(60);
        }
        finish(0);
    }
    if (child < 0) return 0;
    long start = now_ms();
    errno = 0;
    long r = wait_signal(&set, NULL, shared, 8);
    int e = errno;
    long elapsed = now_ms() - start;
    int helper_ok = reap(child);
    int memory_ok = __atomic_load_n(&shared->tv_sec, __ATOMIC_ACQUIRE) == 5 &&
                    __atomic_load_n(&shared->tv_nsec, __ATOMIC_ACQUIRE) == 0;
    munmap(shared, 4096);
    printf("    copied timeout return=%ld/%d elapsed=%ldms input_changed=%d helper=%d\n",
           r, e, elapsed, memory_ok, helper_ok);
    return helper_ok && r == -1 && e == EAGAIN && elapsed >= 250 &&
           elapsed < 1100 && memory_ok;
}

static int wakeups_keep_deadline(void) {
    uint64_t set = BIT(SIGUSR1);
    if (!set_mask(set | BIT(SIGUSR2))) return 0;
    const pid_t target = getpid();
    pid_t child = fork();
    if (child == 0) {
        for (int i = 0; i < 12; ++i) {
            delay_ms(60);
            if (kill(target, SIGUSR2) != 0) finish(98);
        }
        finish(0);
    }
    if (child < 0) return 0;
    struct timespec t = {0, 500000000L};
    long start = now_ms();
    errno = 0;
    long r = wait_signal(&set, NULL, &t, 8);
    int e = errno;
    long elapsed = now_ms() - start;
    int helper_ok = reap(child);
    printf("    wakeups return=%ld/%d elapsed=%ldms helper=%d\n", r, e, elapsed, helper_ok);
    return helper_ok && r == -1 && e == EAGAIN && elapsed >= 450 &&
           elapsed < 1000 && t.tv_sec == 0 && t.tv_nsec == 500000000L;
}

static void nested_handler(int sig) {
    const int saved_errno = errno;
    caught(sig);
    nested_before = current_mask();
    uint64_t set = BIT(nested_signal);
    struct timespec t = {1, 0};
    siginfo_t info;
    memset(&info, 0, sizeof info);
    errno = 0;
    nested_r = (sig_atomic_t)wait_signal(&set, &info, &t, 8);
    nested_e = errno;
    nested_value = info.si_value.sival_int;
    nested_code = info.si_code;
    nested_timeout_unchanged = t.tv_sec == 1 && t.tv_nsec == 0;
    nested_after = current_mask();
    errno = saved_errno;
}

static int nested_wait(void) {
    nested_signal = SIGRTMIN + 1;
    uint64_t set = BIT(SIGUSR1), original = set | BIT(nested_signal);
    if (!set_mask(original)) return 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    make_set(&sa.sa_mask, BIT(SIGTERM));
    sa.sa_handler = nested_handler;
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGUSR2, &sa, NULL) != 0) return 0;
    const pid_t target = getpid();
    pid_t child = fork();
    if (child == 0) {
        delay_ms(150);
        if (kill(target, SIGUSR2) != 0) finish(99);
        delay_ms(200);
        if (!send_value(target, nested_signal, 707)) finish(100);
        delay_ms(200);
        finish(kill(target, SIGUSR1) == 0 ? 0 : 101);
    }
    if (child < 0) return 0;
    struct timespec outer = {1, 500000000L};
    errno = 0;
    long r = wait_signal(&set, NULL, &outer, 8);
    int e = errno, handled = seen[SIGUSR2];
    int inner_r_at_return = nested_r;
    uint64_t after = current_mask();
    // This distinct invocation must get its own set and deadline after the
    // handler's nested synchronous receive and the outer EINTR completion.
    struct timespec next_timeout = {1, 0};
    errno = 0;
    long next = wait_signal(&set, NULL, &next_timeout, 8);
    int next_e = errno;
    int helper_ok = reap(child);
    uint64_t expected_handler = original | BIT(SIGUSR2) | BIT(SIGTERM);
    printf("    nested outer=%ld/%d handler_at_return=%d inner=%d/%d value=%d code=%d masks=0x%llx/0x%llx next=%ld/%d helper=%d\n",
           r, e, handled, inner_r_at_return, (int)nested_e, (int)nested_value,
           (int)nested_code, (unsigned long long)nested_before,
           (unsigned long long)nested_after, next, next_e, helper_ok);
    return helper_ok && r == -1 && e == EINTR && handled == 1 &&
           inner_r_at_return == nested_signal && nested_value == 707 && nested_code == SI_QUEUE &&
           nested_before == expected_handler && nested_after == expected_handler &&
           after == original && nested_timeout_unchanged && next == SIGUSR1 &&
           outer.tv_sec == 1 && outer.tv_nsec == 500000000L && !mask_errors;
}

static int blocked_itimer(void) {
    uint64_t set = BIT(SIGALRM);
    if (!set_mask(set) || !disposition(SIGALRM, caught, 0)) return 0;
    struct itimerval timer;
    memset(&timer, 0, sizeof timer);
    timer.it_value.tv_usec = 150000;
    if (setitimer(ITIMER_REAL, &timer, NULL) != 0) return 0;
    struct timespec t = {1, 0};
    siginfo_t info;
    memset(&info, 0, sizeof info);
    long start = now_ms();
    errno = 0;
    long r = wait_signal(&set, &info, &t, 8);
    int e = errno;
    long elapsed = now_ms() - start;
    memset(&timer, 0, sizeof timer);
    int disabled = setitimer(ITIMER_REAL, &timer, NULL) == 0;
    printf("    blocked timer return=%ld/%d signo=%d handler=%d elapsed=%ldms disabled=%d\n",
           r, e, info.si_signo, (int)seen[SIGALRM], elapsed, disabled);
    return disabled && r == SIGALRM && info.si_signo == SIGALRM &&
           seen[SIGALRM] == 0 && elapsed >= 80 && elapsed < 850;
}

static int child_exit_signal(void) {
    uint64_t set = BIT(SIGCHLD);
    if (!set_mask(set) || !disposition(SIGCHLD, caught, 0)) return 0;
    pid_t child = fork();
    if (child == 0) { delay_ms(150); finish(0); }
    if (child < 0) return 0;
    struct timespec t = {1, 0};
    siginfo_t info;
    memset(&info, 0, sizeof info);
    errno = 0;
    long r = wait_signal(&set, &info, &t, 8);
    int e = errno;
    int handled = seen[SIGCHLD];
    int helper_ok = reap(child);
    printf("    child exit return=%ld/%d signo=%d handler=%d helper=%d\n",
           r, e, info.si_signo, handled, helper_ok);
    return helper_ok && r == SIGCHLD && info.si_signo == SIGCHLD && handled == 0;
}

struct stopped_result {
    int ready, done;
    long first, second, elapsed;
    int first_errno, second_errno;
    uint64_t pending;
};

static int stop_continue(void) {
    struct stopped_result *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                         MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) return 0;
    memset(shared, 0, sizeof *shared);
    pid_t waiter = fork();
    if (waiter == 0) {
        uint64_t set = BIT(SIGUSR1);
        if (!set_mask(set)) finish(102);
        struct timespec t = {1, 200000000L};
        __atomic_store_n(&shared->ready, 1, __ATOMIC_RELEASE);
        long start = now_ms();
        errno = 0;
        shared->first = wait_signal(&set, NULL, &t, 8);
        shared->first_errno = errno;
        shared->elapsed = now_ms() - start;
        shared->pending = pending_mask();
        errno = 0;
        shared->second = wait_signal(&set, NULL, &zero_time, 8);
        shared->second_errno = errno;
        __atomic_store_n(&shared->done, 1, __ATOMIC_RELEASE);
        finish(0);
    }
    if (waiter < 0) return 0;
    // The waiter remains unreaped until this finite recovery helper exits.
    // A passing waiter is already a zombie, so delayed signals cannot hit a
    // reused PID. On a broken path it is resumed, then terminated if needed.
    pid_t recovery = fork();
    if (recovery == 0) {
        delay_ms(2000);
        kill(waiter, SIGCONT);
        delay_ms(500);
        kill(waiter, SIGKILL);
        finish(0);
    }
    if (recovery < 0) {
        kill(waiter, SIGKILL);
        reap(waiter);
        return 0;
    }
    long ready_limit = now_ms() + 500;
    while (!__atomic_load_n(&shared->ready, __ATOMIC_ACQUIRE) && now_ms() < ready_limit)
        delay_ms(5);
    int ready = __atomic_load_n(&shared->ready, __ATOMIC_ACQUIRE);
    delay_ms(150); // ready is stored just before entry; allow the wait to park.
    int stopped = 0, sends_ok = ready && kill(waiter, SIGSTOP) == 0;
    long stop_limit = now_ms() + 700;
    while (sends_ok && now_ms() < stop_limit) {
        siginfo_t report;
        memset(&report, 0, sizeof report);
        int r = waitid(P_PID, waiter, &report, WSTOPPED | WEXITED | WNOHANG | WNOWAIT);
        if (r < 0 && errno != EINTR) break;
        if (r == 0 && report.si_pid == waiter) {
            stopped = report.si_code == CLD_STOPPED && report.si_status == SIGSTOP;
            break;
        }
        delay_ms(5);
    }
    if (stopped) {
        // This target signal is definitely newer than the observed stop.
        sends_ok = kill(waiter, SIGUSR1) == 0 && sends_ok;
        sends_ok = kill(waiter, SIGCONT) == 0 && sends_ok;
    } else {
        kill(waiter, SIGCONT);
    }
    int recovery_ok = reap(recovery);
    int waiter_ok = reap(waiter);
    int done = __atomic_load_n(&shared->done, __ATOMIC_ACQUIRE);
    printf("    stop confirmed=%d sends=%d done=%d return=%ld/%d elapsed=%ldms pending=0x%llx next=%ld/%d children=%d/%d\n",
           stopped, sends_ok, done, shared->first, shared->first_errno,
           shared->elapsed, (unsigned long long)shared->pending,
           shared->second, shared->second_errno, recovery_ok, waiter_ok);
    int ok = stopped && sends_ok && recovery_ok && waiter_ok && done &&
             shared->first == -1 && shared->first_errno == EINTR &&
             shared->elapsed < 1000 && (shared->pending & BIT(SIGUSR1)) &&
             shared->second == SIGUSR1;
    munmap(shared, 4096);
    return ok;
}

struct testcase { const char *name; int (*fn)(void); };
static const struct testcase cases[] = {
    {"size-0", size_zero},
    {"size-7", size_seven},
    {"size-16", size_sixteen},
    {"null-set", null_set},
    {"unreadable-set", unreadable_set},
    {"unreadable-timeout", unreadable_timeout},
    {"negative-sec", negative_sec},
    {"negative-nsec", negative_nsec},
    {"nsec-billion", billion_nsec},
    {"pending-standard", pending_standard},
    {"null-info", null_info},
    {"readonly-info", readonly_info_consumes},
    {"unused-info", unused_info},
    {"standard-queue-reuse", standard_queue_reuse},
    {"self-rt-fifo", self_rt_fifo},
    {"remote-rt-fifo", remote_rt_fifo},
    {"rt-priority", rt_priority},
    {"zero-empty", zero_empty},
    {"finite-deadlines", finite_deadlines},
    {"timeout-then-sleep", timeout_then_sleep},
    {"huge-deadline", huge_deadline},
    {"infinite-delayed", infinite_delayed},
    {"interrupt", interrupt_plain},
    {"interrupt-restart", interrupt_restart},
    {"unrelated-blocked", unrelated_blocked},
    {"unrelated-ignored", unrelated_ignored},
    {"copied-set", copied_set},
    {"copied-timeout", copied_timeout},
    {"wakeups-deadline", wakeups_keep_deadline},
    {"nested-wait", nested_wait},
    {"blocked-itimer", blocked_itimer},
    {"child-exit", child_exit_signal},
    {"stop-continue", stop_continue},
};

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!disposition(SIGCHLD, SIG_DFL, 0)) return 2;
    int failed = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(argv[1], cases[i].name) != 0) continue;
        ++ran;
        printf("CASE %s\n", cases[i].name);
        pid_t child = fork();
        if (child == 0) {
            if (!set_mask(0)) finish(103);
            finish(cases[i].fn() ? 0 : 1);
        }
        if (child < 0) {
            printf("  %s WRONG fork errno=%d\n", cases[i].name, errno);
            ++failed;
            continue;
        }
        const long limit = now_ms() + 5000;
        int status = 0, timeout = 0, wait_error = 0, kill_error = 0;
        for (;;) {
            pid_t r = waitpid(child, &status, WNOHANG);
            if (r == child) break;
            if (r < 0 && errno != EINTR) { wait_error = errno; break; }
            if (now_ms() >= limit) {
                timeout = 1;
                if (kill(child, SIGKILL) != 0) kill_error = errno;
                // Cleanup must also be finite if the recorded child cannot
                // leave a broken kernel wait. Never switch to blocking reap.
                int reaped = 0;
                for (unsigned attempt = 0; attempt < 100; ++attempt) {
                    r = waitpid(child, &status, WNOHANG);
                    if (r == child) { reaped = 1; break; }
                    if (r < 0 && errno != EINTR) { wait_error = errno; break; }
                    delay_ms(10);
                }
                if (!reaped && !wait_error) wait_error = ETIMEDOUT;
                break;
            }
            delay_ms(10);
        }
        int ok = !timeout && !wait_error && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        printf("  %s %s status=0x%x timeout=%d wait_error=%d kill_error=%d\n", cases[i].name,
               ok ? "ok" : "WRONG", status, timeout, wait_error, kill_error);
        if (!ok) ++failed;
    }
    if (!ran) { printf("unknown test case\n"); return 2; }
    printf("CSIGTIMEDWAIT %s (%d/%d cases)\n", failed ? "FAIL" : "PASS", ran - failed, ran);
    return failed ? 1 : 0;
}
