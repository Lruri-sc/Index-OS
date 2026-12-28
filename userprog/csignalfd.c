// Ordinary signalfd behavior, compared with Linux v6.12 fs/signalfd.c.
// Each case runs in its own process. The runner's 5-second watchdog signals
// only that case PID. Helpers have finite sends or finish on an ACK/pipe EOF.
// No pthread/CLONE_THREAD dependency: close-reuse shares only the FD table.
// readv uses one complete record per iovec. Combining 64+64-byte iovecs into
// one signalfd record is not supported by this batch and is not tested here.
// Build suggestion (not executed when this source was prepared):
// zig cc -target aarch64-linux-musl -static -Os -Wall -Wextra -o c_signalfd.elf c_signalfd.c
// Optional argv[1] selects one case; no argument runs all cases.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t seen;
static volatile sig_atomic_t info_seen;
static volatile sig_atomic_t info_values[2];
static volatile sig_atomic_t info_signals[2];
static volatile sig_atomic_t info_codes[2];
static void *restart_iov_page;
static size_t restart_iov_page_size;

static void helper_exit(int code) __attribute__((noreturn));
static void helper_exit(int code) {
    syscall(SYS_exit, code);
    __builtin_unreachable();
}

static long now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) helper_exit(90);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static void delay_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&t, &t) != 0) {
        if (errno != EINTR) helper_exit(91);
    }
}

static void caught(int sig) {
    (void)sig;
    ++seen;
}

static void caught_info(int sig, siginfo_t *info, void *context) {
    (void)context;
    sig_atomic_t i = info_seen;
    if (i < 2) {
        info_signals[i] = sig;
        info_values[i] = info != NULL ? info->si_value.sival_int : 0;
        info_codes[i] = info != NULL ? info->si_code : 0;
    }
    ++info_seen;
}

static void unmap_iov_handler(int sig) {
    (void)sig;
    munmap(restart_iov_page, restart_iov_page_size);
    ++seen;
}

static int install_handler(int restart) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = caught;
    sa.sa_flags = restart ? SA_RESTART : 0;
    return sigaction(SIGUSR2, &sa, NULL) == 0;
}

static int block_set(sigset_t *set, int first, int second) {
    sigemptyset(set);
    sigaddset(set, first);
    if (second != 0) sigaddset(set, second);
    return sigprocmask(SIG_BLOCK, set, NULL) == 0;
}

static void single_set(sigset_t *set, int sig) {
    sigemptyset(set);
    sigaddset(set, sig);
}

static pid_t delayed_sender(int first, int second) {
    const pid_t target = getpid();
    pid_t child = fork();
    if (child == 0) {
        delay_ms(200);
        if (kill(target, first) != 0) helper_exit(92);
        if (second != 0) {
            delay_ms(200);
            if (kill(target, second) != 0) helper_exit(93);
        }
        helper_exit(0);
    }
    return child;
}

static int reap(pid_t child) {
    int status = 0;
    pid_t r;
    do { r = waitpid(child, &status, 0); } while (r < 0 && errno == EINTR);
    const int ok = r == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (!ok) printf("    helper status=0x%x wait=%ld errno=%d\n",
                    status, (long)r, errno);
    return ok;
}

static int queued(int sig, int value) {
    union sigval v;
    v.sival_int = value;
    return sigqueue(getpid(), sig, v) == 0;
}

static int short_empty(void) {
    sigset_t set;
    if (!block_set(&set, SIGUSR1, 0)) return 0;
    int fd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0) return 0;
    unsigned char buf[127];
    errno = 0;
    ssize_t r = read(fd, buf, sizeof buf);
    int e = errno;
    close(fd);
    printf("    empty short read=%ld errno=%d\n", (long)r, e);
    return r == -1 && e == EINVAL;
}

static int block_delayed(void) {
    sigset_t set;
    if (!block_set(&set, SIGUSR1, 0)) return 0;
    int fd = signalfd(-1, &set, SFD_CLOEXEC);
    if (fd < 0) return 0;
    pid_t sender = delayed_sender(SIGUSR1, 0);
    if (sender < 0) return 0;
    struct signalfd_siginfo si;
    memset(&si, 0, sizeof si);
    long start = now_ms();
    errno = 0;
    ssize_t r = read(fd, &si, sizeof si);
    int e = errno;
    long elapsed = now_ms() - start;
    int sender_ok = reap(sender);
    close(fd);
    printf("    blocking read=%ld errno=%d signo=%u elapsed=%ldms helper=%d\n",
           (long)r, e, si.ssi_signo, elapsed, sender_ok);
    return sender_ok && r == (ssize_t)sizeof si && si.ssi_signo == SIGUSR1 &&
           elapsed >= 100;
}

static int interrupt_handler(void) {
    sigset_t set;
    if (!block_set(&set, SIGUSR1, 0) || !install_handler(0)) return 0;
    int fd = signalfd(-1, &set, SFD_CLOEXEC);
    if (fd < 0) return 0;
    pid_t sender = delayed_sender(SIGUSR2, 0);
    if (sender < 0) return 0;
    struct signalfd_siginfo si;
    memset(&si, 0, sizeof si);
    errno = 0;
    ssize_t r = read(fd, &si, sizeof si); // deliberately do not retry EINTR
    int e = errno;
    int handled_at_return = seen;
    int sender_ok = reap(sender);
    close(fd);
    printf("    interrupted read=%ld errno=%d handler_at_return=%d helper=%d\n",
           (long)r, e, handled_at_return, sender_ok);
    return sender_ok && r == -1 && e == EINTR && handled_at_return == 1;
}

static int nonblock_empty(void) {
    sigset_t set;
    if (!block_set(&set, SIGUSR1, 0)) return 0;
    int fd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0) return 0;
    struct signalfd_siginfo si;
    errno = 0;
    ssize_t r = read(fd, &si, sizeof si);
    int e = errno;
    close(fd);
    printf("    nonblocking empty read=%ld errno=%d\n", (long)r, e);
    return r == -1 && e == EAGAIN;
}

static int short_pending(void) {
    sigset_t set;
    if (!block_set(&set, SIGUSR1, 0)) return 0;
    int fd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0 || kill(getpid(), SIGUSR1) != 0) return 0;
    unsigned char small[127];
    errno = 0;
    ssize_t short_r = read(fd, small, sizeof small);
    int short_e = errno;
    struct signalfd_siginfo si;
    memset(&si, 0, sizeof si);
    errno = 0;
    ssize_t full_r = read(fd, &si, sizeof si);
    int full_e = errno;
    uint32_t signo = si.ssi_signo;
    errno = 0;
    ssize_t empty_r = read(fd, &si, sizeof si);
    int empty_e = errno;
    close(fd);
    printf("    pending short=%ld/%d full=%ld/%d signo=%u empty=%ld/%d\n",
           (long)short_r, short_e, (long)full_r, full_e, signo,
           (long)empty_r, empty_e);
    return short_r == -1 && short_e == EINVAL &&
           full_r == (ssize_t)sizeof si && signo == SIGUSR1 &&
           empty_r == -1 && empty_e == EAGAIN;
}

static int rt_fifo_two(void) {
    const int sig = SIGRTMIN + 1;
    sigset_t set;
    if (!block_set(&set, sig, 0)) return 0;
    int fd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0 || !queued(sig, 101) || !queued(sig, 202)) return 0;
    struct signalfd_siginfo si[2];
    memset(si, 0, sizeof si);
    errno = 0;
    ssize_t r = read(fd, si, sizeof si);
    int e = errno;
    struct signalfd_siginfo extra;
    errno = 0;
    ssize_t empty_r = read(fd, &extra, sizeof extra);
    int empty_e = errno;
    close(fd);
    printf("    RT read=%ld/%d signo=%u/%u values=%d/%d code=%d/%d empty=%ld/%d\n",
           (long)r, e, si[0].ssi_signo, si[1].ssi_signo,
           (int)si[0].ssi_int, (int)si[1].ssi_int,
           (int)si[0].ssi_code, (int)si[1].ssi_code, (long)empty_r, empty_e);
    return r == (ssize_t)sizeof si && si[0].ssi_signo == (uint32_t)sig &&
           si[1].ssi_signo == (uint32_t)sig && si[0].ssi_int == 101 &&
           si[1].ssi_int == 202 && si[0].ssi_code == SI_QUEUE &&
           si[1].ssi_code == SI_QUEUE && empty_r == -1 && empty_e == EAGAIN;
}

static int one_record_short(void) {
    sigset_t set;
    if (!block_set(&set, SIGUSR1, 0)) return 0;
    int fd = signalfd(-1, &set, SFD_CLOEXEC); // blocking, room for two records
    if (fd < 0 || kill(getpid(), SIGUSR1) != 0) return 0;
    struct signalfd_siginfo si[2];
    memset(si, 0, sizeof si);
    long start = now_ms();
    errno = 0;
    ssize_t r = read(fd, si, sizeof si);
    int e = errno;
    long elapsed = now_ms() - start;
    close(fd);
    printf("    one available read=%ld errno=%d signo=%u elapsed=%ldms\n",
           (long)r, e, si[0].ssi_signo, elapsed);
    // No second signal is ever sent. Waiting to fill the buffer is caught by
    // the outer watchdog; the loose bound avoids demanding scheduler precision.
    return r == (ssize_t)sizeof si[0] && si[0].ssi_signo == SIGUSR1 && elapsed < 1000;
}

static int restart_handler(void) {
    sigset_t set;
    if (!block_set(&set, SIGUSR1, 0) || !install_handler(1)) return 0;
    int fd = signalfd(-1, &set, SFD_CLOEXEC);
    if (fd < 0) return 0;
    pid_t sender = delayed_sender(SIGUSR2, SIGUSR1);
    if (sender < 0) return 0;
    struct signalfd_siginfo si;
    memset(&si, 0, sizeof si);
    long start = now_ms();
    errno = 0;
    ssize_t r = read(fd, &si, sizeof si); // user code performs exactly one read
    int e = errno;
    int handled_at_return = seen;
    long elapsed = now_ms() - start;
    int sender_ok = reap(sender);
    close(fd);
    printf("    restarted read=%ld errno=%d signo=%u handler_at_return=%d elapsed=%ldms helper=%d\n",
           (long)r, e, si.ssi_signo, handled_at_return, elapsed, sender_ok);
    return sender_ok && r == (ssize_t)sizeof si && si.ssi_signo == SIGUSR1 &&
           handled_at_return == 1 && elapsed >= 250;
}

static int dup_shared_mask(void) {
    sigset_t blocked, first, second;
    if (!block_set(&blocked, SIGUSR1, SIGUSR2)) return 0;
    single_set(&first, SIGUSR1);
    single_set(&second, SIGUSR2);
    int fd = signalfd(-1, &first, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0) return 0;
    int alias = dup(fd);
    if (alias < 0 || kill(getpid(), SIGUSR1) != 0 ||
        kill(getpid(), SIGUSR2) != 0) return 0;
    int update2 = signalfd(alias, &second, 0);
    int flags = fcntl(fd, F_GETFL);
    struct signalfd_siginfo si;
    memset(&si, 0, sizeof si);
    ssize_t r2 = read(fd, &si, sizeof si);
    uint32_t sig2 = si.ssi_signo;
    errno = 0;
    ssize_t empty_r = read(alias, &si, sizeof si);
    int empty_e = errno;
    int update1 = signalfd(alias, &first, 0);
    memset(&si, 0, sizeof si);
    ssize_t r1 = read(fd, &si, sizeof si);
    uint32_t sig1 = si.ssi_signo;
    close(fd);
    errno = 0;
    ssize_t after_close = read(alias, &si, sizeof si);
    int after_e = errno;
    close(alias);
    printf("    dup updates=%d/%d alias=%d nonblock=%d read=%ld:%u/%ld:%u empty=%ld/%d after_close=%ld/%d\n",
           update2, update1, alias, flags >= 0 && !!(flags & O_NONBLOCK),
           (long)r2, sig2, (long)r1, sig1, (long)empty_r, empty_e,
           (long)after_close, after_e);
    return update2 == alias && update1 == alias && flags >= 0 &&
           (flags & O_NONBLOCK) && r2 == (ssize_t)sizeof si && sig2 == SIGUSR2 &&
           empty_r == -1 && empty_e == EAGAIN &&
           r1 == (ssize_t)sizeof si && sig1 == SIGUSR1 &&
           after_close == -1 && after_e == EAGAIN;
}

static int update_wakes(void) {
    sigset_t blocked, first, second;
    if (!block_set(&blocked, SIGUSR1, SIGUSR2)) return 0;
    single_set(&first, SIGUSR1);
    single_set(&second, SIGUSR2);
    int fd = signalfd(-1, &first, SFD_CLOEXEC);
    if (fd < 0 || kill(getpid(), SIGUSR2) != 0) return 0;
    int ack[2];
    if (pipe(ack) != 0) return 0;
    // fork has a separate FD table but inherits the same open signalfd object.
    // The helper changes its mask via a dup, making already-pending SIGUSR2
    // readable by the parent. No new signal accompanies the mask update.
    pid_t updater = fork();
    if (updater == 0) {
        close(ack[1]);
        int alias = dup(fd);
        if (alias < 0) helper_exit(94);
        delay_ms(200);
        int r = signalfd(alias, &second, 0);
        close(alias);
        if (r != alias) helper_exit(95);
        // Do not exit and send SIGCHLD until the read has completed. Otherwise
        // that unrelated wake can hide a missing signalfd mask-update wake.
        // Killing the case process closes the only writer and releases us too.
        char done = 0;
        ssize_t n;
        do { n = read(ack[0], &done, 1); } while (n < 0 && errno == EINTR);
        close(ack[0]);
        helper_exit(n == 1 && done == 'D' ? 0 : 102);
    }
    if (updater < 0) return 0;
    close(ack[0]);
    struct signalfd_siginfo si;
    memset(&si, 0, sizeof si);
    long start = now_ms();
    errno = 0;
    ssize_t r = read(fd, &si, sizeof si);
    int e = errno;
    long elapsed = now_ms() - start;
    const char done = 'D';
    ssize_t acknowledged;
    do { acknowledged = write(ack[1], &done, 1); } while (acknowledged < 0 && errno == EINTR);
    close(ack[1]);
    int updater_ok = reap(updater);
    close(fd);
    printf("    mask update read=%ld errno=%d signo=%u elapsed=%ldms helper=%d\n",
           (long)r, e, si.ssi_signo, elapsed, updater_ok);
    return updater_ok && acknowledged == 1 && r == (ssize_t)sizeof si && si.ssi_signo == SIGUSR2 &&
           elapsed >= 100;
}

static int close_reuse(void) {
    sigset_t blocked, first, second;
    if (!block_set(&blocked, SIGUSR1, SIGUSR2)) return 0;
    single_set(&first, SIGUSR1);
    single_set(&second, SIGUSR2);
    int fd = signalfd(-1, &first, SFD_CLOEXEC);
    if (fd < 0) return 0;
    const pid_t target = getpid();
    // Same form already used by userprog/clonelife.c. There is no shared VM,
    // thread-group exit, shared userspace stack, or pthread teardown involved.
    long editor = syscall(SYS_clone, (unsigned long)(CLONE_FILES | SIGCHLD),
                          0, 0, 0, 0);
    if (editor == 0) {
        delay_ms(200);
        if (close(fd) != 0) helper_exit(96);
        int replacement = signalfd(-1, &second, SFD_NONBLOCK | SFD_CLOEXEC);
        if (replacement < 0) helper_exit(97);
        if (replacement != fd) {
            if (dup2(replacement, fd) != fd) helper_exit(98);
            close(replacement);
        }
        if (kill(target, SIGUSR1) != 0) helper_exit(99);
        delay_ms(200);
        if (kill(target, SIGUSR2) != 0) helper_exit(100);
        helper_exit(0);
    }
    if (editor < 0) {
        printf("    shared-file clone errno=%d\n", errno);
        return 0;
    }
    struct signalfd_siginfo old_si, new_si;
    memset(&old_si, 0, sizeof old_si);
    memset(&new_si, 0, sizeof new_si);
    long start = now_ms();
    errno = 0;
    ssize_t old_r = read(fd, &old_si, sizeof old_si);
    int old_e = errno;
    long elapsed = now_ms() - start;
    int editor_ok = reap((pid_t)editor);
    errno = 0;
    ssize_t new_r = read(fd, &new_si, sizeof new_si);
    int new_e = errno;
    close(fd);
    printf("    close/reuse old=%ld/%d:%u new=%ld/%d:%u elapsed=%ldms helper=%d\n",
           (long)old_r, old_e, old_si.ssi_signo,
           (long)new_r, new_e, new_si.ssi_signo, elapsed, editor_ok);
    return editor_ok && old_r == (ssize_t)sizeof old_si && old_si.ssi_signo == SIGUSR1 &&
           new_r == (ssize_t)sizeof new_si && new_si.ssi_signo == SIGUSR2 &&
           elapsed >= 100;
}

static int parameter_size(void) {
    uint64_t mask[2] = {1ULL << (SIGUSR1 - 1), 0};
    errno = 0;
    long r0 = syscall(SYS_signalfd4, -1L, mask, 0UL, SFD_NONBLOCK);
    int e0 = errno;
    if (r0 >= 0) close((int)r0);
    errno = 0;
    long r16 = syscall(SYS_signalfd4, -1L, mask, 16UL, SFD_NONBLOCK);
    int e16 = errno;
    if (r16 >= 0) close((int)r16);
    errno = 0;
    long r8 = syscall(SYS_signalfd4, -1L, mask, 8UL, SFD_NONBLOCK);
    int e8 = errno;
    struct signalfd_siginfo si;
    ssize_t empty_r = -2;
    int empty_e = 0;
    if (r8 >= 0) {
        errno = 0;
        empty_r = read((int)r8, &si, sizeof si);
        empty_e = errno;
        close((int)r8);
    }
    printf("    size 0=%ld/%d 16=%ld/%d 8=%ld/%d empty=%ld/%d\n",
           r0, e0, r16, e16, r8, e8, (long)empty_r, empty_e);
    return r0 == -1 && e0 == EINVAL && r16 == -1 && e16 == EINVAL &&
           r8 >= 0 && empty_r == -1 && empty_e == EAGAIN;
}

static int parameter_flags(void) {
    uint64_t mask = 1ULL << (SIGUSR1 - 1);
    errno = 0;
    long r = syscall(SYS_signalfd4, -1L, &mask, 8UL, 4UL);
    int e = errno;
    if (r >= 0) close((int)r);
    printf("    unsupported flags readout=%ld errno=%d\n", r, e);
    return r == -1 && e == EINVAL;
}

static int parameter_null_mask(void) {
    errno = 0;
    long r = syscall(SYS_signalfd4, -1L, NULL, 8UL, SFD_NONBLOCK);
    int e = errno;
    if (r >= 0) close((int)r);
    printf("    null mask readout=%ld errno=%d expected_errno=14\n", r, e);
    return r == -1 && e == EFAULT;
}

static int parameter_negative_fd(void) {
    uint64_t mask = 1ULL << (SIGUSR1 - 1);
    errno = 0;
    long r = syscall(SYS_signalfd4, -2L, &mask, 8UL, SFD_NONBLOCK);
    int e = errno;
    if (r >= 0) close((int)r);
    printf("    fd=-2 readout=%ld errno=%d\n", r, e);
    return r == -1 && e == EBADF;
}

static int parameter_fd_kind(void) {
    int p[2];
    if (pipe(p) != 0) return 0;
    uint64_t mask = 1ULL << (SIGUSR1 - 1);
    errno = 0;
    long r = syscall(SYS_signalfd4, (long)p[0], &mask, 8UL, 0UL);
    int e = errno;
    close(p[0]);
    close(p[1]);
    printf("    pipe descriptor readout=%ld errno=%d\n", r, e);
    return r == -1 && e == EINVAL;
}

static int readonly_result(void) {
    sigset_t set;
    if (!block_set(&set, SIGUSR1, 0)) return 0;
    int fd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0) return 0;
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size < (long)sizeof(struct signalfd_siginfo)) return 0;
    unsigned char *page = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return 0;
    memset(page, 0xa5, (size_t)page_size);
    if (mprotect(page, (size_t)page_size, PROT_READ) != 0) return 0;
    if (kill(getpid(), SIGUSR1) != 0) return 0;
    errno = 0;
    ssize_t r = read(fd, page, sizeof(struct signalfd_siginfo));
    int e = errno;
    int unchanged = 1;
    for (size_t i = 0; i < sizeof(struct signalfd_siginfo); ++i) {
        if (page[i] != 0xa5) { unchanged = 0; break; }
    }
    munmap(page, (size_t)page_size);
    close(fd);
    printf("    read-only result read=%ld errno=%d expected_errno=14 unchanged=%d\n",
           (long)r, e, unchanged);
    return r == -1 && e == EFAULT && unchanged;
}

static int standard_queue_reuse(void) {
    enum { rounds = 48 }; // exceeds the kernel's current 32-entry queue pool
    sigset_t set;
    if (!block_set(&set, SIGUSR1, 0)) return 0;
    int fd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0) return 0;
    int passed = 0;
    int first_bad = -1;
    for (int i = 0; i < rounds; ++i) {
        const int first = 1000 + i;
        const int duplicate = 9000 + i;
        errno = 0;
        int q1 = queued(SIGUSR1, first);
        int e1 = errno;
        errno = 0;
        int q2 = queued(SIGUSR1, duplicate);
        int e2 = errno;
        struct signalfd_siginfo si;
        memset(&si, 0, sizeof si);
        errno = 0;
        ssize_t r = read(fd, &si, sizeof si);
        int e = errno;
        struct signalfd_siginfo extra;
        errno = 0;
        ssize_t empty_r = read(fd, &extra, sizeof extra);
        int empty_e = errno;
        int ok = q1 && q2 && r == (ssize_t)sizeof si &&
                 si.ssi_signo == SIGUSR1 && si.ssi_code == SI_QUEUE &&
                 si.ssi_int == first && empty_r == -1 && empty_e == EAGAIN;
        if (ok) ++passed;
        else if (first_bad < 0) {
            first_bad = i;
            printf("    first differing round=%d send=%d/%d:%d/%d read=%ld/%d signo=%u code=%d value=%d expected=%d empty=%ld/%d\n",
                   i, q1, e1, q2, e2, (long)r, e, si.ssi_signo,
                   (int)si.ssi_code, (int)si.ssi_int, first,
                   (long)empty_r, empty_e);
        }
    }
    close(fd);
    printf("    standard queue rounds=%d passed=%d first_differing=%d\n",
           rounds, passed, first_bad);
    return passed == rounds;
}

static int self_siginfo_values(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_sigaction = caught_info;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) return 0;
    info_seen = 0;
    info_values[0] = info_values[1] = 0;
    info_signals[0] = info_signals[1] = 0;
    info_codes[0] = info_codes[1] = 0;
    int q1 = queued(SIGUSR1, 601);
    int first_count = info_seen;
    int q2 = queued(SIGUSR1, 602);
    int second_count = info_seen;
    printf("    self info send=%d/%d count_at_return=%d/%d signo=%d/%d code=%d/%d value=%d/%d\n",
           q1, q2, first_count, second_count,
           (int)info_signals[0], (int)info_signals[1],
           (int)info_codes[0], (int)info_codes[1],
           (int)info_values[0], (int)info_values[1]);
    return q1 && q2 && first_count == 1 && second_count == 2 &&
           info_signals[0] == SIGUSR1 && info_signals[1] == SIGUSR1 &&
           info_codes[0] == SI_QUEUE && info_codes[1] == SI_QUEUE &&
           info_values[0] == 601 && info_values[1] == 602;
}

static int remote_rt_fifo(void) {
    const int sig = SIGRTMIN + 1;
    const pid_t target = getpid();
    sigset_t set;
    if (!block_set(&set, sig, 0)) return 0;
    int fd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0) return 0;
    pid_t sender = fork();
    if (sender == 0) {
        union sigval v;
        v.sival_int = 303;
        if (sigqueue(target, sig, v) != 0) helper_exit(103);
        v.sival_int = 404;
        if (sigqueue(target, sig, v) != 0) helper_exit(104);
        helper_exit(0);
    }
    if (sender < 0) return 0;
    // Both sends must have finished before read: otherwise a legal one-record
    // short read between the sends would make this FIFO check ambiguous.
    int sender_ok = reap(sender);
    struct signalfd_siginfo si[2];
    memset(si, 0, sizeof si);
    errno = 0;
    ssize_t r = read(fd, si, sizeof si);
    int e = errno;
    struct signalfd_siginfo extra;
    errno = 0;
    ssize_t empty_r = read(fd, &extra, sizeof extra);
    int empty_e = errno;
    close(fd);
    printf("    remote RT helper=%d read=%ld/%d signo=%u/%u code=%d/%d value=%d/%d empty=%ld/%d\n",
           sender_ok, (long)r, e, si[0].ssi_signo, si[1].ssi_signo,
           (int)si[0].ssi_code, (int)si[1].ssi_code,
           (int)si[0].ssi_int, (int)si[1].ssi_int, (long)empty_r, empty_e);
    return sender_ok && r == (ssize_t)sizeof si &&
           si[0].ssi_signo == (uint32_t)sig && si[1].ssi_signo == (uint32_t)sig &&
           si[0].ssi_code == SI_QUEUE && si[1].ssi_code == SI_QUEUE &&
           si[0].ssi_int == 303 && si[1].ssi_int == 404 &&
           empty_r == -1 && empty_e == EAGAIN;
}

static int readv_errors(void) {
    sigset_t set;
    if (!block_set(&set, SIGUSR1, 0)) return 0;
    int fd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC);
    if (fd < 0) return 0;
    struct signalfd_siginfo si;
    memset(&si, 0, sizeof si);
    struct iovec iov = {&si, sizeof si};
    errno = 0;
    ssize_t empty_r = readv(fd, &iov, 1);
    int empty_e = errno;
    iov.iov_len = 127;
    errno = 0;
    ssize_t short_r = readv(fd, &iov, 1);
    int short_e = errno;
    close(fd);
    printf("    readv empty=%ld/%d short=%ld/%d\n",
           (long)empty_r, empty_e, (long)short_r, short_e);
    return empty_r == -1 && empty_e == EAGAIN &&
           short_r == -1 && short_e == EINVAL;
}

static int readv_pool_reuse(void) {
    enum { rounds = 40 };
    sigset_t set;
    if (!block_set(&set, SIGUSR1, 0)) return 0;
    const pid_t target = getpid();
    long start = now_ms();
    for (int i = 0; i < rounds; ++i) {
        int fd = signalfd(-1, &set, SFD_CLOEXEC);
        if (fd < 0) {
            printf("    readv reuse create round=%d errno=%d\n", i, errno);
            return 0;
        }
        pid_t sender = fork();
        if (sender == 0) {
            close(fd); // separate FD table: retain no helper-owned backend ref
            delay_ms(15);
            helper_exit(kill(target, SIGUSR1) == 0 ? 0 : 105);
        }
        if (sender < 0) {
            int e = errno;
            close(fd);
            printf("    readv reuse fork round=%d errno=%d\n", i, e);
            return 0;
        }
        struct signalfd_siginfo si;
        memset(&si, 0, sizeof si);
        struct iovec iov = {&si, sizeof si};
        errno = 0;
        ssize_t r = readv(fd, &iov, 1);
        int e = errno;
        // Reap before closing/reopening, so live helper refs cannot look like
        // a leak. Every passing round fully releases this signalfd object.
        int sender_ok = reap(sender);
        int closed = close(fd);
        if (!sender_ok || closed != 0 || r != (ssize_t)sizeof si ||
            si.ssi_signo != SIGUSR1) {
            printf("    readv reuse round=%d read=%ld/%d signo=%u helper=%d close=%d\n",
                   i, (long)r, e, si.ssi_signo, sender_ok, closed);
            return 0;
        }
    }
    printf("    readv reuse completed=%d elapsed=%ldms\n", rounds, now_ms() - start);
    return 1;
}

static int readv_unmapped_restart(void) {
    sigset_t set;
    if (!block_set(&set, SIGUSR1, 0)) return 0;
    int fd = signalfd(-1, &set, SFD_CLOEXEC);
    if (fd < 0) return 0;
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size < (long)sizeof(struct iovec)) return 0;
    restart_iov_page_size = (size_t)page_size;
    restart_iov_page = mmap(NULL, restart_iov_page_size, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (restart_iov_page == MAP_FAILED) return 0;
    struct signalfd_siginfo first_si, second_si;
    memset(&first_si, 0, sizeof first_si);
    memset(&second_si, 0, sizeof second_si);
    struct iovec *iov = restart_iov_page;
    iov[0].iov_base = &first_si;
    iov[0].iov_len = sizeof first_si;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = unmap_iov_handler;
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGUSR2, &sa, NULL) != 0) return 0;
    pid_t sender = delayed_sender(SIGUSR2, SIGUSR1);
    if (sender < 0) return 0;
    // The first signal restarts readv after its iovec table has been unmapped.
    // Only that table lives in the mapping; both result buffers stay on stack.
    errno = 0;
    ssize_t vector_r = readv(fd, iov, 1);
    int vector_e = errno;
    int handled_at_return = seen;
    // With no data yet, this new syscall needs to park. A stale retained origin
    // from readv must not occupy the slot needed by the ordinary read.
    long next_start = now_ms();
    errno = 0;
    ssize_t next_r = read(fd, &second_si, sizeof second_si);
    int next_e = errno;
    long next_elapsed = now_ms() - next_start;
    int sender_ok = reap(sender);
    close(fd);
    printf("    unmapped iovec readv=%ld/%d expected_errno=14 handler_at_return=%d next_read=%ld/%d signo=%u next_elapsed=%ldms helper=%d\n",
           (long)vector_r, vector_e, handled_at_return,
           (long)next_r, next_e, second_si.ssi_signo, next_elapsed, sender_ok);
    return sender_ok && vector_r == -1 && vector_e == EFAULT &&
           handled_at_return == 1 && next_r == (ssize_t)sizeof second_si &&
           second_si.ssi_signo == SIGUSR1 && next_elapsed >= 100;
}

struct testcase { const char *name; int (*fn)(void); };
static const struct testcase cases[] = {
    {"short-empty", short_empty},
    {"block-delayed", block_delayed},
    {"interrupt", interrupt_handler},
    {"nonblock-empty", nonblock_empty},
    {"short-pending", short_pending},
    {"rt-fifo-two", rt_fifo_two},
    {"one-record-short", one_record_short},
    {"restart", restart_handler},
    {"dup-mask", dup_shared_mask},
    {"update-wakes", update_wakes},
    {"close-reuse", close_reuse},
    {"parameter-size", parameter_size},
    {"parameter-flags", parameter_flags},
    {"parameter-null-mask", parameter_null_mask},
    {"parameter-negative-fd", parameter_negative_fd},
    {"parameter-fd-kind", parameter_fd_kind},
    {"readonly-result", readonly_result},
    {"standard-queue-reuse", standard_queue_reuse},
    {"self-siginfo-values", self_siginfo_values},
    {"remote-rt-fifo", remote_rt_fifo},
    {"readv-errors", readv_errors},
    {"readv-pool-reuse", readv_pool_reuse},
    {"readv-unmapped-restart", readv_unmapped_restart},
};

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = SIG_DFL;
    if (sigaction(SIGCHLD, &sa, NULL) != 0) return 2;
    int failed = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(argv[1], cases[i].name) != 0) continue;
        ++ran;
        printf("CASE %s\n", cases[i].name);
        pid_t child = fork();
        if (child == 0) {
            sigset_t empty;
            sigemptyset(&empty);
            if (sigprocmask(SIG_SETMASK, &empty, NULL) != 0) helper_exit(101);
            seen = 0;
            helper_exit(cases[i].fn() ? 0 : 1);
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
            if (r < 0 && errno != EINTR) {
                wait_error = errno;
                break;
            }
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
    printf("CSIGNALFD %s (%d/%d cases)\n", failed ? "FAIL" : "PASS", ran - failed, ran);
    return failed ? 1 : 0;
}
