// Signals as a process has them: sent to all of it, taken by whichever thread will; what waits,
// what is ignored, what stops and continues; who may send, and what the receiver learns of the
// sender; the alternate stack, the mask, the frame.
// build with: -fno-omit-frame-pointer
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define BIT(s) (1ULL << ((s) - 1))
#ifndef SS_AUTODISARM
#define SS_AUTODISARM (1U << 31)
#endif

static int bad;
static char said[4096];
static void wrong(const char *form, ...) {
    va_list a;
    const size_t n = strlen(said);
    va_start(a, form);
    if (n < sizeof said - 2) {
        if (n) strcat(said, "; ");
        vsnprintf(said + strlen(said), sizeof said - strlen(said), form, a);
    }
    va_end(a);
    bad++;
}
#define OK(is, ...) do { if (!(is)) wrong(__VA_ARGS__); } while (0)

static long now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}
static void nap(long us) {
    struct timespec t = {us / 1000000, us % 1000000 * 1000};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}
#define UNTIL(is, ms) ({ const long till_ = now_us() + (ms) * 1000L; int is_; while (!(is_ = !!(is)) && now_us() < till_) nap(500); is_; })

// The kernel's own calls: libc keeps some signals to itself and tries again after EINTR.
static long mask(int how, uint64_t set) { return syscall(SYS_rt_sigprocmask, how, &set, 0, 8); }
static uint64_t mask_now(void) { uint64_t m = 0; syscall(SYS_rt_sigprocmask, 0, 0, &m, 8); return m; }
static uint64_t waiting(void) { uint64_t m = 0; syscall(SYS_rt_sigpending, &m, 8); return m; }
static int take(uint64_t set, siginfo_t *info, long ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000};
    siginfo_t own;
    return (int)syscall(SYS_rt_sigtimedwait, &set, info ? info : &own, &t, 8);
}
static int altstack(const stack_t *next, stack_t *old) { return (int)syscall(SYS_sigaltstack, next, old); } // (libc has rules of its own)
static pid_t tid(void) { return (pid_t)syscall(SYS_gettid); }

static volatile int runs, ran_on, order[16];
static volatile siginfo_t last;
static void note(int sig, siginfo_t *info, void *c) {
    (void)c;
    last = *info;
    ran_on = tid();
    const int n = __atomic_fetch_add(&runs, 1, __ATOMIC_SEQ_CST);
    if (n < 16) order[n] = sig;
}
static void on(int sig, void (*f)(int, siginfo_t *, void *), int flags, uint64_t also) {
    struct sigaction a;
    memset(&a, 0, sizeof a);
    a.sa_sigaction = f;
    a.sa_flags = SA_SIGINFO | flags;
    memcpy(&a.sa_mask, &also, 8);
    if (sigaction(sig, &a, 0) != 0) wrong("sigaction(%d): %s", sig, strerror(errno));
}
static pid_t child(void) { // one that does not outlive a test that has gone wrong
    const pid_t p = fork();
    if (p == 0) { prctl(PR_SET_PDEATHSIG, SIGKILL); alarm(20); }
    return p;
}
static int ends(pid_t p, int *status, long ms) { return UNTIL(waitpid(p, status, WNOHANG) == p, ms); }

// ---- threads -----------------------------------------------------------------------------
static volatile int go, here;
static volatile pid_t other;

static void *unblocks(void *set) {
    other = tid();
    here = 1;
    while (!go) nap(300);
    mask(SIG_UNBLOCK, (uint64_t)(uintptr_t)set);
    nap(20000);
    return 0;
}
static void whoever_unblocks(void) {
    pthread_t t;
    on(SIGUSR1, note, 0, 0);
    mask(SIG_BLOCK, BIT(SIGUSR1));
    pthread_create(&t, 0, unblocks, (void *)(uintptr_t)BIT(SIGUSR1));
    UNTIL(here, 2000);
    kill(getpid(), SIGUSR1);
    nap(3000);
    OK(runs == 0, "ran while everybody blocks it");
    OK(waiting() == BIT(SIGUSR1), "waiting: %llx", (unsigned long long)waiting());
    go = 1;
    OK(UNTIL(runs == 1, 2000), "the other thread unblocks it and gets nothing");
    OK(runs == 0 || ran_on == other, "ran in %d, not in %d", ran_on, other);
    OK(waiting() == 0, "it is still waiting");
    pthread_join(t, 0);
    // The other way round.
    runs = here = go = 0;
    pthread_create(&t, 0, unblocks, 0);
    UNTIL(here, 2000);
    kill(getpid(), SIGUSR1);
    nap(3000);
    mask(SIG_UNBLOCK, BIT(SIGUSR1));
    OK(runs == 1 && ran_on == tid(), "the first thread: %d runs, in %d", runs, ran_on);
    go = 1;
    pthread_join(t, 0);
}

static volatile int got[2], got_value[2], got_code[2];
static void *waits(void *n) {
    const int i = (int)(uintptr_t)n;
    siginfo_t info;
    __atomic_fetch_add(&here, 1, __ATOMIC_SEQ_CST);
    while (go == 0) nap(300);
    memset(&info, 0, sizeof info);
    got[i] = take(BIT(SIGUSR1) | BIT(SIGCHLD) | BIT(SIGRTMIN + 1), &info, 3000);
    got_value[i] = info.si_code == SI_QUEUE || info.si_code == SI_TIMER ? info.si_value.sival_int : info.si_pid;
    got_code[i] = info.si_code;
    return 0;
}
static void a_thread_that_waits(void) {
    mask(SIG_BLOCK, BIT(SIGUSR1) | BIT(SIGCHLD) | BIT(SIGRTMIN + 1));
    for (int before = 0; before < 2; before++) {
        pthread_t t;
        go = here = got[0] = 0;
        pthread_create(&t, 0, waits, 0);
        UNTIL(here, 2000);
        if (before) kill(getpid(), SIGUSR1);
        go = 1;
        nap(20000);
        if (!before) kill(getpid(), SIGUSR1);
        pthread_join(t, 0);
        OK(got[0] == SIGUSR1, "%s: it gets %d", before ? "sent before it waits" : "sent while it waits", got[0]);
    }
    // Two, for two of them: each has one.
    pthread_t t[2];
    go = here = got[0] = got[1] = 0;
    for (long i = 0; i < 2; i++) pthread_create(&t[i], 0, waits, (void *)i);
    UNTIL(here == 2, 2000);
    go = 1;
    nap(20000);
    for (int i = 1; i <= 2; i++) sigqueue(getpid(), SIGRTMIN + 1, (union sigval){.sival_int = i});
    for (int i = 0; i < 2; i++) pthread_join(t[i], 0);
    OK(got[0] == SIGRTMIN + 1 && got[1] == SIGRTMIN + 1 && got_value[0] + got_value[1] == 3 && got_value[0] != got_value[1],
       "two for two: %d (%d), %d (%d)", got[0], got_value[0], got[1], got_value[1]);
    // SIGCHLD, for a thread that did not make the child.
    go = here = got[0] = 0;
    pthread_create(&t[0], 0, waits, 0);
    UNTIL(here, 2000);
    go = 1;
    nap(20000);
    const pid_t p = child();
    if (p == 0) _exit(3);
    pthread_join(t[0], 0);
    OK(got[0] == SIGCHLD && got_value[0] == p && got_code[0] == CLD_EXITED, "SIGCHLD: %d from %d (%d)", got[0], got_value[0], p);
    waitpid(p, 0, 0);
    // And a timer's.
    timer_t timer;
    struct sigevent ev;
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_SIGNAL;
    ev.sigev_signo = SIGRTMIN + 1;
    ev.sigev_value.sival_int = 77;
    go = here = got[0] = 0;
    pthread_create(&t[0], 0, waits, 0);
    UNTIL(here, 2000);
    OK(timer_create(CLOCK_MONOTONIC, &ev, &timer) == 0, "timer_create: %s", strerror(errno));
    go = 1;
    nap(10000);
    const struct itimerspec soon = {{0, 0}, {0, 10000000}};
    timer_settime(timer, 0, &soon, 0);
    pthread_join(t[0], 0);
    OK(got[0] == SIGRTMIN + 1 && got_code[0] == SI_TIMER && got_value[0] == 77, "a timer's: %d, code %d, value %d", got[0],
       got_code[0], got_value[0]);
    timer_delete(timer);
}

static void own_and_shared(void) {
    siginfo_t a, b, c;
    mask(SIG_BLOCK, BIT(SIGUSR1) | BIT(SIGRTMIN + 2));
    kill(getpid(), SIGUSR1);
    syscall(SYS_tkill, tid(), SIGUSR1);
    kill(getpid(), SIGUSR1); // (once is enough of these)
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    const int first = take(BIT(SIGUSR1), &a, 0), second = take(BIT(SIGUSR1), &b, 0), third = take(BIT(SIGUSR1), &c, 0);
    OK(first == SIGUSR1 && a.si_code == SI_TKILL, "first its own: %d, code %d", first, a.si_code);
    OK(second == SIGUSR1 && b.si_code == SI_USER, "then the process's: %d, code %d", second, b.si_code);
    OK(third == -1 && errno == EAGAIN, "a third: %d", third);
    // A real-time signal comes as often as it is sent, by kill() too.
    for (int i = 0; i < 3; i++) kill(getpid(), SIGRTMIN + 2);
    int n = 0;
    while (n < 5 && take(BIT(SIGRTMIN + 2), 0, 0) > 0) n++;
    OK(n == 3, "sent three times, taken %d times", n);
    // The last one there is.
    on(64, note, 0, 0);
    OK(syscall(SYS_kill, getpid(), 64) == 0 && runs == 1 && order[0] == 64, "signal 64: %d runs", runs);
    OK(syscall(SYS_kill, getpid(), 65) == -1 && errno == EINVAL, "signal 65: %s", strerror(errno));
}

static volatile int stop_it;
static void *changes_its_mask(void *x) {
    (void)x;
    while (!stop_it) { mask(SIG_UNBLOCK, BIT(SIGUSR1)); mask(SIG_BLOCK, BIT(SIGUSR1)); }
    return 0;
}
static void *takes_all(void *x) {
    (void)x;
    here = 1;
    while (!stop_it) nap(200000);
    return 0;
}
static void handed_on(void) {
    pthread_t t[2];
    int lost = 0;
    on(SIGUSR1, note, SA_RESTART, 0);
    pthread_create(&t[0], 0, takes_all, 0);
    UNTIL(here, 2000);
    mask(SIG_BLOCK, BIT(SIGUSR1));
    pthread_create(&t[1], 0, changes_its_mask, 0);
    for (int i = 0; i < 300 && lost < 3; i++) {
        const int was = runs;
        kill(getpid(), SIGUSR1);
        const long till = now_us() + 100000;
        while (runs == was && now_us() < till) sched_yield();
        if (runs == was) lost++;
    }
    stop_it = 1;
    for (int i = 0; i < 2; i++) pthread_join(t[i], 0);
    OK(lost == 0, "%d signals waited though a thread would have taken them", lost);
}
static void *short_life(void *x) {
    mask(SIG_UNBLOCK, BIT(SIGUSR1));
    here = 1;
    for (volatile long i = (long)x; i > 0; i--) {}
    return 0;
}
static void after_a_thread(void) {
    int lost = 0, twice = 0;
    on(SIGUSR1, note, SA_RESTART, 0);
    mask(SIG_BLOCK, BIT(SIGUSR1));
    for (int i = 0; i < 100; i++) {
        pthread_t t;
        const int was = runs;
        here = 0;
        pthread_create(&t, 0, short_life, (void *)(long)(i * 200));
        while (!here) sched_yield();
        kill(getpid(), SIGUSR1);
        pthread_join(t, 0);
        mask(SIG_UNBLOCK, BIT(SIGUSR1)); // if that one has not taken it, it is ours now
        mask(SIG_BLOCK, BIT(SIGUSR1));
        if (runs == was) lost++;
        if (runs > was + 1) twice++;
    }
    OK(lost == 0 && twice == 0, "of 100 signals %d lost and %d taken twice", lost, twice);
}

// ---- what waits, and the mask ------------------------------------------------------------
static void order_and_pending(void) {
    on(SIGUSR1, note, 0, 0);
    on(SIGUSR2, note, 0, 0);
    mask(SIG_BLOCK, BIT(SIGUSR1) | BIT(SIGUSR2));
    kill(getpid(), SIGUSR2);
    syscall(SYS_tkill, tid(), SIGUSR1);
    OK(waiting() == (BIT(SIGUSR1) | BIT(SIGUSR2)), "waiting: %llx", (unsigned long long)waiting());
    char text[4096];
    const int fd = open("/proc/self/status", O_RDONLY);
    const ssize_t n = read(fd, text, sizeof text - 1);
    close(fd);
    text[n > 0 ? n : 0] = 0;
    const char *own = strstr(text, "SigPnd:"), *shared = strstr(text, "ShdPnd:"), *blocked = strstr(text, "SigBlk:");
    OK(own && strtoull(own + 7, 0, 16) == BIT(SIGUSR1), "SigPnd: %.24s", own ? own : "none");
    OK(shared && strtoull(shared + 7, 0, 16) == BIT(SIGUSR2), "ShdPnd: %.24s", shared ? shared : "none");
    OK(blocked && strtoull(blocked + 7, 0, 16) == mask_now(), "SigBlk: %.24s", blocked ? blocked : "none");
    // A child begins without them.
    const pid_t p = child();
    if (p == 0) _exit(waiting() == 0 ? 0 : 1);
    int st = 0;
    waitpid(p, &st, 0);
    OK(st == 0, "a child has them, too");
    // Both at once: each handler begins on top of the one before, so the last is the first.
    mask(SIG_UNBLOCK, BIT(SIGUSR1) | BIT(SIGUSR2));
    OK(runs == 2 && order[0] == SIGUSR2 && order[1] == SIGUSR1, "%d runs: %d, %d", runs, order[0], order[1]);
    // The call itself.
    uint64_t set[2] = {~0ULL, ~0ULL};
    OK(syscall(SYS_rt_sigpending, set, 16) == -1 && errno == EINVAL, "rt_sigpending with 16 bytes: %s", strerror(errno));
    OK(syscall(SYS_rt_sigpending, set, 4) == 0 && set[0] == 0xffffffff00000000ULL, "with 4 bytes: %llx", (unsigned long long)set[0]);
    OK(syscall(SYS_rt_sigpending, 8, 8) == -1 && errno == EFAULT, "nowhere: %s", strerror(errno));
}
static void mask_call(void) {
    uint64_t m = BIT(SIGUSR1), before = mask_now();
    OK(syscall(SYS_rt_sigprocmask, SIG_BLOCK, &m, &m, 8) == 0 && mask_now() == (before | BIT(SIGUSR1)) && m == before,
       "one place for both: the mask is %llx, the old one %llx", (unsigned long long)mask_now(), (unsigned long long)m);
    m = 0;
    mask(SIG_SETMASK, 0);
    OK(syscall(SYS_rt_sigprocmask, 7, &m, 0, 8) == -1 && errno == EINVAL, "how=7: %s", strerror(errno));
    OK(syscall(SYS_rt_sigprocmask, 7, 0, &m, 8) == 0, "how=7 without a set: %s", strerror(errno));
    OK(syscall(SYS_rt_sigprocmask, SIG_BLOCK, &m, 0, 4) == -1 && errno == EINVAL, "4 bytes: %s", strerror(errno));
    OK(syscall(SYS_rt_sigprocmask, SIG_BLOCK, 8, 0, 8) == -1 && errno == EFAULT, "no set: %s", strerror(errno));
    m = ~0ULL;
    OK(syscall(SYS_rt_sigprocmask, SIG_SETMASK, &m, 8, 8) == -1 && errno == EFAULT, "no old one: %s", strerror(errno));
    OK(mask_now() == ~(BIT(SIGKILL) | BIT(SIGSTOP)), "but it holds: %llx", (unsigned long long)mask_now());
}
static void ignored(void) {
    signal(SIGUSR1, SIG_IGN);
    mask(SIG_BLOCK, BIT(SIGUSR1));
    kill(getpid(), SIGUSR1);
    OK(waiting() == BIT(SIGUSR1), "blocked and ignored, it does not wait");
    on(SIGUSR1, note, 0, 0);
    mask(SIG_UNBLOCK, BIT(SIGUSR1));
    OK(runs == 1, "%d runs of a handler that came later", runs);
    mask(SIG_BLOCK, BIT(SIGUSR1) | BIT(SIGRTMIN + 1));
    kill(getpid(), SIGUSR1);
    syscall(SYS_tkill, tid(), SIGUSR1);
    kill(getpid(), SIGRTMIN + 1);
    signal(SIGUSR1, SIG_IGN); // throws away what waits
    OK(waiting() == BIT(SIGRTMIN + 1), "waiting after SIG_IGN: %llx", (unsigned long long)waiting());
    on(SIGUSR1, note, 0, 0);
    mask(SIG_UNBLOCK, BIT(SIGUSR1));
    OK(runs == 1, "it came back");
}
static void over_exec(const char *self) {
    mask(SIG_SETMASK, BIT(SIGUSR1) | BIT(SIGUSR2));
    kill(getpid(), SIGUSR1);
    syscall(SYS_tkill, tid(), SIGUSR2);
    execl("/proc/self/exe", self, "after-exec", (char *)0);
    wrong("exec: %s", strerror(errno));
}

// ---- the frame ---------------------------------------------------------------------------
static volatile uint64_t seen_mask;
static void looks_at_mask(int sig, siginfo_t *info, void *c) {
    seen_mask = mask_now();
    note(sig, info, c);
}
struct raw { uint64_t handler, flags, restorer, mask; };
static void action_layout(void) { // glibc sets no SA_RESTORER, and does not say what is in its place
    struct raw a = {(uint64_t)(uintptr_t)looks_at_mask, SA_SIGINFO, ~0ULL, BIT(SIGUSR2)}, b;
    OK(syscall(SYS_rt_sigaction, SIGUSR1, &a, 0, 8) == 0, "rt_sigaction: %s", strerror(errno));
    kill(getpid(), SIGUSR1);
    OK(runs == 1, "%d runs", runs);
    OK(seen_mask == (BIT(SIGUSR1) | BIT(SIGUSR2)), "the mask in the handler is %llx", (unsigned long long)seen_mask);
    OK(mask_now() == 0, "and behind it %llx", (unsigned long long)mask_now());
    memset(&b, 0, sizeof b);
    syscall(SYS_rt_sigaction, SIGUSR1, 0, &b, 8);
    OK(b.handler == a.handler && b.flags == a.flags && b.mask == a.mask, "read back: %llx %llx %llx", (unsigned long long)b.handler,
       (unsigned long long)b.flags, (unsigned long long)b.mask);
    OK(syscall(SYS_rt_sigaction, SIGUSR1, &a, 0, 4) == -1 && errno == EINVAL, "4 bytes: %s", strerror(errno));
    OK(syscall(SYS_rt_sigaction, 0, 0, &b, 8) == -1 && errno == EINVAL, "signal 0: %s", strerror(errno));
    OK(syscall(SYS_rt_sigaction, SIGKILL, 0, &b, 8) == 0, "SIGKILL's can be read: %s", strerror(errno));
}

static char *room;
static volatile stack_t during, in_frame;
static volatile int change, change_errno, on_it;
static void on_the_side(int sig, siginfo_t *info, void *c) {
    char here_[16];
    stack_t s, next = {room, 0, 65536};
    on_it = (char *)here_ > room && (char *)here_ < room + 65536;
    altstack(0, &s);
    during = s;
    in_frame = ((ucontext_t *)c)->uc_stack;
    change = altstack(&next, 0);
    change_errno = errno;
    note(sig, info, c);
}
static void alternate_stack(void) {
    stack_t s = {0}, old;
    room = mmap(0, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    OK(altstack(0, &old) == 0 && old.ss_flags == SS_DISABLE, "at first: flags %x", old.ss_flags);
    s.ss_sp = room;
    s.ss_size = 65536;
    s.ss_flags = 5;
    OK(altstack(&s, 0) == -1 && errno == EINVAL, "flags 5: %s", strerror(errno));
    s.ss_flags = 0;
    s.ss_size = 1000;
    OK(altstack(&s, 0) == -1 && errno == ENOMEM, "1000 bytes: %s", strerror(errno));
    s.ss_size = 65536;
    s.ss_flags = SS_ONSTACK; // (old programs say so)
    OK(altstack(&s, &old) == 0, "SS_ONSTACK: %s", strerror(errno));
    s.ss_flags = 0;
    OK(altstack(&s, &old) == 0 && old.ss_flags == 0 && old.ss_sp == room, "set: flags %x", old.ss_flags);
    on(SIGUSR1, on_the_side, SA_ONSTACK, 0);
    kill(getpid(), SIGUSR1);
    OK(runs == 1 && on_it, "the handler does not run on it");
    OK(during.ss_flags == SS_ONSTACK && during.ss_sp == room, "on it: flags %x", during.ss_flags);
    OK(change == -1 && change_errno == EPERM, "changed while on it: %d", change);
    OK(in_frame.ss_sp == room && in_frame.ss_size == 65536 && in_frame.ss_flags == 0, "uc_stack: %p %lx %x", in_frame.ss_sp,
       (long)in_frame.ss_size, in_frame.ss_flags);
    // Put away while a handler is on it, and there again behind it.
    s.ss_flags = (int)SS_AUTODISARM;
    OK(altstack(&s, 0) == 0, "SS_AUTODISARM: %s", strerror(errno));
    s.ss_flags = 0;
    kill(getpid(), SIGUSR1);
    OK(runs == 2 && on_it && during.ss_flags == SS_DISABLE && change == 0, "disarmed: on it %d, flags %x, change %d", on_it,
       during.ss_flags, change);
    altstack(0, &old);
    OK((unsigned)old.ss_flags == SS_AUTODISARM && old.ss_sp == room && old.ss_size == 65536, "behind it: flags %x size %lx",
       old.ss_flags, (long)old.ss_size);
    // A child of vfork() has it, a thread has not.
    static volatile int child_flags;
    s.ss_flags = 0;
    altstack(&s, 0);
    const pid_t p = vfork();
    if (p == 0) {
        stack_t t;
        altstack(0, &t);
        child_flags = t.ss_flags;
        _exit(0);
    }
    waitpid(p, 0, 0);
    OK(child_flags == 0, "after vfork(): flags %x", child_flags);
    s.ss_flags = SS_DISABLE;
    OK(altstack(&s, 0) == 0 && altstack(0, &old) == 0 && old.ss_flags == SS_DISABLE && old.ss_size == 0, "taken away: flags %x",
       old.ss_flags);
}

static volatile uint64_t chain[2], interrupted[2];
__attribute__((noinline)) static void walks(int sig, siginfo_t *info, void *c) {
    const uint64_t *mine = __builtin_frame_address(0), *next = (const uint64_t *)mine[0];
    const mcontext_t *m = &((ucontext_t *)c)->uc_mcontext;
    chain[0] = next[0];
    chain[1] = next[1];
    interrupted[0] = m->regs[29];
    interrupted[1] = m->regs[30];
    note(sig, info, c);
}
static void frame_record(void) {
    on(SIGUSR1, walks, 0, 0);
    kill(getpid(), SIGUSR1);
    OK(runs == 1 && chain[0] == interrupted[0] && chain[1] == interrupted[1] && chain[0] != 0, "%llx %llx, not %llx %llx",
       (unsigned long long)chain[0], (unsigned long long)chain[1], (unsigned long long)interrupted[0], (unsigned long long)interrupted[1]);
    int st = 0;
    pid_t p = child();
    if (p == 0) { // nothing to return to
        __asm__ volatile("mov x9, #16\n mov sp, x9\n mov x8, #139\n svc #0\n" ::: "x8", "x9", "memory");
        _exit(1);
    }
    OK(ends(p, &st, 3000) && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV, "rt_sigreturn from nowhere: %x", st);
}

// ---- stop and continue --------------------------------------------------------------------
static void *sleeps(void *x) {
    other = tid();
    *(volatile pid_t *)x = other;
    for (;;) nap(100000);
}
static void stop_and_continue(void) {
    volatile pid_t *const shared = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    volatile long *const count = (volatile long *)(shared + 16);
    int st = 0;
    pid_t p = child();
    if (p == 0) {
        pthread_t t;
        pthread_create(&t, 0, sleeps, (void *)shared);
        for (;;) { ++*count; }
    }
    OK(UNTIL(shared[0] != 0 && *count > 0, 3000), "it does not begin");
    syscall(SYS_tgkill, p, shared[0], SIGSTOP); // for the thread that sleeps, but it stops all
    OK(UNTIL(waitpid(p, &st, WNOHANG | WUNTRACED) == p, 3000) && WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP, "a thread's SIGSTOP: %x", st);
    nap(30000);
    long was = *count;
    nap(50000);
    OK(*count == was, "the other thread goes on counting");
    kill(p, SIGCONT);
    OK(UNTIL(waitpid(p, &st, WNOHANG | WCONTINUED) == p, 3000) && WIFCONTINUED(st), "SIGCONT: %x", st);
    OK(UNTIL(*count != was, 3000), "it does not go on");
    // SIGTERM is taken when it continues, SIGKILL at once.
    kill(p, SIGSTOP);
    OK(UNTIL(waitpid(p, &st, WNOHANG | WUNTRACED) == p, 3000), "it does not stop again");
    kill(p, SIGTERM);
    nap(50000);
    OK(waitpid(p, &st, WNOHANG) == 0, "SIGTERM ends a stopped process: %x", st);
    kill(p, SIGCONT);
    OK(ends(p, &st, 3000) && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM, "and then: %x", st);
    p = child();
    if (p == 0) for (;;) pause();
    kill(p, SIGSTOP);
    UNTIL(waitpid(p, &st, WNOHANG | WUNTRACED) == p, 3000);
    kill(p, SIGKILL);
    OK(ends(p, &st, 3000) && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, "SIGKILL to a stopped one: %x", st);
    // Each takes the other's place.
    on(SIGCONT, note, 0, 0);
    mask(SIG_BLOCK, BIT(SIGTSTP) | BIT(SIGTTIN) | BIT(SIGCONT));
    kill(getpid(), SIGTSTP);
    syscall(SYS_tkill, tid(), SIGTTIN);
    kill(getpid(), SIGCONT);
    OK(waiting() == BIT(SIGCONT), "after SIGCONT: %llx", (unsigned long long)waiting());
    kill(getpid(), SIGTSTP);
    OK(waiting() == BIT(SIGTSTP), "after SIGTSTP: %llx", (unsigned long long)waiting());
    kill(getpid(), SIGCONT);
}

// The parent of a process hears that it has stopped when all of its threads have, whatever the first one does. (It used to
// hear of it when the first had: another one went on for a moment, and SIGTERM ended a "stopped" process.)
static void *counts(void *n) { for (;;) ++*(volatile long *)n; }
static void *comes_and_goes(void *n) { ++*(volatile long *)n; return 0; }
static void stopped_altogether(void) {
    volatile long *const n = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    static const char *const first[] = {"sleeps", "has ended", "makes threads"};
    for (int kind = 0; kind < 3; ++kind) {
        int st = 0, early = 0, round;
        n[0] = n[8] = n[16] = 0;
        const pid_t p = child();
        if (p == 0) {
            pthread_t t;
            for (int i = 0; i < 2; ++i) pthread_create(&t, 0, counts, (void *)(n + 8 * i));
            if (kind == 1) pthread_exit(0);
            while (kind == 2) if (pthread_create(&t, 0, comes_and_goes, (void *)(n + 16)) == 0) pthread_join(t, 0);
            for (;;) pause();
        }
        const int moves = UNTIL(n[0] != 0 && n[8] != 0 && (kind != 2 || n[16] != 0), 3000);
        OK(moves, "it does not begin: its first thread %s", first[kind]);
        for (round = 0; moves && round < 40; ++round) {
            kill(p, SIGSTOP);
            if (waitpid(p, &st, WUNTRACED) != p || !WIFSTOPPED(st) || WSTOPSIG(st) != SIGSTOP) break;
            const long a = n[0], b = n[8], c = n[16];
            nap(1500);
            early += n[0] != a || n[8] != b || n[16] != c;
            kill(p, SIGCONT);
            if (waitpid(p, &st, WCONTINUED) != p || !WIFCONTINUED(st)) break;
            if (!UNTIL(n[0] != a && n[8] != b && (kind != 2 || n[16] != c), 3000)) break;
        }
        OK(round == 40, "its first thread %s: round %d, status %x", first[kind], round, st);
        OK(early == 0, "its first thread %s: %d times something still ran when it was said to have stopped", first[kind], early);
        kill(p, SIGSTOP);
        kill(p, SIGKILL);
        do st = 0; while (waitpid(p, &st, WUNTRACED) == p && WIFSTOPPED(st));
        OK(WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, "its first thread %s: at the end %x", first[kind], st);
    }
}

// Stopped in the middle of a call, for a terminal that is another group's. The call begins again when the process goes
// on, but what has been sent to it in the meantime comes first. (The call came first and stopped it once more: SIGTERM
// and SIGCONT to a job in the background, and it was still there.)
static volatile int *told;
static void tells(int sig, siginfo_t *info, void *c) { (void)sig; (void)info; (void)c; ++*told; }
static int uses_terminal(int how, int t) {
    char c;
    struct termios now;
    if (how == 0) return (int)read(t, &c, 1);
    if (how == 1) return tcgetattr(t, &now) | tcsetattr(t, TCSANOW, &now);
    return (int)write(t, "x", 1);
}
static void has_no_turn(void) {
    static const char *const what[] = {"read", "tcsetattr", "write"};
    static const char *const sent[] = {"SIGTERM", "one with a handler", "one with SA_RESTART"};
    struct termios mode;
    char name[64];
    const int m = posix_openpt(O_RDWR | O_NOCTTY);
    setsid();
    OK(m >= 0 && grantpt(m) == 0 && unlockpt(m) == 0 && ptsname_r(m, name, sizeof name) == 0, "no terminal: %s", strerror(errno));
    const int t = open(name, O_RDWR | O_NOCTTY);
    OK(t >= 0 && ioctl(t, TIOCSCTTY, 0) == 0 && tcgetattr(t, &mode) == 0, "not ours: %s", strerror(errno));
    mode.c_lflag |= TOSTOP;
    OK(tcsetattr(t, TCSANOW, &mode) == 0, "TOSTOP: %s", strerror(errno));
    for (int i = 0; i < 9 && !bad; ++i) {
        const int how = i / 3, kind = i % 3, stop = how == 0 ? SIGTTIN : SIGTTOU;
        int st = 0;
        *told = 0;
        const pid_t p = child();
        if (p == 0) {
            setpgid(0, 0);
            if (kind != 0) on(SIGUSR1, tells, kind == 2 ? SA_RESTART : 0, 0);
            const int r = uses_terminal(how, t), why = errno;
            _exit(r == -1 && why == EINTR && *told == 1 ? 7 : 8);
        }
        OK(UNTIL(waitpid(p, &st, WNOHANG | WUNTRACED) == p, 3000) && WIFSTOPPED(st) && WSTOPSIG(st) == stop, "%s in the background: %x", what[how], st);
        kill(-p, kind == 0 ? SIGTERM : SIGUSR1);
        nap(20000);
        OK(waitpid(p, &st, WNOHANG | WUNTRACED) == 0 && *told == 0, "%s, %s: it has not waited: %x", what[how], sent[kind], st);
        st = 0;
        kill(-p, SIGCONT);
        OK(UNTIL(waitpid(p, &st, WNOHANG | WUNTRACED) == p, 3000), "%s, %s: nothing happens when it goes on", what[how], sent[kind]);
        if (kind == 0) OK(WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM, "%s, SIGTERM and SIGCONT: %x", what[how], st);
        if (kind == 1) OK(WIFEXITED(st) && WEXITSTATUS(st) == 7, "%s, a handler: %x, it ran %d times", what[how], st, *told);
        if (kind == 2) OK(WIFSTOPPED(st) && WSTOPSIG(st) == stop && *told == 1, "%s, and once more: %x, the handler ran %d times", what[how], st, *told);
        if (WIFSTOPPED(st) || bad) {
            kill(p, SIGKILL);
            waitpid(p, &st, 0);
        }
    }
}
static void no_turn(void) {
    int st = 0;
    told = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    const pid_t leader = child(); // (of a session with that terminal)
    if (leader == 0) {
        has_no_turn();
        if (bad) printf("  (%s)\n", said);
        fflush(stdout);
        _exit(bad != 0);
    }
    OK(ends(leader, &st, 19000) && st == 0, "%x", st);
}

// ---- who may send, and to whom ------------------------------------------------------------
static pid_t as(uid_t r, uid_t e, uid_t s, volatile int *ready) {
    const pid_t p = child();
    if (p == 0) {
        if (setresuid(r, e, s) != 0) _exit(9);
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        *ready = 1;
        for (;;) nap(1000000);
    }
    UNTIL(*ready, 3000);
    *ready = 0;
    return p;
}
static int asks(uid_t who, pid_t p, int sig) { // errno of kill(p, sig) by `who`
    const pid_t c = child();
    int st = 0;
    if (c == 0) {
        if (setresuid(who, who, who) != 0) _exit(99);
        _exit(kill(p, sig) == 0 ? 0 : errno);
    }
    waitpid(c, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
static void who_may(void) {
    volatile int *const ready = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    const pid_t a = as(1000, 1000, 1001, ready), b = as(1000, 1001, 1000, ready);
    int e;
    OK((e = asks(1001, a, 0)) == 0, "its saved user: %s", strerror(e));
    OK((e = asks(1000, a, 0)) == 0, "its real user: %s", strerror(e));
    OK((e = asks(1002, a, 0)) == EPERM, "a stranger: %s", strerror(e));
    OK((e = asks(1001, b, 0)) == EPERM, "its effective user alone: %s", strerror(e));
    OK((e = asks(1002, a, SIGCONT)) == 0, "SIGCONT in one session: %s", strerror(e));
    OK((e = asks(1002, a, SIGTERM)) == EPERM, "SIGTERM in one session: %s", strerror(e));
    OK((e = asks(1002, a, 65)) == EINVAL, "signal 65: %s", strerror(e));
    kill(a, SIGKILL);
    kill(b, SIGKILL);
    siginfo_t info;
    OK(waitid(P_PID, (id_t)a, &info, WEXITED | WNOWAIT) == 0 && kill(a, SIGTERM) == 0, "a zombie: %s", strerror(errno));
    waitpid(a, 0, 0);
    waitpid(b, 0, 0);
    OK(kill(a, 0) == -1 && errno == ESRCH, "nobody: %s", strerror(errno));
    OK(kill(INT_MIN, 0) == -1 && errno == ESRCH, "kill(INT_MIN): %s", strerror(errno));
    OK(syscall(SYS_tkill, 0, 0) == -1 && errno == EINVAL, "tkill(0): %s", strerror(errno));
    OK(syscall(SYS_tgkill, 0, tid(), 0) == -1 && errno == EINVAL, "tgkill(0, ..): %s", strerror(errno));
    OK(syscall(SYS_tgkill, getppid(), tid(), 0) == -1 && errno == ESRCH, "tgkill in another process: %s", strerror(errno));
    // sigqueue(): signal 0 asks, and nobody may pretend to be kill() or the kernel.
    memset(&info, 0, sizeof info);
    info.si_code = SI_QUEUE;
    OK(syscall(SYS_rt_sigqueueinfo, getppid(), 0, &info) == 0, "sigqueue(0): %s", strerror(errno));
    OK(syscall(SYS_rt_sigqueueinfo, a, 0, &info) == -1 && errno == ESRCH, "sigqueue(0) to nobody: %s", strerror(errno));
    info.si_code = SI_USER;
    OK(syscall(SYS_rt_sigqueueinfo, getppid(), 0, &info) == -1 && errno == EPERM, "as kill(): %s", strerror(errno));
    info.si_code = SI_TKILL;
    OK(syscall(SYS_rt_sigqueueinfo, getppid(), 0, &info) == -1 && errno == EPERM, "as tkill(): %s", strerror(errno));
}

// A pid namespace of its own: kill(-1) reaches everybody, and must not do so outside.
static int first_process(int say) {
    int st = 0, r = 0;
    pid_t c[2];
    if (getpid() != 1) return 100;
    if (kill(-1, SIGKILL) != -1 || errno != ESRCH) r |= 1; // there is nobody but itself
    for (int i = 0; i < 2; i++) { c[i] = child(); if (c[i] == 0) for (;;) pause(); }
    if (kill(-1, SIGKILL) != 0) r |= 2;
    for (int i = 0; i < 2; i++) {
        if (!ends(c[i], &st, 3000) || !WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) r |= 4;
        kill(c[i], SIGKILL);
    }
    // What it has no handler for does nothing to it, not even SIGKILL from inside.
    const pid_t p = child();
    if (p == 0) { kill(1, SIGTERM); kill(1, SIGKILL); kill(1, SIGSTOP); _exit(kill(1, 0) != 0); }
    if (waitpid(p, &st, 0) != p || st != 0) r |= 8;
    raise(SIGTERM);
    kill(getpid(), SIGKILL);
    (void)!write(say, &r, sizeof r);
    // From outside: SIGTERM does nothing either, and whoever that is has no number here.
    on(SIGUSR1, note, 0, 0);
    r = 0;
    if (!UNTIL(runs == 1, 3000)) r |= 1;
    if (runs && (last.si_pid != 0 || last.si_code != SI_USER)) r |= 2;
    (void)!write(say, &r, sizeof r);
    for (;;) pause();
}
static void first_of_a_namespace(void) {
    int to[2], r = -1, st = 0;
    if (pipe(to) != 0 || unshare(CLONE_NEWPID) != 0) { wrong("unshare: %s", strerror(errno)); return; }
    fcntl(to[0], F_SETFL, O_NONBLOCK);
    on(SIGUSR2, note, 0, 0);
    const pid_t p = fork();
    if (p == 0) { alarm(0); _exit(first_process(to[1])); }
    OK(UNTIL(read(to[0], &r, sizeof r) == sizeof r, 8000) && r == 0, "inside: %x", r);
    nap(20000);
    kill(p, SIGTERM);
    nap(20000);
    kill(p, SIGUSR1);
    r = -1;
    OK(UNTIL(read(to[0], &r, sizeof r) == sizeof r, 8000) && r == 0, "SIGUSR1 from outside: %x", r);
    OK(waitpid(p, &st, WNOHANG) == 0, "SIGTERM from outside ends it: %x", st);
    kill(p, SIGKILL);
    OK(ends(p, &st, 3000) && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL, "SIGKILL from outside: %x", st);
}
static void what_is_known(void) {
    // kill() from a child.
    const pid_t c = child();
    on(SIGUSR1, note, 0, 0);
    if (c == 0) { if (setresuid(1000, 0, 0) == 0) kill(getppid(), SIGUSR1); _exit(0); }
    OK(UNTIL(runs == 1, 3000) && last.si_code == SI_USER && last.si_pid == c && last.si_uid == 1000, "kill(): code %d pid %d (%d) uid %d",
       last.si_code, last.si_pid, c, (int)last.si_uid);
    waitpid(c, 0, 0);
    // Ctrl-C comes from the kernel.
    const int m = posix_openpt(O_RDWR | O_NOCTTY);
    int to[2], st = 0;
    if (m < 0 || pipe(to) != 0) { wrong("no terminal: %s", strerror(errno)); return; }
    grantpt(m);
    unlockpt(m);
    const pid_t p = child();
    if (p == 0) {
        setsid();
        const int s = open(ptsname(m), O_RDWR);
        ioctl(s, TIOCSCTTY, 0);
        runs = 0;
        on(SIGINT, note, 0, 0);
        (void)!write(to[1], "x", 1);
        UNTIL(runs == 1, 3000);
        _exit(runs != 1 ? 1 : last.si_code != 0x80 ? 2 : last.si_pid != 0 ? 3 : 0);
    }
    char x;
    (void)!read(to[0], &x, 1);
    (void)!write(m, "\003", 1);
    waitpid(p, &st, 0);
    OK(st == 0, "Ctrl-C: %x", st);
    close(m);
}

// ---- in time -------------------------------------------------------------------------------
static volatile long *times;
static void when(int sig) { (void)sig; times[1] = now_us(); }
static int by_size(const void *a, const void *b) { return *(const long *)a < *(const long *)b ? -1 : *(const long *)a > *(const long *)b; }
static void at_once(void) { // one that computes on another CPU hears of it before its next tick
    if (sysconf(_SC_NPROCESSORS_ONLN) < 2) return;
    times = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    const pid_t p = child();
    if (p == 0) { signal(SIGUSR1, when); times[0] = 1; for (;;) { ++times[2]; } }
    UNTIL(times[0], 3000);
    long took[41];
    for (int i = 0; i < 41; i++) {
        nap(3000 + 137 * i);
        times[1] = 0;
        const long sent = now_us();
        kill(p, SIGUSR1);
        while (times[1] == 0 && now_us() < sent + 100000) {}
        took[i] = times[1] ? times[1] - sent : 100000;
    }
    kill(p, SIGKILL);
    waitpid(p, 0, 0);
    qsort(took, 41, sizeof took[0], by_size);
    OK(took[20] < 2500, "half of them take more than %ld us", took[20]);
}

// ---------------------------------------------------------------------------------------------
static const struct { const char *name; void (*run)(void); } cases[] = {
    {"whoever unblocks it takes it", whoever_unblocks}, {"a thread that waits for it", a_thread_that_waits},
    {"a thread's own and the process's", own_and_shared}, {"handed on when the taker blocks it", handed_on},
    {"left by a thread that ends", after_a_thread}, {"what waits, and in which order", order_and_pending},
    {"rt_sigprocmask", mask_call}, {"ignored and blocked", ignored}, {"rt_sigaction without a restorer", action_layout},
    {"the alternate stack", alternate_stack}, {"the frame", frame_record}, {"stop and continue", stop_and_continue},
    {"stopped altogether", stopped_altogether}, {"stopped for a terminal", no_turn},
    {"who may send", who_may}, {"the first process of a namespace", first_of_a_namespace},
    {"what is known of the sender", what_is_known}, {"at once on another CPU", at_once},
};

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "after-exec") == 0) _exit(waiting() == (BIT(SIGUSR1) | BIT(SIGUSR2)) ? 0 : 1);
    const int n = (int)(sizeof cases / sizeof cases[0]);
    int failed = 0;
    setvbuf(stdout, 0, _IOLBF, 0);
    for (int i = 0; i <= n; i++) {
        const char *name = i < n ? cases[i].name : "over an exec";
        fflush(stdout);
        const long began = now_us();
        const pid_t p = fork();
        if (p == 0) {
            alarm(60);
            if (i < n) cases[i].run();
            else over_exec(argv[0]);
            if (bad) printf("  WRONG %s: %s\n", name, said);
            fflush(stdout);
            _exit(bad != 0);
        }
        int st = 0;
        while (waitpid(p, &st, 0) != p) {}
        if (st != 0) {
            failed++;
            if (!WIFEXITED(st) || i == n) printf("  WRONG %s: ends with %x\n", name, st);
        } else {
            printf("  ok %s (%ld ms)\n", name, (now_us() - began) / 1000);
        }
    }
    printf("SIGSHARE %s cases=%d wrong=%d\n", failed ? "FAIL" : "PASS", n + 1, failed);
    return failed != 0;
}
