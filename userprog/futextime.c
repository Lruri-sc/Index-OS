/* futex(2) timeouts, argument checks, bitsets and signal interruption.
 * Linux v6.12 kernel/futex/syscalls.c + waitwake.c, arch/arm64/kernel/signal.c:
 *  - FUTEX_WAIT takes a RELATIVE timeout, FUTEX_WAIT_BITSET an ABSOLUTE one
 *    (CLOCK_MONOTONIC, or CLOCK_REALTIME with FUTEX_CLOCK_REALTIME); when it
 *    runs out the call returns ETIMEDOUT.
 *  - The timeout is read and validated first (EFAULT / EINVAL), then the
 *    FUTEX_CLOCK_REALTIME / command check (ENOSYS), a zero bitset (EINVAL), an
 *    unaligned word (EINVAL), and only then the value comparison (EAGAIN).
 *  - FUTEX_WAKE_BITSET wakes only waiters whose bitset intersects.
 *  - A signal handler interrupting a wait: EINTR, except that a wait WITHOUT a
 *    timeout is restarted when the handler has SA_RESTART. A wait WITH a
 *    timeout always fails with EINTR (ERESTART_RESTARTBLOCK).
 *  - Stop + continue (no handler) resumes the wait with its ORIGINAL deadline.
 *  - FUTEX_WAKE cannot block and never fails with EINTR: a signal pending when
 *    it is called must not turn it into a wake that never happened.
 * https://github.com/torvalds/linux/blob/v6.12/kernel/futex/syscalls.c
 * https://github.com/torvalds/linux/blob/v6.12/kernel/futex/waitwake.c
 *
 * Every case runs in its own forked process under an external deadline (a
 * kernel that ignores the timeout hangs here). Success marker: FUTEXTIME PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define FUTEX_WAIT_BITSET 9
#define FUTEX_WAKE_BITSET 10
#define FUTEX_CLOCK_REALTIME 256

static long sc(long n, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}
static long futex(void *uaddr, int op, uint32_t val, const struct timespec *to, uint32_t val3) {
    return sc(SYS_futex, (long)uaddr, op, val, (long)to, 0, val3);
}
static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}
static void nap_ms(long ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000L};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}
static struct timespec after_ms(clockid_t clk, long ms) {
    struct timespec t;
    clock_gettime(clk, &t);
    t.tv_sec += ms / 1000;
    t.tv_nsec += ms % 1000 * 1000000L;
    if (t.tv_nsec >= 1000000000L) { t.tv_sec++; t.tv_nsec -= 1000000000L; }
    return t;
}

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

/* A word that forked processes share (the physical-key path); the private-key
 * path is covered by the thread cases. */
static _Atomic uint32_t *shared_word(void) {
    void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

/* ---- 1. a relative timeout runs out ---------------------------------------- */
static int case_relative_timeout(void) {
    _Atomic uint32_t word = 0;
    struct timespec to = {0, 150 * 1000000L};
    const long t0 = now_ms();
    const long r = futex(&word, FUTEX_WAIT, 0, &to, 0);
    const long dt = now_ms() - t0;
    printf("    150 ms wait returned %ld after %ld ms\n", r, dt);
    CHECK(r == -ETIMEDOUT, "result %ld, want ETIMEDOUT", r);
    CHECK(dt >= 149 && dt < 1500, "elapsed %ld ms", dt);
    struct timespec zero = {0, 0};
    const long t1 = now_ms();
    const long r0 = futex(&word, FUTEX_WAIT, 0, &zero, 0);
    const long dt0 = now_ms() - t1;
    printf("    zero timeout returned %ld after %ld ms\n", r0, dt0);
    CHECK(r0 == -ETIMEDOUT && dt0 < 500, "zero timeout: %ld after %ld ms", r0, dt0);
    return g_wrong;
}

/* ---- 2. what is checked before the value ----------------------------------- */
static int case_argument_checks(void) {
    _Atomic uint32_t word[2] = {5, 5};
    struct timespec ok = {0, 50 * 1000000L}, big = {0, 1000000000L}, neg = {-1, 0};
    /* The value does not match in any of these: only the argument can decide. */
    const long a = futex(&word[0], FUTEX_WAIT, 0, &ok, 0);
    const long b = futex(&word[0], FUTEX_WAIT, 0, &big, 0);
    const long c = futex(&word[0], FUTEX_WAIT, 0, &neg, 0);
    const long d = futex(&word[0], FUTEX_WAIT, 0, (const struct timespec *)1, 0);
    const long e = futex(&word[0], FUTEX_WAIT | FUTEX_CLOCK_REALTIME, 0, &ok, 0);
    const long f = futex(&word[0], FUTEX_WAIT_BITSET, 0, NULL, 0);
    const long g = futex(&word[0], FUTEX_WAKE_BITSET, 1, NULL, 0);
    const long h = futex((char *)&word[0] + 1, FUTEX_WAIT, 0, &ok, 0);
    const long i = futex((char *)&word[0] + 2, FUTEX_WAKE, 1, NULL, 0);
    const long j = futex(&word[0], FUTEX_WAIT_BITSET, 0, &ok, 0xffffffffu);
    printf("    mismatch %ld; nsec=1e9 %ld; sec=-1 %ld; bad pointer %ld; REALTIME+WAIT %ld;\n"
           "    zero bitset wait %ld wake %ld; unaligned wait %ld wake %ld; bitset mismatch %ld\n",
           a, b, c, d, e, f, g, h, i, j);
    CHECK(a == -EAGAIN, "value mismatch returned %ld", a);
    CHECK(b == -EINVAL, "tv_nsec = 1e9 returned %ld", b);
    CHECK(c == -EINVAL, "tv_sec = -1 returned %ld", c);
    CHECK(d == -EFAULT, "unreadable timeout returned %ld", d);
    CHECK(e == -ENOSYS, "FUTEX_CLOCK_REALTIME with FUTEX_WAIT returned %ld", e);
    CHECK(f == -EINVAL && g == -EINVAL, "zero bitset returned %ld / %ld", f, g);
    CHECK(h == -EINVAL && i == -EINVAL, "unaligned word returned %ld / %ld", h, i);
    CHECK(j == -EAGAIN, "FUTEX_WAIT_BITSET value mismatch returned %ld", j);
    return g_wrong;
}

/* ---- 3. a wake before the deadline ------------------------------------------ */
static int case_wake_beats_deadline(void) {
    _Atomic uint32_t *w = shared_word();
    if (w == NULL) return 2;
    pid_t c = fork();
    if (c == 0) {
        nap_ms(120);
        atomic_store(w, 1);
        futex(w, FUTEX_WAKE, 1, NULL, 0);
        _exit(0);
    }
    struct timespec to = {5, 0};
    const long t0 = now_ms();
    const long r = futex(w, FUTEX_WAIT, 0, &to, 0);
    const long dt = now_ms() - t0;
    printf("    woken wait returned %ld after %ld ms (deadline 5000)\n", r, dt);
    CHECK(r == 0, "result %ld, want 0", r);
    CHECK(dt >= 100 && dt < 2500, "elapsed %ld ms", dt);
    int st;
    waitpid(c, &st, 0);
    /* The woken call's deadline must be gone: a later untimed wait must not
     * time out on it. Woken again after 300 ms; the old deadline has no say. */
    atomic_store(w, 0);
    c = fork();
    if (c == 0) {
        nap_ms(300);
        atomic_store(w, 1);
        futex(w, FUTEX_WAKE, 1, NULL, 0);
        _exit(0);
    }
    const long t1 = now_ms();
    const long r2 = futex(w, FUTEX_WAIT, 0, NULL, 0);
    const long dt2 = now_ms() - t1;
    printf("    following untimed wait returned %ld after %ld ms\n", r2, dt2);
    CHECK(r2 == 0 && dt2 >= 280, "untimed wait: %ld after %ld ms", r2, dt2);
    waitpid(c, &st, 0);
    return g_wrong;
}

/* ---- 4. absolute deadlines --------------------------------------------------- */
static int case_absolute_deadline(void) {
    _Atomic uint32_t word = 0;
    /* (Read before the deadline is made: this program may stand still in between.) */
    long t0 = now_ms();
    struct timespec at = after_ms(CLOCK_MONOTONIC, 150);
    const long r1 = futex(&word, FUTEX_WAIT_BITSET, 0, &at, 0xffffffffu);
    const long d1 = now_ms() - t0;
    t0 = now_ms();
    at = after_ms(CLOCK_REALTIME, 150);
    const long r2 = futex(&word, FUTEX_WAIT_BITSET | FUTEX_CLOCK_REALTIME, 0, &at, 0xffffffffu);
    const long d2 = now_ms() - t0;
    clock_gettime(CLOCK_MONOTONIC, &at);
    at.tv_sec -= 1; /* already in the past */
    t0 = now_ms();
    const long r3 = futex(&word, FUTEX_WAIT_BITSET, 0, &at, 0xffffffffu);
    const long d3 = now_ms() - t0;
    printf("    monotonic +150: %ld after %ld ms; realtime +150: %ld after %ld ms; past: %ld after %ld ms\n",
           r1, d1, r2, d2, r3, d3);
    CHECK(r1 == -ETIMEDOUT && d1 >= 149 && d1 < 1500, "monotonic deadline: %ld after %ld ms", r1, d1);
    CHECK(r2 == -ETIMEDOUT && d2 >= 149 && d2 < 1500, "realtime deadline: %ld after %ld ms", r2, d2);
    CHECK(r3 == -ETIMEDOUT && d3 < 500, "past deadline: %ld after %ld ms", r3, d3);
    return g_wrong;
}

/* ---- 5. bitsets --------------------------------------------------------------- */
static int case_bitsets(void) {
    _Atomic uint32_t *w = shared_word();
    if (w == NULL) return 2;
    pid_t kid[2];
    for (int i = 0; i < 2; ++i) {
        kid[i] = fork();
        if (kid[i] == 0) {
            struct timespec at = after_ms(CLOCK_MONOTONIC, 4000);
            const long r = futex(w, FUTEX_WAIT_BITSET, 0, &at, i == 0 ? 0x1u : 0x2u);
            _exit(r == 0 ? 10 : r == -ETIMEDOUT ? 11 : 12);
        }
    }
    nap_ms(200); /* both are parked */
    const long none = futex(w, FUTEX_WAKE_BITSET, 8, NULL, 0x4u);
    const long second = futex(w, FUTEX_WAKE_BITSET, 8, NULL, 0x2u);
    int st1 = 0;
    waitpid(kid[1], &st1, 0);
    const long any = futex(w, FUTEX_WAKE, 8, NULL, 0);
    int st0 = 0;
    waitpid(kid[0], &st0, 0);
    printf("    wake 0x4 -> %ld; wake 0x2 -> %ld (waiter 0x2 exit %d); FUTEX_WAKE -> %ld (waiter 0x1 exit %d)\n",
           none, second, WEXITSTATUS(st1), any, WEXITSTATUS(st0));
    CHECK(none == 0, "a disjoint bitset woke %ld", none);
    CHECK(second == 1 && WIFEXITED(st1) && WEXITSTATUS(st1) == 10, "bitset 0x2: woke %ld", second);
    CHECK(any == 1 && WIFEXITED(st0) && WEXITSTATUS(st0) == 10, "FUTEX_WAKE: woke %ld", any);
    return g_wrong;
}

/* ---- 6/7. signal handlers ------------------------------------------------------ */
static atomic_int g_handled;
static void on_usr1(int sig) { (void)sig; atomic_fetch_add(&g_handled, 1); }
static void handle_usr1(int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sa.sa_flags = flags;
    sigaction(SIGUSR1, &sa, NULL);
}
static pid_t signal_me_after(long ms) {
    const pid_t me = getpid();
    pid_t c = fork();
    if (c == 0) {
        nap_ms(ms);
        kill(me, SIGUSR1);
        _exit(0);
    }
    return c;
}
static int case_handler_timed(void) {
    _Atomic uint32_t word = 0;
    for (int restart = 0; restart < 2; ++restart) {
        handle_usr1(restart ? SA_RESTART : 0);
        atomic_store(&g_handled, 0);
        const pid_t s = signal_me_after(120);
        struct timespec to = {3, 0};
        const long t0 = now_ms();
        const long r = futex(&word, FUTEX_WAIT, 0, &to, 0);
        const long dt = now_ms() - t0;
        const int seen = atomic_load(&g_handled);
        printf("    timed wait, handler %s SA_RESTART: %ld after %ld ms, handler ran %d\n",
               restart ? "with" : "without", r, dt, seen);
        CHECK(r == -EINTR, "result %ld, want EINTR", r);
        CHECK(seen == 1, "the handler had run %d times when the wait returned", seen);
        CHECK(dt >= 100 && dt < 2000, "elapsed %ld ms", dt);
        int st;
        waitpid(s, &st, 0);
    }
    return g_wrong;
}
static int case_handler_untimed(void) {
    _Atomic uint32_t *w = shared_word();
    if (w == NULL) return 2;
    /* Without SA_RESTART: EINTR. */
    handle_usr1(0);
    atomic_store(&g_handled, 0);
    pid_t s = signal_me_after(120);
    long t0 = now_ms();
    const long r1 = futex(w, FUTEX_WAIT, 0, NULL, 0);
    const long d1 = now_ms() - t0;
    const int seen1 = atomic_load(&g_handled);
    int st;
    waitpid(s, &st, 0);
    /* With SA_RESTART: the handler runs and the wait goes on until it is woken. */
    handle_usr1(SA_RESTART);
    atomic_store(&g_handled, 0);
    s = signal_me_after(120);
    pid_t k = fork();
    if (k == 0) {
        nap_ms(450);
        atomic_store(w, 1);
        futex(w, FUTEX_WAKE, 1, NULL, 0);
        _exit(0);
    }
    t0 = now_ms();
    const long r2 = futex(w, FUTEX_WAIT, 0, NULL, 0);
    const long d2 = now_ms() - t0;
    const int seen2 = atomic_load(&g_handled);
    waitpid(s, &st, 0);
    waitpid(k, &st, 0);
    printf("    untimed wait: without SA_RESTART %ld after %ld ms (handler %d); "
           "with SA_RESTART %ld after %ld ms (handler %d)\n", r1, d1, seen1, r2, d2, seen2);
    CHECK(r1 == -EINTR && seen1 == 1, "without SA_RESTART: %ld, handler ran %d", r1, seen1);
    CHECK(r2 == 0 && seen2 == 1, "with SA_RESTART: %ld, handler ran %d", r2, seen2);
    CHECK(d2 >= 400, "the restarted wait returned after only %ld ms (woken at 450)", d2);
    return g_wrong;
}

/* ---- 8. stop + continue keep the deadline ------------------------------------- */
static int stop_continue(long timeout_ms, long stop_at, long cont_at, long lo, long hi) {
    _Atomic uint32_t *w = shared_word();
    int rep[2];
    if (w == NULL || pipe(rep)) return 2;
    pid_t c = fork();
    if (c == 0) {
        struct timespec to = {timeout_ms / 1000, timeout_ms % 1000 * 1000000L};
        const long t0 = now_ms();
        long out[2];
        out[0] = futex(w, FUTEX_WAIT, 0, &to, 0);
        out[1] = now_ms() - t0;
        write(rep[1], out, sizeof out);
        _exit(0);
    }
    close(rep[1]);
    nap_ms(stop_at);
    kill(c, SIGSTOP);
    int st = 0;
    waitpid(c, &st, WUNTRACED);
    const int stopped = WIFSTOPPED(st);
    nap_ms(cont_at - stop_at);
    kill(c, SIGCONT);
    long out[2] = {-999, -1};
    const int got = read(rep[0], out, sizeof out) == (ssize_t)sizeof out;
    waitpid(c, &st, 0);
    printf("    %ld ms wait, stopped %ld..%ld ms: %ld after %ld ms (stop seen %d)\n", timeout_ms,
           stop_at, cont_at, out[0], out[1], stopped);
    CHECK(got && stopped, "the waiter did not stop or report");
    CHECK(out[0] == -ETIMEDOUT, "result %ld, want ETIMEDOUT", out[0]);
    CHECK(out[1] >= lo && out[1] <= hi, "elapsed %ld ms, want %ld..%ld", out[1], lo, hi);
    close(rep[0]);
    return g_wrong;
}
static int case_stop_continue(void) {
    /* Continued before the deadline: it still ends at the deadline, not a full
     * timeout after the continue (that would be 250 + 600). */
    stop_continue(600, 100, 250, 590, 800);
    /* Continued after the deadline: it ends at once. */
    stop_continue(200, 60, 500, 480, 900);
    return g_wrong;
}

/* ---- 9. what programs see: the libc timed waits -------------------------------- */
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static sem_t g_sem, g_held;
static void *holder(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_mu);
    sem_post(&g_held);
    nap_ms(600);
    pthread_mutex_unlock(&g_mu);
    return NULL;
}
static int case_libc_timed_waits(void) {
    pthread_mutex_lock(&g_mu);
    long t0 = now_ms();
    struct timespec at = after_ms(CLOCK_REALTIME, 150);
    const int r1 = pthread_cond_timedwait(&g_cv, &g_mu, &at);
    const long d1 = now_ms() - t0;
    pthread_mutex_unlock(&g_mu);

    sem_init(&g_sem, 0, 0);
    t0 = now_ms();
    at = after_ms(CLOCK_REALTIME, 150);
    const int r2 = sem_timedwait(&g_sem, &at);
    const int e2 = errno;
    const long d2 = now_ms() - t0;

    sem_init(&g_held, 0, 0);
    pthread_t th;
    if (pthread_create(&th, NULL, holder, NULL) != 0) return 2;
    sem_wait(&g_held);
    t0 = now_ms();
    at = after_ms(CLOCK_REALTIME, 150);
    const int r3 = pthread_mutex_timedlock(&g_mu, &at);
    const long d3 = now_ms() - t0;
    if (r3 == 0) pthread_mutex_unlock(&g_mu);
    pthread_join(th, NULL);
    printf("    cond_timedwait %d after %ld ms; sem_timedwait %d/errno %d after %ld ms; "
           "mutex_timedlock %d after %ld ms\n", r1, d1, r2, e2, d2, r3, d3);
    CHECK(r1 == ETIMEDOUT && d1 >= 149 && d1 < 1500, "pthread_cond_timedwait: %d after %ld ms", r1, d1);
    CHECK(r2 == -1 && e2 == ETIMEDOUT && d2 >= 149 && d2 < 1500, "sem_timedwait: %d/%d after %ld ms",
          r2, e2, d2);
    CHECK(r3 == ETIMEDOUT && d3 >= 149 && d3 < 550, "pthread_mutex_timedlock: %d after %ld ms", r3, d3);

    /* sem_wait is interrupted by a handler installed without SA_RESTART. */
    handle_usr1(0);
    atomic_store(&g_handled, 0);
    const pid_t s = signal_me_after(120);
    t0 = now_ms();
    const int r4 = sem_wait(&g_sem);
    const int e4 = errno;
    const long d4 = now_ms() - t0;
    int st;
    waitpid(s, &st, 0);
    printf("    sem_wait under a handler: %d/errno %d after %ld ms\n", r4, e4, d4);
    CHECK(r4 == -1 && e4 == EINTR && atomic_load(&g_handled) == 1, "sem_wait: %d/errno %d", r4, e4);
    return g_wrong;
}

/* ---- 10. FUTEX_WAKE is never "interrupted" ------------------------------------ */
struct wake_shared { _Atomic uint32_t word; atomic_int spinning, armed; };
static int case_wake_not_interrupted(void) {
    struct wake_shared *sh = (struct wake_shared *)shared_word();
    if (sh == NULL) return 2;
    handle_usr1(0); /* no SA_RESTART: an interrupted call would fail with EINTR */
    atomic_store(&g_handled, 0);
    const pid_t me = getpid();
    const pid_t waiter = fork();
    if (waiter == 0) {
        long r;
        do r = futex(&sh->word, FUTEX_WAIT, 0, NULL, 0); while (r == -EINTR);
        _exit(r == 0 ? 0 : 3);
    }
    const pid_t sender = fork();
    if (sender == 0) {
        while (!atomic_load(&sh->spinning)) nap_ms(1);
        nap_ms(100);       /* the waiter is parked; the target spins in user mode */
        kill(me, SIGUSR1); /* pending for a task that is not in the kernel */
        atomic_store(&sh->armed, 1);
        _exit(0);
    }
    atomic_store(&sh->spinning, 1);
    while (!atomic_load(&sh->armed)) {} /* no system call until the signal has been sent */
    atomic_store(&sh->word, 1);
    const long r = futex(&sh->word, FUTEX_WAKE, 1, NULL, 0);
    int st = 0, reaped = 0;
    for (const long deadline = now_ms() + 3000; !reaped && now_ms() < deadline; nap_ms(5))
        reaped = waitpid(waiter, &st, WNOHANG) == waiter;
    printf("    FUTEX_WAKE with a signal pending returned %ld; waiter woke: %d; handler ran %d\n", r,
           reaped, atomic_load(&g_handled));
    CHECK(r == 1, "FUTEX_WAKE returned %ld", r);
    CHECK(reaped && WIFEXITED(st) && WEXITSTATUS(st) == 0, "the waiter was never woken");
    CHECK(atomic_load(&g_handled) == 1, "the handler ran %d times", atomic_load(&g_handled));
    if (!reaped) { kill(waiter, SIGKILL); waitpid(waiter, &st, 0); }
    waitpid(sender, &st, 0);
    return g_wrong;
}

struct tcase { const char *name; int (*run)(void); };
static int run_case(const struct tcase *t) {
    pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) {
        const int r = t->run();
        fflush(stdout);
        _exit(r);
    }
    const long deadline = now_ms() + 12000;
    int st = 0;
    for (;;) {
        const pid_t r = waitpid(c, &st, WNOHANG);
        if (r == c) break;
        if (r < 0 && errno != EINTR) { st = 0xdead00; break; }
        if (now_ms() > deadline) {
            kill(c, SIGKILL);
            waitpid(c, &st, 0);
            st = 0xdead01; /* the case hung */
            break;
        }
        nap_ms(10);
    }
    const int ok = st != 0xdead00 && st != 0xdead01 && WIFEXITED(st) && WEXITSTATUS(st) == 0;
    printf("  %s: %s status=%x\n", t->name, ok ? "ok" : "WRONG", st);
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct tcase cases[] = {
        {"a relative timeout runs out", case_relative_timeout},
        {"arguments are checked before the value", case_argument_checks},
        {"a wake beats the deadline and clears it", case_wake_beats_deadline},
        {"absolute deadlines on both clocks", case_absolute_deadline},
        {"bitsets select the waiters", case_bitsets},
        {"a handler ends a timed wait with EINTR", case_handler_timed},
        {"an untimed wait restarts only with SA_RESTART", case_handler_untimed},
        {"stop and continue keep the deadline", case_stop_continue},
        {"libc timed waits time out", case_libc_timed_waits},
        {"a pending signal does not swallow FUTEX_WAKE", case_wake_not_interrupted},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("FUTEXTIME %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
