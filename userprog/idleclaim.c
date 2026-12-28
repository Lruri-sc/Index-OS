/* An empty run queue must not hide the next runnable task.
 * Use smpsleep's 25 ms deadline check while the only peer is asleep, then
 * wake it through an eventfd. Check futex kicks with idlewake's busy sender
 * and exercise child publication, stop, continue and reap across idle gaps.
 * Success marker: IDLECLAIM PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { \
    printf("    WRONG line=%d errno=%d\n", __LINE__, errno); return 1; \
} } while (0)

static long now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000L + ts.tv_nsec / 1000;
}
static void idle_gap(void) {
    struct timespec ts = {0, 3000000L};
    while (nanosleep(&ts, &ts) && errno == EINTR) {}
}
static pid_t peer;
static int joined(int code) {
    int st;
    if (waitpid(peer, &st, 0) != peer) return 0;
    peer = 0;
    return WIFEXITED(st) && WEXITSTATUS(st) == code;
}

static int deadline(void) {
    enum { ROUNDS = 16 };
    int send = eventfd(0, 0), reply = eventfd(0, 0);
    CHECK(send >= 0 && reply >= 0);
    peer = fork();
    CHECK(peer >= 0);
    if (!peer) {
        alarm(60);
        for (uint64_t i = 1; i <= ROUNDS; ++i) {
            uint64_t x;
            if (read(send, &x, sizeof x) != sizeof x || x != i ||
                write(reply, &x, sizeof x) != sizeof x) _exit(2);
        }
        _exit(0);
    }
    int late = 0;
    long worst = 0;
    for (uint64_t i = 1; i <= ROUNDS; ++i) {
        struct pollfd p = {reply, POLLIN, 0};
        struct timespec ts = {0, 25000000L};
        idle_gap();
        long start = now_us();
        int r = ppoll(&p, 1, &ts, NULL);
        long us = now_us() - start;
        CHECK(r == 0 && !p.revents && us >= 25000);
        if (us >= 32000) ++late;
        if (us > worst) worst = us;
        uint64_t x;
        CHECK(write(send, &i, sizeof i) == sizeof i);
        CHECK(read(reply, &x, sizeof x) == sizeof x && x == i);
    }
    CHECK(joined(0));
    printf("    ppoll + eventfd rounds=%d worst=%ld late=%d\n", ROUNDS, worst, late);
    CHECK(late <= 2);
    return 0;
}

struct mailbox { int request, done; };
static int handoff(void) {
    enum { ROUNDS = 100 };
    const int smp = sysconf(_SC_NPROCESSORS_ONLN) > 1;
    struct mailbox *m = mmap(NULL, sizeof *m, PROT_READ | PROT_WRITE,
                              MAP_ANONYMOUS | MAP_SHARED, -1, 0);
    int ready[2];
    CHECK(m != MAP_FAILED && !pipe(ready));
    peer = fork();
    CHECK(peer >= 0);
    if (!peer) {
        alarm(60);
        close(ready[0]);
        for (int i = 1; i <= ROUNDS; ++i) {
            if (write(ready[1], "r", 1) != 1) _exit(2);
            while (__atomic_load_n(&m->request, __ATOMIC_ACQUIRE) == i - 1) {
                if (syscall(SYS_futex, &m->request, FUTEX_WAIT, i - 1, NULL, NULL, 0)
                    && errno != EAGAIN && errno != EINTR) _exit(3);
            }
            if (__atomic_load_n(&m->request, __ATOMIC_ACQUIRE) != i) _exit(4);
            __atomic_store_n(&m->done, i, __ATOMIC_RELEASE);
        }
        _exit(0);
    }
    close(ready[1]);
    int parked = 0, slow = 0;
    long worst = 0;
    for (int i = 1; i <= ROUNDS; ++i) {
        char b;
        CHECK(read(ready[0], &b, 1) == 1 && b == 'r');
        CHECK(__atomic_load_n(&m->done, __ATOMIC_ACQUIRE) == i - 1);
        idle_gap();
        long start = now_us();
        __atomic_store_n(&m->request, i, __ATOMIC_RELEASE);
        long r = syscall(SYS_futex, &m->request, FUTEX_WAKE, 1, NULL, NULL, 0);
        CHECK(r == 0 || r == 1);
        parked += r;
        if (!smp) continue;  /* the next pipe read or waitpid lets it run */
        while (__atomic_load_n(&m->done, __ATOMIC_ACQUIRE) != i) {
            CHECK(now_us() - start < 100000);
            for (volatile int j = 0; j < 50; ++j) {}
        }
        long us = now_us() - start;
        if (us >= 3000) ++slow;
        if (us > worst) worst = us;
    }
    CHECK(joined(0));
    CHECK(__atomic_load_n(&m->done, __ATOMIC_ACQUIRE) == ROUNDS);
    printf("    futex rounds=%d parked=%d busy=%d worst=%ld slow=%d\n",
           ROUNDS, parked, smp, worst, slow);
    CHECK(parked && slow <= ROUNDS / 10);
    return 0;
}

static int resume(void) {
    for (int i = 1; i <= 16; ++i) {
        idle_gap();
        peer = fork();
        CHECK(peer >= 0);
        if (!peer) {
            alarm(60);
            if (kill(getpid(), SIGSTOP)) _exit(99);
            _exit(i);
        }
        int st;
        CHECK(waitpid(peer, &st, WUNTRACED) == peer);
        if (WIFEXITED(st) || WIFSIGNALED(st)) peer = 0;
        CHECK(WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP);
        idle_gap();
        CHECK(kill(peer, SIGCONT) == 0 && joined(i));
    }
    return 0;
}

static int run(const char *name, int (*fn)(void)) {
    pid_t c = fork();
    if (c < 0) return 1;
    if (!c) {
        alarm(60);
        int r = fn();
        if (peer > 0) {
            kill(peer, SIGKILL);
            waitpid(peer, NULL, 0);
        }
        _exit(r);
    }
    int st = -1;
    int ok = waitpid(c, &st, 0) == c && WIFEXITED(st) && !WEXITSTATUS(st);
    printf("  %s: %s status=%x\n", name, ok ? "ok" : "WRONG", st);
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct { const char *name; int (*fn)(void); } cases[] = {
        {"deadline", deadline}, {"handoff", handoff}, {"resume", resume},
    };
    int ran = 0, bad = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(cases[i].name, argv[1])) continue;
        bad += run(cases[i].name, cases[i].fn);
        ++ran;
    }
    printf("IDLECLAIM %s cases=%d failures=%d\n", bad || !ran ? "FAIL" : "PASS", ran, bad);
    return bad || !ran;
}
