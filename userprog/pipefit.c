/* A pipe call that can go ahead does go ahead.
 *
 * A blocking read or write on a pipe first tries; when it would have to wait
 * it takes the scheduler lock, looks once more, and only then goes to sleep --
 * the other side may have acted on another CPU in between, and its wake-up
 * found nobody asleep yet. What that second look asks has to be the very
 * question the call itself asks:
 *
 *  - "room": the pipe is full and a writer wants to write ONE byte. The reader
 *    takes one byte and then does nothing more with the pipe. The writer has
 *    its room and must write, whatever instant the reader's byte left at.
 *    Index's second look asked "is there room for PIPE_BUF bytes?" (the poll()
 *    question): a reader that took its byte between the writer's try and the
 *    writer's sleep left the writer asleep next to a pipe with room in it,
 *    until some later read happened to wake it;
 *  - "stream": bytes go through one at a time while the reader keeps catching
 *    up with the writer: every read returns its byte;
 *  - "blocks": several writers asleep on one full pipe, each write a whole
 *    PIPE_BUF block: every write returns the whole block, nothing is lost or
 *    doubled.
 * Two helper processes keep the scheduler lock busy; that is what stretches
 * the instant between the first look and the second.
 * The Index-ABI side of the same instant -- where the call simply returned
 * with nothing done -- is the native test pipewin.
 * Linux fs/pipe.c (pipe_write: waits for pipe_writable(), room for the write at
 * hand; pipe_read).
 * Success marker: PIPEFIT PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}
/* Period 256, so a PIPE_BUF block is the same wherever it starts. */
static unsigned char pat(unsigned long i) { return (unsigned char)(i * 131 + 7); }

/* Never waits: one byte into its own pipe and out again, then a yield. Every
 * one of these takes the scheduler lock. Leaves when its parent has gone. */
#define HELPERS 2
static pid_t g_helper[HELPERS];
static void helpers_start(void) {
    const pid_t boss = getpid();
    for (int h = 0; h < HELPERS; ++h) {
        g_helper[h] = fork();
        if (g_helper[h] == 0) {
            int p[2];
            if (pipe(p)) _exit(70);
            char c = 'n';
            for (unsigned long i = 0;; ++i) {
                if (write(p[1], &c, 1) != 1 || read(p[0], &c, 1) != 1) _exit(71);
                sched_yield();
                if ((i & 0x3ff) == 0 && getppid() != boss) _exit(0);
            }
        }
    }
}
static void helpers_stop(void) {
    for (int h = 0; h < HELPERS; ++h) {
        if (g_helper[h] > 0) {
            kill(g_helper[h], SIGKILL);
            waitpid(g_helper[h], NULL, 0);
        }
    }
}

/* Fill a pipe until not one more byte fits. Returns how much it took. */
static unsigned long fill_up(int wfd) {
    static unsigned char blk[4096];
    unsigned long n = 0;
    const int fl = fcntl(wfd, F_GETFL);
    fcntl(wfd, F_SETFL, fl | O_NONBLOCK);
    for (;;) {
        for (unsigned k = 0; k < sizeof blk; ++k) blk[k] = pat(n + k);
        const long w = write(wfd, blk, sizeof blk);
        if (w <= 0) break;
        n += (unsigned long)w;
    }
    for (;;) {
        const unsigned char b = pat(n);
        if (write(wfd, &b, 1) != 1) break;
        ++n;
    }
    fcntl(wfd, F_SETFL, fl);
    return n;
}

#define ROUNDS 20000UL
static int case_room(void) {
    int p[2];
    helpers_start(); /* before the pipe exists: they must not hold its ends */
    if (pipe(p)) { CHECK(0, "pipe: %d", errno); return 1; }
    volatile unsigned long *written =
        mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (written == MAP_FAILED) { CHECK(0, "mmap: %d", errno); return 1; }
    const unsigned long held = fill_up(p[1]);
    CHECK(held >= 4096, "the pipe took only %lu bytes", held);
    const pid_t w = fork();
    if (w == 0) {
        close(p[0]);
        for (unsigned long i = 0; i < ROUNDS; ++i) {
            const unsigned char b = pat(held + i);
            if (write(p[1], &b, 1) != 1) _exit(21); /* full: waits for the reader's next byte */
            __atomic_store_n(written, i + 1, __ATOMIC_RELEASE);
        }
        _exit(0);
    }
    close(p[1]);
    unsigned long got = 0, bad = 0, rounds = 0;
    long worst = 0;
    int asleep = 0;
    for (unsigned long i = 0; i < ROUNDS && !asleep; ++i) {
        /* Not always the same distance behind the writer's last write. */
        for (volatile unsigned d = (unsigned)(i & 31) * 8; d > 0; --d) { }
        unsigned char b = 0;
        if (read(p[0], &b, 1) != 1) { CHECK(0, "round %lu: read: %d", i, errno); break; }
        if (b != pat(got)) ++bad;
        ++got;
        /* There is room for one byte and the writer wants to write one. It
         * gets to, although this side does not touch the pipe again. */
        const long t0 = now_ms();
        unsigned spins = 0;
        while (__atomic_load_n(written, __ATOMIC_ACQUIRE) < i + 1) {
            if ((++spins & 63) == 0) sched_yield();
            if ((spins & 0x3ff) == 0 && now_ms() - t0 > 3000) { asleep = 1; break; }
        }
        const long took = now_ms() - t0;
        if (took > worst) worst = took;
        if (asleep) {
            CHECK(0, "round %lu: the pipe has room for one byte, the writer wants to write one byte, "
                     "and %ld ms later it is still asleep", i, took);
        } else {
            ++rounds;
        }
    }
    printf("    pipe of %lu bytes kept full; %lu of %lu one-byte writes went through as soon as one byte was taken "
           "(slowest %ld ms)\n", held, rounds, ROUNDS, worst);
    if (asleep) kill(w, SIGKILL);
    int st = 0;
    waitpid(w, &st, 0);
    if (!asleep) CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the writer: status %#x", st);
    helpers_stop();
    /* what is left is the rest of the stream, in order, and then its end */
    unsigned char in[4096];
    long r;
    while ((r = read(p[0], in, sizeof in)) > 0) {
        for (long k = 0; k < r; ++k) if (in[k] != pat(got + (unsigned long)k)) ++bad;
        got += (unsigned long)r;
    }
    if (!asleep) CHECK(got == held + ROUNDS, "the stream: %lu bytes, sent %lu", got, held + ROUNDS);
    CHECK(bad == 0, "%lu bytes out of place", bad);
    return g_wrong;
}

#define SINGLES 40000UL
static int case_stream(void) {
    int p[2];
    helpers_start();
    if (pipe(p)) { CHECK(0, "pipe: %d", errno); return 1; }
    const pid_t w = fork();
    if (w == 0) {
        close(p[0]);
        for (unsigned long i = 0; i < SINGLES; ++i) {
            const unsigned char b = pat(i);
            if (write(p[1], &b, 1) != 1) _exit(21);
            getppid(); /* the slower side: the reader keeps finding the pipe empty */
        }
        _exit(0);
    }
    close(p[1]);
    unsigned long got = 0, bad = 0, odd = 0;
    long first_odd = 0;
    for (;;) {
        unsigned char b = 0;
        const long r = read(p[0], &b, 1);
        if (r == 0) break;
        if (r != 1) { if (odd++ == 0) first_odd = r < 0 ? -errno : r; if (odd > 1000) break; continue; }
        if (b != pat(got)) ++bad;
        ++got;
    }
    int st = 0;
    waitpid(w, &st, 0);
    helpers_stop();
    printf("    %lu bytes one at a time; %lu reads returned something other than one byte\n", got, odd);
    CHECK(odd == 0, "%lu reads did not return one byte (the first: %ld)", odd, first_odd);
    CHECK(got == SINGLES && bad == 0, "%lu of %lu bytes, %lu out of place", got, SINGLES, bad);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the writer: status %#x", st);
    return g_wrong;
}

#define WRITERS 5
#define BLOCKS_EACH 800UL
static int case_blocks(void) {
    int p[2];
    helpers_start();
    if (pipe(p)) { CHECK(0, "pipe: %d", errno); return 1; }
    pid_t w[WRITERS];
    for (int i = 0; i < WRITERS; ++i) {
        w[i] = fork();
        if (w[i] == 0) {
            close(p[0]);
            unsigned char blk[4096];
            for (unsigned k = 0; k < sizeof blk; ++k) blk[k] = pat(k);
            for (unsigned long j = 0; j < BLOCKS_EACH; ++j) {
                /* PIPE_BUF: all of it or nothing, never a part */
                if (write(p[1], blk, sizeof blk) != (long)sizeof blk) _exit(21);
            }
            _exit(0);
        }
    }
    close(p[1]);
    const unsigned long total = WRITERS * BLOCKS_EACH * 4096UL;
    unsigned long got = 0, bad = 0, reads = 0;
    unsigned char in[4096];
    long r;
    for (;;) {
        /* the slower side, by a varying amount */
        for (unsigned d = (unsigned)(reads++ & 7); d > 0; --d) getppid();
        r = read(p[0], in, sizeof in);
        if (r <= 0) break;
        for (long k = 0; k < r; ++k) if (in[k] != pat(got + (unsigned long)k)) ++bad;
        got += (unsigned long)r;
    }
    CHECK(r == 0, "read: %ld errno %d", r, errno);
    int failed = 0;
    for (int i = 0; i < WRITERS; ++i) {
        int st = 0;
        waitpid(w[i], &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) ++failed;
    }
    helpers_stop();
    printf("    %d writers on one full pipe: %lu of %lu bytes, %lu out of place, %d writers saw a short or failed write\n",
           WRITERS, got, total, bad, failed);
    CHECK(got == total && bad == 0, "%lu of %lu bytes, %lu out of place", got, total, bad);
    CHECK(failed == 0, "%d writers got something other than the whole block back", failed);
    return g_wrong;
}

struct tcase { const char *name; int (*run)(void); };
static int run_case(const struct tcase *t) {
    const pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) {
        alarm(120);
        const int r = t->run();
        fflush(stdout);
        _exit(r);
    }
    int st = 0;
    waitpid(c, &st, 0);
    const int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    printf("  %s: %s status=%x\n", t->name, ok ? "ok" : "WRONG", st);
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    static const struct tcase cases[] = {
        {"room", case_room},
        {"stream", case_stream},
        {"blocks", case_blocks},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("PIPEFIT %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
