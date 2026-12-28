/* Four small things a program can ask and should be told the truth about.
 *
 *  - "cpu clock": CLOCK_PROCESS_CPUTIME_ID and CLOCK_THREAD_CPUTIME_ID count
 *    the CPU time used, not the time that passes: they stand still across a
 *    sleep and move across a busy loop; the process clock includes the other
 *    threads, the thread clock does not; times() and getrusage() agree.
 *  - "nothing to transfer": read() and write() of zero bytes on a pipe return 0
 *    at once -- an empty pipe is no reason to wait for nothing, a full one
 *    neither -- and take nothing out of the pipe.
 *  - "half closed": poll() and epoll report POLLRDHUP / EPOLLRDHUP once the
 *    peer has shut down its sending side (TCP and unix stream sockets), to
 *    those who asked for it.
 *  - "address space": what munmap() gives back can be mapped again -- a
 *    process may map and unmap a gigabyte as often as it likes; and a mapping
 *    placed at a high address the caller asked for does not use up everything
 *    below it.
 * Index answered every clock other than the realtime one from the monotonic
 * clock (a process "used" 300 ms of CPU sleeping for 300 ms), parked a
 * zero-byte read on an empty pipe for ever, never reported POLLRDHUP, and
 * placed every mapping without an address hint at a pointer that only ever
 * moved up (a hint honoured at a higher address dragged it along): after 448
 * gigabytes mapped and unmapped, or one mapping near the top, mmap() failed.
 * The JVM, which probes high addresses at random, lost its last gigabyte
 * reservation that way about once in fifteen runs.
 * Linux kernel/time/posix-cpu-timers.c, fs/pipe.c (pipe_read / pipe_write:
 * "if (unlikely(total_len == 0)) return 0"), net/ipv4/tcp.c (tcp_poll).
 * Success marker: TRIFLES PASS.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/times.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static long clock_ms(clockid_t id) {
    struct timespec ts;
    if (clock_gettime(id, &ts) != 0) return -1;
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}
static long now_ms(void) { return clock_ms(CLOCK_MONOTONIC); }
static void nap_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}
static void burn_ms(long ms) {
    const long until = now_ms() + ms;
    volatile unsigned long x = 0;
    /* Mostly in user mode: the tick that samples CPU time is late while a system call runs. */
    while (now_ms() < until) for (int i = 0; i < 200000; ++i) x += (unsigned long)i;
}
static void *burner(void *arg) { burn_ms((long)arg); return NULL; }

/* ---- 1. the CPU-time clocks ---------------------------------------------------------------- */
static int case_cpu(void) {
    long p0 = clock_ms(CLOCK_PROCESS_CPUTIME_ID), t0 = clock_ms(CLOCK_THREAD_CPUTIME_ID);
    nap_ms(300);
    long p1 = clock_ms(CLOCK_PROCESS_CPUTIME_ID), t1 = clock_ms(CLOCK_THREAD_CPUTIME_ID);
    printf("    across a 300 ms sleep: process clock +%ld ms, thread clock +%ld ms\n", p1 - p0, t1 - t0);
    CHECK(p0 >= 0 && p1 - p0 >= 0 && p1 - p0 < 100, "the process CPU clock advanced %ld ms while the process slept 300 ms", p1 - p0);
    CHECK(t0 >= 0 && t1 - t0 >= 0 && t1 - t0 < 100, "the thread CPU clock advanced %ld ms while the thread slept 300 ms", t1 - t0);
    burn_ms(400);
    long p2 = clock_ms(CLOCK_PROCESS_CPUTIME_ID), t2 = clock_ms(CLOCK_THREAD_CPUTIME_ID);
    printf("    across a 400 ms busy loop: process clock +%ld ms, thread clock +%ld ms\n", p2 - p1, t2 - t1);
    CHECK(p2 - p1 >= 300 && p2 - p1 < 600, "the process CPU clock advanced %ld ms across a 400 ms busy loop", p2 - p1);
    CHECK(t2 - t1 >= 300 && t2 - t1 < 600, "the thread CPU clock advanced %ld ms across a 400 ms busy loop", t2 - t1);
    /* another thread burns while this one sleeps: the process clock sees it, this thread's does not */
    pthread_t th;
    if (pthread_create(&th, NULL, burner, (void *)400L) != 0) return 2;
    nap_ms(450);
    pthread_join(th, NULL);
    long p3 = clock_ms(CLOCK_PROCESS_CPUTIME_ID), t3 = clock_ms(CLOCK_THREAD_CPUTIME_ID);
    printf("    another thread busy for 400 ms while this one sleeps: process clock +%ld ms, this thread's +%ld ms\n", p3 - p2, t3 - t2);
    CHECK(p3 - p2 >= 300 && p3 - p2 < 600, "the process CPU clock advanced %ld ms although a thread ran for 400 ms", p3 - p2);
    CHECK(t3 - t2 < 100, "the sleeping thread's CPU clock advanced %ld ms", t3 - t2);
    /* times() and getrusage(RUSAGE_SELF) are the process's CPU time too */
    struct tms tm;
    times(&tm);
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    const long tms_ms = (long)(tm.tms_utime + tm.tms_stime) * 1000L / sysconf(_SC_CLK_TCK);
    const long ru_ms = (ru.ru_utime.tv_sec + ru.ru_stime.tv_sec) * 1000L + (ru.ru_utime.tv_usec + ru.ru_stime.tv_usec) / 1000L;
    printf("    process clock %ld ms, times() %ld ms, getrusage() %ld ms\n", p3, tms_ms, ru_ms);
    CHECK(tms_ms >= p3 - 100 && tms_ms <= p3 + 100, "times() says %ld ms, the process clock %ld ms", tms_ms, p3);
    CHECK(ru_ms >= p3 - 100 && ru_ms <= p3 + 100, "getrusage() says %ld ms, the process clock %ld ms", ru_ms, p3);
    return g_wrong;
}

/* ---- 2. zero bytes --------------------------------------------------------------------------- */
static int zero_read_empty(void) { int p[2]; char b; if (pipe(p)) return 9; alarm(2); return read(p[0], &b, 0) == 0 ? 0 : 1; }
static int in_child(int (*fn)(void)) {
    const pid_t c = fork();
    if (c == 0) _exit(fn());
    int st = 0;
    waitpid(c, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 100 + WTERMSIG(st);
}
static int case_zero(void) {
    const long t0 = now_ms();
    const int r = in_child(zero_read_empty);
    printf("    read(empty pipe, 0 bytes): %s after %ld ms\n", r == 0 ? "0" : (r >= 100 ? "still waiting when its alarm went off" : "an error"), now_ms() - t0);
    CHECK(r == 0 && now_ms() - t0 < 500, "a zero-byte read on an empty pipe: code %d after %ld ms", r, now_ms() - t0);
    int p[2];
    if (pipe(p)) return 2;
    CHECK(write(p[1], "abc", 3) == 3, "three bytes in");
    char b[8];
    CHECK(read(p[0], b, 0) == 0, "a zero-byte read with data waiting: errno %d", errno);
    CHECK(write(p[1], b, 0) == 0, "a zero-byte write: errno %d", errno);
    CHECK(read(p[0], b, sizeof b) == 3 && memcmp(b, "abc", 3) == 0, "the three bytes are still there afterwards");
    /* a full pipe: nothing to write is still nothing to wait for */
    fcntl(p[1], F_SETFL, O_NONBLOCK);
    static char blk[4096];
    while (write(p[1], blk, sizeof blk) > 0) { }
    while (write(p[1], blk, 1) > 0) { }
    fcntl(p[1], F_SETFL, 0);
    alarm(3);
    CHECK(write(p[1], blk, 0) == 0, "a zero-byte write to a full pipe: errno %d", errno);
    alarm(0);
    close(p[0]); close(p[1]);
    return g_wrong;
}

/* ---- 3. the peer has shut down its sending side ------------------------------------------- */
static int tcp_pair(int *c, int *s) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int ls = socket(AF_INET, SOCK_STREAM, 0);
    socklen_t al = sizeof a;
    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 4) ||
        getsockname(ls, (struct sockaddr *)&a, &al)) return -1;
    *c = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(*c, (struct sockaddr *)&a, sizeof a)) { close(ls); return -1; }
    struct pollfd pf = {ls, POLLIN, 0};
    if (poll(&pf, 1, 5000) != 1) { close(ls); return -1; }
    *s = accept(ls, NULL, NULL);
    close(ls);
    return *s >= 0 ? 0 : -1;
}
static void rdhup_on(const char *what, int near, int far) {
    struct pollfd pf = {near, POLLIN | POLLRDHUP, 0};
    int pr = poll(&pf, 1, 0);
    CHECK(pr == 0, "%s: poll before anything happened: %d revents %#x", what, pr, pf.revents);
    const int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLRDHUP, .data.fd = near};
    epoll_ctl(ep, EPOLL_CTL_ADD, near, &ev);
    shutdown(far, SHUT_WR);
    pf.revents = 0;
    pr = poll(&pf, 1, 1000);
    printf("    %s: after the peer's shutdown(SHUT_WR) poll says %#x (POLLRDHUP is %#x)\n", what, pf.revents, POLLRDHUP);
    CHECK(pr == 1 && (pf.revents & POLLRDHUP) && (pf.revents & POLLIN), "%s: poll %d revents %#x, want POLLIN | POLLRDHUP", what, pr, pf.revents);
    struct epoll_event out;
    memset(&out, 0, sizeof out);
    const int en = epoll_wait(ep, &out, 1, 1000);
    CHECK(en == 1 && (out.events & EPOLLRDHUP), "%s: epoll_wait %d events %#x, want EPOLLRDHUP", what, en, out.events);
    struct pollfd plain = {near, POLLIN, 0};
    pr = poll(&plain, 1, 0);
    CHECK(pr == 1 && !(plain.revents & POLLRDHUP), "%s: POLLRDHUP reported to a poll that did not ask for it: %#x", what, plain.revents);
    char b;
    CHECK(read(near, &b, 1) == 0, "%s: the end-of-file is there to be read", what);
    close(ep);
}
static int case_rdhup(void) {
    int c, s, sv[2];
    if (tcp_pair(&c, &s)) { CHECK(0, "no tcp pair: errno %d", errno); return 1; }
    rdhup_on("tcp", s, c);
    close(c); close(s);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { CHECK(0, "socketpair: errno %d", errno); return 1; }
    rdhup_on("unix stream", sv[0], sv[1]);
    close(sv[0]); close(sv[1]);
    return g_wrong;
}

/* ---- 4. address space comes back ------------------------------------------------------------ */
static int case_space(void) {
    const size_t gig = 1UL << 30;
    /* map and unmap a gigabyte 600 times: 600 GiB in all, more than the address space holds */
    int done = 0, e = 0;
    for (; done < 600; ++done) {
        void *p = mmap(NULL, gig, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (p == MAP_FAILED) { e = errno; break; }
        if (munmap(p, gig) != 0) { e = errno; break; }
    }
    printf("    a gigabyte mapped and unmapped: %d of 600 times%s\n", done, done == 600 ? "" : " (then mmap failed)");
    CHECK(done == 600, "after %d rounds mmap() failed with errno %d: the unmapped address space did not come back", done, e);
    /* a mapping at a high address the caller asked for ... */
    void *want = (void *)0x7f00000000UL;
    void *high = mmap(want, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(high != MAP_FAILED, "mmap with a high address hint: errno %d", errno);
    /* ... leaves the rest of the address space usable: eight gigabytes more, all kept */
    void *kept[8];
    int got = 0;
    for (int i = 0; i < 8; ++i) {
        kept[i] = mmap(NULL, gig, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (kept[i] == MAP_FAILED) break;
        ++got;
    }
    printf("    after a mapping at %p (asked for %p): %d of 8 further gigabytes could be mapped\n", high, want, got);
    CHECK(got == 8, "only %d of 8 gigabyte mappings after one mapping placed high: errno %d", got, errno);
    /* and they are real, separate mappings */
    int overlap = 0;
    for (int i = 0; i < got; ++i)
        for (int j = i + 1; j < got; ++j)
            if ((char *)kept[i] < (char *)kept[j] + gig && (char *)kept[j] < (char *)kept[i] + gig) ++overlap;
    CHECK(overlap == 0, "%d pairs of the mappings overlap", overlap);
    if (got > 0) {
        CHECK(mprotect(kept[0], 8192, PROT_READ | PROT_WRITE) == 0, "mprotect: errno %d", errno);
        ((volatile char *)kept[0])[0] = 'a';
        ((volatile char *)kept[0])[4096] = 'b';
        CHECK(((volatile char *)kept[0])[0] == 'a' && ((volatile char *)kept[0])[4096] == 'b', "the mapping does not hold what was written");
    }
    if (high != MAP_FAILED) {
        *(volatile char *)high = 'h';
        CHECK(*(volatile char *)high == 'h', "the high mapping does not hold what was written");
    }
    for (int i = 0; i < got; ++i) munmap(kept[i], gig);
    return g_wrong;
}

struct tcase { const char *name; int (*run)(void); };
static int run_case(const struct tcase *t) {
    const pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) {
        alarm(60);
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
    static const struct tcase cases[] = {
        {"cpu clock", case_cpu},
        {"nothing to transfer", case_zero},
        {"half closed", case_rdhup},
        {"address space", case_space},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("TRIFLES %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
