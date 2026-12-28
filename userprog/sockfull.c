/* A unix stream socket whose peer is not reading, and writev's short segment.
 *
 *  - "non-blocking": a full socket says EAGAIN to write() and send(), and
 *    poll() does not call it writable until the reader has made room. What
 *    counts is what the writer has under way: a message counts until its last
 *    byte is read, and there is room again when three quarters of it are free
 *    (unix_writable()). A datagram socket, which waits for nobody, is writable;
 *  - "blocking": a blocking write() / send() into a full socket waits -- asleep
 *    -- for the reader; it never returns 0 for a non-empty buffer, and every
 *    byte arrives in order;
 *  - "descriptor": sendmsg() carrying a descriptor into a full socket waits
 *    too, and the descriptor arrives with its byte;
 *  - "poll": poll(POLLOUT) on a full socket returns when the reader reads;
 *  - "reader gone": a writer asleep on a full socket is told when the reader
 *    closes: ECONNRESET, as there was something it has not read, and the next
 *    one EPIPE;
 *  - "signal": a handler interrupts the sleeping writer -- EINTR without
 *    SA_RESTART, and with it the write carries on once there is room;
 *  - "writev": what writev() transferred is a prefix of its segments, on a
 *    TCP connection, a unix socket and a pipe.
 * Index returned 0 from a blocking write into a full unix socket ("wrote
 * nothing": stdio and cat spin on it, GNU tar calls it ENOSPC, OpenSSH's
 * atomicio EPIPE), reported such a socket writable, and let writev() go on
 * with its next segment after one that only went in partly.
 * Linux net/unix/af_unix.c (unix_stream_sendmsg, unix_poll), fs/read_write.c
 * (do_iter_write).
 * Success marker: SOCKFULL PASS.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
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
static void nap_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}
static unsigned char pat(unsigned long i) { return (unsigned char)(i * 131 + 7 + (i >> 8)); }

/* Fill a socket with non-blocking writes until one is refused. */
static unsigned long fill_up(int fd, long *refused, int *refused_errno) {
    static unsigned char blk[1024];
    unsigned long n = 0;
    const int fl = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    for (;;) {
        for (unsigned k = 0; k < sizeof blk; ++k) blk[k] = pat(n + k);
        errno = 0;
        const long w = write(fd, blk, sizeof blk);
        if (w <= 0) { *refused = w; *refused_errno = errno; break; }
        n += (unsigned long)w;
        if (n > (16UL << 20)) { *refused = 1; *refused_errno = 0; break; } /* bottomless? */
    }
    fcntl(fd, F_SETFL, fl);
    return n;
}
/* Read until end-of-file, checking the stream from position `from`. */
static unsigned long drain(int fd, unsigned long from, unsigned long *out_of_place) {
    static unsigned char in[4096];
    unsigned long got = 0;
    long r;
    while ((r = read(fd, in, sizeof in)) > 0) {
        for (long k = 0; k < r; ++k) if (in[k] != pat(from + got + (unsigned long)k)) ++*out_of_place;
        got += (unsigned long)r;
    }
    return got;
}

static int case_nonblock(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { CHECK(0, "socketpair: %d", errno); return 1; }
    long refused = 0; int e = 0;
    const unsigned long held = fill_up(sv[0], &refused, &e);
    printf("    the socket took %lu bytes, then write() returned %ld errno %d\n", held, refused, e);
    CHECK(refused == -1 && e == EAGAIN, "a full non-blocking socket: write() returned %ld errno %d, want -1 / EAGAIN (%d)", refused, e, EAGAIN);
    struct pollfd pf = {sv[0], POLLOUT, 0};
    int pr = poll(&pf, 1, 0);
    CHECK(pr == 0, "poll(POLLOUT) on the full socket: %d, revents %#x -- it is not writable", pr, pf.revents);
    errno = 0;
    long s = send(sv[0], "x", 1, MSG_DONTWAIT);
    CHECK(s == -1 && errno == EAGAIN, "send(MSG_DONTWAIT) on the full blocking socket: %ld errno %d, want -1 / EAGAIN", s, errno);
    /* one byte out: its message still counts whole */
    unsigned char b = 0;
    CHECK(read(sv[1], &b, 1) == 1 && b == pat(0), "the first byte back");
    pf.revents = 0;
    pr = poll(&pf, 1, 0);
    CHECK(pr == 0, "poll(POLLOUT) after the reader took one byte: %d, revents %#x", pr, pf.revents);
    /* the rest but for the last tenth: now there is room */
    static unsigned char in[4096];
    unsigned long out = 1, wrong = 0;
    while (out < held - held / 10) {
        const long r = read(sv[1], in, sizeof in);
        if (r <= 0) break;
        for (long k = 0; k < r; ++k) wrong += in[k] != pat(out + (unsigned long)k);
        out += (unsigned long)r;
    }
    CHECK(wrong == 0, "%lu bytes out of place", wrong);
    pf.revents = 0;
    pr = poll(&pf, 1, 0);
    CHECK(pr == 1 && (pf.revents & POLLOUT), "poll(POLLOUT) after the reader took %lu of %lu bytes: %d, revents %#x", out, held, pr, pf.revents);
    b = pat(held);
    s = send(sv[0], &b, 1, MSG_DONTWAIT);
    CHECK(s == 1, "one byte into the room just made: %ld errno %d", s, errno);
    close(sv[0]);
    unsigned long bad = 0;
    const unsigned long got = drain(sv[1], out, &bad);
    CHECK(got == held + 1 - out && bad == 0, "the rest: %lu bytes (of %lu), %lu out of place", got, held + 1 - out, bad);
    close(sv[1]);
    /* a datagram socket has no peer buffer of its own to wait for: writable */
    const int dg = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct pollfd dpf = {dg, POLLOUT, 0};
    pr = dg >= 0 ? poll(&dpf, 1, 0) : -1;
    CHECK(pr == 1 && (dpf.revents & POLLOUT), "poll(POLLOUT) on a unix datagram socket: %d, revents %#x", pr, dpf.revents);
    if (dg >= 0) close(dg);
    return g_wrong;
}

/* `total` bytes in pieces of `piece` to a reader that starts late and reads in small steps. */
static void blocking_run(const char *what, int use_send, unsigned long total, unsigned long piece) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { CHECK(0, "socketpair: %d", errno); return; }
    const pid_t rd = fork();
    if (rd == 0) {
        close(sv[0]);
        nap_ms(300);
        unsigned long bad = 0;
        const unsigned long got = drain(sv[1], 0, &bad);
        _exit(got == total && bad == 0 ? 0 : (bad ? 3 : 2));
    }
    close(sv[1]);
    unsigned char *buf = malloc(piece);
    unsigned long sent = 0, calls = 0, zeros = 0;
    long failed = 0; int failed_errno = 0;
    const long t0 = now_ms();
    while (sent < total && zeros < 100000) {
        const unsigned long want = total - sent < piece ? total - sent : piece;
        for (unsigned long k = 0; k < want; ++k) buf[k] = pat(sent + k);
        errno = 0;
        const long w = use_send ? send(sv[0], buf, want, 0) : write(sv[0], buf, want);
        ++calls;
        if (w < 0) { failed = w; failed_errno = errno; break; }
        if (w == 0) { ++zeros; continue; }
        sent += (unsigned long)w;
    }
    const long wall = now_ms() - t0;
    close(sv[0]);
    int st = 0;
    waitpid(rd, &st, 0);
    printf("    %s: %lu of %lu bytes in %lu calls, %ld ms; %lu calls returned 0\n", what, sent, total, calls, wall, zeros);
    CHECK(zeros == 0, "%s returned 0 for a non-empty buffer %lu times: a blocking call waits", what, zeros);
    CHECK(failed == 0, "%s failed: %ld errno %d", what, failed, failed_errno);
    CHECK(sent == total, "%s: %lu of %lu bytes", what, sent, total);
    /* It had to wait for the reader's 300 ms -- asleep: a call that waits
     * moves a good many bytes each time it returns, a call that is retried
     * in a loop mostly moves none. */
    CHECK(wall >= 250, "%s finished in %ld ms although the reader slept 300 ms first", what, wall);
    const unsigned long step = piece < 2048 ? piece : 2048;
    CHECK(calls <= 4 * (total / step) + 64, "%s took %lu calls for %lu bytes: it did not wait, it was retried", what, calls, total);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the reader: status %#x (2 = bytes missing, 3 = out of place)", st);
    free(buf);
}
static int case_blocking(void) {
    blocking_run("write() of 1000-byte pieces", 0, 400000, 1000);
    blocking_run("write() of 50000-byte pieces", 0, 800000, 50000);
    blocking_run("write() of 2000000 bytes", 0, 2000000, 2000000);
    blocking_run("send() of 3000-byte pieces", 1, 400000, 3000);
    return g_wrong;
}

static int case_descriptor(void) {
    int sv[2], p[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) || pipe(p)) { CHECK(0, "socketpair / pipe: %d", errno); return 1; }
    long refused = 0; int e = 0;
    const unsigned long held = fill_up(sv[0], &refused, &e);
    const pid_t rd = fork();
    if (rd == 0) {
        close(sv[0]); close(p[0]); close(p[1]);
        nap_ms(300);
        /* everything before the message, then the message with its descriptor */
        static unsigned char in[2048];
        unsigned long got = 0;
        while (got < held) {
            const unsigned long want = held - got < sizeof in ? held - got : sizeof in;
            const long r = read(sv[1], in, want);
            if (r <= 0) _exit(10);
            got += (unsigned long)r;
        }
        char c = 0;
        char ctl[CMSG_SPACE(sizeof(int))];
        struct iovec iov = {&c, 1};
        struct msghdr mh;
        memset(&mh, 0, sizeof mh);
        memset(ctl, 0, sizeof ctl);
        mh.msg_iov = &iov; mh.msg_iovlen = 1; mh.msg_control = ctl; mh.msg_controllen = sizeof ctl;
        const long r = recvmsg(sv[1], &mh, 0);
        if (r != 1 || c != 'D') _exit(11);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
        if (cm == NULL || cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS) _exit(12);
        int fd = -1;
        memcpy(&fd, CMSG_DATA(cm), sizeof fd);
        if (write(fd, "through", 7) != 7) _exit(13);
        _exit(0);
    }
    close(sv[1]);
    char c = 'D';
    char ctl[CMSG_SPACE(sizeof(int))];
    struct iovec iov = {&c, 1};
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    memset(ctl, 0, sizeof ctl);
    mh.msg_iov = &iov; mh.msg_iovlen = 1; mh.msg_control = ctl; mh.msg_controllen = sizeof ctl;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
    cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS; cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &p[1], sizeof(int));
    const long t0 = now_ms();
    errno = 0;
    const long s = sendmsg(sv[0], &mh, 0);
    const long took = now_ms() - t0;
    printf("    sendmsg with a descriptor into a full socket (%lu bytes queued): returned %ld errno %d after %ld ms\n", held, s, errno, took);
    CHECK(s == 1, "sendmsg returned %ld errno %d, want 1 (it waits for room)", s, errno);
    CHECK(took >= 250, "sendmsg returned after %ld ms although the reader slept 300 ms first", took);
    close(p[1]);
    char got[16] = {0};
    struct pollfd pf = {p[0], POLLIN, 0};
    long r = poll(&pf, 1, 5000) == 1 ? read(p[0], got, sizeof got - 1) : -2;
    CHECK(r == 7 && memcmp(got, "through", 7) == 0, "what came through the passed descriptor: %ld \"%s\"", r, got);
    int st = 0;
    waitpid(rd, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the receiver: status %#x (1x: 10 stream, 11 message, 12 no descriptor, 13 unusable)", st);
    close(sv[0]); close(p[0]);
    return g_wrong;
}

/* All that has been written, in small steps. */
static void read_some(int fd, unsigned long n) {
    unsigned char in[512];
    while (n != 0) {
        const long r = read(fd, in, n < sizeof in ? n : sizeof in);
        if (r <= 0) _exit(2);
        n -= (unsigned long)r;
    }
}

static int case_poll(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { CHECK(0, "socketpair: %d", errno); return 1; }
    long refused = 0; int e = 0;
    const unsigned long held = fill_up(sv[0], &refused, &e);
    const pid_t rd = fork();
    if (rd == 0) {
        close(sv[0]);
        nap_ms(300);
        read_some(sv[1], held);
        nap_ms(500);
        _exit(0);
    }
    struct pollfd pf = {sv[0], POLLOUT, 0};
    const long t0 = now_ms();
    const int pr = poll(&pf, 1, 5000);
    const long took = now_ms() - t0;
    printf("    poll(POLLOUT) on a full socket: %d, revents %#x, after %ld ms\n", pr, pf.revents, took);
    CHECK(pr == 1 && (pf.revents & POLLOUT), "poll returned %d, revents %#x", pr, pf.revents);
    CHECK(took >= 250 && took < 3000, "poll returned after %ld ms; the reader made room at 300 ms", took);
    fcntl(sv[0], F_SETFL, O_NONBLOCK);
    const long w = write(sv[0], "y", 1);
    CHECK(w == 1, "the write poll promised: %ld errno %d", w, errno);
    int st = 0;
    waitpid(rd, &st, 0);
    close(sv[0]); close(sv[1]);
    return g_wrong;
}

static int case_gone(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { CHECK(0, "socketpair: %d", errno); return 1; }
    long refused = 0; int e = 0;
    fill_up(sv[0], &refused, &e);
    const pid_t rd = fork();
    if (rd == 0) {
        close(sv[0]);
        nap_ms(300);
        _exit(0); /* never read a byte */
    }
    close(sv[1]);
    const long t0 = now_ms();
    errno = 0;
    const long w = write(sv[0], "z", 1);
    const int we = errno;
    const long took = now_ms() - t0;
    printf("    write() into a full socket whose reader then leaves: %ld errno %d after %ld ms\n", w, we, took);
    CHECK(w == -1 && we == ECONNRESET, "write returned %ld errno %d, want -1 / ECONNRESET (%d)", w, we, ECONNRESET);
    errno = 0;
    const long again = write(sv[0], "z", 1);
    CHECK(again == -1 && errno == EPIPE, "the write after that returned %ld errno %d, want -1 / EPIPE (%d)", again, errno, EPIPE);
    CHECK(took >= 250 && took < 3000, "it returned after %ld ms; the reader left at 300 ms", took);
    int st = 0;
    waitpid(rd, &st, 0);
    close(sv[0]);
    return g_wrong;
}

static volatile sig_atomic_t g_alarms;
static void on_alarm(int s) { (void)s; ++g_alarms; }
static int case_signal(void) {
    for (int restart = 0; restart <= 1; ++restart) {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { CHECK(0, "socketpair: %d", errno); return 1; }
        long refused = 0; int e = 0;
        const unsigned long held = fill_up(sv[0], &refused, &e);
        const pid_t rd = fork();
        if (rd == 0) {
            close(sv[0]);
            nap_ms(900);
            read_some(sv[1], held);
            nap_ms(300);
            _exit(0);
        }
        close(sv[1]);
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_alarm;
        sa.sa_flags = restart ? SA_RESTART : 0;
        sigaction(SIGALRM, &sa, NULL);
        g_alarms = 0;
        struct itimerval it = {{0, 0}, {0, 300000}}; /* alarm() counts in seconds */
        setitimer(ITIMER_REAL, &it, NULL);
        const long t0 = now_ms();
        errno = 0;
        const long w = write(sv[0], "s", 1);
        const int we = errno;
        const long took = now_ms() - t0;
        printf("    handler %s SA_RESTART: write() returned %ld errno %d after %ld ms, handler ran %d time(s)\n",
               restart ? "with" : "without", w, we, took, (int)g_alarms);
        CHECK(g_alarms == 1, "the handler ran %d times", (int)g_alarms);
        if (!restart) {
            CHECK(w == -1 && we == EINTR, "write returned %ld errno %d, want -1 / EINTR (%d)", w, we, EINTR);
            CHECK(took >= 250 && took < 800, "it returned after %ld ms; the signal came at 300 ms", took);
        } else {
            CHECK(w == 1, "write returned %ld errno %d, want 1: it carries on after the handler", w, we);
            CHECK(took >= 800 && took < 4000, "it returned after %ld ms; the reader made room at 900 ms", took);
        }
        int st = 0;
        waitpid(rd, &st, 0);
        close(sv[0]);
    }
    return g_wrong;
}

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
/* One non-blocking writev of the given segments; the other end must receive
 * exactly the bytes it returned, and they must be the first of the data. */
static void prefix_run(const char *what, int wfd, int rfd, unsigned long l0, unsigned long l1, unsigned long l2) {
    const unsigned long total = l0 + l1 + l2;
    unsigned char *buf = malloc(total);
    for (unsigned long k = 0; k < total; ++k) buf[k] = pat(k);
    struct iovec iov[3] = {{buf, l0}, {buf + l0, l1}, {buf + l0 + l1, l2}};
    fcntl(wfd, F_SETFL, O_NONBLOCK); /* take what fits now */
    errno = 0;
    const long w = writev(wfd, iov, l2 ? 3 : 2);
    static unsigned char in[160000];
    unsigned long got = 0;
    for (;;) {
        struct pollfd pf = {rfd, POLLIN, 0};
        if (poll(&pf, 1, 500) != 1) break;
        const long r = read(rfd, in + got, sizeof in - got);
        if (r <= 0) break;
        got += (unsigned long)r;
        if (got >= sizeof in) break;
    }
    unsigned long differ = got;
    for (unsigned long k = 0; k < got; ++k) if (in[k] != pat(k)) { differ = k; break; }
    printf("    %s: writev of %lu + %lu + %lu returned %ld; the other end got %lu bytes\n", what, l0, l1, l2, w, got);
    CHECK(w > 0 && got == (unsigned long)w, "%s: writev returned %ld (errno %d), the other end got %lu bytes", what, w, errno, got);
    CHECK(differ == got, "%s: what arrived is not the beginning of the data -- it differs from byte %lu on", what, differ);
    free(buf);
}
static int case_writev(void) {
    int c, s, sv[2], p[2];
    if (tcp_pair(&c, &s) == 0) { prefix_run("tcp, 3000 + 3000", c, s, 3000, 3000, 0); close(c); close(s); } else CHECK(0, "no tcp pair");
    if (tcp_pair(&c, &s) == 0) { prefix_run("tcp, 700 + 2000 + 2000", c, s, 700, 2000, 2000); close(c); close(s); } else CHECK(0, "no tcp pair");
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) { prefix_run("unix stream, 10000 + 100", sv[0], sv[1], 10000, 100, 0); close(sv[0]); close(sv[1]); }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) { prefix_run("unix stream, 100 + 20000 + 100", sv[0], sv[1], 100, 20000, 100); close(sv[0]); close(sv[1]); }
    if (pipe(p) == 0) { prefix_run("pipe, 70000 + 100", p[1], p[0], 70000, 100, 0); close(p[0]); close(p[1]); }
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
    signal(SIGPIPE, SIG_IGN);
    static const struct tcase cases[] = {
        {"non-blocking", case_nonblock},
        {"blocking", case_blocking},
        {"descriptor", case_descriptor},
        {"poll", case_poll},
        {"reader gone", case_gone},
        {"signal", case_signal},
        {"writev", case_writev},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("SOCKFULL %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
