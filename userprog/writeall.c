/* A blocking write goes on until everything is written; recv(MSG_WAITALL)
 * goes on until everything has arrived.
 *
 *  - "pipe": one blocking write() / writev() of far more than a pipe holds
 *    returns the whole count, after waiting for the reader; a non-blocking
 *    one still takes what fits;
 *  - "pipe signal": a handler that interrupts such a write after part of it
 *    went in ends it with the count so far (with or without SA_RESTART); one
 *    that interrupts it before anything went in is EINTR, or restarted;
 *  - "pipe reader gone": the reader leaving in the middle ends the write with
 *    the count so far, and SIGPIPE is raised (the next write is EPIPE);
 *  - "unix": the same over a unix stream socket with write(), send() and
 *    writev(); a handler ends it with the count so far; the peer leaving ends
 *    it with the count so far and WITHOUT a signal (the next one is EPIPE);
 *  - "tcp": the same over a TCP connection; MSG_DONTWAIT and O_NONBLOCK still
 *    take what fits;
 *  - "waitall": recv(MSG_WAITALL) waits for the full length -- unless the
 *    stream ends, a handler runs, or MSG_DONTWAIT was given;
 *  - "pty": a full pty says EAGAIN to a non-blocking write and is not
 *    writable for poll(); a blocking write waits for the other side and goes
 *    on until everything is written; a handler ends it with the count so far;
 *    the master going away ends it (EIO from then on);
 *  - "stop": stopping and continuing a writer that is part way through loses
 *    and repeats nothing;
 *  - "alone": a writev() / readv() that has to wait while nothing else can
 *    run does not keep the pipe open behind the process's back.
 * Index returned from a blocking write as soon as part of it had gone in
 * (65536 of 200000 bytes into a pipe, 8192 into a unix socket, 1400 into a
 * TCP connection): every program that takes a blocking write for complete --
 * the usual way to write one -- lost the rest silently. MSG_WAITALL was
 * ignored. A full pty answered every write with 0, blocking or not (sshd
 * takes 0 for a failed write and closes the channel), and always polled
 * writable.
 * Linux fs/pipe.c (pipe_write), net/unix/af_unix.c (unix_stream_sendmsg,
 * unix_stream_read_generic), net/ipv4/tcp.c (tcp_sendmsg_locked, tcp_recvmsg).
 * Success marker: WRITEALL PASS.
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
#include <termios.h>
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

static volatile sig_atomic_t g_alarms, g_pipes;
static void on_alarm(int s) { (void)s; ++g_alarms; }
static void on_pipe(int s) { (void)s; ++g_pipes; }
static void handle(int sig, void (*fn)(int), int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = fn;
    sa.sa_flags = flags;
    sigaction(sig, &sa, NULL);
}
static void alarm_in_ms(long ms) { /* alarm() counts in seconds */
    struct itimerval it = {{0, 0}, {ms / 1000, (ms % 1000) * 1000}};
    setitimer(ITIMER_REAL, &it, NULL);
}
static int reap(pid_t c) {
    int st = 0;
    waitpid(c, &st, 0);
    return st;
}

/* A child that sleeps `delay` ms, then reads `fd` to the end of the stream
 * and checks every byte against the pattern. Exit status 0: exactly `want`
 * bytes, all in place (3: out of place, 4: another count). */
static pid_t reader_child(int fd, int other, long delay, unsigned long want) {
    const pid_t c = fork();
    if (c != 0) return c;
    if (other >= 0) close(other);
    alarm(50);
    nap_ms(delay);
    static unsigned char in[4096];
    unsigned long got = 0, bad = 0;
    long r;
    while ((r = read(fd, in, sizeof in)) > 0) {
        for (long k = 0; k < r; ++k) if (in[k] != pat(got + (unsigned long)k)) ++bad;
        got += (unsigned long)r;
    }
    _exit(bad ? 3 : got != want ? 4 : 0);
}
/* A child that sleeps `delay` ms, reads `take` bytes and leaves. */
static pid_t leaver_child(int fd, int other, long delay, unsigned long take) {
    const pid_t c = fork();
    if (c != 0) return c;
    if (other >= 0) close(other);
    alarm(50);
    nap_ms(delay);
    static unsigned char in[1024];
    unsigned long got = 0;
    while (got < take) {
        const long r = read(fd, in, take - got < sizeof in ? take - got : sizeof in);
        if (r <= 0) _exit(2);
        got += (unsigned long)r;
    }
    _exit(0);
}
/* Take everything that is in `fd`, and whatever still arrives until nothing
 * has come for `settle` ms (a TCP sender may hold its last segment back until
 * the receiver has made room); count the bytes out of place. */
static unsigned long take_all(int fd, unsigned long *bad, int settle) {
    static unsigned char in[4096];
    unsigned long got = 0;
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    for (;;) {
        const long r = read(fd, in, sizeof in);
        if (r > 0) {
            for (long k = 0; k < r; ++k) if (in[k] != pat(got + (unsigned long)k)) ++*bad;
            got += (unsigned long)r;
            continue;
        }
        struct pollfd pf = {fd, POLLIN, 0};
        if (r == 0 || settle == 0 || poll(&pf, 1, settle) != 1) break;
    }
    return got;
}
/* Fill `fd` with non-blocking writes of the pattern until one is refused. */
static unsigned long fill_up(int fd) {
    static unsigned char blk[1024];
    unsigned long n = 0;
    const int fl = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    for (;;) {
        for (unsigned k = 0; k < sizeof blk; ++k) blk[k] = pat(n + k);
        const long w = write(fd, blk, sizeof blk);
        if (w <= 0) break;
        n += (unsigned long)w;
        if (n > (16UL << 20)) break; /* bottomless? */
    }
    fcntl(fd, F_SETFL, fl);
    return n;
}
static unsigned char *pattern(unsigned long from, unsigned long len) {
    unsigned char *b = malloc(len ? len : 1);
    for (unsigned long k = 0; k < len; ++k) b[k] = pat(from + k);
    return b;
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
    /* (left alone, a send buffer grows until all that is written here has room) */
    setsockopt(*c, SOL_SOCKET, SO_SNDBUF, &(int){20000}, sizeof(int));
    if (*s >= 0) setsockopt(*s, SOL_SOCKET, SO_SNDBUF, &(int){20000}, sizeof(int));
    return *s >= 0 ? 0 : -1;
}
static int stream_pair(int tcp, int *a, int *b) {
    if (tcp) return tcp_pair(a, b);
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return -1;
    *a = sv[0];
    *b = sv[1];
    return 0;
}

enum { W_WRITE, W_SEND, W_WRITEV };
static const char *const kHow[] = {"write()", "send()", "writev()"};
/* ONE blocking call for `total` bytes of the stream from position *pos. `since`: when the reader was made that
 * reads nothing for 300 ms (0: it is reading already). */
static void whole(const char *what, int fd, int how, unsigned long total, unsigned long *pos, long since) {
    unsigned char *buf = pattern(*pos, total);
    const long t0 = now_ms();
    errno = 0;
    long w;
    if (how == W_WRITE) {
        w = write(fd, buf, total);
    } else if (how == W_SEND) {
        w = send(fd, buf, total, 0);
    } else {
        const unsigned long a = total / 3 + 1, b = total / 2;
        struct iovec iov[4] = {{buf, a}, {buf + a, 0}, {buf + a, b}, {buf + a + b, total - a - b}};
        w = writev(fd, iov, 4);
    }
    const int e = errno;
    const long took = now_ms() - t0;
    printf("    %s: one %s of %lu bytes returned %ld after %ld ms\n", what, kHow[how], total, w, took);
    CHECK(w == (long)total, "%s: %s returned %ld (errno %d), want %lu -- a blocking write goes on until all of it is written",
          what, kHow[how], w, e, total);
    if (since) CHECK(t0 + took - since >= 250, "%s: it returned after %ld ms; the reader only started at 300 ms", what, t0 + took - since);
    if (w > 0) *pos += (unsigned long)w;
    free(buf);
}

static int case_pipe(void) {
    int p[2];
    if (pipe(p)) { CHECK(0, "pipe: %d", errno); return 1; }
    const long since = now_ms();
    const pid_t rd = reader_child(p[0], p[1], 300, 200000 + 150000 + 5000);
    close(p[0]);
    unsigned long pos = 0;
    whole("pipe", p[1], W_WRITE, 200000, &pos, since);
    whole("pipe", p[1], W_WRITEV, 150000, &pos, 0);
    whole("pipe", p[1], W_WRITE, 5000, &pos, 0);
    close(p[1]);
    const int st = reap(rd);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the reader: status %#x (3 = bytes out of place, 4 = another count)", st);

    /* O_NONBLOCK: what fits, at once; then EAGAIN. */
    if (pipe(p)) { CHECK(0, "pipe: %d", errno); return 1; }
    fcntl(p[1], F_SETFL, O_NONBLOCK);
    unsigned char *buf = pattern(0, 200000);
    const long t0 = now_ms();
    errno = 0;
    const long w = write(p[1], buf, 200000);
    const long took = now_ms() - t0;
    errno = 0;
    const long w2 = write(p[1], buf, 200000);
    const int e2 = errno;
    printf("    pipe, O_NONBLOCK: write() of 200000 returned %ld after %ld ms, the next one %ld errno %d\n", w, took, w2, e2);
    CHECK(w > 0 && w < 200000 && took < 2000, "a non-blocking write of 200000 returned %ld after %ld ms: it takes what fits", w, took);
    CHECK(w2 == -1 && e2 == EAGAIN, "a non-blocking write into a full pipe returned %ld errno %d, want -1 / EAGAIN (%d)", w2, e2, EAGAIN);
    unsigned long bad = 0;
    const unsigned long got = take_all(p[0], &bad, 0);
    CHECK(w > 0 && got == (unsigned long)w && bad == 0, "the pipe held %lu bytes (%lu out of place) after a write that returned %ld", got, bad, w);
    free(buf);
    close(p[0]);
    close(p[1]);
    return g_wrong;
}

static int case_pipe_signal(void) {
    /* Part of it fits, then the handler. */
    for (int restart = 0; restart <= 1; ++restart) {
        int p[2];
        if (pipe(p)) { CHECK(0, "pipe: %d", errno); return 1; }
        handle(SIGALRM, on_alarm, restart ? SA_RESTART : 0);
        g_alarms = 0;
        unsigned char *buf = pattern(0, 200000);
        const long t0 = now_ms();
        alarm_in_ms(300);
        errno = 0;
        const long w = write(p[1], buf, 200000);
        const int e = errno;
        const long took = now_ms() - t0;
        unsigned long bad = 0;
        const unsigned long got = take_all(p[0], &bad, 0);
        printf("    part written, handler %s SA_RESTART: write() returned %ld errno %d after %ld ms; the pipe held %lu bytes\n",
               restart ? "with" : "without", w, e, took, got);
        CHECK(g_alarms == 1, "the handler ran %d times", (int)g_alarms);
        CHECK(w > 0 && w < 200000, "write returned %ld errno %d, want the count of what had been written", w, e);
        CHECK(took >= 250 && took < 3000, "it returned after %ld ms; the signal came at 300 ms", took);
        CHECK(w > 0 && got == (unsigned long)w && bad == 0, "the pipe held %lu bytes (%lu out of place), the write said %ld", got, bad, w);
        free(buf);
        close(p[0]);
        close(p[1]);
    }
    /* Nothing fits, then the handler. */
    for (int restart = 0; restart <= 1; ++restart) {
        int p[2];
        if (pipe(p)) { CHECK(0, "pipe: %d", errno); return 1; }
        const unsigned long cap = fill_up(p[1]);
        const pid_t rd = reader_child(p[0], p[1], 900, restart ? cap + 5000 : cap);
        close(p[0]);
        handle(SIGALRM, on_alarm, restart ? SA_RESTART : 0);
        g_alarms = 0;
        unsigned char *buf = pattern(cap, 5000);
        const long t0 = now_ms();
        alarm_in_ms(300);
        errno = 0;
        const long w = write(p[1], buf, 5000);
        const int e = errno;
        const long took = now_ms() - t0;
        printf("    nothing written, handler %s SA_RESTART: write() returned %ld errno %d after %ld ms\n",
               restart ? "with" : "without", w, e, took);
        CHECK(g_alarms == 1, "the handler ran %d times", (int)g_alarms);
        if (!restart) {
            CHECK(w == -1 && e == EINTR, "write returned %ld errno %d, want -1 / EINTR (%d)", w, e, EINTR);
            CHECK(took >= 250 && took < 850, "it returned after %ld ms; the signal came at 300 ms", took);
        } else {
            CHECK(w == 5000, "write returned %ld errno %d, want 5000: it carries on after the handler", w, e);
            CHECK(took >= 850, "it returned after %ld ms; the reader started at 900 ms", took);
        }
        free(buf);
        close(p[1]);
        const int st = reap(rd);
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the reader: status %#x (3 = bytes out of place, 4 = another count)", st);
    }
    return g_wrong;
}

static int case_pipe_gone(void) {
    int p[2];
    if (pipe(p)) { CHECK(0, "pipe: %d", errno); return 1; }
    handle(SIGPIPE, on_pipe, 0);
    g_pipes = 0;
    const long t0 = now_ms();
    const pid_t rd = leaver_child(p[0], p[1], 300, 1000);
    close(p[0]);
    unsigned char *buf = pattern(0, 200000);
    errno = 0;
    const long w = write(p[1], buf, 200000);
    const int e = errno;
    const long took = now_ms() - t0;
    const int after_first = (int)g_pipes;
    errno = 0;
    const long w2 = write(p[1], buf, 10);
    const int e2 = errno;
    printf("    write() of 200000 returned %ld errno %d after %ld ms, SIGPIPE %d time(s); the next one %ld errno %d, SIGPIPE %d\n",
           w, e, took, after_first, w2, e2, (int)g_pipes);
    CHECK(w > 0 && w < 200000, "write returned %ld errno %d, want the count written before the reader left", w, e);
    CHECK(took >= 250, "it returned after %ld ms; the reader left at 300 ms", took);
    CHECK(after_first == 1, "SIGPIPE was raised %d times by the write the reader walked out of, want once", after_first);
    CHECK(w2 == -1 && e2 == EPIPE && g_pipes == 2, "the next write returned %ld errno %d with %d signals so far, want -1 / EPIPE (%d) and 2",
          w2, e2, (int)g_pipes, EPIPE);
    free(buf);
    close(p[1]);
    reap(rd);
    return g_wrong;
}

/* The three shapes that are the same over a unix stream socket and TCP. */
static void socket_runs(int tcp) {
    const char *const kind = tcp ? "tcp" : "unix stream";
    int a, b;
    if (stream_pair(tcp, &a, &b)) { CHECK(0, "%s: no pair", kind); return; }
    const unsigned long first = tcp ? 200000 : 1200000; /* (212992 have room in a unix socket) */
    const long since = now_ms();
    const pid_t rd = reader_child(b, a, 300, first + 60000 + 60000);
    close(b);
    unsigned long pos = 0;
    whole(kind, a, W_SEND, first, &pos, since);
    whole(kind, a, W_WRITE, 60000, &pos, 0);
    whole(kind, a, W_WRITEV, 60000, &pos, 0);
    close(a);
    const int st = reap(rd);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "%s reader: status %#x (3 = bytes out of place, 4 = another count)", kind, st);

    /* A handler after part of it went in. */
    if (stream_pair(tcp, &a, &b)) { CHECK(0, "%s: no pair", kind); return; }
    handle(SIGALRM, on_alarm, 0);
    g_alarms = 0;
    unsigned char *buf = pattern(0, 400000);
    long t0 = now_ms();
    alarm_in_ms(300);
    errno = 0;
    long w = send(a, buf, 400000, 0);
    int e = errno;
    long took = now_ms() - t0;
    unsigned long bad = 0;
    unsigned long got = take_all(b, &bad, 600);
    printf("    %s, part sent, then a handler: send() returned %ld errno %d after %ld ms; %lu bytes had arrived\n", kind, w, e, took, got);
    CHECK(g_alarms == 1, "%s: the handler ran %d times", kind, (int)g_alarms);
    CHECK(w > 0 && w < 400000, "%s: send returned %ld errno %d, want the count of what had been sent", kind, w, e);
    CHECK(took >= 250 && took < 3000, "%s: it returned after %ld ms; the signal came at 300 ms", kind, took);
    CHECK(w > 0 && got == (unsigned long)w && bad == 0, "%s: %lu bytes had arrived (%lu out of place), send said %ld", kind, got, bad, w);
    close(a);
    close(b);

    /* The peer leaves after part of it went in: the count, and no signal. */
    if (stream_pair(tcp, &a, &b)) { CHECK(0, "%s: no pair", kind); free(buf); return; }
    handle(SIGPIPE, on_pipe, 0);
    g_pipes = 0;
    t0 = now_ms();
    const pid_t lv = leaver_child(b, a, 300, 1000);
    close(b);
    errno = 0;
    w = send(a, buf, 400000, 0);
    e = errno;
    took = now_ms() - t0;
    printf("    %s, the peer leaves: send() of 400000 returned %ld errno %d after %ld ms, SIGPIPE %d time(s)\n", kind, w, e, took, (int)g_pipes);
    CHECK(w > 0 && w < 400000, "%s: send returned %ld errno %d, want the count sent before the peer left", kind, w, e);
    CHECK(took >= 250, "%s: it returned after %ld ms; the peer left at 300 ms", kind, took);
    CHECK(g_pipes == 0, "%s: SIGPIPE was raised %d times by a send that had sent part, want none", kind, (int)g_pipes);
    free(buf);
    close(a);
    reap(lv);

    /* MSG_DONTWAIT and O_NONBLOCK take what fits, at once. */
    if (stream_pair(tcp, &a, &b)) { CHECK(0, "%s: no pair", kind); return; }
    buf = pattern(0, 400000);
    t0 = now_ms();
    errno = 0;
    w = send(a, buf, 400000, MSG_DONTWAIT);
    e = errno;
    took = now_ms() - t0;
    fcntl(a, F_SETFL, O_NONBLOCK);
    errno = 0;
    const long w2 = write(a, buf, 400000);
    const int e2 = errno;
    printf("    %s: send(MSG_DONTWAIT) of 400000 returned %ld after %ld ms; write() on O_NONBLOCK returned %ld errno %d\n", kind, w, took, w2, e2);
    CHECK(w > 0 && w < 400000 && took < 2000, "%s: send(MSG_DONTWAIT) returned %ld errno %d after %ld ms: it takes what fits", kind, w, e, took);
    CHECK((w2 > 0 && w2 < 400000) || (w2 == -1 && e2 == EAGAIN), "%s: a non-blocking write returned %ld errno %d", kind, w2, e2);
    free(buf);
    close(a);
    close(b);
}
static int case_unix(void) {
    socket_runs(0);
    /* After the peer has gone a write that sends nothing is EPIPE, with the signal. */
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { CHECK(0, "socketpair: %d", errno); return 1; }
    handle(SIGPIPE, on_pipe, 0);
    g_pipes = 0;
    close(sv[1]);
    errno = 0;
    const long w = write(sv[0], "x", 1);
    CHECK(w == -1 && errno == EPIPE && g_pipes == 1, "a write to a closed peer returned %ld errno %d, SIGPIPE %d times", w, errno, (int)g_pipes);
    close(sv[0]);
    return g_wrong;
}
static int case_tcp(void) {
    socket_runs(1);
    return g_wrong;
}

static void write_fully(int fd, const void *buf, unsigned long len) {
    const unsigned char *p = buf;
    while (len > 0) {
        const long w = write(fd, p, len);
        if (w <= 0) _exit(6);
        p += w;
        len -= (unsigned long)w;
    }
}
static void waitall_runs(int tcp) {
    const char *const kind = tcp ? "tcp" : "unix stream";
    int a, b;
    char in[8];
    /* Two halves, 300 ms apart. */
    if (stream_pair(tcp, &a, &b)) { CHECK(0, "%s: no pair", kind); return; }
    long t0 = now_ms(); /* (before the other one begins: this one may stand still for a while) */
    pid_t c = fork();
    if (c == 0) { close(b); alarm(50); write_fully(a, "ab", 2); nap_ms(300); write_fully(a, "cd", 2); nap_ms(300); _exit(0); }
    close(a);
    errno = 0;
    long r = recv(b, in, 4, MSG_WAITALL);
    int e = errno;
    long took = now_ms() - t0;
    printf("    %s: recv(4, MSG_WAITALL) of 2 + 2 bytes returned %ld errno %d after %ld ms\n", kind, r, e, took);
    CHECK(r == 4 && memcmp(in, "abcd", 4) == 0, "%s: recv(MSG_WAITALL) returned %ld errno %d, want 4: it waits for the rest", kind, r, e);
    CHECK(took >= 250 && took < 5000, "%s: it returned after %ld ms; the second half came at 300 ms", kind, took);
    reap(c);
    close(b);

    /* The stream ends after the first half. */
    if (stream_pair(tcp, &a, &b)) { CHECK(0, "%s: no pair", kind); return; }
    t0 = now_ms();
    c = fork();
    if (c == 0) { close(b); alarm(50); write_fully(a, "ab", 2); nap_ms(300); _exit(0); }
    close(a);
    errno = 0;
    r = recv(b, in, 4, MSG_WAITALL);
    e = errno;
    took = now_ms() - t0;
    printf("    %s: recv(4, MSG_WAITALL) of 2 bytes and the end returned %ld errno %d after %ld ms\n", kind, r, e, took);
    CHECK(r == 2 && memcmp(in, "ab", 2) == 0, "%s: recv(MSG_WAITALL) returned %ld errno %d, want 2: the stream ended", kind, r, e);
    CHECK(took >= 250 && took < 5000, "%s: it returned after %ld ms; the sender left at 300 ms", kind, took);
    reap(c);
    close(b);

    /* A handler after the first half. */
    if (stream_pair(tcp, &a, &b)) { CHECK(0, "%s: no pair", kind); return; }
    c = fork();
    if (c == 0) { close(b); alarm(50); write_fully(a, "ab", 2); nap_ms(1500); _exit(0); }
    close(a);
    handle(SIGALRM, on_alarm, 0);
    g_alarms = 0;
    t0 = now_ms();
    alarm_in_ms(300);
    errno = 0;
    r = recv(b, in, 4, MSG_WAITALL);
    e = errno;
    took = now_ms() - t0;
    printf("    %s: recv(4, MSG_WAITALL) of 2 bytes and a handler returned %ld errno %d after %ld ms\n", kind, r, e, took);
    CHECK(g_alarms == 1, "%s: the handler ran %d times", kind, (int)g_alarms);
    CHECK(r == 2 && memcmp(in, "ab", 2) == 0, "%s: recv(MSG_WAITALL) returned %ld errno %d, want 2: what had arrived before the handler", kind, r, e);
    CHECK(took >= 250 && took < 1400, "%s: it returned after %ld ms; the signal came at 300 ms", kind, took);
    kill(c, SIGKILL);
    reap(c);
    close(b);

    /* MSG_DONTWAIT: what is there. */
    if (stream_pair(tcp, &a, &b)) { CHECK(0, "%s: no pair", kind); return; }
    c = fork();
    if (c == 0) { close(b); alarm(50); write_fully(a, "ab", 2); nap_ms(3000); _exit(0); }
    close(a);
    struct pollfd pf = {b, POLLIN, 0};
    poll(&pf, 1, 5000);
    t0 = now_ms();
    errno = 0;
    r = recv(b, in, 4, MSG_WAITALL | MSG_DONTWAIT);
    e = errno;
    took = now_ms() - t0;
    printf("    %s: recv(4, MSG_WAITALL | MSG_DONTWAIT) with 2 bytes there returned %ld errno %d after %ld ms\n", kind, r, e, took);
    CHECK(r == 2 && took < 1000, "%s: recv(MSG_WAITALL | MSG_DONTWAIT) returned %ld errno %d after %ld ms, want 2 at once", kind, r, e, took);
    kill(c, SIGKILL);
    reap(c);
    close(b);

    /* A long one, arriving in five pieces. */
    if (stream_pair(tcp, &a, &b)) { CHECK(0, "%s: no pair", kind); return; }
    c = fork();
    if (c == 0) {
        close(b);
        alarm(50);
        unsigned char *out = pattern(0, 50000);
        for (int k = 0; k < 5; ++k) { write_fully(a, out + k * 10000, 10000); nap_ms(60); }
        _exit(0);
    }
    close(a);
    static unsigned char big[50000];
    errno = 0;
    r = recv(b, big, sizeof big, MSG_WAITALL);
    e = errno;
    unsigned long bad = 0;
    for (long k = 0; k < r; ++k) if (big[k] != pat((unsigned long)k)) ++bad;
    printf("    %s: recv(50000, MSG_WAITALL) of five pieces returned %ld errno %d, %lu bytes out of place\n", kind, r, e, bad);
    CHECK(r == (long)sizeof big && bad == 0, "%s: recv(MSG_WAITALL) returned %ld errno %d (%lu out of place), want 50000", kind, r, e, bad);
    reap(c);
    close(b);
}
static int case_waitall(void) {
    waitall_runs(0);
    waitall_runs(1);
    return g_wrong;
}

/* A pty pair in raw mode: bytes go through as they are. */
static int open_pty(int *m, int *sl) {
    *m = posix_openpt(O_RDWR | O_NOCTTY);
    if (*m < 0 || grantpt(*m) || unlockpt(*m)) return -1;
    const char *name = ptsname(*m);
    if (name == NULL) return -1;
    *sl = open(name, O_RDWR | O_NOCTTY);
    if (*sl < 0) return -1;
    struct termios t;
    if (tcgetattr(*sl, &t)) return -1;
    cfmakeraw(&t);
    return tcsetattr(*sl, TCSANOW, &t);
}
/* fill_up, and what the write that was refused said. */
static unsigned long fill_report(int fd, long *refused, int *refused_errno) {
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
static int pollout_now(int fd) {
    struct pollfd pf = {fd, POLLOUT, 0};
    return poll(&pf, 1, 0) == 1 && (pf.revents & POLLOUT) != 0;
}
static int case_pty(void) {
    int m, sl;
    /* Full, non-blocking: EAGAIN, and not writable -- in both directions. */
    for (int from_master = 0; from_master <= 1; ++from_master) {
        const char *const dir = from_master ? "master to slave" : "slave to master";
        if (open_pty(&m, &sl)) { CHECK(0, "no pty: %d", errno); return 1; }
        const int w = from_master ? m : sl, r = from_master ? sl : m;
        long refused = 7;
        int e = 0;
        const unsigned long held = fill_report(w, &refused, &e);
        const int writable_full = pollout_now(w);
        unsigned long bad = 0;
        const unsigned long got = take_all(r, &bad, 0);
        const int writable_empty = pollout_now(w);
        printf("    %s: a full pty holds %lu bytes; the refused write returned %ld errno %d; POLLOUT full %d, emptied %d\n",
               dir, held, refused, e, writable_full, writable_empty);
        CHECK(held > 0 && got == held && bad == 0, "%s: %lu bytes written, %lu read back (%lu out of place)", dir, held, got, bad);
        CHECK(refused == -1 && e == EAGAIN, "%s: a non-blocking write into a full pty returned %ld errno %d, want -1 / EAGAIN (%d)",
              dir, refused, e, EAGAIN);
        CHECK(!writable_full, "%s: poll() calls a full pty writable", dir);
        CHECK(writable_empty, "%s: poll() does not call an emptied pty writable", dir);
        close(m);
        close(sl);
    }
    /* Blocking, the whole of it -- in both directions. */
    for (int from_master = 0; from_master <= 1; ++from_master) {
        if (open_pty(&m, &sl)) { CHECK(0, "no pty: %d", errno); return 1; }
        const int w = from_master ? m : sl, r = from_master ? sl : m;
        const long since = now_ms();
        const pid_t rd = reader_child(r, w, 300, 40000 + 20000);
        close(r);
        unsigned long pos = 0;
        whole(from_master ? "pty master" : "pty slave", w, W_WRITE, 40000, &pos, since);
        whole(from_master ? "pty master" : "pty slave", w, W_WRITEV, 20000, &pos, 0);
        close(w);
        const int st = reap(rd);
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "pty reader: status %#x (3 = bytes out of place, 4 = another count)", st);
    }
    /* A handler: after part went in, and before anything did. */
    if (open_pty(&m, &sl)) { CHECK(0, "no pty: %d", errno); return 1; }
    handle(SIGALRM, on_alarm, 0);
    g_alarms = 0;
    unsigned char *buf = pattern(0, 40000);
    long t0 = now_ms();
    alarm_in_ms(300);
    errno = 0;
    long w = write(sl, buf, 40000);
    int e = errno;
    long took = now_ms() - t0;
    printf("    pty slave, part written, then a handler: write() returned %ld errno %d after %ld ms\n", w, e, took);
    CHECK(g_alarms == 1, "the handler ran %d times", (int)g_alarms);
    CHECK(w > 0 && w < 40000 && took >= 250 && took < 3000, "write returned %ld errno %d after %ld ms, want the count so far at 300 ms", w, e, took);
    g_alarms = 0;
    t0 = now_ms();
    alarm_in_ms(300);
    errno = 0;
    w = write(sl, buf, 40000); /* the pty is full now: nothing goes in */
    e = errno;
    took = now_ms() - t0;
    printf("    pty slave, nothing written, then a handler: write() returned %ld errno %d after %ld ms\n", w, e, took);
    CHECK(g_alarms == 1 && w == -1 && e == EINTR && took >= 250 && took < 3000,
          "write returned %ld errno %d after %ld ms (handler ran %d times), want -1 / EINTR (%d) at 300 ms", w, e, took, (int)g_alarms, EINTR);
    close(m);
    close(sl);

    /* The master goes away while a slave write waits. */
    if (open_pty(&m, &sl)) { CHECK(0, "no pty: %d", errno); return 1; }
    t0 = now_ms();
    const pid_t holder = fork();
    if (holder == 0) { close(sl); alarm(50); nap_ms(300); _exit(0); }
    close(m);
    errno = 0;
    w = write(sl, buf, 40000);
    e = errno;
    took = now_ms() - t0;
    errno = 0;
    const long w2 = write(sl, buf, 10);
    const int e2 = errno;
    printf("    pty slave, the master goes away: write() returned %ld errno %d after %ld ms; the next one %ld errno %d\n", w, e, took, w2, e2);
    CHECK(w > 0 && w < 40000 && took >= 250 && took < 5000, "write returned %ld errno %d after %ld ms, want the count so far once the master had gone (300 ms)", w, e, took);
    CHECK(w2 == -1 && e2 == EIO, "a write to a pty without a master returned %ld errno %d, want -1 / EIO (%d)", w2, e2, EIO);
    reap(holder);
    close(sl);

    /* poll(POLLOUT) on a full pty returns when the other side has read. */
    if (open_pty(&m, &sl)) { CHECK(0, "no pty: %d", errno); return 1; }
    long refused = 0;
    fill_report(sl, &refused, &e);
    t0 = now_ms();
    const pid_t lv = leaver_child(m, -1, 300, 1000);
    struct pollfd pf = {sl, POLLOUT, 0};
    const int pr = poll(&pf, 1, 5000);
    took = now_ms() - t0;
    printf("    pty slave full: poll(POLLOUT) returned %d revents %#x after %ld ms\n", pr, (unsigned)pf.revents, took);
    CHECK(pr == 1 && (pf.revents & POLLOUT) != 0 && took >= 250 && took < 4000,
          "poll returned %d revents %#x after %ld ms, want POLLOUT once the master had read (300 ms)", pr, (unsigned)pf.revents, took);
    reap(lv);
    free(buf);
    close(m);
    close(sl);
    return g_wrong;
}

static int case_stop(void) {
    int p[2], res[2];
    if (pipe(p) || pipe(res)) { CHECK(0, "pipe: %d", errno); return 1; }
    const pid_t wr = fork();
    if (wr == 0) {
        close(p[0]);
        close(res[0]);
        alarm(50);
        unsigned char *buf = pattern(0, 200000);
        const long w = write(p[1], buf, 200000);
        write_fully(res[1], &w, sizeof w);
        _exit(0);
    }
    close(p[1]);
    close(res[1]);
    nap_ms(300); /* the writer has filled the pipe and waits */
    kill(wr, SIGSTOP);
    int st = 0;
    const pid_t s = waitpid(wr, &st, WUNTRACED);
    CHECK(s == wr && WIFSTOPPED(st), "the writer did not stop: waitpid %d status %#x", (int)s, st);
    nap_ms(100);
    kill(wr, SIGCONT);
    nap_ms(100);
    static unsigned char in[4096];
    unsigned long got = 0, bad = 0;
    long r;
    while ((r = read(p[0], in, sizeof in)) > 0) {
        for (long k = 0; k < r; ++k) if (in[k] != pat(got + (unsigned long)k)) ++bad;
        got += (unsigned long)r;
    }
    long w = -99;
    const long rr = read(res[0], &w, sizeof w);
    st = reap(wr);
    printf("    stopped and continued part way: write() of 200000 returned %ld; the reader got %lu bytes, %lu out of place\n", w, got, bad);
    CHECK(rr == (long)sizeof w && w > 0, "the writer reported %ld (read %ld), status %#x", w, rr, st);
    CHECK(w > 0 && got == (unsigned long)w && bad == 0, "the write said %ld, the reader got %lu bytes (%lu out of place)", w, got, bad);
    close(p[0]);
    close(res[0]);
    return g_wrong;
}

static int case_alone(void) {
    /* A writev() that waits while nothing else can run: when its process has
     * closed the pipe, the reader must come to the end of the stream. */
    int p[2];
    if (pipe(p)) { CHECK(0, "pipe: %d", errno); return 1; }
    const unsigned long cap = fill_up(p[1]);
    const long t0 = now_ms();
    const pid_t rd = fork();
    if (rd == 0) {
        close(p[1]);
        alarm(8); /* the end of the stream must come long before this */
        nap_ms(400);
        static unsigned char in[4096];
        unsigned long got = 0;
        long r;
        while ((r = read(p[0], in, sizeof in)) > 0) got += (unsigned long)r;
        _exit(got == cap + 3000 ? 0 : 4);
    }
    close(p[0]);
    unsigned char *buf = pattern(cap, 3000);
    struct iovec iov[2] = {{buf, 1000}, {buf + 1000, 2000}};
    nap_ms(100); /* the reader is asleep by now: nothing else can run */
    errno = 0;
    const long w = writev(p[1], iov, 2);
    const int e = errno;
    const long took = now_ms() - t0;
    close(p[1]);
    const long t1 = now_ms();
    const int st = reap(rd);
    printf("    writev() into a full pipe returned %ld errno %d after %ld ms; the reader ended with status %#x %ld ms after the close\n",
           w, e, took, st, now_ms() - t1);
    CHECK(w == 3000 && took >= 390, "writev returned %ld errno %d after %ld ms, want 3000 once the reader had started (400 ms)", w, e, took);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "the reader: status %#x -- killed by its alarm (%d) means it never saw the end of the stream: the pipe was still open for writing",
          st, SIGALRM);
    free(buf);

    /* A readv() that waits while nothing else can run: when its process has
     * closed the pipe, a writer must be told there is no reader. */
    int go[2];
    if (pipe(p) || pipe(go)) { CHECK(0, "pipe: %d", errno); return 1; }
    const long t2 = now_ms();
    const pid_t wr = fork();
    if (wr == 0) {
        close(p[0]);
        close(go[1]);
        alarm(50);
        signal(SIGPIPE, SIG_IGN);
        nap_ms(400);
        write_fully(p[1], "0123456789", 10);
        char t;
        if (read(go[0], &t, 1) != 0) _exit(7); /* the parent closing `go` is the cue */
        nap_ms(100);
        errno = 0;
        const long x = write(p[1], "x", 1);
        _exit(x == -1 && errno == EPIPE ? 0 : x == 1 ? 5 : 8);
    }
    close(p[1]);
    close(go[0]);
    char one[4], two[16];
    struct iovec riov[2] = {{one, sizeof one}, {two, sizeof two}};
    nap_ms(100); /* the writer is asleep by now: nothing else can run */
    errno = 0;
    const long r = readv(p[0], riov, 2);
    const int re = errno;
    const long rtook = now_ms() - t2;
    close(p[0]);
    close(go[1]);
    const int wst = reap(wr);
    printf("    readv() of an empty pipe returned %ld errno %d after %ld ms; the writer ended with status %#x\n", r, re, rtook, wst);
    CHECK(r == 10 && rtook >= 390 && memcmp(one, "0123", 4) == 0 && memcmp(two, "456789", 6) == 0,
          "readv returned %ld errno %d after %ld ms, want the 10 bytes written at 400 ms", r, re, rtook);
    CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0,
          "the writer: status %#x -- exit 5 means its write after the reader had closed went in: the pipe was still open for reading", wst);
    return g_wrong;
}

struct tcase { const char *name; int (*run)(void); };
static int run_case(const struct tcase *t) {
    const pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) {
        alarm(90);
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
#ifdef ALONE_ONLY /* a probe build: just the last case */
    (void)argc; (void)argv;
    const int alone = case_alone();
    printf("WALONE %s\n", alone ? "WRONG" : "PASS");
    return alone;
#endif
#ifdef PTY_ONLY /* a probe build: just the pty case */
    (void)argc; (void)argv;
    alarm(120);
    const int pty = case_pty();
    printf("WPTY %s\n", pty ? "WRONG" : "PASS");
    return pty;
#endif
    static const struct tcase cases[] = {
        {"pipe", case_pipe},
        {"pipe signal", case_pipe_signal},
        {"pipe reader gone", case_pipe_gone},
        {"unix", case_unix},
        {"tcp", case_tcp},
        {"waitall", case_waitall},
        {"pty", case_pty},
        {"stop", case_stop},
        {"alone", case_alone},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(cases[i].name, argv[1]) != 0) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("WRITEALL %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
