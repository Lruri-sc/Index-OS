/* A connect() that does not wait, and a connection that is refused or reset.
 *
 *  - "in progress": connect() on a non-blocking socket whose SYN is not
 *    answered at once returns EINPROGRESS; a second connect() says EALREADY;
 *    the socket is not writable until the handshake is over -- then poll()
 *    (and epoll) report it writable, SO_ERROR is 0, and bytes flow;
 *  - "refused later": the same, but the listener goes away: poll() reports
 *    an error, SO_ERROR says ECONNREFUSED -- once --, and the socket can be
 *    connected again;
 *  - "at once": non-blocking connects that are answered immediately -- to a
 *    listener with room, to a port nobody listens on;
 *  - "so_error": SO_ERROR is 0 on sockets nothing has happened to;
 *  - "unread": closing a connection with unread data in it resets it: the
 *    peer's blocked send() ends at once (not after its retransmissions have
 *    run out), what the closer had sent can still be read, and later sends
 *    fail;
 *  - "gone": data sent to a connection the peer has closed is answered with
 *    a reset, so the sender learns of it on its next send();
 *  - "graceful": a close with nothing unread is still a clean end of stream;
 *  - "meanwhile": while the handshake is under way the socket is neither
 *    broken nor connected: send(), recv() and read() say EAGAIN (and nobody
 *    gets SIGPIPE), getpeername() says ENOTCONN; a blocking send() waits for
 *    the handshake and then goes out;
 *  - "told by io": a handshake that fails is reported to whichever call
 *    comes first -- send() after poll(), or a read() that slept through it
 *    -- once, as ECONNREFUSED, and not as a signal;
 *  - "no connection": read(), recv() and recvmsg() on a TCP socket that was
 *    never connected, or that listens, fail with ENOTCONN at once;
 *  - "recvmsg": recvmsg() on a non-blocking socket, or with MSG_DONTWAIT,
 *    does not wait for data that is not there (TCP, UDP, unix).
 * Index made a non-blocking connect() wait like a blocking one, answered
 * SO_ERROR with 0 whatever had happened, and never reset a connection: a
 * sender whose peer had closed went on until its retransmissions gave up,
 * eight seconds later. read() and recvmsg() slept for ever on a socket with
 * no connection, and recvmsg() slept on a non-blocking one.
 * Linux net/ipv4/af_inet.c (__inet_stream_connect), net/ipv4/tcp.c
 * (tcp_close, tcp_poll, tcp_recvmsg_locked), net/core/stream.c
 * (sk_stream_wait_connect), net/ipv4/tcp_input.c (tcp_rcv_state_process).
 * Success marker: NBCONNECT PASS.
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
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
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
static int reap(pid_t c) {
    int st = 0;
    waitpid(c, &st, 0);
    return st;
}
static int so_error(int fd) {
    int e = -1;
    socklen_t l = sizeof e;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &l) != 0) return -errno - 1000;
    return l == sizeof e ? e : -2000;
}
/* Another connect() on a socket whose attempt has failed and whose error somebody else has been told: it hears once
 * that the attempt is over (ECONNABORTED), the next one begins anew. (Linux __inet_stream_connect: SS_CONNECTING.) */
static int over(int fd, const struct sockaddr_in *to) {
    errno = 0;
    const int r = connect(fd, (const struct sockaddr *)to, sizeof *to);
    CHECK(r == -1 && errno == ECONNABORTED, "connect() after the error was taken: %d errno %d, want ECONNABORTED (%d)", r, errno, ECONNABORTED);
    errno = 0;
    return connect(fd, (const struct sockaddr *)to, sizeof *to);
}
/* A call that must not sleep is run under a guard: a timer whose signal
 * (no SA_RESTART) cuts a sleeping call short with EINTR, so "it slept" is a
 * measured result and not a hung test. */
static volatile sig_atomic_t g_guard_hits, g_pipes;
static timer_t g_guard;
static void on_guard(int sig) { (void)sig; ++g_guard_hits; }
static void on_pipe(int sig) { (void)sig; ++g_pipes; }
static void guard_init(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_guard;
    sigaction(SIGUSR1, &sa, NULL);
    struct sigevent ev;
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_SIGNAL;
    ev.sigev_signo = SIGUSR1;
    if (timer_create(CLOCK_MONOTONIC, &ev, &g_guard) != 0) { printf("    no guard timer: errno %d\n", errno); _exit(3); }
}
static void guard_arm(long ms) {
    struct itimerspec it = {{0, 0}, {ms / 1000, (ms % 1000) * 1000000L}};
    timer_settime(g_guard, 0, &it, NULL);
}
static void guard_disarm(void) {
    struct itimerspec it = {{0, 0}, {0, 0}};
    timer_settime(g_guard, 0, &it, NULL);
}
/* r = the call's result, e = its errno, took = how long it was gone (ms). */
#define GUARDED(limit_ms, expr, r, e, took) \
    do { const long t_ = now_ms(); guard_arm(limit_ms); errno = 0; (r) = (expr); (e) = errno; guard_disarm(); (took) = now_ms() - t_; } while (0)
#define PROMPT(expr, r, e, took) GUARDED(1000, expr, r, e, took)
static long rmsg(int fd, void *buf, unsigned long cap, int flags) {
    struct iovec iov = {buf, cap};
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    return recvmsg(fd, &mh, flags);
}
/* A listener on the loopback, on a port of the kernel's choosing. */
static int listener(int backlog, struct sockaddr_in *at) {
    memset(at, 0, sizeof *at);
    at->sin_family = AF_INET;
    at->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int ls = socket(AF_INET, SOCK_STREAM, 0);
    socklen_t al = sizeof *at;
    if (ls < 0 || bind(ls, (struct sockaddr *)at, sizeof *at) || listen(ls, backlog) ||
        getsockname(ls, (struct sockaddr *)at, &al)) return -1;
    return ls;
}
/* A connected pair over the loopback. */
static int tcp_pair(int *c, int *s) {
    struct sockaddr_in a;
    const int ls = listener(4, &a);
    if (ls < 0) return -1;
    *c = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(*c, (struct sockaddr *)&a, sizeof a)) { close(ls); return -1; }
    struct pollfd pf = {ls, POLLIN, 0};
    if (poll(&pf, 1, 5000) != 1) { close(ls); return -1; }
    *s = accept(ls, NULL, NULL);
    close(ls);
    return *s >= 0 ? 0 : -1;
}

/* Fill a listener's queue with connections nobody accepts until a
 * non-blocking connect() stays unanswered: that one is returned, still in
 * progress (its first connect()'s result and duration through the out
 * pointers). The others go into held[]. -1: none stayed pending. */
static int pending_connect(const struct sockaddr_in *at, int held[], int *nheld, int *first_errno, long *first_ms) {
    *nheld = 0;
    for (int k = 0; k < 12; ++k) {
        const int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (fd < 0) return -1;
        const long t0 = now_ms();
        errno = 0;
        const int r = connect(fd, (const struct sockaddr *)at, sizeof *at);
        const int e = errno;
        const long took = now_ms() - t0;
        if (r == 0) { held[(*nheld)++] = fd; continue; }       /* answered at once */
        if (e != EINPROGRESS) { *first_errno = e; *first_ms = took; close(fd); return -1; }
        struct pollfd pf = {fd, POLLOUT, 0};
        if (poll(&pf, 1, 300) == 1 && (pf.revents & POLLOUT) && so_error(fd) == 0) { held[(*nheld)++] = fd; continue; }
        *first_errno = e;
        *first_ms = took;
        return fd;
    }
    return -1;
}
static void close_all(int fds[], int n) {
    for (int k = 0; k < n; ++k) close(fds[k]);
}
/* The server's side of "bytes flow": among the connections accepted so far
 * (acc[0..*nacc)) and those still to be accepted from ls, find the one that
 * carries "ping" and answer "pong" on it. 1 = found. */
static int serve_ping(int ls, int acc[], int *nacc, int cap) {
    const long t0 = now_ms();
    while (now_ms() - t0 < 4000) {
        for (int k = 0; k < *nacc; ++k) {
            struct pollfd rp = {acc[k], POLLIN, 0};
            char in[8];
            if (poll(&rp, 1, 0) == 1 && recv(acc[k], in, sizeof in, MSG_DONTWAIT) == 4 && memcmp(in, "ping", 4) == 0) {
                CHECK(write(acc[k], "pong", 4) == 4, "reply: errno %d", errno);
                return 1;
            }
        }
        struct pollfd lp = {ls, POLLIN, 0};
        if (*nacc < cap && poll(&lp, 1, 100) == 1) {
            const int a = accept(ls, NULL, NULL);
            if (a >= 0) acc[(*nacc)++] = a;
        } else if (*nacc >= cap) {
            nap_ms(50);
        }
    }
    return 0;
}

static int case_in_progress(void) {
    for (int with_epoll = 0; with_epoll <= 1; ++with_epoll) {
        struct sockaddr_in at;
        const int ls = listener(1, &at);
        if (ls < 0) { CHECK(0, "no listener: errno %d", errno); return 1; }
        int held[12], nheld = 0, e = 0;
        long first_ms = 0;
        const long t0 = now_ms();
        const int p = pending_connect(&at, held, &nheld, &e, &first_ms);
        printf("    %d connection(s) queued; the next non-blocking connect() gave errno %d after %ld ms\n", nheld, e, first_ms);
        CHECK(p >= 0, "no connect() stayed in progress (errno %d after %ld ms; %d queued; %ld ms in all): a non-blocking connect to a full listener returns EINPROGRESS (%d) at once",
              e, first_ms, nheld, now_ms() - t0, EINPROGRESS);
        if (p < 0) { close_all(held, nheld); close(ls); continue; }
        CHECK(first_ms < 300, "connect() took %ld ms to say EINPROGRESS", first_ms);
        errno = 0;
        const int again = connect(p, (struct sockaddr *)&at, sizeof at);
        CHECK(again == -1 && errno == EALREADY, "a second connect() while the first is in progress: %d errno %d, want -1 / EALREADY (%d)", again, errno, EALREADY);
        struct pollfd pf = {p, POLLOUT, 0};
        CHECK(poll(&pf, 1, 0) == 0, "poll() calls a socket writable whose handshake is not over (revents %#x)", (unsigned)pf.revents);
        /* The server takes one connection: the next SYN gets in. */
        const int a0 = accept(ls, NULL, NULL);
        CHECK(a0 >= 0, "accept: errno %d", errno);
        const long t1 = now_ms();
        int ready = 0;
        unsigned events = 0;
        if (!with_epoll) {
            pf.revents = 0;
            ready = poll(&pf, 1, 6000);
            events = (unsigned)pf.revents;
        } else {
            const int ep = epoll_create1(0);
            struct epoll_event ev = {EPOLLOUT, {.fd = p}}, got;
            epoll_ctl(ep, EPOLL_CTL_ADD, p, &ev);
            ready = epoll_wait(ep, &got, 1, 6000);
            events = ready == 1 ? got.events : 0;
            close(ep);
        }
        const long waited = now_ms() - t1;
        const int err = so_error(p);
        printf("    %s: ready %d, events %#x after %ld ms; SO_ERROR %d\n", with_epoll ? "epoll_wait" : "poll", ready, events, waited, err);
        CHECK(ready == 1 && (events & POLLOUT) && !(events & (POLLERR | POLLHUP)) && waited < 5000,
              "%s returned %d with events %#x after %ld ms, want writable once the handshake is over", with_epoll ? "epoll_wait" : "poll", ready, events, waited);
        CHECK(err == 0, "SO_ERROR says %d after a successful handshake", err);
        errno = 0;
        const int third = connect(p, (struct sockaddr *)&at, sizeof at);
        CHECK(third == 0 || (third == -1 && errno == EISCONN), "connect() on the connected socket: %d errno %d, want 0 or EISCONN", third, errno);
        struct sockaddr_in peer;
        socklen_t pl = sizeof peer;
        CHECK(getpeername(p, (struct sockaddr *)&peer, &pl) == 0 && peer.sin_port == at.sin_port, "getpeername: errno %d", errno);
        /* bytes flow: find our connection among the accepted ones */
        fcntl(p, F_SETFL, 0);
        CHECK(write(p, "ping", 4) == 4, "write: errno %d", errno);
        int acc[16], nacc = 0;
        acc[nacc++] = a0;
        const int found = serve_ping(ls, acc, &nacc, 16);
        char in[8] = {0};
        struct pollfd rp = {p, POLLIN, 0};
        const long r = found && poll(&rp, 1, 3000) == 1 ? read(p, in, sizeof in) : -1;
        CHECK(found && r == 4 && memcmp(in, "pong", 4) == 0, "the connection made in the background does not carry data (found %d, read %ld)", found, r);
        close_all(acc, nacc);
        close_all(held, nheld);
        close(p);
        close(ls);
    }
    return g_wrong;
}

static int case_refused_later(void) {
    struct sockaddr_in at;
    const int ls = listener(1, &at);
    if (ls < 0) { CHECK(0, "no listener: errno %d", errno); return 1; }
    int held[12], nheld = 0, e = 0;
    long first_ms = 0;
    const int p = pending_connect(&at, held, &nheld, &e, &first_ms);
    CHECK(p >= 0, "no connect() stayed in progress (errno %d after %ld ms, %d queued)", e, first_ms, nheld);
    if (p < 0) { close_all(held, nheld); close(ls); return 1; }
    close(ls); /* nobody listens there any more: the next SYN is refused */
    struct pollfd pf = {p, POLLOUT, 0};
    const long t0 = now_ms();
    const int ready = poll(&pf, 1, 8000);
    const long waited = now_ms() - t0;
    const int err1 = so_error(p), err2 = so_error(p);
    printf("    the listener closed: poll returned %d revents %#x after %ld ms; SO_ERROR %d, then %d\n", ready, (unsigned)pf.revents, waited, err1, err2);
    CHECK(ready == 1 && (pf.revents & POLLERR) && waited < 6000, "poll returned %d revents %#x after %ld ms, want an error reported", ready, (unsigned)pf.revents, waited);
    CHECK(err1 == ECONNREFUSED, "SO_ERROR says %d, want ECONNREFUSED (%d)", err1, ECONNREFUSED);
    CHECK(err2 == 0, "SO_ERROR says %d the second time, want 0: reading it clears it", err2);
    /* the socket is not used up: it can connect somewhere that answers */
    struct sockaddr_in live;
    const int ls2 = listener(4, &live);
    int r = over(p, &live);
    if (r == -1 && errno == EINPROGRESS) {
        pf.revents = 0;
        r = poll(&pf, 1, 3000) == 1 && so_error(p) == 0 ? 0 : -1;
    }
    CHECK(ls2 >= 0 && r == 0, "connecting the same socket again: %d errno %d", r, errno);
    close_all(held, nheld);
    close(p);
    if (ls2 >= 0) close(ls2);
    return g_wrong;
}

static int case_at_once(void) {
    /* a listener with room */
    struct sockaddr_in at;
    const int ls = listener(4, &at);
    if (ls < 0) { CHECK(0, "no listener: errno %d", errno); return 1; }
    const int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    errno = 0;
    int r = connect(c, (struct sockaddr *)&at, sizeof at);
    const int e = errno;
    struct pollfd pf = {c, POLLOUT, 0};
    const int ready = poll(&pf, 1, 2000);
    printf("    a listener with room: connect() returned %d errno %d; poll %d revents %#x; SO_ERROR %d\n", r, e, ready, (unsigned)pf.revents, so_error(c));
    CHECK(r == 0 || (r == -1 && e == EINPROGRESS), "connect returned %d errno %d, want 0 or EINPROGRESS", r, e);
    CHECK(ready == 1 && (pf.revents & POLLOUT) && !(pf.revents & POLLERR) && so_error(c) == 0, "the connection is not usable: poll %d revents %#x", ready, (unsigned)pf.revents);
    close(c);
    /* a port nobody listens on (the listener's, once it is closed) */
    close(ls);
    const int d = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    const long t0 = now_ms();
    errno = 0;
    r = connect(d, (struct sockaddr *)&at, sizeof at);
    int why = errno;
    if (r == -1 && why == EINPROGRESS) {
        struct pollfd qf = {d, POLLOUT, 0};
        poll(&qf, 1, 5000);
        why = so_error(d);
    }
    const long took = now_ms() - t0;
    printf("    nobody listening: refused with errno %d after %ld ms\n", why, took);
    CHECK(r == -1 && why == ECONNREFUSED && took < 3000, "connect to a closed port: %d, errno %d after %ld ms, want ECONNREFUSED (%d)", r, why, took, ECONNREFUSED);
    close(d);
    return g_wrong;
}

static int case_so_error(void) {
    int c, s, sv[2];
    const int fresh = socket(AF_INET, SOCK_STREAM, 0);
    const int udp = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(so_error(fresh) == 0, "SO_ERROR on a new TCP socket: %d", so_error(fresh));
    CHECK(so_error(udp) == 0, "SO_ERROR on a UDP socket: %d", so_error(udp));
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
        CHECK(so_error(sv[0]) == 0, "SO_ERROR on a unix socket: %d", so_error(sv[0]));
        close(sv[0]);
        close(sv[1]);
    }
    if (tcp_pair(&c, &s) == 0) {
        CHECK(so_error(c) == 0 && so_error(s) == 0, "SO_ERROR on a connected pair: %d %d", so_error(c), so_error(s));
        close(c);
        close(s);
    } else {
        CHECK(0, "no tcp pair");
    }
    close(fresh);
    close(udp);
    return g_wrong;
}

static int case_unread(void) {
    /* The peer closes with our bytes unread while we are blocked sending. */
    int c, s;
    if (tcp_pair(&c, &s)) { CHECK(0, "no tcp pair"); return 1; }
    const pid_t peer = fork();
    if (peer == 0) {
        close(c);
        alarm(30);
        nap_ms(300);
        char in[1000];
        if (recv(s, in, sizeof in, MSG_WAITALL) != (long)sizeof in) _exit(2);
        if (write(s, "bye", 3) != 3) _exit(3);
        _exit(0); /* closes with thousands of bytes unread */
    }
    close(s);
    signal(SIGPIPE, SIG_IGN);
    setsockopt(c, SOL_SOCKET, SO_SNDBUF, &(int){20000}, sizeof(int)); /* (left alone it grows until all of it has room) */
    unsigned char *buf = calloc(1, 400000);
    const long t0 = now_ms();
    errno = 0;
    const long w = send(c, buf, 400000, 0);
    const int e = errno;
    const long took = now_ms() - t0;
    printf("    the peer closed with data unread: send() of 400000 returned %ld errno %d after %ld ms\n", w, e, took);
    CHECK(w < 400000 && took >= 250, "send returned %ld after %ld ms: the peer left at 300 ms", w, took);
    CHECK(took < 2500, "send() came back %ld ms after it started; the peer closed at 300 ms -- a reset tells the sender at once", took);
    /* what the peer had sent before it closed is still there to read */
    char in[8] = {0};
    struct pollfd pf = {c, POLLIN, 0};
    long r = poll(&pf, 1, 2000) == 1 ? recv(c, in, sizeof in, 0) : -9;
    CHECK(r == 3 && memcmp(in, "bye", 3) == 0, "the bytes the peer sent before closing: recv returned %ld errno %d", r, errno);
    /* and from now on sends fail */
    errno = 0;
    const long w2 = send(c, buf, 100, 0);
    CHECK(w2 == -1 && (errno == EPIPE || errno == ECONNRESET), "a send on the reset connection returned %ld errno %d, want EPIPE or ECONNRESET", w2, errno);
    free(buf);
    close(c);
    reap(peer);
    return g_wrong;
}

static int case_gone(void) {
    /* The peer has read everything and closed; then we send. */
    int c, s;
    if (tcp_pair(&c, &s)) { CHECK(0, "no tcp pair"); return 1; }
    signal(SIGPIPE, SIG_IGN);
    CHECK(write(c, "one", 3) == 3, "write: errno %d", errno);
    char in[8];
    CHECK(read(s, in, sizeof in) == 3, "read: errno %d", errno);
    close(s);
    nap_ms(100);
    const long t0 = now_ms();
    long first_bad = -1, w = 0;
    int e = 0, sends = 0;
    while (now_ms() - t0 < 6000) {
        errno = 0;
        w = send(c, "more", 4, 0);
        e = errno;
        ++sends;
        if (w < 0) { first_bad = now_ms() - t0; break; }
        nap_ms(50);
    }
    printf("    sending to a connection the peer has closed: send() number %d failed with errno %d after %ld ms\n", sends, e, first_bad);
    CHECK(first_bad >= 0 && first_bad < 1500 && (e == EPIPE || e == ECONNRESET),
          "after %d sends over %ld ms the last returned %ld errno %d: the peer's reset must reach the sender within a send or two", sends, now_ms() - t0, w, e);
    close(c);
    return g_wrong;
}

static int case_graceful(void) {
    /* Nothing unread at the close: the peer reads all of it, then the end. */
    int c, s;
    if (tcp_pair(&c, &s)) { CHECK(0, "no tcp pair"); return 1; }
    const pid_t writer = fork();
    if (writer == 0) {
        close(s);
        alarm(30);
        static unsigned char out[50000];
        for (unsigned k = 0; k < sizeof out; ++k) out[k] = (unsigned char)(k * 7 + 1);
        unsigned long sent = 0;
        while (sent < sizeof out) {
            const long w = write(c, out + sent, sizeof out - sent);
            if (w <= 0) _exit(2);
            sent += (unsigned long)w;
        }
        _exit(0); /* closes with nothing unread */
    }
    close(c);
    nap_ms(200); /* the writer has finished and closed before we read a byte */
    static unsigned char in[4096];
    unsigned long got = 0, bad = 0;
    long r;
    errno = 0;
    while ((r = read(s, in, sizeof in)) > 0) {
        for (long k = 0; k < r; ++k) if (in[k] != (unsigned char)((got + (unsigned long)k) * 7 + 1)) ++bad;
        got += (unsigned long)r;
    }
    const int st = reap(writer);
    printf("    a close with nothing unread: the reader got %lu bytes (%lu out of place), then read() returned %ld errno %d\n", got, bad, r, errno);
    CHECK(got == 50000 && bad == 0 && r == 0, "%lu bytes (%lu out of place), last read %ld errno %d: want all 50000 and then the end of the stream", got, bad, r, errno);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the writer: status %#x", st);
    close(s);
    return g_wrong;
}

static int case_meanwhile(void) {
    signal(SIGPIPE, on_pipe);
    guard_init();
    struct sockaddr_in at;
    const int ls = listener(1, &at);
    if (ls < 0) { CHECK(0, "no listener: errno %d", errno); return 1; }
    int held[12], nheld = 0, e = 0;
    long first_ms = 0;
    const int p = pending_connect(&at, held, &nheld, &e, &first_ms);
    CHECK(p >= 0, "no connect() stayed in progress (errno %d after %ld ms, %d queued)", e, first_ms, nheld);
    if (p < 0) { close_all(held, nheld); close(ls); return 1; }
    char in[8];
    long r, took;
    int err;
    PROMPT(send(p, "x", 1, 0), r, err, took);
    printf("    while the handshake is under way: send() %ld errno %d after %ld ms (SIGPIPE %d)", r, err, took, (int)g_pipes);
    CHECK(r == -1 && err == EAGAIN && took < 500, "send() while connecting: %ld errno %d after %ld ms, want -1 / EAGAIN (%d)", r, err, took, EAGAIN);
    CHECK(g_pipes == 0, "send() on a socket that is still connecting raised SIGPIPE");
    PROMPT(recv(p, in, sizeof in, 0), r, err, took);
    printf("; recv() %ld errno %d", r, err);
    CHECK(r == -1 && err == EAGAIN && took < 500, "recv() while connecting: %ld errno %d after %ld ms, want -1 / EAGAIN", r, err, took);
    PROMPT(read(p, in, sizeof in), r, err, took);
    printf("; read() %ld errno %d\n", r, err);
    CHECK(r == -1 && err == EAGAIN && took < 500, "read() while connecting: %ld errno %d after %ld ms, want -1 / EAGAIN", r, err, took);
    struct sockaddr_in peer;
    socklen_t pl = sizeof peer;
    errno = 0;
    const int gp = getpeername(p, (struct sockaddr *)&peer, &pl);
    CHECK(gp == -1 && errno == ENOTCONN, "getpeername() while connecting: %d errno %d, want -1 / ENOTCONN (%d)", gp, errno, ENOTCONN);
    /* A blocking send waits for the handshake -- and then goes out. The
     * server takes one connection, so the next SYN gets in. */
    fcntl(p, F_SETFL, 0);
    int acc[16], nacc = 0;
    const int a0 = accept(ls, NULL, NULL);
    CHECK(a0 >= 0, "accept: errno %d", errno);
    if (a0 >= 0) acc[nacc++] = a0;
    GUARDED(6000, send(p, "ping", 4, 0), r, err, took);
    printf("    a blocking send() during the handshake: %ld errno %d after %ld ms\n", r, err, took);
    CHECK(r == 4 && took < 5000, "a blocking send() while connecting returned %ld errno %d after %ld ms, want 4 once the handshake is over", r, err, took);
    const int found = r == 4 && serve_ping(ls, acc, &nacc, 16);
    struct pollfd rp = {p, POLLIN, 0};
    memset(in, 0, sizeof in);
    const long got = found && poll(&rp, 1, 3000) == 1 ? read(p, in, sizeof in) : -1;
    CHECK(found && got == 4 && memcmp(in, "pong", 4) == 0, "the bytes sent during the handshake did not arrive (found %d, read %ld)", found, got);
    close_all(acc, nacc);
    close_all(held, nheld);
    close(p);
    close(ls);
    return g_wrong;
}

static int case_told_by_io(void) {
    signal(SIGPIPE, on_pipe);
    guard_init();
    for (int sleeping_read = 0; sleeping_read <= 1; ++sleeping_read) {
        struct sockaddr_in at;
        const int ls = listener(1, &at);
        if (ls < 0) { CHECK(0, "no listener: errno %d", errno); return 1; }
        int held[12], nheld = 0, e = 0;
        long first_ms = 0;
        const int p = pending_connect(&at, held, &nheld, &e, &first_ms);
        CHECK(p >= 0, "no connect() stayed in progress (errno %d after %ld ms, %d queued)", e, first_ms, nheld);
        if (p < 0) { close_all(held, nheld); close(ls); continue; }
        char in[8];
        long r, took;
        int err;
        if (!sleeping_read) {
            close(ls); /* the next SYN is refused */
            struct pollfd pf = {p, POLLOUT, 0};
            const int ready = poll(&pf, 1, 8000);
            struct sockaddr_in peer;
            socklen_t pl = sizeof peer;
            errno = 0;
            const int gp = getpeername(p, (struct sockaddr *)&peer, &pl);
            const int gpe = errno;
            PROMPT(send(p, "x", 1, 0), r, err, took);
            const int after = so_error(p);
            printf("    refused, then send(): poll %d revents %#x; getpeername %d errno %d; send %ld errno %d; SO_ERROR afterwards %d; SIGPIPE %d\n",
                   ready, (unsigned)pf.revents, gp, gpe, r, err, after, (int)g_pipes);
            CHECK(ready == 1 && (pf.revents & POLLERR), "poll returned %d revents %#x, want an error reported", ready, (unsigned)pf.revents);
            CHECK(gp == -1 && gpe == ENOTCONN, "getpeername() after a refused connect: %d errno %d, want -1 / ENOTCONN (%d)", gp, gpe, ENOTCONN);
            CHECK(r == -1 && err == ECONNREFUSED, "the first send() after a refused connect: %ld errno %d, want -1 / ECONNREFUSED (%d)", r, err, ECONNREFUSED);
            CHECK(g_pipes == 0, "a refused connect raised SIGPIPE in send()");
            CHECK(after == 0, "SO_ERROR after send() had reported the failure: %d, want 0 (it is reported once)", after);
        } else {
            /* read() goes to sleep while the handshake is under way; the
             * refusal wakes it. */
            fcntl(p, F_SETFL, 0);
            close(ls);
            GUARDED(8000, read(p, in, sizeof in), r, err, took);
            const int after = so_error(p);
            printf("    a read() sleeping through a refused handshake: %ld errno %d after %ld ms; SO_ERROR afterwards %d\n", r, err, took, after);
            CHECK(r == -1 && err == ECONNREFUSED && took < 6000, "read() returned %ld errno %d after %ld ms, want -1 / ECONNREFUSED (%d) when the refusal arrives", r, err, took, ECONNREFUSED);
            CHECK(after == 0, "SO_ERROR after read() had reported the failure: %d, want 0", after);
        }
        /* either way the socket is not used up */
        struct sockaddr_in live;
        const int ls2 = listener(4, &live);
        fcntl(p, F_SETFL, 0);
        const int again = over(p, &live);
        CHECK(ls2 >= 0 && again == 0, "connecting the same socket again: %d errno %d", again, errno);
        close_all(held, nheld);
        close(p);
        if (ls2 >= 0) close(ls2);
    }
    return g_wrong;
}

static int case_no_connection(void) {
    guard_init();
    signal(SIGPIPE, SIG_IGN);
    char in[8];
    long r, took;
    int err;
    const int fresh = socket(AF_INET, SOCK_STREAM, 0);
    PROMPT(read(fresh, in, sizeof in), r, err, took);
    printf("    a TCP socket never connected: read() %ld errno %d after %ld ms", r, err, took);
    CHECK(r == -1 && err == ENOTCONN && took < 500, "read() on a socket never connected: %ld errno %d after %ld ms, want -1 / ENOTCONN (%d) at once", r, err, took, ENOTCONN);
    PROMPT(recv(fresh, in, sizeof in, 0), r, err, took);
    printf("; recv() %ld errno %d after %ld ms", r, err, took);
    CHECK(r == -1 && err == ENOTCONN && took < 500, "recv() on a socket never connected: %ld errno %d after %ld ms, want -1 / ENOTCONN", r, err, took);
    PROMPT(rmsg(fresh, in, sizeof in, 0), r, err, took);
    printf("; recvmsg() %ld errno %d after %ld ms\n", r, err, took);
    CHECK(r == -1 && err == ENOTCONN && took < 500, "recvmsg() on a socket never connected: %ld errno %d after %ld ms, want -1 / ENOTCONN", r, err, took);
    fcntl(fresh, F_SETFL, O_NONBLOCK); /* not "try again": there is nothing to wait for */
    PROMPT(read(fresh, in, sizeof in), r, err, took);
    CHECK(r == -1 && err == ENOTCONN, "a non-blocking read() on a socket never connected: %ld errno %d, want -1 / ENOTCONN", r, err);
    close(fresh);
    struct sockaddr_in at;
    const int ls = listener(4, &at);
    if (ls < 0) { CHECK(0, "no listener: errno %d", errno); return 1; }
    PROMPT(read(ls, in, sizeof in), r, err, took);
    printf("    a listening socket: read() %ld errno %d after %ld ms", r, err, took);
    CHECK(r == -1 && err == ENOTCONN && took < 500, "read() on a listening socket: %ld errno %d after %ld ms, want -1 / ENOTCONN", r, err, took);
    PROMPT(rmsg(ls, in, sizeof in, 0), r, err, took);
    printf("; recvmsg() %ld errno %d after %ld ms\n", r, err, took);
    CHECK(r == -1 && err == ENOTCONN && took < 500, "recvmsg() on a listening socket: %ld errno %d after %ld ms, want -1 / ENOTCONN", r, err, took);
    close(ls);
    return g_wrong;
}

static int case_recvmsg(void) {
    guard_init();
    char in[16];
    long r, took;
    int err, c, s, sv[2];
    /* TCP */
    if (tcp_pair(&c, &s)) { CHECK(0, "no tcp pair"); return 1; }
    PROMPT(rmsg(s, in, sizeof in, MSG_DONTWAIT), r, err, took);
    printf("    tcp, nothing to read: MSG_DONTWAIT %ld errno %d after %ld ms", r, err, took);
    CHECK(r == -1 && err == EAGAIN && took < 500, "tcp recvmsg(MSG_DONTWAIT) with nothing to read: %ld errno %d after %ld ms, want -1 / EAGAIN (%d) at once", r, err, took, EAGAIN);
    fcntl(s, F_SETFL, O_NONBLOCK);
    PROMPT(rmsg(s, in, sizeof in, 0), r, err, took);
    printf("; O_NONBLOCK %ld errno %d after %ld ms\n", r, err, took);
    CHECK(r == -1 && err == EAGAIN && took < 500, "tcp recvmsg() on a non-blocking socket with nothing to read: %ld errno %d after %ld ms, want -1 / EAGAIN at once", r, err, took);
    CHECK(write(c, "abc", 3) == 3, "write: errno %d", errno);
    struct pollfd pf = {s, POLLIN, 0};
    poll(&pf, 1, 2000);
    PROMPT(rmsg(s, in, sizeof in, 0), r, err, took);
    CHECK(r == 3 && memcmp(in, "abc", 3) == 0, "tcp recvmsg() with 3 bytes waiting: %ld errno %d", r, err);
    PROMPT(rmsg(s, in, sizeof in, 0), r, err, took);
    CHECK(r == -1 && err == EAGAIN && took < 500, "tcp recvmsg() after the data was taken: %ld errno %d after %ld ms, want -1 / EAGAIN", r, err, took);
    close(c);
    close(s);
    /* UDP: the way a resolver drains its socket -- poll, then recvmsg until EAGAIN */
    struct sockaddr_in at;
    memset(&at, 0, sizeof at);
    at.sin_family = AF_INET;
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t al = sizeof at;
    const int u = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), v = socket(AF_INET, SOCK_DGRAM, 0);
    if (u < 0 || v < 0 || bind(u, (struct sockaddr *)&at, sizeof at) || getsockname(u, (struct sockaddr *)&at, &al)) {
        CHECK(0, "no udp socket: errno %d", errno);
        return 1;
    }
    PROMPT(rmsg(u, in, sizeof in, 0), r, err, took);
    printf("    udp, no datagram: O_NONBLOCK %ld errno %d after %ld ms", r, err, took);
    CHECK(r == -1 && err == EAGAIN && took < 500, "udp recvmsg() on a non-blocking socket with no datagram: %ld errno %d after %ld ms, want -1 / EAGAIN at once", r, err, took);
    CHECK(sendto(v, "dg", 2, 0, (struct sockaddr *)&at, sizeof at) == 2, "sendto: errno %d", errno);
    pf.fd = u;
    pf.revents = 0;
    poll(&pf, 1, 2000);
    PROMPT(rmsg(u, in, sizeof in, 0), r, err, took);
    CHECK(r == 2 && memcmp(in, "dg", 2) == 0, "udp recvmsg() with a datagram waiting: %ld errno %d", r, err);
    PROMPT(rmsg(u, in, sizeof in, 0), r, err, took);
    printf("; after the one datagram %ld errno %d after %ld ms\n", r, err, took);
    CHECK(r == -1 && err == EAGAIN && took < 500, "udp recvmsg() after the only datagram was taken: %ld errno %d after %ld ms, want -1 / EAGAIN at once", r, err, took);
    close(u);
    close(v);
    /* unix */
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { CHECK(0, "no socketpair: errno %d", errno); return 1; }
    PROMPT(rmsg(sv[0], in, sizeof in, MSG_DONTWAIT), r, err, took);
    printf("    unix, nothing to read: MSG_DONTWAIT %ld errno %d after %ld ms", r, err, took);
    CHECK(r == -1 && err == EAGAIN && took < 500, "unix recvmsg(MSG_DONTWAIT) with nothing to read: %ld errno %d after %ld ms, want -1 / EAGAIN at once", r, err, took);
    fcntl(sv[0], F_SETFL, O_NONBLOCK);
    PROMPT(rmsg(sv[0], in, sizeof in, 0), r, err, took);
    printf("; O_NONBLOCK %ld errno %d after %ld ms\n", r, err, took);
    CHECK(r == -1 && err == EAGAIN && took < 500, "unix recvmsg() on a non-blocking socket with nothing to read: %ld errno %d after %ld ms, want -1 / EAGAIN at once", r, err, took);
    CHECK(write(sv[1], "xyz", 3) == 3, "write: errno %d", errno);
    PROMPT(rmsg(sv[0], in, sizeof in, 0), r, err, took);
    CHECK(r == 3 && memcmp(in, "xyz", 3) == 0, "unix recvmsg() with 3 bytes waiting: %ld errno %d", r, err);
    close(sv[0]);
    close(sv[1]);
    CHECK(g_guard_hits == 0, "%d call(s) had to be cut short by the guard timer", (int)g_guard_hits);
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
        {"in progress", case_in_progress},
        {"refused later", case_refused_later},
        {"at once", case_at_once},
        {"so_error", case_so_error},
        {"unread", case_unread},
        {"gone", case_gone},
        {"graceful", case_graceful},
        {"meanwhile", case_meanwhile},
        {"told by io", case_told_by_io},
        {"no connection", case_no_connection},
        {"recvmsg", case_recvmsg},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(cases[i].name, argv[1]) != 0) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("NBCONNECT %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
