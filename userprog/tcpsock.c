/* TCP sockets the way programs use them: send() and recv(), half-close, the
 * names of both ends, and a connection that is refused.
 *
 *  - send() / recv() on a connected TCP socket are write() / read() with flags:
 *    MSG_PEEK looks without taking, MSG_DONTWAIT does not wait, recv() on a
 *    socket that was never connected is ENOTCONN.
 *  - shutdown(SHUT_WR) ends one direction: the peer reads end-of-file at once,
 *    and can go on sending; writing after it is EPIPE. On unix stream sockets
 *    too.
 *  - getsockname() reports the address a socket was bound to (or the one its
 *    connection uses), getpeername() the other end; a listener bound to
 *    0.0.0.0 is reachable through every local address.
 *  - connecting to a port nobody listens on is refused -- at once, with
 *    ECONNREFUSED.
 *  - a client that connects, sends and closes before the server calls accept()
 *    is still accepted: the server reads what it sent, then end-of-file.
 * Index only knew read() and write() on TCP sockets: send() failed with EBADF,
 * recv() parsed the byte stream as datagrams, shutdown() did nothing,
 * getsockname() named the network card for every socket, and a refused
 * connection took six seconds to fail with EINVAL.
 * Linux net/ipv4/tcp.c (tcp_sendmsg, tcp_recvmsg, tcp_shutdown), af_inet.c
 * (inet_getname), tcp_ipv4.c (tcp_v4_send_reset).
 * Success marker: TCPSOCK PASS.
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

/* A listener on `addr` (host order), any port. *out: 127.0.0.1 and the port. */
static int listener(uint32_t addr, struct sockaddr_in *out) {
    const int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(addr);
    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 8)) return -1;
    socklen_t al = sizeof a;
    if (getsockname(ls, (struct sockaddr *)&a, &al)) return -1;
    memset(out, 0, sizeof *out);
    out->sin_family = AF_INET;
    out->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    out->sin_port = a.sin_port;
    return ls;
}

/* A connected pair over loopback: *client and *server. */
static int tcp_pair(int *client, int *server) {
    struct sockaddr_in a;
    const int ls = listener(INADDR_LOOPBACK, &a);
    if (ls < 0) return -1;
    *client = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(*client, (struct sockaddr *)&a, sizeof a)) { close(ls); return -1; }
    struct pollfd pf = {ls, POLLIN, 0};
    if (poll(&pf, 1, 10000) != 1) { close(ls); return -1; }
    *server = accept(ls, NULL, NULL);
    close(ls);
    return *server >= 0 ? 0 : -1;
}

static int wait_readable(int fd, int ms) {
    struct pollfd pf = {fd, POLLIN, 0};
    return poll(&pf, 1, ms) == 1;
}

/* ---- 1. send() and recv() ----------------------------------------------------------- */
static int case_sendrecv(void) {
    int c, s;
    if (tcp_pair(&c, &s)) { printf("    no connection: errno %d\n", errno); return 2; }
    char b[16];
    errno = 0;
    long n = send(c, "ping", 4, 0);
    printf("    send() on a connected TCP socket: %ld (errno %d)\n", n, errno);
    CHECK(n == 4, "send returned %ld errno %d", n, errno);
    CHECK(wait_readable(s, 5000), "the data did not arrive");
    /* MSG_PEEK looks, a plain recv() takes */
    memset(b, 0, sizeof b);
    n = recv(s, b, sizeof b, MSG_PEEK);
    CHECK(n == 4 && memcmp(b, "ping", 4) == 0, "recv(MSG_PEEK): %ld \"%.4s\" errno %d", n, b, errno);
    memset(b, 0, sizeof b);
    n = recv(s, b, 2, 0);
    CHECK(n == 2 && memcmp(b, "pi", 2) == 0, "recv of two bytes: %ld \"%.2s\" errno %d", n, b, errno);
    n = recv(s, b, sizeof b, 0);
    CHECK(n == 2 && memcmp(b, "ng", 2) == 0, "recv of the rest: %ld \"%.2s\" errno %d", n, b, errno);
    /* nothing left: MSG_DONTWAIT does not wait */
    const long t0 = now_ms();
    errno = 0;
    n = recv(s, b, sizeof b, MSG_DONTWAIT);
    CHECK(n == -1 && errno == EAGAIN && now_ms() - t0 < 1000, "recv(MSG_DONTWAIT) with no data: %ld errno %d after %ld ms", n, errno,
          now_ms() - t0);
    /* the other way, and sendto() / recvfrom() with no address are the same calls */
    n = sendto(s, "pong!", 5, MSG_NOSIGNAL, NULL, 0);
    CHECK(n == 5, "sendto(no address): %ld errno %d", n, errno);
    CHECK(wait_readable(c, 5000), "the reply did not arrive");
    struct sockaddr_in from;
    socklen_t fl = sizeof from;
    n = recvfrom(c, b, sizeof b, 0, (struct sockaddr *)&from, &fl);
    CHECK(n == 5 && memcmp(b, "pong!", 5) == 0, "recvfrom: %ld errno %d", n, errno);
    /* read() and write() see the same stream */
    CHECK(write(c, "ab", 2) == 2 && send(c, "cd", 2, 0) == 2, "write then send: errno %d", errno);
    n = 0;
    while (n < 4 && wait_readable(s, 5000)) {
        const long got = (n & 1) ? read(s, b + n, 4 - n) : recv(s, b + n, 4 - n, 0);
        if (got <= 0) break;
        n += got;
    }
    CHECK(n == 4 && memcmp(b, "abcd", 4) == 0, "write + send read back as %ld bytes \"%.4s\"", n, b);
    /* a blocking recv() waits for data that comes later */
    const pid_t kid = fork();
    if (kid == 0) { usleep(150000); send(c, "late", 4, 0); _exit(0); }
    const long t1 = now_ms();
    n = recv(s, b, sizeof b, 0);
    CHECK(n == 4 && memcmp(b, "late", 4) == 0 && now_ms() - t1 >= 100, "a blocking recv: %ld after %ld ms errno %d", n,
          now_ms() - t1, errno);
    int st = 0;
    waitpid(kid, &st, 0);
    close(c); close(s);
    /* a socket that was never connected */
    const int lone = socket(AF_INET, SOCK_STREAM, 0);
    errno = 0;
    n = recv(lone, b, 1, 0);
    CHECK(n == -1 && errno == ENOTCONN, "recv on an unconnected socket: %ld errno %d, want ENOTCONN", n, errno);
    errno = 0;
    n = send(lone, "x", 1, MSG_NOSIGNAL);
    CHECK(n == -1 && (errno == EPIPE || errno == ENOTCONN), "send on an unconnected socket: %ld errno %d", n, errno);
    close(lone);
    return g_wrong;
}

/* ---- 2. shutdown ------------------------------------------------------------------------- */
static int case_shutdown(void) {
    int c, s;
    if (tcp_pair(&c, &s)) return 2;
    char b[16];
    CHECK(send(c, "last", 4, 0) == 4, "send: errno %d", errno);
    const long t0 = now_ms();
    CHECK(shutdown(c, SHUT_WR) == 0, "shutdown(SHUT_WR): errno %d", errno);
    long n = 0;
    while (n < 4 && wait_readable(s, 5000)) {
        const long got = recv(s, b + n, 4 - n, 0);
        if (got <= 0) break;
        n += got;
    }
    CHECK(n == 4, "the data sent before the shutdown: %ld bytes", n);
    const int ready = wait_readable(s, 5000);
    n = ready ? recv(s, b, sizeof b, 0) : -2;
    printf("    after shutdown(SHUT_WR) the peer reads %ld, %ld ms later\n", n, now_ms() - t0);
    CHECK(n == 0 && now_ms() - t0 < 3000, "end-of-file after shutdown(SHUT_WR): recv %ld after %ld ms", n, now_ms() - t0);
    /* the other direction is still open */
    CHECK(send(s, "more", 4, 0) == 4, "the peer cannot send any more: errno %d", errno);
    n = wait_readable(c, 5000) ? recv(c, b, sizeof b, 0) : -2;
    CHECK(n == 4 && memcmp(b, "more", 4) == 0, "receiving after one's own shutdown(SHUT_WR): %ld errno %d", n, errno);
    /* writing after it is a broken pipe */
    errno = 0;
    n = send(c, "x", 1, MSG_NOSIGNAL);
    CHECK(n == -1 && errno == EPIPE, "send after shutdown(SHUT_WR): %ld errno %d, want EPIPE", n, errno);
    close(c); close(s);
    /* shutdown on a socket that is not connected */
    const int lone = socket(AF_INET, SOCK_STREAM, 0);
    errno = 0;
    CHECK(shutdown(lone, SHUT_WR) == -1 && errno == ENOTCONN, "shutdown of an unconnected socket: errno %d, want ENOTCONN", errno);
    close(lone);
    errno = 0;
    CHECK(shutdown(1, SHUT_WR) == -1 && errno == ENOTSOCK, "shutdown of something that is no socket: errno %d, want ENOTSOCK",
          errno);
    /* unix stream sockets half-close the same way */
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 2;
    CHECK(write(sv[0], "bye", 3) == 3 && shutdown(sv[0], SHUT_WR) == 0, "unix: write + shutdown: errno %d", errno);
    n = recv(sv[1], b, sizeof b, 0);
    const long eof = recv(sv[1], b, sizeof b, MSG_DONTWAIT);
    CHECK(n == 3 && eof == 0, "unix: the peer reads %ld then %ld (want 3 then end-of-file)", n, eof);
    CHECK(send(sv[1], "ok", 2, 0) == 2 && recv(sv[0], b, sizeof b, 0) == 2, "unix: the other direction after a half-close: errno %d",
          errno);
    errno = 0;
    n = send(sv[0], "x", 1, MSG_NOSIGNAL);
    CHECK(n == -1 && errno == EPIPE, "unix: send after shutdown(SHUT_WR): %ld errno %d", n, errno);
    close(sv[0]); close(sv[1]);
    return g_wrong;
}

/* ---- 3. names ----------------------------------------------------------------------------- */
static int case_names(void) {
    struct sockaddr_in a, n1, n2;
    socklen_t l;
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 4)) return 2;
    l = sizeof n1;
    getsockname(ls, (struct sockaddr *)&n1, &l);
    printf("    bound to 127.0.0.1:0, getsockname says %s:%d\n", inet_ntoa(n1.sin_addr), ntohs(n1.sin_port));
    CHECK(n1.sin_family == AF_INET && n1.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && ntohs(n1.sin_port) >= 1024,
          "getsockname of a socket bound to 127.0.0.1:0: %s:%d", inet_ntoa(n1.sin_addr), ntohs(n1.sin_port));
    /* connect to exactly what getsockname said */
    const int c = socket(AF_INET, SOCK_STREAM, 0);
    const long t0 = now_ms();
    const int cr = connect(c, (struct sockaddr *)&n1, sizeof n1);
    CHECK(cr == 0 && now_ms() - t0 < 3000, "connect to the address getsockname gave: %d errno %d after %ld ms", cr, errno,
          now_ms() - t0);
    struct sockaddr_in peer;
    socklen_t pl = sizeof peer;
    const int s = wait_readable(ls, 5000) ? accept(ls, (struct sockaddr *)&peer, &pl) : -1;
    CHECK(s >= 0, "accept: errno %d", errno);
    if (cr == 0 && s >= 0) {
        l = sizeof n2;
        getsockname(c, (struct sockaddr *)&n2, &l);
        CHECK(n2.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && n2.sin_port != 0 && n2.sin_port != n1.sin_port,
              "the client's own name: %s:%d", inet_ntoa(n2.sin_addr), ntohs(n2.sin_port));
        CHECK(peer.sin_family == AF_INET && peer.sin_addr.s_addr == n2.sin_addr.s_addr && peer.sin_port == n2.sin_port,
              "accept reports the client as %s:%d, the client says :%d", inet_ntoa(peer.sin_addr), ntohs(peer.sin_port),
              ntohs(n2.sin_port));
        struct sockaddr_in q;
        l = sizeof q;
        CHECK(getpeername(c, (struct sockaddr *)&q, &l) == 0 && q.sin_addr.s_addr == n1.sin_addr.s_addr && q.sin_port == n1.sin_port,
              "getpeername of the client: %s:%d", inet_ntoa(q.sin_addr), ntohs(q.sin_port));
        l = sizeof q;
        CHECK(getsockname(s, (struct sockaddr *)&q, &l) == 0 && q.sin_addr.s_addr == htonl(INADDR_LOOPBACK) && q.sin_port == n1.sin_port,
              "getsockname of the accepted socket: %s:%d", inet_ntoa(q.sin_addr), ntohs(q.sin_port));
        l = sizeof q;
        CHECK(getpeername(s, (struct sockaddr *)&q, &l) == 0 && q.sin_port == n2.sin_port, "getpeername of the accepted socket: :%d",
              ntohs(q.sin_port));
    }
    if (s >= 0) close(s);
    close(c);
    close(ls);
    /* getpeername of a socket that is not connected */
    const int lone = socket(AF_INET, SOCK_STREAM, 0);
    l = sizeof n2;
    errno = 0;
    CHECK(getpeername(lone, (struct sockaddr *)&n2, &l) == -1 && errno == ENOTCONN, "getpeername, not connected: errno %d", errno);
    l = sizeof n2;
    memset(&n2, 0xff, sizeof n2);
    CHECK(getsockname(lone, (struct sockaddr *)&n2, &l) == 0 && n2.sin_addr.s_addr == 0 && n2.sin_port == 0,
          "getsockname of a fresh socket: %s:%d (want 0.0.0.0:0)", inet_ntoa(n2.sin_addr), ntohs(n2.sin_port));
    close(lone);
    /* a listener on 0.0.0.0 says so, and is reachable through 127.0.0.1 and through the machine's own address */
    ls = listener(INADDR_ANY, &a);
    l = sizeof n1;
    getsockname(ls, (struct sockaddr *)&n1, &l);
    CHECK(n1.sin_addr.s_addr == htonl(INADDR_ANY), "getsockname of a socket bound to 0.0.0.0: %s", inet_ntoa(n1.sin_addr));
    const int c2 = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(connect(c2, (struct sockaddr *)&a, sizeof a) == 0, "connect to 127.0.0.1 for a 0.0.0.0 listener: errno %d", errno);
    close(c2);
    /* the machine's own address: what a UDP socket would use to reach the outside */
    const int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in out;
    memset(&out, 0, sizeof out);
    out.sin_family = AF_INET;
    out.sin_addr.s_addr = htonl(0x0a000202); /* 10.0.2.2 */
    out.sin_port = htons(9);
    struct sockaddr_in own;
    l = sizeof own;
    memset(&own, 0, sizeof own);
    if (connect(u, (struct sockaddr *)&out, sizeof out) == 0 && getsockname(u, (struct sockaddr *)&own, &l) == 0 &&
        own.sin_addr.s_addr != 0 && own.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) {
        printf("    this machine's own address: %s\n", inet_ntoa(own.sin_addr));
        own.sin_port = a.sin_port;
        const int c3 = socket(AF_INET, SOCK_STREAM, 0);
        const long t1 = now_ms();
        const int r3 = connect(c3, (struct sockaddr *)&own, sizeof own);
        CHECK(r3 == 0 && now_ms() - t1 < 3000, "connect to the machine's own address: %d errno %d after %ld ms", r3, errno,
              now_ms() - t1);
        if (r3 == 0) {
            l = sizeof n2;
            getsockname(c3, (struct sockaddr *)&n2, &l);
            CHECK(n2.sin_addr.s_addr == own.sin_addr.s_addr, "the client's name on that connection: %s", inet_ntoa(n2.sin_addr));
        }
        close(c3);
    } else {
        printf("    (no outside address configured: skipping the own-address connection)\n");
    }
    close(u);
    close(ls);
    return g_wrong;
}

/* ---- 4. refused ----------------------------------------------------------------------------- */
static int case_refused(void) {
    /* a port that was just in use and is closed again: nobody listens there */
    struct sockaddr_in a;
    const int ls = listener(INADDR_LOOPBACK, &a);
    if (ls < 0) return 2;
    close(ls);
    const int c = socket(AF_INET, SOCK_STREAM, 0);
    const long t0 = now_ms();
    errno = 0;
    const int r = connect(c, (struct sockaddr *)&a, sizeof a);
    printf("    connect to a port nobody listens on: %d errno %d after %ld ms\n", r, errno, now_ms() - t0);
    CHECK(r == -1 && errno == ECONNREFUSED, "connect: %d errno %d, want ECONNREFUSED", r, errno);
    CHECK(now_ms() - t0 < 2000, "the refusal took %ld ms", now_ms() - t0);
    close(c);
    /* the same socket number can be used for a connection that works */
    int c2, s2;
    CHECK(tcp_pair(&c2, &s2) == 0, "a good connection right after a refused one: errno %d", errno);
    /* the peer goes away: reads see end-of-file, and a listener's backlog entry that was never accepted is gone with it */
    close(s2);
    char b[4];
    const long n = wait_readable(c2, 5000) ? recv(c2, b, sizeof b, 0) : -2;
    CHECK(n == 0, "recv after the peer closed: %ld errno %d, want end-of-file", n, errno);
    close(c2);
    /* three clients that are finished before the server looks: each connects, sends, and closes or half-closes */
    const int ql = listener(INADDR_LOOPBACK, &a);
    for (int i = 0; i < 3; ++i) {
        const int q = socket(AF_INET, SOCK_STREAM, 0);
        const char msg[2] = {'q', (char)('0' + i)};
        CHECK(connect(q, (struct sockaddr *)&a, sizeof a) == 0 && send(q, msg, 2, 0) == 2, "early client %d: errno %d", i, errno);
        if (i == 1) shutdown(q, SHUT_WR); /* stays open, half-closed, until the test ends */
        else close(q);
    }
    for (int i = 0; i < 3; ++i) {
        const int got = wait_readable(ql, 3000) ? accept(ql, NULL, NULL) : -1;
        char m[4] = {0};
        long rn = got >= 0 && wait_readable(got, 3000) ? recv(got, m, sizeof m, 0) : -2;
        const long end = got >= 0 && wait_readable(got, 3000) ? recv(got, m + 2, 2, 0) : -2;
        CHECK(got >= 0 && rn == 2 && m[0] == 'q' && m[1] == '0' + i && end == 0,
              "a client that was done before accept (%d): accept %d, read %ld \"%.2s\", then %ld", i, got, rn, m, end);
        if (got >= 0) close(got);
    }
    close(ql);
    /* binding a port that is in use */
    const int l1 = listener(INADDR_LOOPBACK, &a);
    const int l2 = socket(AF_INET, SOCK_STREAM, 0);
    errno = 0;
    CHECK(bind(l2, (struct sockaddr *)&a, sizeof a) == -1 && errno == EADDRINUSE, "binding a port in use: errno %d", errno);
    close(l2);
    close(l1);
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
        {"send and recv", case_sendrecv},
        {"shutdown", case_shutdown},
        {"names", case_names},
        {"refused", case_refused},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("TCPSOCK %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
