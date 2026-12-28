/* send() / recv() on AF_UNIX sockets.
 * libc builds both on sendto / recvfrom with a null address, so a kernel whose
 * sendto insists on a destination and whose recvfrom only knows datagrams
 * leaves every program that talks over a unix STREAM socket with send/recv --
 * rather than write/read -- with EINVAL and ENOTCONN.
 * Linux v6.12 net/unix/af_unix.c: unix_stream_sendmsg / unix_stream_recvmsg
 * (MSG_PEEK leaves the data, MSG_DONTWAIT fails with EAGAIN when there is
 * none, a closed peer reads as end-of-file and writes as EPIPE), and
 * unix_dgram_connect + unix_dgram_sendmsg (a connected datagram socket sends
 * without an address; an unconnected one fails with ENOTCONN).
 * Success marker: UNIXSR PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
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
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}
static void nap_ms(long ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000L};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}
static long rc(long r) { return r < 0 ? -errno : r; }
static void unix_addr(struct sockaddr_un *sa, const char *path) {
    memset(sa, 0, sizeof *sa);
    sa->sun_family = AF_UNIX;
    strncpy(sa->sun_path, path, sizeof sa->sun_path - 1);
}

/* ---- 1. a stream socketpair ------------------------------------------------- */
static int case_stream_pair(void) {
    int sv[2];
    char b[16];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 2;
    const long s1 = rc(send(sv[0], "hello", 5, 0));
    memset(b, 0, sizeof b);
    const long p1 = rc(recv(sv[1], b, sizeof b, MSG_PEEK));
    const int peek_ok = memcmp(b, "hello", 5) == 0;
    memset(b, 0, sizeof b);
    const long r1 = rc(recv(sv[1], b, sizeof b, 0));
    const int data_ok = memcmp(b, "hello", 5) == 0;
    const long e1 = rc(recv(sv[1], b, sizeof b, MSG_DONTWAIT));
    const long w2 = rc(write(sv[0], "abc", 3)), r2 = rc(recv(sv[1], b, sizeof b, 0));
    const long s3 = rc(send(sv[0], "wxyz", 4, 0)), r3 = rc(read(sv[1], b, sizeof b));
    /* Two sends, one short receive: a stream hands out what was asked for. */
    send(sv[0], "12345", 5, 0);
    send(sv[0], "678", 3, 0);
    memset(b, 0, sizeof b);
    const long r4 = rc(recv(sv[1], b, 6, 0)), r5 = rc(recv(sv[1], b + 6, sizeof b - 6, 0));
    const int stream_ok = memcmp(b, "12345678", 8) == 0;
    printf("    send %ld; peek %ld; recv %ld; empty+DONTWAIT %ld; write/recv %ld/%ld; send/read %ld/%ld; "
           "split %ld+%ld\n", s1, p1, r1, e1, w2, r2, s3, r3, r4, r5);
    CHECK(s1 == 5, "send returned %ld", s1);
    CHECK(p1 == 5 && peek_ok, "MSG_PEEK returned %ld", p1);
    CHECK(r1 == 5 && data_ok, "recv after a peek returned %ld", r1);
    CHECK(e1 == -EAGAIN, "MSG_DONTWAIT on an empty socket returned %ld", e1);
    CHECK(w2 == 3 && r2 == 3, "write then recv: %ld / %ld", w2, r2);
    CHECK(s3 == 4 && r3 == 4, "send then read: %ld / %ld", s3, r3);
    CHECK(r4 == 6 && r5 == 2 && stream_ok, "two sends read as 6 + 2: %ld + %ld", r4, r5);
    close(sv[0]);
    const long eof = rc(recv(sv[1], b, sizeof b, 0));
    signal(SIGPIPE, SIG_IGN);
    const long pipe1 = rc(send(sv[1], "x", 1, MSG_NOSIGNAL)), pipe2 = rc(send(sv[1], "x", 1, 0));
    printf("    after the peer closed: recv %ld, send %ld / %ld\n", eof, pipe1, pipe2);
    CHECK(eof == 0, "recv after the peer closed returned %ld", eof);
    CHECK(pipe1 == -EPIPE && pipe2 == -EPIPE, "send to a closed peer returned %ld / %ld", pipe1, pipe2);
    close(sv[1]);
    return g_wrong;
}

/* ---- 2. a blocking recv is woken by a later send ---------------------------- */
static int case_blocking_recv(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 2;
    const pid_t c = fork();
    if (c == 0) {
        close(sv[1]);
        nap_ms(150);
        _exit(send(sv[0], "late", 4, 0) == 4 ? 0 : 3);
    }
    close(sv[0]);
    char b[8] = {0};
    const long t0 = now_ms();
    const long r = rc(recv(sv[1], b, sizeof b, 0));
    const long dt = now_ms() - t0;
    int st = 0;
    waitpid(c, &st, 0);
    printf("    recv returned %ld after %ld ms\n", r, dt);
    CHECK(r == 4 && memcmp(b, "late", 4) == 0, "blocking recv returned %ld", r);
    CHECK(dt >= 100, "it returned after only %ld ms", dt);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the sender failed");
    close(sv[1]);
    return g_wrong;
}

/* ---- 3. a connected stream socket ------------------------------------------- */
static int case_connected_stream(void) {
    struct sockaddr_un sa;
    unix_addr(&sa, "/tmp/unixsr.stream");
    unlink(sa.sun_path);
    const int ls = socket(AF_UNIX, SOCK_STREAM, 0);
    if (ls < 0 || bind(ls, (struct sockaddr *)&sa, sizeof sa) || listen(ls, 4)) return 2;
    const pid_t c = fork();
    if (c == 0) {
        const int cs = socket(AF_UNIX, SOCK_STREAM, 0);
        if (connect(cs, (struct sockaddr *)&sa, sizeof sa) != 0) _exit(2);
        if (send(cs, "ping", 4, 0) != 4) _exit(3);
        char r[8] = {0};
        _exit(recv(cs, r, sizeof r, 0) == 4 && memcmp(r, "pong", 4) == 0 ? 0 : 4);
    }
    const int as = accept(ls, NULL, NULL);
    char b[8] = {0};
    const long r = as < 0 ? -1 : rc(recv(as, b, sizeof b, 0));
    const long s = as < 0 ? -1 : rc(send(as, "pong", 4, 0));
    int st = 0;
    waitpid(c, &st, 0);
    printf("    server recv %ld, send %ld; client exit %d\n", r, s, WEXITSTATUS(st));
    CHECK(r == 4 && memcmp(b, "ping", 4) == 0, "server recv returned %ld", r);
    CHECK(s == 4, "server send returned %ld", s);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the client did not get its reply (exit %d)", WEXITSTATUS(st));
    unlink(sa.sun_path);
    return g_wrong;
}

/* ---- 4. datagrams: with an address, and connected --------------------------- */
static int case_datagram(void) {
    struct sockaddr_un rx, tx;
    unix_addr(&rx, "/tmp/unixsr.rx");
    unix_addr(&tx, "/tmp/unixsr.tx");
    unlink(rx.sun_path);
    unlink(tx.sun_path);
    const int r = socket(AF_UNIX, SOCK_DGRAM, 0), s = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (r < 0 || s < 0 || bind(r, (struct sockaddr *)&rx, sizeof rx) ||
        bind(s, (struct sockaddr *)&tx, sizeof tx)) return 2;
    char b[32];
    const long unconnected = rc(send(s, "x", 1, 0));
    const long a1 = rc(sendto(s, "addressed", 9, 0, (struct sockaddr *)&rx, sizeof rx));
    memset(b, 0, sizeof b);
    const long g1 = rc(recv(r, b, sizeof b, 0));
    const int d1 = memcmp(b, "addressed", 9) == 0;
    const long cn = rc(connect(s, (struct sockaddr *)&rx, sizeof rx));
    const long a2 = rc(send(s, "connected", 9, 0));
    const long a3 = rc(write(s, "written", 7));
    struct sockaddr_un from;
    socklen_t fl = sizeof from;
    memset(&from, 0, sizeof from);
    memset(b, 0, sizeof b);
    const long g2 = rc(recvfrom(r, b, sizeof b, 0, (struct sockaddr *)&from, &fl));
    const int d2 = memcmp(b, "connected", 9) == 0;
    memset(b, 0, sizeof b);
    const long g3 = rc(recv(r, b, sizeof b, 0));
    const int d3 = memcmp(b, "written", 7) == 0;
    const long empty = rc(recv(r, b, sizeof b, MSG_DONTWAIT));
    printf("    unconnected send %ld; sendto %ld -> recv %ld; connect %ld; send %ld -> recvfrom %ld from \"%s\"; "
           "write %ld -> recv %ld; empty %ld\n", unconnected, a1, g1, cn, a2, g2, from.sun_path, a3, g3, empty);
    CHECK(unconnected == -ENOTCONN, "send without a destination on an unconnected socket returned %ld",
          unconnected);
    CHECK(a1 == 9 && g1 == 9 && d1, "addressed datagram: %ld -> %ld", a1, g1);
    CHECK(cn == 0, "connect returned %ld", cn);
    CHECK(a2 == 9 && g2 == 9 && d2, "connected send: %ld -> %ld", a2, g2);
    CHECK(strcmp(from.sun_path, tx.sun_path) == 0, "the datagram's source reads \"%s\"", from.sun_path);
    CHECK(a3 == 7 && g3 == 7 && d3, "write on a connected datagram socket: %ld -> %ld", a3, g3);
    CHECK(empty == -EAGAIN, "MSG_DONTWAIT on an empty datagram socket returned %ld", empty);
    unlink(rx.sun_path);
    unlink(tx.sun_path);
    return g_wrong;
}

struct tcase { const char *name; int (*run)(void); };
static int run_case(const struct tcase *t) {
    const pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) _exit(t->run());
    const long deadline = now_ms() + 10000;
    int st = 0, done = 0;
    while (now_ms() < deadline) {
        if (waitpid(c, &st, WNOHANG) == c) { done = 1; break; }
        nap_ms(10);
    }
    if (!done) {
        kill(c, SIGKILL);
        waitpid(c, &st, 0);
    }
    const int ok = done && WIFEXITED(st) && WEXITSTATUS(st) == 0;
    printf("  %s: %s status=%x%s\n", t->name, ok ? "ok" : "WRONG", st, done ? "" : " (hung)");
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct tcase cases[] = {
        {"send and recv on a stream socketpair", case_stream_pair},
        {"a blocking recv waits for the data", case_blocking_recv},
        {"send and recv on a connected stream socket", case_connected_stream},
        {"datagrams with an address and connected", case_datagram},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("UNIXSR %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
