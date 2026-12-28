/* close() and connect() on a TCP socket do not make the machine wait.
 *
 * close() returns; what is left of the connection is the kernel's business.
 *
 *  - close() does not wait for the other side: with a peer that keeps its end
 *    open, close() still returns at once -- and so does the peer's own close()
 *    later;
 *  - what was written before close() still arrives, and then end-of-file;
 *  - twenty connections in a row, each closed by the client first, take no
 *    time to speak of;
 *  - connections that have been closed never stand in the way of new sockets,
 *    however many are still winding down;
 *  - a server that closes its listener and its connections can bind the same
 *    port again at once.
 * connect() waits for its handshake asleep:
 *  - six connections at once to a listener whose queue holds four: the two
 *    that do not fit wait for the server to accept -- sleeping, so that the
 *    server (and everything else) can run -- and then succeed;
 *  - a handler interrupts a waiting connect() with EINTR, and the connection
 *    is still made.
 * Index's close() pumped the network for up to two seconds, interrupts masked,
 * waiting for the peer to close as well (one second more for the last ACK), and
 * freed the socket whether or not it had. With one CPU the peer could not even
 * run in that time: every close() by the side that closes first froze the
 * machine for two seconds. connect() likewise pumped the network in the kernel
 * until its SYN was answered: with one CPU a SYN that a full accept queue had
 * dropped could never be answered, because the server could not run to accept
 * -- the connect timed out after six seconds of holding the machine.
 * Linux net/ipv4/tcp.c (tcp_close: the socket is orphaned and finishes in the
 * background), inet_connection_sock.c (inet_csk_bind_conflict).
 * Success marker: TCPCLOSE PASS.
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
#include <sys/times.h>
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
/* CPU time this process has used, as the scheduler's tick saw it. */
static long cpu_ms(void) {
    struct tms t;
    times(&t);
    return (long)(t.tms_utime + t.tms_stime) * 1000L / sysconf(_SC_CLK_TCK);
}
static unsigned char pat(unsigned long i) { return (unsigned char)(i * 11 + (i >> 8) + 3); }

static int g_reuse = 1; /* servers ask for it: what is left of their old connections keeps the port otherwise */
static int listener_on(uint16_t port_net, struct sockaddr_in *out) {
    const int ls = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &g_reuse, sizeof g_reuse);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = port_net;
    if (ls < 0) return -1;
    if (bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 4)) { const int e = errno; close(ls); errno = e; return -1; }
    socklen_t al = sizeof *out;
    getsockname(ls, (struct sockaddr *)out, &al);
    return ls;
}
static int accept_one(int ls, int ms) {
    struct pollfd pf = {ls, POLLIN, 0};
    return poll(&pf, 1, ms) == 1 ? accept(ls, NULL, NULL) : -1;
}
static int tcp_pair(int *client, int *server) {
    struct sockaddr_in a;
    const int ls = listener_on(0, &a);
    if (ls < 0) return -1;
    *client = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(*client, (struct sockaddr *)&a, sizeof a)) { close(ls); return -1; }
    *server = accept_one(ls, 10000);
    close(ls);
    return *server >= 0 ? 0 : -1;
}
/* How long a close() takes. */
static long timed_close(int fd) {
    const long t0 = now_ms();
    close(fd);
    return now_ms() - t0;
}

/* ---- 1. close() does not wait for the other side ------------------------------------------- */
static int case_nowait(void) {
    int c, s;
    if (tcp_pair(&c, &s)) { printf("    no connection: errno %d\n", errno); return 2; }
    const pid_t peer = fork();
    if (peer == 0) {
        /* The other end: reads what comes and the end-of-file, then keeps its end open three seconds more. */
        close(c);
        char b[8];
        const long n = recv(s, b, sizeof b, 0);
        const long eof = recv(s, b, sizeof b, 0);
        sleep(3);
        const long own = timed_close(s);
        _exit(n != 4 ? 3 : eof != 0 ? 4 : own >= 500 ? 5 : 0);
    }
    close(s);
    CHECK(send(c, "bye!", 4, 0) == 4, "send: errno %d", errno);
    const long dt = timed_close(c);
    printf("    close() with a peer that stays open: %ld ms\n", dt);
    CHECK(dt < 500, "close() took %ld ms: it waited for the other side", dt);
    int st = 0;
    waitpid(peer, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "the peer: status %#x (3: the data did not arrive, 4: no end-of-file, 5: its own close() took half a second or more)", st);
    return g_wrong;
}

/* ---- 2. what was written before close() still arrives ------------------------------------- */
static int case_flush(void) {
    int c, s;
    if (tcp_pair(&c, &s)) return 2;
    const unsigned long total = 150 * 1024;
    const pid_t reader = fork();
    if (reader == 0) {
        close(c);
        usleep(300000); /* the writer is done, and has closed, long before this end reads its first byte */
        static unsigned char in[4096];
        unsigned long got = 0, bad = 0;
        long r;
        while ((r = read(s, in, sizeof in)) > 0) {
            for (long i = 0; i < r; ++i) if (in[i] != pat(got + i)) ++bad;
            got += r;
        }
        _exit(r == 0 && got == total && bad == 0 ? 0 : r != 0 ? 3 : got != total ? 4 : 5);
    }
    close(s);
    static unsigned char out[4096];
    unsigned long done = 0;
    while (done < total) {
        const unsigned long n = total - done < sizeof out ? total - done : sizeof out;
        for (unsigned long i = 0; i < n; ++i) out[i] = pat(done + i);
        unsigned long off = 0;
        while (off < n) {
            const long w = send(c, out + off, n - off, MSG_NOSIGNAL);
            if (w <= 0) break;
            off += w;
        }
        if (off < n) break;
        done += n;
    }
    CHECK(done == total, "the writer stopped at %lu: errno %d", done, errno);
    const long dt = timed_close(c);
    CHECK(dt < 500, "close() right after the last write took %ld ms", dt);
    int st = 0;
    waitpid(reader, &st, 0);
    printf("    150 KiB written, then close(): the reader's status %#x\n", st);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the reader: status %#x (3: an error, 4: bytes missing, 5: bytes wrong)", st);
    return g_wrong;
}

/* ---- 3. twenty connections in a row, each closed by the client first ---------------------- */
static int case_row(void) {
    struct sockaddr_in a;
    const int ls = listener_on(0, &a);
    if (ls < 0) return 2;
    const int rounds = 20;
    const pid_t server = fork();
    if (server == 0) {
        for (int i = 0; i < rounds; ++i) {
            const int s = accept_one(ls, 20000);
            if (s < 0) _exit(10);
            char b[4];
            long n = 0, r;
            while ((r = recv(s, b, sizeof b, 0)) > 0) n += r; /* to the end-of-file: the client closes first */
            if (n != 1 || r != 0) _exit(11);
            close(s);
        }
        _exit(0);
    }
    const long t0 = now_ms();
    long worst = 0;
    int ok = 0;
    for (int i = 0; i < rounds; ++i) {
        const int c = socket(AF_INET, SOCK_STREAM, 0);
        if (c < 0 || connect(c, (struct sockaddr *)&a, sizeof a) || send(c, "x", 1, 0) != 1) {
            printf("    round %d: socket %d errno %d\n", i, c, errno);
            if (c >= 0) close(c);
            break;
        }
        const long dt = timed_close(c);
        if (dt > worst) worst = dt;
        ++ok;
    }
    const long total = now_ms() - t0;
    int st = 0;
    waitpid(server, &st, 0);
    printf("    %d connections, each closed by the client first: %ld ms in all, the longest close() %ld ms\n", ok, total, worst);
    CHECK(ok == rounds, "only %d of %d connections could be made", ok, rounds);
    CHECK(worst < 500, "one close() took %ld ms", worst);
    CHECK(total < 8000, "the %d rounds took %ld ms", rounds, total);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the server: status %#x", st);
    close(ls);
    return g_wrong;
}

/* ---- 4. closed connections do not stand in the way of new sockets -------------------------- */
static int case_room(void) {
    sleep(3); /* whatever the cases before this one left winding down is gone by now: this one counts sockets */
    struct sockaddr_in a;
    const int ls = listener_on(0, &a);
    if (ls < 0) return 2;
    /* Five connections whose far ends stay open in this very process; the near ends are closed. */
    enum { kHeld = 5 };
    int held[kHeld];
    for (int i = 0; i < kHeld; ++i) {
        const int c = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(c >= 0 && connect(c, (struct sockaddr *)&a, sizeof a) == 0, "connection %d: errno %d", i, errno);
        held[i] = accept_one(ls, 5000);
        CHECK(held[i] >= 0, "accept %d: errno %d", i, errno);
        const long dt = timed_close(c);
        CHECK(dt < 500, "close() %d took %ld ms", i, dt);
    }
    /* The listener, five held far ends, five connections winding down -- and now twelve sockets more
     * than a pool of sixteen has room for unless the closed ones give way. */
    enum { kMore = 12 };
    int more[kMore], got = 0;
    for (int i = 0; i < kMore; ++i) {
        more[i] = socket(AF_INET, i % 2 ? SOCK_DGRAM : SOCK_STREAM, 0);
        if (more[i] >= 0) ++got;
    }
    printf("    with %d closed connections still winding down, %d of %d new sockets could be created\n", kHeld, got, kMore);
    CHECK(got >= 10, "only %d of %d new sockets: errno %d", got, kMore, errno);
    for (int i = 0; i < kMore; ++i) if (more[i] >= 0) close(more[i]);
    /* The far ends are still usable: each reads the end-of-file its peer left behind. */
    for (int i = 0; i < kHeld; ++i) {
        char b[4];
        struct pollfd pf = {held[i], POLLIN, 0};
        const long r = held[i] >= 0 && poll(&pf, 1, 3000) == 1 ? recv(held[i], b, sizeof b, 0) : -2;
        CHECK(r == 0, "far end %d reads %ld, want end-of-file", i, r);
        if (held[i] >= 0) close(held[i]);
    }
    close(ls);
    return g_wrong;
}

/* ---- 5. the port is free again when the server has closed ---------------------------------- */
static int case_rebind(void) {
    struct sockaddr_in a;
    int ls = listener_on(0, &a);
    if (ls < 0) return 2;
    const int c = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(c, (struct sockaddr *)&a, sizeof a)) return 2;
    const int s = accept_one(ls, 5000);
    CHECK(s >= 0, "accept: errno %d", errno);
    /* The server goes away while its client is still connected ... */
    const long t0 = now_ms();
    close(s);
    close(ls);
    /* ... and comes back on the same port, if it says that it does not mind the old connection. */
    struct sockaddr_in again;
    g_reuse = 0;
    errno = 0;
    ls = listener_on(a.sin_port, &again);
    CHECK(ls < 0 && errno == EADDRINUSE, "binding the port without SO_REUSEADDR: %d errno %d, want EADDRINUSE", ls, errno);
    if (ls >= 0) close(ls);
    g_reuse = 1;
    ls = listener_on(a.sin_port, &again);
    const long dt = now_ms() - t0;
    printf("    close the connection and the listener, bind port %d again: %s after %ld ms\n", ntohs(a.sin_port),
           ls >= 0 ? "bound" : "REFUSED", dt);
    CHECK(ls >= 0, "binding the port again: errno %d", errno);
    CHECK(dt < 500, "it took %ld ms", dt);
    /* The new listener works, and the old client sees that its server is gone. */
    const int c2 = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(ls >= 0 && connect(c2, (struct sockaddr *)&a, sizeof a) == 0, "connect to the new listener: errno %d", errno);
    const int s2 = ls >= 0 ? accept_one(ls, 5000) : -1;
    CHECK(s2 >= 0, "accept on the new listener: errno %d", errno);
    char b[4];
    struct pollfd pf = {c, POLLIN, 0};
    const long r = poll(&pf, 1, 3000) == 1 ? recv(c, b, sizeof b, 0) : -2;
    CHECK(r == 0, "the old client reads %ld, want end-of-file", r);
    close(c); close(c2);
    if (s2 >= 0) close(s2);
    if (ls >= 0) close(ls);
    return g_wrong;
}

/* ---- 6. connect() to a full queue waits for the server, asleep ---------------------------- */
static int case_queue(void) {
    struct sockaddr_in a;
    const int ls = listener_on(0, &a); /* its queue holds four */
    if (ls < 0) return 2;
    enum { kConns = 6 };
    const pid_t server = fork();
    if (server == 0) {
        usleep(700000); /* nobody accepts for a while */
        int s[kConns];
        for (int i = 0; i < kConns; ++i) { /* all of them first: their bytes only come once all are connected */
            s[i] = accept_one(ls, 20000);
            if (s[i] < 0) _exit(10);
        }
        for (int i = 0; i < kConns; ++i) {
            char b;
            if (recv(s[i], &b, 1, 0) != 1) _exit(11);
            close(s[i]);
        }
        _exit(0);
    }
    int c[kConns], made = 0, first_errno = 0;
    const long t0 = now_ms(), cpu0 = cpu_ms();
    for (int i = 0; i < kConns; ++i) {
        c[i] = socket(AF_INET, SOCK_STREAM, 0);
        if (c[i] >= 0 && connect(c[i], (struct sockaddr *)&a, sizeof a) == 0) ++made;
        else if (first_errno == 0) first_errno = errno;
    }
    const long wall = now_ms() - t0, cpu = cpu_ms() - cpu0;
    printf("    %d connections at once to a queue of four: %d made in %ld ms, %ld ms of them on the CPU\n", kConns, made, wall, cpu);
    CHECK(made == kConns, "only %d of %d connections were made: errno %d", made, kConns, first_errno);
    CHECK(wall >= 600, "they took %ld ms although the server accepted nothing for 700 ms", wall);
    /* (tick-sampled, and the sleeper is woken to look again on those very ticks: generous) */
    CHECK(cpu * 2 < wall, "waiting took %ld ms of CPU time out of %ld ms: connect() did not sleep", cpu, wall);
    for (int i = 0; i < kConns; ++i) {
        if (c[i] < 0) continue;
        send(c[i], "q", 1, MSG_NOSIGNAL);
        close(c[i]);
    }
    int st = 0;
    waitpid(server, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the server: status %#x (10: a connection never came, 11: its byte did not)", st);
    close(ls);
    return g_wrong;
}

/* ---- 7. a handler interrupts a waiting connect(); the connection is still made ------------- */
static volatile sig_atomic_t g_alarms;
static void on_alarm(int s) { (void)s; ++g_alarms; }
static int case_handler(void) {
    struct sockaddr_in a;
    const int ls = listener_on(0, &a);
    if (ls < 0) return 2;
    enum { kFill = 5 }; /* listen(4) lets one more in than it says */
    int fill[kFill];
    for (int i = 0; i < kFill; ++i) { /* the queue is full after these */
        fill[i] = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fill[i] >= 0 && connect(fill[i], (struct sockaddr *)&a, sizeof a) == 0, "filling the queue, %d: errno %d", i, errno);
    }
    const pid_t server = fork();
    if (server == 0) {
        usleep(1200000);
        for (int i = 0; i < kFill + 1; ++i) {
            const int s = accept_one(ls, 20000);
            if (s < 0) _exit(10);
            close(s);
        }
        _exit(0);
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm; /* no SA_RESTART */
    sigaction(SIGALRM, &sa, NULL);
    struct itimerval it = {{0, 0}, {0, 300000}};
    setitimer(ITIMER_REAL, &it, NULL);
    const int c = socket(AF_INET, SOCK_STREAM, 0);
    const long t0 = now_ms();
    errno = 0;
    const int r1 = connect(c, (struct sockaddr *)&a, sizeof a);
    const int e1 = errno;
    const long d1 = now_ms() - t0;
    errno = 0;
    const int r2 = connect(c, (struct sockaddr *)&a, sizeof a); /* the attempt went on: wait for it */
    const int e2 = errno;
    const long d2 = now_ms() - t0;
    printf("    connect() to a full queue under a handler: %d errno %d after %ld ms (handler ran %d); "
           "again: %d errno %d after %ld ms\n", r1, e1, d1, (int)g_alarms, r2, e2, d2);
    CHECK(r1 == -1 && e1 == EINTR && g_alarms == 1, "the first connect(): %d errno %d, handler ran %d -- want -1 / EINTR (%d)", r1, e1, (int)g_alarms, EINTR);
    CHECK(d1 >= 250 && d1 < 900, "it returned after %ld ms; the signal came at 300 ms", d1);
    CHECK(r2 == 0 || (r2 == -1 && e2 == EISCONN), "the second connect(): %d errno %d -- want 0 (or EISCONN)", r2, e2);
    CHECK(send(c, "h", 1, MSG_NOSIGNAL) == 1, "the connection made after all carries data: errno %d", errno);
    close(c);
    for (int i = 0; i < kFill; ++i) if (fill[i] >= 0) close(fill[i]);
    int st = 0;
    waitpid(server, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the server: status %#x", st);
    close(ls);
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
        {"close does not wait", case_nowait},
        {"written before close", case_flush},
        {"twenty in a row", case_row},
        {"room for new sockets", case_room},
        {"the port is free again", case_rebind},
        {"connect waits asleep", case_queue},
        {"connect under a handler", case_handler},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("TCPCLOSE %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
