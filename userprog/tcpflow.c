/* TCP when the two ends do not run at the same speed.
 *
 *  - a megabyte goes through a connection whose reader is slower than its
 *    writer, intact and in reasonable time: the writer waits for the reader's
 *    window, it is not left to a retransmission timer;
 *  - a reader that does nothing at all for eight seconds does not lose the
 *    connection: a peer that still answers is alive, however long its buffer
 *    stays full;
 *  - a non-blocking socket never waits: read() with nothing to read is EAGAIN,
 *    write() into a full connection is EAGAIN, and poll() says when to try
 *    again; readv() says the same as read() -- EAGAIN, not "0 bytes", which
 *    means end-of-file -- on sockets and pipes alike, so stdio on a
 *    non-blocking descriptor does not see its stream end;
 *  - busybox wget -- which reads its non-blocking socket through stdio --
 *    downloads a file from a server in this very program, every byte of it.
 * Index reset a connection after five retransmissions that the peer had no
 * room for (a reader pausing for five seconds was enough), sent one segment
 * per timer expiry once the receive buffer had filled, parked a read() on a
 * non-blocking TCP socket instead of returning EAGAIN, and returned 0 from a
 * readv() that had nothing to read.
 * Linux net/ipv4/tcp_input.c (tcp_ack_update_window), tcp_timer.c
 * (tcp_probe_timer), tcp.c (tcp_recvmsg).
 * Success marker: TCPFLOW PASS.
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
#include <sys/stat.h>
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
static unsigned char pat(unsigned long i) { return (unsigned char)(i * 7 + (i >> 9) + 1); }

static int listener(struct sockaddr_in *out) {
    const int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 8)) return -1;
    socklen_t al = sizeof *out;
    if (getsockname(ls, (struct sockaddr *)out, &al)) return -1;
    return ls;
}
static int tcp_pair(int *client, int *server) {
    struct sockaddr_in a;
    const int ls = listener(&a);
    if (ls < 0) return -1;
    *client = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(*client, (struct sockaddr *)&a, sizeof a)) { close(ls); return -1; }
    struct pollfd pf = {ls, POLLIN, 0};
    if (poll(&pf, 1, 10000) != 1) { close(ls); return -1; }
    *server = accept(ls, NULL, NULL);
    close(ls);
    return *server >= 0 ? 0 : -1;
}
/* Write all of it, or say where it stopped. g_longest_send: the longest any single send() took. */
static long g_longest_send;
static long write_all(int fd, unsigned long from, unsigned long total) {
    static unsigned char chunk[4096];
    unsigned long done = from;
    g_longest_send = 0;
    while (done < total) {
        const unsigned long n = total - done < sizeof chunk ? total - done : sizeof chunk;
        for (unsigned long i = 0; i < n; ++i) chunk[i] = pat(done + i);
        unsigned long off = 0;
        while (off < n) {
            const long t = now_ms();
            const long w = send(fd, chunk + off, n - off, MSG_NOSIGNAL);
            if (now_ms() - t > g_longest_send) g_longest_send = now_ms() - t;
            if (w <= 0) return -(long)(done + off) - 1;
            off += w;
        }
        done += n;
    }
    return (long)done;
}
/* Read to end-of-file, checking every byte; pause_us between reads. Returns the count, or -1 - (first bad offset). */
static long read_check(int fd, unsigned pause_us) {
    static unsigned char in[4096];
    unsigned long total = 0;
    long got;
    while ((got = read(fd, in, sizeof in)) > 0) {
        for (long i = 0; i < got; ++i) if (in[i] != pat(total + i)) return -1 - (long)(total + i);
        total += got;
        if (pause_us) usleep(pause_us);
    }
    return got < 0 ? -1000000000L - errno : (long)total;
}

/* ---- 1. a megabyte to a reader that is slower than the writer ------------------------- */
static int case_megabyte(void) {
    int c, s;
    if (tcp_pair(&c, &s)) { printf("    no connection: errno %d\n", errno); return 2; }
    const unsigned long total = 1024 * 1024;
    const long t0 = now_ms();
    const pid_t reader = fork();
    if (reader == 0) {
        close(s);
        const long n = read_check(c, 300);
        _exit(n == (long)total ? 0 : n >= 0 ? 3 : 4);
    }
    close(c);
    const long w = write_all(s, 0, total);
    shutdown(s, SHUT_WR);
    int st = 0;
    waitpid(reader, &st, 0);
    const long dt = now_ms() - t0;
    const long longest = g_longest_send;
    printf("    a megabyte to a slow reader: wrote %ld, reader status %#x, %ld ms; the longest send() took %ld ms\n", w, st,
           dt, longest);
    CHECK(w == (long)total, "the writer stopped at %ld (errno %d)", w < 0 ? -w - 1 : w, errno);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the reader: status %#x (3: short, 4: a wrong byte or an error)", st);
    CHECK(dt < 30000, "it took %ld ms", dt);
    /* The reader takes 4 KiB every fraction of a millisecond: a writer that waits for IT never waits long.
     * Half a second and more is a writer waiting for its retransmission timer. */
    CHECK(longest < 350, "one send() took %ld ms: the writer waited for a timer, not for the reader", longest);
    close(s);
    return g_wrong;
}

/* ---- 2. a reader that does nothing for eight seconds -------------------------------------- */
static int case_pause(void) {
    int c, s;
    if (tcp_pair(&c, &s)) return 2;
    const unsigned long total = 200 * 1024;
    const pid_t reader = fork();
    if (reader == 0) {
        close(s);
        sleep(8); /* the writer has long filled every buffer there is */
        const long n = read_check(c, 0);
        _exit(n == (long)total ? 0 : n >= 0 ? 3 : 4);
    }
    close(c);
    const long t0 = now_ms();
    const long w = write_all(s, 0, total);
    const int werr = errno;
    shutdown(s, SHUT_WR);
    int st = 0;
    waitpid(reader, &st, 0);
    printf("    a reader that sleeps 8 s first: wrote %ld after %ld ms, reader status %#x\n", w, now_ms() - t0, st);
    CHECK(w == (long)total, "the writer was cut off at %ld: errno %d", w < 0 ? -w - 1 : w, werr);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the reader: status %#x", st);
    CHECK(now_ms() - t0 >= 7000, "the writer was done after %ld ms -- before the reader had read anything?", now_ms() - t0);
    close(s);
    return g_wrong;
}

/* ---- 3. a non-blocking socket never waits ---------------------------------------------------- */
static int case_nonblock(void) {
    int c, s;
    if (tcp_pair(&c, &s)) return 2;
    fcntl(c, F_SETFL, fcntl(c, F_GETFL) | O_NONBLOCK);
    char b[64];
    long t0 = now_ms();
    errno = 0;
    long n = read(c, b, sizeof b);
    printf("    read() on a non-blocking socket with nothing to read: %ld errno %d after %ld ms\n", n, errno, now_ms() - t0);
    CHECK(n == -1 && errno == EAGAIN && now_ms() - t0 < 1000, "read: %ld errno %d after %ld ms, want EAGAIN at once", n, errno,
          now_ms() - t0);
    struct pollfd pf = {c, POLLIN, 0};
    CHECK(poll(&pf, 1, 100) == 0, "poll says readable with nothing there: revents %#x", pf.revents);
    CHECK(send(s, "data", 4, 0) == 4, "send: errno %d", errno);
    pf.revents = 0;
    CHECK(poll(&pf, 1, 5000) == 1 && (pf.revents & POLLIN), "poll after data was sent: revents %#x", pf.revents);
    n = read(c, b, sizeof b);
    CHECK(n == 4 && memcmp(b, "data", 4) == 0, "read after poll: %ld errno %d", n, errno);
    errno = 0;
    n = read(c, b, sizeof b);
    CHECK(n == -1 && errno == EAGAIN, "a second read: %ld errno %d, want EAGAIN", n, errno);
    /* readv() is read(): nothing to read is EAGAIN, not "0 bytes" -- that would be end-of-file */
    struct iovec iv[2] = {{b, 8}, {b + 8, 8}};
    errno = 0;
    n = readv(c, iv, 2);
    printf("    readv() on the same socket: %ld errno %d\n", n, errno);
    CHECK(n == -1 && errno == EAGAIN, "readv on a non-blocking socket with nothing to read: %ld errno %d, want EAGAIN", n, errno);
    int pp[2];
    if (pipe2(pp, O_NONBLOCK)) return 2;
    errno = 0;
    n = readv(pp[0], iv, 2);
    CHECK(n == -1 && errno == EAGAIN, "readv on an empty non-blocking pipe: %ld errno %d, want EAGAIN", n, errno);
    /* which is what stdio sees: an error it can retry, not the end of the stream */
    FILE *stream = fdopen(pp[0], "r");
    errno = 0;
    size_t fr = fread(b, 1, 8, stream);
    CHECK(fr == 0 && !feof(stream) && ferror(stream) && errno == EAGAIN,
          "fread on an empty non-blocking pipe: %zu items, eof %d, error %d, errno %d", fr, feof(stream), ferror(stream), errno);
    clearerr(stream);
    CHECK(write(pp[1], "xy", 2) == 2, "write to the pipe: errno %d", errno);
    fr = fread(b, 1, 2, stream);
    CHECK(fr == 2 && b[0] == 'x' && b[1] == 'y', "fread once there is data: %zu items", fr);
    fclose(stream);
    close(pp[1]);
    /* a bad descriptor is an error too, not an empty read */
    errno = 0;
    n = readv(pp[1], iv, 2);
    CHECK(n == -1 && errno == EBADF, "readv on a closed descriptor: %ld errno %d, want EBADF", n, errno);
    /* writing into a connection nobody reads: it fills up, then EAGAIN -- and nothing is lost */
    static unsigned char chunk[1024];
    unsigned long sent = 0;
    t0 = now_ms();
    for (;;) {
        for (unsigned i = 0; i < sizeof chunk; ++i) chunk[i] = pat(sent + i);
        errno = 0;
        const long w = write(c, chunk, sizeof chunk);
        if (w > 0) { sent += w; if (sent > 8 * 1024 * 1024 || now_ms() - t0 > 20000) break; continue; }
        if (w < 0 && errno == EAGAIN) break;
        CHECK(0, "write into a full connection: %ld errno %d", w, errno);
        break;
    }
    printf("    a non-blocking writer got %lu bytes in before EAGAIN (%ld ms)\n", sent, now_ms() - t0);
    CHECK(sent >= 32 * 1024 && sent < 8 * 1024 * 1024, "%lu bytes went in before the connection was full", sent);
    pf.fd = c; pf.events = POLLOUT; pf.revents = 0;
    CHECK(poll(&pf, 1, 200) == 0, "poll says writable while the connection is full: revents %#x", pf.revents);
    /* the other end reads it all: every byte is there, and the writer may write again */
    unsigned long got = 0, bad = 0;
    static unsigned char in[4096];
    struct pollfd rf = {s, POLLIN, 0};
    while (got < sent && poll(&rf, 1, 5000) == 1) {
        const long r = read(s, in, sizeof in);
        if (r <= 0) break;
        for (long i = 0; i < r; ++i) if (in[i] != pat(got + i)) ++bad;
        got += r;
    }
    CHECK(got == sent && bad == 0, "the reader got %lu of %lu bytes, %lu of them wrong", got, sent, bad);
    pf.revents = 0;
    CHECK(poll(&pf, 1, 5000) == 1 && (pf.revents & POLLOUT), "poll after the reader caught up: revents %#x", pf.revents);
    CHECK(write(c, "more", 4) == 4, "write after the reader caught up: errno %d", errno);
    CHECK(read(s, in, sizeof in) == 4, "the last four bytes: errno %d", errno);
    /* end-of-file is not EAGAIN (and closing with something unread would be a reset) */
    close(s);
    pf.events = POLLIN; pf.revents = 0;
    poll(&pf, 1, 5000);
    errno = 0;
    n = read(c, b, sizeof b);
    CHECK(n == 0, "read after the peer closed: %ld errno %d, want 0", n, errno);
    close(c);
    return g_wrong;
}

/* ---- 4. wget from a server in this program --------------------------------------------------- */
static int case_wget(void) {
    struct sockaddr_in a;
    const int ls = listener(&a);
    if (ls < 0) return 2;
    const unsigned long total = 300000;
    const pid_t server = fork();
    if (server == 0) {
        alarm(60);
        struct pollfd pf = {ls, POLLIN, 0};
        if (poll(&pf, 1, 30000) != 1) _exit(10);
        const int s = accept(ls, NULL, NULL);
        if (s < 0) _exit(11);
        /* the request, up to its empty line */
        char req[2048];
        unsigned long have = 0;
        while (have < sizeof req - 1) {
            const long r = recv(s, req + have, sizeof req - 1 - have, 0);
            if (r <= 0) _exit(12);
            have += r;
            req[have] = 0;
            if (strstr(req, "\r\n\r\n")) break;
        }
        if (strncmp(req, "GET /blob ", 10) != 0) _exit(13);
        char head[128];
        const int hl = snprintf(head, sizeof head, "HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %lu\r\n\r\n", total);
        if (send(s, head, hl, MSG_NOSIGNAL) != hl) _exit(14);
        if (write_all(s, 0, total) != (long)total) _exit(15);
        shutdown(s, SHUT_WR);
        char sink[256];
        while (recv(s, sink, sizeof sink, 0) > 0) {} /* until the client has hung up */
        close(s);
        _exit(0);
    }
    close(ls);
    unlink("/tmp/tcpflow.out");
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%d/blob", ntohs(a.sin_port));
    const long t0 = now_ms();
    const pid_t client = fork();
    if (client == 0) {
        alarm(60);
        execl("/bin/busybox", "wget", "-q", "-O", "/tmp/tcpflow.out", url, (char *)NULL);
        _exit(99);
    }
    int cst = 0, sst = 0;
    waitpid(client, &cst, 0);
    waitpid(server, &sst, 0);
    printf("    busybox wget %s: wget status %#x, server status %#x, %ld ms\n", url, cst, sst, now_ms() - t0);
    CHECK(WIFEXITED(cst) && WEXITSTATUS(cst) == 0, "wget status %#x", cst);
    CHECK(WIFEXITED(sst) && WEXITSTATUS(sst) == 0, "the server: status %#x (1x: 10 nobody came, 12 no request, 15 could not send it all)", sst);
    /* what it saved is what was sent */
    const int fd = open("/tmp/tcpflow.out", O_RDONLY);
    unsigned long got = 0, bad = 0;
    static unsigned char in[4096];
    long r;
    while (fd >= 0 && (r = read(fd, in, sizeof in)) > 0) {
        for (long i = 0; i < r; ++i) if (in[i] != pat(got + i)) ++bad;
        got += r;
    }
    CHECK(fd >= 0 && got == total && bad == 0, "the downloaded file: %lu of %lu bytes, %lu of them wrong", got, total, bad);
    if (fd >= 0) close(fd);
    unlink("/tmp/tcpflow.out");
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
        {"a megabyte to a slow reader", case_megabyte},
        {"a reader that pauses", case_pause},
        {"non-blocking", case_nonblock},
        {"wget", case_wget},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("TCPFLOW %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
