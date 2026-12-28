/* A TCP sender waits for its reader -- never for a timer.
 *
 * A writer sends over the loopback to a reader in another process; every byte
 * is checked, and the longest single send() is measured:
 *  - "bursty": the reader stops for 60 ms after every 128 KiB, so its receive
 *    buffer fills again and again, then takes 4 KiB at a time;
 *  - "steady": the reader takes 4 KiB every 300 microseconds, three megabytes
 *    in three connections.
 * A send() blocks while the reader is not reading -- 60 ms at most here. Half
 * a second is the retransmission timer: it means a segment did not reach the
 * reader and nothing but the timer repaired that. The same goes for the end:
 * once the writer has said "that was all" (shutdown), end-of-file follows the
 * reader's last byte at once.
 *
 * Index lost such segments on machines with more than one CPU. When the
 * reader's buffer was full, the sender's segment was refused, and the sender
 * put the next bytes behind it and sent those too: they arrived "ahead" and
 * went into the receiver's out-of-order store. The store has two slots and
 * never let go of one that the stream had since passed, so after two such
 * moments it was full for the life of the connection, and every later
 * segment that arrived out of order -- one sent by the writer overtaking a
 * resend made on the reader's CPU -- was dropped. The sender resends only
 * when the window opens from zero, so it sat on the hole until the timer.
 * And a FIN sent while data was still held back reached the reader ahead of
 * that data, was not taken, and came again only with the timer: end-of-file
 * half a second after the last byte, every other transfer.
 * Success marker: TCPORDER PASS.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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
static void nap_us(long us) {
    struct timespec ts = {us / 1000000L, (us % 1000000L) * 1000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}
static unsigned char pat(unsigned long i) { return (unsigned char)(i * 13 + (i >> 11) + 5); }

static int tcp_pair(int *c, int *s) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int ls = socket(AF_INET, SOCK_STREAM, 0);
    socklen_t al = sizeof a;
    if (ls < 0 || bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 4) || getsockname(ls, (struct sockaddr *)&a, &al)) return -1;
    *c = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(*c, (struct sockaddr *)&a, sizeof a)) { close(ls); return -1; }
    struct pollfd pf = {ls, POLLIN, 0};
    if (poll(&pf, 1, 5000) != 1) { close(ls); return -1; }
    *s = accept(ls, NULL, NULL);
    close(ls);
    return *s >= 0 ? 0 : -1;
}

/* The reader: to end-of-file, every byte checked. burst > 0: stop for pause_ms after every `burst` bytes.
 * Exit status 0 = `total` good bytes and end-of-file right behind them; 3: short or an error; 4: a wrong
 * byte; 5: end-of-file came 250 ms or more after the last byte (the writer shuts down as soon as its last
 * send() returns, and that is before the reader has taken the last bytes). */
static void reader(int fd, unsigned long total, unsigned long burst, long pause_ms) {
    static unsigned char in[4096];
    unsigned long got = 0, since = 0;
    long r, last_data = now_ms();
    alarm(60);
    if (burst) nap_us(pause_ms * 1000);
    while ((r = read(fd, in, sizeof in)) > 0) {
        for (long i = 0; i < r; ++i) if (in[i] != pat(got + (unsigned long)i)) _exit(4);
        got += (unsigned long)r;
        since += (unsigned long)r;
        last_data = now_ms();
        if (got >= total) continue; /* all of it is here: the next read() is the one that waits for end-of-file */
        if (burst && since >= burst) { since = 0; nap_us(pause_ms * 1000); }
        else nap_us(300);
    }
    if (r != 0 || got != total) _exit(3);
    _exit(now_ms() - last_data >= 250 ? 5 : 0);
}

/* Send `total` patterned bytes in 8 KiB pieces; *longest = the longest single send() in ms. Returns the count sent. */
static unsigned long writer(int fd, unsigned long total, long *longest) {
    static unsigned char out[8192];
    unsigned long done = 0;
    *longest = 0;
    while (done < total) {
        unsigned long n = total - done < sizeof out ? total - done : sizeof out;
        for (unsigned long i = 0; i < n; ++i) out[i] = pat(done + i);
        unsigned long off = 0;
        while (off < n) {
            const long t = now_ms();
            const long w = send(fd, out + off, n - off, MSG_NOSIGNAL);
            const long took = now_ms() - t;
            if (took > *longest) *longest = took;
            if (w <= 0) return done + off;
            off += (unsigned long)w;
        }
        done += n;
    }
    return done;
}

static int transfer(const char *what, unsigned long total, unsigned long burst, long pause_ms, long limit_ms) {
    int c, s;
    if (tcp_pair(&c, &s)) { CHECK(0, "no connection: errno %d", errno); return 1; }
    const pid_t rd = fork();
    if (rd == 0) {
        close(s);
        reader(c, total, burst, pause_ms);
    }
    close(c);
    const long t0 = now_ms();
    long longest = 0;
    const unsigned long sent = writer(s, total, &longest);
    shutdown(s, SHUT_WR);
    int st = 0;
    waitpid(rd, &st, 0);
    const long dt = now_ms() - t0;
    close(s);
    printf("    %s: %lu of %lu bytes sent in %ld ms, reader status %#x; the longest send() took %ld ms\n", what, sent, total, dt, st, longest);
    CHECK(sent == total, "%s: the writer stopped at %lu (errno %d)", what, sent, errno);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "%s: the reader ended with status %#x (3: short or an error, 4: a wrong byte, "
          "5: end-of-file came 250 ms or more after the last byte)", what, st);
    CHECK(longest < limit_ms, "%s: one send() took %ld ms -- the reader never stays away longer than %ld ms: the writer waited for a timer", what, longest, pause_ms);
    return g_wrong;
}

static int case_bursty(void) {
    signal(SIGPIPE, SIG_IGN);
    /* 2 MiB, the reader away for 60 ms after every 128 KiB: its 64 KiB buffer fills about sixteen times */
    return transfer("a reader that stops for 60 ms every 128 KiB", 2UL * 1024 * 1024, 128 * 1024, 60, 300);
}
static int case_steady(void) {
    signal(SIGPIPE, SIG_IGN);
    for (int k = 0; k < 3; ++k) transfer("a megabyte to a reader taking 4 KiB every 300 us", 1024 * 1024, 0, 0, 300);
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
    static const struct tcase cases[] = {
        {"bursty", case_bursty},
        {"steady", case_steady},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(cases[i].name, argv[1]) != 0) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("TCPORDER %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
