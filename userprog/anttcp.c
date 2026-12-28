// Shared TCP fd: two concurrent writers on each endpoint, full duplex loopback.
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

enum { WRITERS = 2, N = 700, PORT = 20142 };
struct record { unsigned magic, side, producer, seq; };

static int write_record(int fd, const struct record *r) {
    const unsigned char *p = (const unsigned char *)r;
    size_t left = sizeof *r;
    while (left) {
        ssize_t n = write(fd, p, left);
        if (n > 0) { p += n; left -= (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int read_record(int fd, struct record *r) {
    unsigned char *p = (unsigned char *)r;
    size_t left = sizeof *r;
    while (left) {
        ssize_t n = read(fd, p, left);
        if (n > 0) { p += n; left -= (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int wait_ok(pid_t p) {
    int st = 0;
    return waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static int endpoint(int fd, unsigned side) {
    pid_t writers[WRITERS];
    for (unsigned w = 0; w < WRITERS; ++w) {
        writers[w] = fork();
        if (writers[w] == 0) {
            for (unsigned n = 0; n < N; ++n) {
                struct record r = { 0x41544350u, side, w, n };
                if (write_record(fd, &r) != 0) _exit(20 + (int)w);
            }
            _exit(0);
        }
        if (writers[w] < 0) return 1;
    }
    unsigned char seen[WRITERS][N];
    memset(seen, 0, sizeof seen);
    for (unsigned count = 0; count < WRITERS * N; ++count) {
        struct record r;
        if (read_record(fd, &r) != 0 || r.magic != 0x41544350u ||
            r.side != 1u - side || r.producer >= WRITERS || r.seq >= N ||
            seen[r.producer][r.seq] != 0) return 1;
        seen[r.producer][r.seq] = 1;
    }
    int ok = 1;
    for (unsigned w = 0; w < WRITERS; ++w) ok &= wait_ok(writers[w]);
    return ok ? 0 : 1;
}

int main(void) {
    setbuf(stdout, 0);
    alarm(45);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(PORT);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (listener < 0 || bind(listener, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(listener, 4) != 0) {
        printf("ANTTCP FAIL listen errno=%d\n", errno); return 1;
    }
    pid_t client = fork();
    if (client == 0) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof a) != 0) _exit(10);
        int rc = endpoint(fd, 1);
        close(fd);
        _exit(rc);
    }
    if (client < 0) { printf("ANTTCP FAIL client-fork\n"); return 1; }
    int fd = accept(listener, 0, 0);
    close(listener);
    if (fd < 0) { printf("ANTTCP FAIL accept errno=%d\n", errno); return 1; }
    int local = endpoint(fd, 0);
    close(fd);
    int remote = wait_ok(client) ? 0 : 1;
    if (local || remote) {
        printf("ANTTCP FAIL local=%d remote=%d\n", local, remote);
        return 1;
    }
    printf("ANTTCP PASS records=%d\n", 2 * WRITERS * N);
    return 0;
}
