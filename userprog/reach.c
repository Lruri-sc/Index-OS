/* How much of a caller's buffer a read or a write looks at: what it moves, and no more. So a
 * large buffer costs nothing for a small message, it may end too early, and what was moved
 * before the bad page is said. And one writev() is one write: to a pipe, up to PIPE_BUF bytes
 * stay together. The answers are those of Linux 6.12. Marker: REACH PASS */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int bad;
#define IS(call, want) do { errno = 0; long r_ = (long)(call); const long w_ = (want); if (r_ == -1 && errno) r_ = -errno; \
    if (r_ != w_) { printf("    WRONG line=%d %s: %ld, not %ld\n", __LINE__, #call, r_, w_); bad = 1; } } while (0)
#define OK(is) do { if (!(is)) { printf("    WRONG line=%d %s (errno %d)\n", __LINE__, #is, errno); bad = 1; } } while (0)

static char good[65536];
/* `n` bytes that can be used, and nothing behind them. */
static char *edge(size_t n) {
    char *m = mmap(0, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(m + 8192, 8192);
    memset(m, 'e', 8192);
    return m + 8192 - n;
}
static long waiting(int fd) { int n = -1; return ioctl(fd, FIONREAD, &n) ? -1 : n; }

enum { PIPE, STREAM, TCP, SLAVE, MASTER, DISK, TMPFS, KINDS };
static const char *const names[] = {"a pipe", "a unix socket", "TCP", "a terminal", "its other side", "a file on disk", "a file in memory"};
/* p[0] reads what is written to p[1]. */
static int both(int kind, int p[2]) {
    const char *path = kind == DISK ? "/reach.d" : "/tmp/reach.d";
    if (kind == PIPE) return pipe(p);
    if (kind == STREAM) return socketpair(AF_UNIX, SOCK_STREAM, 0, p);
    if (kind == TCP) {
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        socklen_t n = sizeof a;
        const int l = socket(AF_INET, SOCK_STREAM, 0);
        p[1] = socket(AF_INET, SOCK_STREAM, 0);
        if (bind(l, (void *)&a, n) || listen(l, 1) || getsockname(l, (void *)&a, &n) || connect(p[1], (void *)&a, n)) return -1;
        p[0] = accept(l, 0, 0);
        return close(l) || p[0] < 0 ? -1 : 0;
    }
    if (kind == SLAVE || kind == MASTER) {
        char name[40];
        int unit = -1, no = 0;
        struct termios t;
        const int m = open("/dev/ptmx", O_RDWR | O_NOCTTY);
        if (ioctl(m, TIOCSPTLCK, &no) || ioctl(m, TIOCGPTN, &unit)) return -1;
        snprintf(name, sizeof name, "/dev/pts/%d", unit);
        const int s = open(name, O_RDWR | O_NOCTTY);
        if (s < 0 || tcgetattr(s, &t)) return -1;
        cfmakeraw(&t);
        t.c_cc[VMIN] = 1, t.c_cc[VTIME] = 0;
        p[0] = kind == SLAVE ? s : m;
        p[1] = kind == SLAVE ? m : s;
        return tcsetattr(s, TCSANOW, &t);
    }
    unlink(path);
    p[1] = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    p[0] = open(path, O_RDONLY);
    unlink(path);
    return p[0] < 0 || p[1] < 0 ? -1 : 0;
}
static void done(int p[2]) { close(p[0]); close(p[1]); }

/* ---- */
static void far(void) { /* most of the buffer is not there, and it is not needed */
    for (int k = 0; k < KINDS; k++) {
        int p[2];
        char *e = edge(4096);
        printf("      %s\n", names[k]);
        IS(both(k, p), 0);
        IS(write(p[1], "123456789\n", 10), 10);
        IS(read(p[0], e, 65536), 10);
        OK(memcmp(e, "123456789\neee", 13) == 0);
        IS(write(p[1], "abc", 3), 3);
        IS(readv(p[0], &(struct iovec){e, 65536}, 1), 3);
        OK(memcmp(e, "abc456789\n", 10) == 0);
        done(p);
    }
    char *e = edge(4096);
    uint64_t n = 5;
    const int ev = eventfd(5, 0), tm = timerfd_create(CLOCK_MONOTONIC, 0), in = inotify_init1(0);
    IS(read(ev, e, 65536), 8);
    IS(write(ev, &n, 8), 8);
    IS(read(ev, edge(4), 8), -EFAULT);
    IS(timerfd_settime(tm, 0, &(struct itimerspec){.it_value.tv_nsec = 1000}, 0), 0);
    IS(read(tm, e, 65536), 8);
    OK(inotify_add_watch(in, "/tmp", IN_CREATE) > 0);
    close(open("/tmp/reach.new", O_CREAT | O_WRONLY, 0600));
    unlink("/tmp/reach.new");
    IS(read(in, e, 65536), 32);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGUSR1);
    sigprocmask(SIG_BLOCK, &s, 0);
    raise(SIGUSR1);
    IS(read(signalfd(-1, &s, 0), e, 65536), 128);
    OK(read(open("/proc/self/stat", O_RDONLY), e, 65536) > 20);
}
static void pages(void) { /* what is not used is not made: 64 MiB for ten bytes */
    enum { SIZE = 64 << 20 };
    static unsigned char in[SIZE / 4096];
    char *big = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    for (int k = 0; k < KINDS; k++) {
        int p[2], n = 0;
        IS(both(k, p), 0);
        IS(write(p[1], "123456789\n", 10), 10);
        IS(read(p[0], big, SIZE), 10);
        IS(mincore(big, SIZE, in), 0);
        for (unsigned i = 0; i < sizeof in; i++) n += in[i] & 1;
        if (n < 1 || n > 20) { printf("    WRONG %s: %d pages for ten bytes\n", names[k], n); bad = 1; }
        IS(madvise(big, SIZE, MADV_DONTNEED), 0);
        done(p);
    }
}
static void reads(void) { /* there is more than there is room for */
    int p[2];
    IS(both(PIPE, p), 0);
    IS(write(p[1], good, 4096), 4096);
    IS(write(p[1], good, 4096), 4096);
    IS(read(p[0], edge(4096), 8192), 4096);
    IS(waiting(p[0]), 4096);
    IS(read(p[0], (void *)16, 8192), -EFAULT);
    IS(waiting(p[0]), 4096);
    IS(read(p[0], good, 8192), 4096);
    IS(fcntl(p[0], F_SETFL, O_NONBLOCK), 0);
    IS(read(p[0], (void *)16, 10), -EAGAIN); /* nothing to put there */
    close(p[1]);
    IS(read(p[0], (void *)16, 10), 0);
    close(p[0]);
    for (int k = DISK; k <= TMPFS; k++) {
        printf("      %s\n", names[k]);
        IS(both(k, p), 0);
        IS(write(p[1], good, 8192), 8192);
        IS(read(p[0], edge(4096), 8192), 4096);
        IS(lseek(p[0], 0, SEEK_CUR), 4096);
        IS(lseek(p[0], 0, SEEK_SET), 0);
        long n = read(p[0], edge(100), 8192);
        OK(n > 0 && n <= 100);
        IS(lseek(p[0], 0, SEEK_CUR), n);
        IS(pread(p[0], edge(4096), 8192, 0), 4096);
        IS(preadv(p[0], (struct iovec[]){{good, 10}, {(void *)16, 10}}, 2, 0), 10);
        IS(readv(p[0], (struct iovec[]){{good, 10}, {(void *)16, 10}}, 2), 10);
        IS(lseek(p[0], 0, SEEK_CUR), n + 10);
        IS(read(p[0], (void *)16, 10), -EFAULT);
        IS(lseek(p[0], 0, SEEK_END), 8192);
        IS(read(p[0], (void *)16, 10), 0); /* the end: nothing to put there */
        done(p);
    }
    IS(read(open("/dev/zero", O_RDONLY), edge(4096), 65536), 4096);
    IS(read(open("/dev/urandom", O_RDONLY), edge(4096), 65536), 4096);
    IS(read(open("/dev/null", O_RDONLY), (void *)16, 10), 0);
}
static void writes(void) { /* the source ends too early */
    int p[2];
    IS(both(PIPE, p), 0);
    IS(write(p[1], edge(4096), 8192), 4096);
    IS(waiting(p[0]), 4096);
    IS(write(p[1], edge(100), 200), -EFAULT);
    IS(writev(p[1], (struct iovec[]){{good, 10}, {(void *)16, 10}}, 2), -EFAULT); /* all of it or nothing */
    IS(waiting(p[0]), 4096);
    done(p);
    IS(both(STREAM, p), 0);
    IS(write(p[1], edge(100), 200), -EFAULT);
    IS(writev(p[1], (struct iovec[]){{good, 10}, {(void *)16, 10}}, 2), -EFAULT);
    IS(waiting(p[0]), 0);
    done(p);
    for (int k = DISK; k <= TMPFS; k++) {
        struct stat s;
        printf("      %s\n", names[k]);
        IS(both(k, p), 0);
        IS(write(p[1], edge(4096), 8192), 4096);
        IS(fstat(p[1], &s), 0);
        IS(s.st_size, 4096);
        long n = write(p[1], edge(100), 8192);
        OK(n > 0 && n <= 100);
        IS(fstat(p[1], &s), 0);
        IS(s.st_size, 4096 + n);
        IS(pwrite(p[1], edge(4096), 8192, 8192), 4096);
        IS(pwritev(p[1], (struct iovec[]){{good, 10}, {(void *)16, 10}}, 2, 0), 10);
        IS(lseek(p[1], 0, SEEK_END), 12288);
        IS(writev(p[1], (struct iovec[]){{good, 10}, {(void *)16, 10}}, 2), 10);
        IS(write(p[1], (void *)16, 10), -EFAULT);
        IS(lseek(p[1], 0, SEEK_CUR), 12298);
        done(p);
    }
    IS(write(open("/dev/null", O_WRONLY), (void *)16, 100), 100); /* nobody looks */
    IS(write(open("/dev/zero", O_WRONLY), (void *)16, 100), 100);
    IS(write(open("/dev/full", O_WRONLY), (void *)16, 100), -ENOSPC);
}
static void order(void) { /* which error it is */
    int p[2], f[2];
    IS(both(PIPE, p), 0);
    IS(both(DISK, f), 0);
    IS(write(f[1], good, 100), 100);
    const char *only = mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    struct iovec b = {(void *)16, 10};
    IS(read(99, (void *)16, 10), -EBADF);
    IS(write(99, (void *)16, 10), -EBADF);
    IS(read(f[1], (void *)16, 10), -EBADF);
    IS(write(f[0], (void *)16, 10), -EBADF);
    IS(read(p[1], (void *)16, 10), -EBADF);
    IS(write(p[0], (void *)16, 10), -EBADF);
    IS(writev(f[0], &b, 0), -EBADF);
    IS(readv(f[1], &b, 0), -EBADF);
    /* devices and terminals are opened for one of the two as well */
    IS(write(open("/dev/null", O_RDONLY), good, 10), -EBADF);
    IS(writev(open("/dev/null", O_RDONLY), &b, 1), -EBADF);
    IS(read(open("/dev/null", O_WRONLY), good, 10), -EBADF);
    IS(readv(open("/dev/zero", O_WRONLY), &b, 1), -EBADF);
    IS(write(open("/dev/urandom", O_RDONLY), good, 10), -EBADF);
    int t[2];
    IS(both(MASTER, t), 0);
    IS(write(open(ptsname(t[0]), O_RDONLY | O_NOCTTY), good, 10), -EBADF);
    IS(read(open(ptsname(t[0]), O_WRONLY | O_NOCTTY), good, 10), -EBADF);
    IS(pread(f[1], (void *)16, 10, 0), -EBADF);
    IS(pwrite(f[0], (void *)16, 10, 0), -EBADF);
    IS(pread(p[0], (void *)16, 10, 0), -ESPIPE);
    IS(pwrite(p[1], (void *)16, 10, 0), -ESPIPE);
    IS(preadv(f[1], &b, 1, 0), -EBADF);
    IS(pwritev(f[0], &b, 1, 0), -EBADF);
    IS(preadv(p[0], &b, 1, 0), -ESPIPE);
    IS(read(f[0], (void *)only, 10), -EFAULT);
    IS(preadv(f[0], &(struct iovec){(void *)only, 10}, 1, 0), -EFAULT);
    IS(pread(f[0], (void *)only, 10, 0), -EFAULT);
    IS(pread(f[0], good, 10, -1), -EINVAL);
    IS(preadv(open("/", O_RDONLY), &(struct iovec){good, 10}, 1, 0), -EISDIR);
    IS(write(f[1], only, 10), 10);
    /* Such addresses nobody has, and such lengths: nothing is moved. */
    IS(read(f[0], good, -1), -EFAULT);
    IS(write(f[1], good, 1ull << 48), -EFAULT);
    IS(readv(f[0], (struct iovec[]){{good, 10}, {good, -1}}, 2), -EINVAL);
    IS(writev(f[1], (struct iovec[]){{good, 10}, {good, -1}}, 2), -EINVAL);
    IS(readv(f[0], (struct iovec[]){{good, 10}, {(void *)(1ull << 55), 10}}, 2), -EFAULT);
    IS(writev(p[1], (struct iovec[]){{good, 10}, {(void *)(1ull << 55), 10}}, 2), -EFAULT);
    IS(lseek(f[0], 0, SEEK_CUR), 0);
    IS(waiting(p[0]), 0);
    static struct iovec many[1025];
    for (int i = 0; i < 1025; i++) many[i] = (struct iovec){good + i, 1};
    IS(writev(p[1], many, 1025), -EINVAL);
    IS(writev(p[1], many, 1024), 1024);
    IS(readv(p[0], many, 1025), -EINVAL);
    IS(readv(p[0], many, 1024), 1024);
    IS(readv(f[0], many, -1), -EINVAL);
    IS(readv(f[0], (void *)16, 1), -EFAULT);
    IS(readv(f[0], many, 0), 0);
    done(p), done(f);
}
static void together(void) { /* one writev(): one write */
    enum { WRITERS = 4, LINES = 3000 };
    int p[2];
    IS(both(PIPE, p), 0);
    IS(fcntl(p[1], F_SETFL, O_NONBLOCK), 0);
    while (write(p[1], good, 4096) > 0) {}
    IS(read(p[0], good, 4096), 4096);
    IS(writev(p[1], (struct iovec[]){{good, 10}, {good, 4086}}, 2), 4096);
    IS(writev(p[1], (struct iovec[]){{good, 1}, {good, 100}}, 2), -EAGAIN);
    done(p);
    IS(both(PIPE, p), 0);
    for (int w = 0; w < WRITERS; w++) {
        if (fork()) continue;
        alarm(60);
        char head[8], body[120];
        memset(body, 'a' + w, sizeof body);
        for (int i = 0; i < LINES; i++) {
            const int n = snprintf(head, sizeof head, "%c%d ", 'a' + w, i);
            const long all = n + 100 + i % 20 + 1;
            if (writev(p[1], (struct iovec[]){{head, n}, {body, 100 + i % 20}, {"\n", 1}}, 3) != all) _exit(1);
        }
        _exit(0);
    }
    close(p[1]);
    FILE *f = fdopen(p[0], "r");
    char line[2000];
    int next[WRITERS] = {0}, mixed = 0, lines = 0;
    while (fgets(line, sizeof line, f)) {
        const int w = line[0] - 'a', i = atoi(line + 1);
        const char *at = strchr(line, ' ');
        int is = w >= 0 && w < WRITERS && at && i == next[w] && strspn(at + 1, (char[]){line[0], 0}) == (size_t)(100 + i % 20) && !strcmp(at + 1 + 100 + i % 20, "\n");
        if (is) next[w]++;
        else mixed++;
        lines++;
        if (!is && w >= 0 && w < WRITERS && i >= next[w] && i < LINES) next[w] = i + 1;
    }
    IS(mixed, 0);
    IS(lines, WRITERS * LINES);
    int st = 0;
    while (wait(&st) > 0) IS(st, 0);
    fclose(f);
}

static const struct { const char *name; void (*run)(void); } all[] = {
    {"a buffer that ends too early", far}, {"pages that are made", pages}, {"more than there is room for", reads},
    {"a source that ends too early", writes}, {"which error", order}, {"one writev is one write", together}};
int main(int argc, char **argv) {
    int wrong = 0, ran = 0;
    setvbuf(stdout, 0, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    for (unsigned i = 0; i < sizeof all / sizeof *all; i++) {
        if (argc > 1 && !strstr(all[i].name, argv[1])) continue;
        fflush(stdout);
        const pid_t c = fork();
        if (!c) { alarm(90); all[i].run(); fflush(stdout); _exit(bad); }
        int st = 0;
        waitpid(c, &st, 0);
        if (WIFSIGNALED(st)) printf("    WRONG ended by signal %d\n", WTERMSIG(st));
        printf("  %-32s %s\n", all[i].name, st ? "WRONG" : "ok");
        wrong += !!st; ran++;
    }
    printf("REACH %s cases=%d wrong=%d\n", wrong ? "FAIL" : "PASS", ran, wrong);
    return wrong != 0;
}
