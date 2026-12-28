/* FIFOs: a pipe with a name.
 *
 *  - "make": mkfifo() / mknod(S_IFIFO) make one; stat() and the directory
 *    listing call it a FIFO, with the mode asked for; making it twice is
 *    EEXIST; mknod(S_IFREG) makes an empty regular file; unlink() removes it;
 *  - "rendezvous": open() for reading waits for a writer and open() for
 *    writing waits for a reader; then bytes flow and closing the writer is
 *    the end of the stream;
 *  - "non-blocking": O_RDONLY|O_NONBLOCK opens at once (a read is then the
 *    end of the stream, and poll() does not report a hang-up before any
 *    writer has been there); O_WRONLY|O_NONBLOCK without a reader is ENXIO;
 *  - "writers": one reader, several writers one after the other -- the end of
 *    the stream between them, the next one's bytes after it;
 *  - "data": 200000 bytes through it, in order;
 *  - "identity": an open FIFO goes on working after rename() and unlink(); a
 *    new one made under the old name is another pipe;
 *  - "signal": a handler ends a waiting open() with EINTR, or -- SA_RESTART --
 *    the open() goes on waiting and completes;
 *  - "both ways": O_RDWR opens at once and what is written can be read back
 *    through the same descriptor;
 *  - "access": the mode bits decide who may open it;
 *  - "shell": through /bin/sh -- a writer in the background (`echo > fifo &`),
 *    `cat fifo`, and `ls -l` calling it a pipe.
 * Each on the disk filesystem and on tmpfs.
 * Index had no FIFOs: mknodat() was ENOSYS.
 * Linux fs/pipe.c (fifo_open), fs/namei.c (vfs_mknod).
 * Success marker: NAMEDPIPE PASS.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static const char *g_dir; /* "" = the disk filesystem's root, "/tmp" = tmpfs */
static char g_path[4][96];
static const char *name(int k, const char *leaf) {
    snprintf(g_path[k], sizeof g_path[k], "%s/np-%s-%d", g_dir, leaf, (int)getpid());
    return g_path[k];
}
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
static int reap(pid_t c) {
    int st = 0;
    waitpid(c, &st, 0);
    return st;
}
static volatile sig_atomic_t g_alarms;
static void on_alarm(int s) { (void)s; ++g_alarms; }
static void alarm_in_ms(long ms, int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sa.sa_flags = flags;
    sigaction(SIGALRM, &sa, NULL);
    g_alarms = 0;
    struct itimerval it = {{0, 0}, {ms / 1000, (ms % 1000) * 1000}};
    setitimer(ITIMER_REAL, &it, NULL);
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

static int case_make(void) {
    const char *f = name(0, "make");
    unlink(f);
    const mode_t old = umask(022);
    errno = 0;
    const int r = mkfifo(f, 0664);
    const int e = errno;
    struct stat st;
    memset(&st, 0, sizeof st);
    const int sr = stat(f, &st);
    printf("    mkfifo() returned %d errno %d; stat %d: mode %o, size %ld, links %ld\n", r, e, sr, (unsigned)st.st_mode, (long)st.st_size, (long)st.st_nlink);
    CHECK(r == 0, "mkfifo returned %d errno %d", r, e);
    CHECK(sr == 0 && S_ISFIFO(st.st_mode) && (st.st_mode & 07777) == 0644, "stat says mode %o, want a FIFO with 0644 (0664 less the umask)", (unsigned)st.st_mode);
    errno = 0;
    CHECK(mkfifo(f, 0600) == -1 && errno == EEXIST, "making it again: errno %d, want EEXIST (%d)", errno, EEXIST);
    /* the directory lists it as a FIFO */
    int listed = -1;
    DIR *d = opendir(g_dir[0] ? g_dir : "/");
    if (d != NULL) {
        const char *leaf = strrchr(f, '/') + 1;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) if (strcmp(de->d_name, leaf) == 0) listed = de->d_type;
        closedir(d);
    }
    CHECK(listed == DT_FIFO, "the directory entry has type %d, want DT_FIFO (%d)", listed, DT_FIFO);
    CHECK(unlink(f) == 0 && stat(f, &st) == -1 && errno == ENOENT, "unlink: errno %d", errno);

    /* mknod(): a FIFO, and a regular file */
    errno = 0;
    const int m = mknod(f, S_IFIFO | 0600, 0);
    CHECK(m == 0 && stat(f, &st) == 0 && S_ISFIFO(st.st_mode) && (st.st_mode & 07777) == 0600, "mknod(S_IFIFO|0600) returned %d errno %d, mode %o", m, errno, (unsigned)st.st_mode);
    unlink(f);
    errno = 0;
    const int g = mknod(f, S_IFREG | 0640, 0);
    CHECK(g == 0 && stat(f, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 0 && (st.st_mode & 07777) == 0640,
          "mknod(S_IFREG|0640) returned %d errno %d, mode %o size %ld", g, errno, (unsigned)st.st_mode, (long)st.st_size);
    errno = 0;
    CHECK(mknod(f, S_IFREG | 0640, 0) == -1 && errno == EEXIST, "mknod of an existing name: errno %d, want EEXIST (%d)", errno, EEXIST);
    unlink(f);
    errno = 0;
    CHECK(mkfifo("/np-no-such-dir/x", 0600) == -1 && errno == ENOENT, "mkfifo in a missing directory: errno %d, want ENOENT (%d)", errno, ENOENT);
    umask(old);
    return g_wrong;
}

static int case_rendezvous(void) {
    const char *f = name(0, "meet");
    unlink(f);
    if (mkfifo(f, 0600)) { CHECK(0, "mkfifo: errno %d", errno); return 1; }
    /* The reader comes first and waits. */
    pid_t c = fork();
    if (c == 0) {
        alarm(20);
        const long t0 = now_ms();
        const int fd = open(f, O_RDONLY);
        const long waited = now_ms() - t0;
        if (fd < 0) _exit(2);
        if (waited < 250) _exit(3); /* it did not wait for the writer */
        char in[16];
        long got = 0, r;
        while ((r = read(fd, in + got, sizeof in - (unsigned long)got)) > 0) got += r;
        _exit(got == 5 && memcmp(in, "hello", 5) == 0 && r == 0 ? 0 : 4);
    }
    nap_ms(300);
    long t0 = now_ms();
    int fd = open(f, O_WRONLY);
    long took = now_ms() - t0;
    CHECK(fd >= 0 && took < 2000, "open for writing with a reader waiting: fd %d errno %d after %ld ms", fd, errno, took);
    if (fd >= 0) { write_fully(fd, "hello", 5); close(fd); }
    int st = reap(c);
    printf("    reader first: the reader ended with status %#x (2 = open failed, 3 = did not wait, 4 = wrong bytes)\n", st);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "reader first: status %#x", st);

    /* The writer comes first and waits. */
    c = fork();
    if (c == 0) {
        alarm(20);
        const long t1 = now_ms();
        const int wfd = open(f, O_WRONLY);
        const long waited = now_ms() - t1;
        if (wfd < 0) _exit(2);
        if (waited < 250) _exit(3);
        write_fully(wfd, "world", 5);
        _exit(0);
    }
    nap_ms(300);
    t0 = now_ms();
    fd = open(f, O_RDONLY);
    took = now_ms() - t0;
    char in[16];
    long got = 0, r = -1;
    if (fd >= 0) while ((r = read(fd, in + got, sizeof in - (unsigned long)got)) > 0) got += r;
    st = reap(c);
    printf("    writer first: open for reading took %ld ms, read %ld bytes then %ld; the writer ended with status %#x\n", took, got, r, st);
    CHECK(fd >= 0 && took < 2000 && got == 5 && memcmp(in, "world", 5) == 0 && r == 0, "writer first: fd %d, %ld bytes, last read %ld (errno %d)", fd, got, r, errno);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "writer first: status %#x (2 = open failed, 3 = did not wait)", st);
    if (fd >= 0) close(fd);
    unlink(f);
    return g_wrong;
}

static int case_nonblock(void) {
    const char *f = name(0, "nb");
    unlink(f);
    if (mkfifo(f, 0600)) { CHECK(0, "mkfifo: errno %d", errno); return 1; }
    errno = 0;
    const int w0 = open(f, O_WRONLY | O_NONBLOCK);
    const int e0 = errno;
    CHECK(w0 == -1 && e0 == ENXIO, "O_WRONLY|O_NONBLOCK without a reader: fd %d errno %d, want -1 / ENXIO (%d)", w0, e0, ENXIO);
    long t0 = now_ms();
    const int rfd = open(f, O_RDONLY | O_NONBLOCK);
    long took = now_ms() - t0;
    CHECK(rfd >= 0 && took < 1000, "O_RDONLY|O_NONBLOCK: fd %d errno %d after %ld ms, want it at once", rfd, errno, took);
    if (rfd < 0) { unlink(f); return 1; }
    char in[8];
    errno = 0;
    long r = read(rfd, in, sizeof in);
    CHECK(r == 0, "a read with no writer returned %ld errno %d, want 0", r, errno);
    struct pollfd pf = {rfd, POLLIN, 0};
    int pr = poll(&pf, 1, 100);
    printf("    no writer yet: poll returned %d revents %#x\n", pr, (unsigned)pf.revents);
    CHECK(pr == 0, "poll before any writer returned %d revents %#x: nothing has happened yet", pr, (unsigned)pf.revents);
    const int wfd = open(f, O_WRONLY | O_NONBLOCK);
    CHECK(wfd >= 0, "O_WRONLY|O_NONBLOCK with a reader: errno %d", errno);
    errno = 0;
    r = read(rfd, in, sizeof in);
    CHECK(r == -1 && errno == EAGAIN, "a read with a writer and no data returned %ld errno %d, want -1 / EAGAIN (%d)", r, errno, EAGAIN);
    if (wfd >= 0) {
        CHECK(write(wfd, "xy", 2) == 2, "write: errno %d", errno);
        pf.revents = 0;
        pr = poll(&pf, 1, 1000);
        CHECK(pr == 1 && (pf.revents & POLLIN), "poll with data: %d revents %#x", pr, (unsigned)pf.revents);
        r = read(rfd, in, sizeof in);
        CHECK(r == 2 && memcmp(in, "xy", 2) == 0, "read returned %ld", r);
        close(wfd);
        pf.revents = 0;
        pr = poll(&pf, 1, 1000);
        printf("    the writer has gone: poll returned %d revents %#x\n", pr, (unsigned)pf.revents);
        CHECK(pr == 1 && (pf.revents & POLLHUP), "poll after the writer left: %d revents %#x, want POLLHUP", pr, (unsigned)pf.revents);
    }
    close(rfd);
    unlink(f);
    return g_wrong;
}

static int case_writers(void) {
    const char *f = name(0, "many");
    unlink(f);
    if (mkfifo(f, 0600)) { CHECK(0, "mkfifo: errno %d", errno); return 1; }
    const pid_t first = fork();
    if (first == 0) { alarm(20); const int w = open(f, O_WRONLY); if (w < 0) _exit(2); write_fully(w, "one", 3); _exit(0); }
    const int rfd = open(f, O_RDONLY);
    if (rfd < 0) { CHECK(0, "open: errno %d", errno); reap(first); return 1; }
    char in[16];
    long got = 0, r;
    while ((r = read(rfd, in + got, sizeof in - (unsigned long)got)) > 0) got += r;
    CHECK(got == 3 && memcmp(in, "one", 3) == 0 && r == 0, "first writer: %ld bytes, then %ld", got, r);
    reap(first);
    /* the end of the stream; then another writer comes */
    r = read(rfd, in, sizeof in);
    CHECK(r == 0, "between writers a read returned %ld errno %d, want 0", r, errno);
    for (int k = 0; k < 2; ++k) {
        const pid_t c = fork();
        if (c == 0) {
            alarm(20);
            const long t0 = now_ms();
            const int w = open(f, O_WRONLY); /* a reader is there: no waiting */
            if (w < 0) _exit(2);
            if (now_ms() - t0 > 1500) _exit(3);
            write_fully(w, k ? "three" : "two", k ? 5 : 3);
            _exit(0);
        }
        const int st = reap(c);
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "writer %d: status %#x (2 = open failed, 3 = it waited)", k + 2, st);
        got = 0;
        while ((r = read(rfd, in + got, sizeof in - (unsigned long)got)) > 0) got += r;
        CHECK(got == (k ? 5 : 3) && memcmp(in, k ? "three" : "two", (unsigned long)got) == 0 && r == 0, "writer %d: %ld bytes, then %ld", k + 2, got, r);
    }
    close(rfd);
    unlink(f);
    return g_wrong;
}

static int case_data(void) {
    const char *f = name(0, "data");
    unlink(f);
    if (mkfifo(f, 0600)) { CHECK(0, "mkfifo: errno %d", errno); return 1; }
    const unsigned long total = 200000;
    const pid_t c = fork();
    if (c == 0) {
        alarm(30);
        const int w = open(f, O_WRONLY);
        if (w < 0) _exit(2);
        unsigned char *buf = malloc(total);
        for (unsigned long k = 0; k < total; ++k) buf[k] = pat(k);
        const long n = write(w, buf, total); /* one call: a blocking write is complete */
        _exit(n == (long)total ? 0 : 5);
    }
    const int rfd = open(f, O_RDONLY);
    static unsigned char in[4096];
    unsigned long got = 0, bad = 0;
    long r = -1;
    if (rfd >= 0) while ((r = read(rfd, in, sizeof in)) > 0) {
        for (long k = 0; k < r; ++k) if (in[k] != pat(got + (unsigned long)k)) ++bad;
        got += (unsigned long)r;
    }
    const int st = reap(c);
    printf("    %lu of %lu bytes arrived, %lu out of place; the writer ended with status %#x\n", got, total, bad, st);
    CHECK(rfd >= 0 && got == total && bad == 0 && r == 0, "%lu bytes (%lu out of place), last read %ld errno %d", got, bad, r, errno);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the writer: status %#x (5 = its write came back short)", st);
    if (rfd >= 0) close(rfd);
    unlink(f);
    return g_wrong;
}

static int case_identity(void) {
    const char *f = name(0, "id"), *g = name(1, "id2");
    unlink(f);
    unlink(g);
    if (mkfifo(f, 0600)) { CHECK(0, "mkfifo: errno %d", errno); return 1; }
    const int r1 = open(f, O_RDONLY | O_NONBLOCK);
    const int w1 = open(f, O_WRONLY | O_NONBLOCK);
    CHECK(r1 >= 0 && w1 >= 0, "open: %d %d errno %d", r1, w1, errno);
    CHECK(rename(f, g) == 0, "rename: errno %d", errno);
    CHECK(write(w1, "A", 1) == 1, "write after rename: errno %d", errno);
    CHECK(unlink(g) == 0, "unlink: errno %d", errno);
    CHECK(write(w1, "B", 1) == 1, "write after unlink: errno %d", errno);
    /* a new FIFO under the first name is another pipe */
    CHECK(mkfifo(f, 0600) == 0, "mkfifo again: errno %d", errno);
    const int r2 = open(f, O_RDONLY | O_NONBLOCK);
    const int w2 = open(f, O_WRONLY | O_NONBLOCK);
    CHECK(r2 >= 0 && w2 >= 0, "open of the new one: %d %d errno %d", r2, w2, errno);
    if (w2 >= 0) CHECK(write(w2, "Z", 1) == 1, "write: errno %d", errno);
    char in[8];
    long a = read(r1, in, sizeof in);
    CHECK(a == 2 && memcmp(in, "AB", 2) == 0, "the first pipe held %ld bytes (%.*s), want AB", a, a > 0 ? (int)a : 0, in);
    long b = r2 >= 0 ? read(r2, in, sizeof in) : -1;
    CHECK(b == 1 && in[0] == 'Z', "the second pipe held %ld bytes, want Z", b);
    struct stat st1, st2;
    if (fstat(r1, &st1) == 0 && r2 >= 0 && fstat(r2, &st2) == 0)
        CHECK(S_ISFIFO(st1.st_mode) && S_ISFIFO(st2.st_mode), "fstat modes %o %o", (unsigned)st1.st_mode, (unsigned)st2.st_mode);
    close(r1); close(w1);
    if (r2 >= 0) close(r2);
    if (w2 >= 0) close(w2);
    unlink(f);
    return g_wrong;
}

static int case_signal(void) {
    const char *f = name(0, "sig");
    unlink(f);
    if (mkfifo(f, 0600)) { CHECK(0, "mkfifo: errno %d", errno); return 1; }
    /* no SA_RESTART: EINTR */
    alarm_in_ms(300, 0);
    long t0 = now_ms();
    errno = 0;
    int fd = open(f, O_RDONLY);
    int e = errno;
    long took = now_ms() - t0;
    printf("    a handler without SA_RESTART: open() returned %d errno %d after %ld ms\n", fd, e, took);
    CHECK(fd == -1 && e == EINTR && g_alarms == 1 && took >= 250 && took < 3000, "open returned %d errno %d after %ld ms (handler ran %d times), want -1 / EINTR (%d) at 300 ms", fd, e, took, (int)g_alarms, EINTR);
    if (fd >= 0) close(fd);
    /* nobody is left holding the pipe: a non-blocking writer finds no reader */
    errno = 0;
    const int w = open(f, O_WRONLY | O_NONBLOCK);
    CHECK(w == -1 && errno == ENXIO, "after the interrupted open a writer got fd %d errno %d, want ENXIO: the reader that gave up must be gone", w, errno);
    if (w >= 0) close(w);

    /* SA_RESTART: the open goes on waiting, and completes */
    const pid_t c = fork();
    if (c == 0) { alarm(20); nap_ms(900); const int wf = open(f, O_WRONLY); if (wf < 0) _exit(2); write_fully(wf, "k", 1); _exit(0); }
    alarm_in_ms(300, SA_RESTART);
    t0 = now_ms();
    errno = 0;
    fd = open(f, O_RDONLY);
    e = errno;
    took = now_ms() - t0;
    char in[4];
    const long r = fd >= 0 ? read(fd, in, sizeof in) : -1;
    printf("    a handler with SA_RESTART: open() returned %d errno %d after %ld ms; read %ld\n", fd, e, took, r);
    CHECK(fd >= 0 && g_alarms == 1 && took >= 850 && r == 1 && in[0] == 'k', "open returned %d errno %d after %ld ms (handler ran %d times), read %ld: want it to wait for the writer at 900 ms", fd, e, took, (int)g_alarms, r);
    if (fd >= 0) close(fd);
    reap(c);
    unlink(f);
    return g_wrong;
}

static int case_both(void) {
    const char *f = name(0, "rw");
    unlink(f);
    if (mkfifo(f, 0600)) { CHECK(0, "mkfifo: errno %d", errno); return 1; }
    const long t0 = now_ms();
    const int fd = open(f, O_RDWR);
    const long took = now_ms() - t0;
    CHECK(fd >= 0 && took < 1000, "O_RDWR: fd %d errno %d after %ld ms, want it at once", fd, errno, took);
    if (fd < 0) { unlink(f); return 1; }
    /* the "token" idiom: put some in, take them out */
    CHECK(write(fd, "abc", 3) == 3, "write through it: errno %d", errno);
    char in[8];
    long r = read(fd, in, 2);
    CHECK(r == 2 && memcmp(in, "ab", 2) == 0, "read through it returned %ld errno %d", r, errno);
    /* it counts as a reader and as a writer for others */
    const int w = open(f, O_WRONLY | O_NONBLOCK);
    CHECK(w >= 0, "another writer: errno %d (the O_RDWR descriptor is a reader)", errno);
    const int rd = open(f, O_RDONLY | O_NONBLOCK);
    errno = 0;
    r = rd >= 0 ? read(rd, in, sizeof in) : -9;
    CHECK(r == 1 && in[0] == 'c', "another reader got %ld errno %d, want the byte left in the pipe", r, errno);
    errno = 0;
    r = rd >= 0 ? read(rd, in, sizeof in) : -9;
    CHECK(r == -1 && errno == EAGAIN, "an empty FIFO with a writer open: read returned %ld errno %d, want EAGAIN", r, errno);
    if (w >= 0) close(w);
    if (rd >= 0) close(rd);
    close(fd);
    unlink(f);
    return g_wrong;
}

static int case_access(void) {
    const char *f = name(0, "acc");
    unlink(f);
    if (mkfifo(f, 0600)) { CHECK(0, "mkfifo: errno %d", errno); return 1; }
    const pid_t c = fork();
    if (c == 0) {
        if (setgid(1000) || setuid(1000)) _exit(9);
        errno = 0;
        const int a = open(f, O_RDONLY | O_NONBLOCK);
        const int ea = errno;
        errno = 0;
        const int b = open(f, O_WRONLY | O_NONBLOCK);
        const int eb = errno;
        _exit(a == -1 && ea == EACCES && b == -1 && eb == EACCES ? 0 : 5);
    }
    int st = reap(c);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "another user opening a 0600 FIFO: status %#x (5 = it was let in)", st);
    CHECK(chmod(f, 0622) == 0, "chmod: errno %d", errno);
    const int rfd = open(f, O_RDONLY | O_NONBLOCK);
    const pid_t d = fork();
    if (d == 0) {
        if (setgid(1000) || setuid(1000)) _exit(9);
        errno = 0;
        const int a = open(f, O_RDONLY | O_NONBLOCK);
        const int ea = errno;
        const int b = open(f, O_WRONLY | O_NONBLOCK);
        _exit(a == -1 && ea == EACCES && b >= 0 && write(b, "u", 1) == 1 ? 0 : 5);
    }
    st = reap(d);
    char in[4];
    const long r = rfd >= 0 ? read(rfd, in, sizeof in) : -1;
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0 && r == 1 && in[0] == 'u', "a 0622 FIFO: the other user's status %#x, the owner read %ld", st, r);
    if (rfd >= 0) close(rfd);
    unlink(f);
    return g_wrong;
}

static int case_shell(void) {
    const char *f = name(0, "sh");
    unlink(f);
    /* (the image's busybox has no mkfifo applet: the FIFO is made here) */
    if (mkfifo(f, 0600)) { CHECK(0, "mkfifo: errno %d", errno); return 1; }
    char cmd[400];
    snprintf(cmd, sizeof cmd, "(echo through-the-fifo > %s &) ; cat %s; ls -l %s | cut -c1; rm %s", f, f, f, f);
    FILE *p = popen(cmd, "r");
    if (p == NULL) { CHECK(0, "popen: errno %d", errno); return 1; }
    char out[200];
    const unsigned long n = fread(out, 1, sizeof out - 1, p);
    out[n] = 0;
    const int rc = pclose(p);
    printf("    the shell printed: %s", n ? out : "(nothing)\n");
    CHECK(strcmp(out, "through-the-fifo\np\n") == 0 && rc == 0, "sh -c printed \"%s\" (status %#x), want the line and then 'p' from ls -l", out, rc);
    return g_wrong;
}

struct tcase { const char *name; int (*run)(void); };
static int run_case(const struct tcase *t, const char *dir, const char *label) {
    const pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) {
        g_dir = dir;
        alarm(60);
        const int r = t->run();
        fflush(stdout);
        _exit(r);
    }
    int st = 0;
    waitpid(c, &st, 0);
    const int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    printf("  %s (%s): %s status=%x\n", t->name, label, ok ? "ok" : "WRONG", st);
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    signal(SIGPIPE, SIG_IGN);
    static const struct tcase cases[] = {
        {"make", case_make},
        {"rendezvous", case_rendezvous},
        {"non-blocking", case_nonblock},
        {"writers", case_writers},
        {"data", case_data},
        {"identity", case_identity},
        {"signal", case_signal},
        {"both ways", case_both},
        {"access", case_access},
        {"shell", case_shell},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(cases[i].name, argv[1]) != 0) continue;
        failures += run_case(&cases[i], "", "disk");
        failures += run_case(&cases[i], "/tmp", "tmpfs");
        ran += 2;
    }
    printf("NAMEDPIPE %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
