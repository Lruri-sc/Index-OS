// SIGXFSZ semantics for RLIMIT_FSIZE (Linux generic_write_check_limits +
// inode_newsize_ok). A write that STARTS at/over the soft limit, or a
// truncate/ftruncate/fallocate that would GROW a file past it, fails with EFBIG
// AND raises SIGXFSZ synchronously -- the default action kills the process,
// a handler runs before the call returns -1/EFBIG. A write that merely
// straddles the limit is shortened without a signal, as is a writev whose
// later iovec meets the limit after earlier bytes landed.
//
// Pre-fix Index returned EFBIG for writes but never raised SIGXFSZ (the
// default-action child survived, handlers never ran, nothing went pending),
// and truncate/ftruncate/fallocate ignored the limit entirely.
//
// Every phase runs in its own child so its setrlimit/sigaction/sigprocmask
// state cannot leak into the next one.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#define LIM 4096
static const char *kPath = "/tmp/xfsz.dat";
static volatile sig_atomic_t g_hits;
static char g_buf[LIM + 256];

static void on_xfsz(int s) { (void)s; g_hits++; }

static void handler_on(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_xfsz;
    sigaction(SIGXFSZ, &sa, 0);
}

// Fresh file at offset 0 under a soft limit of LIM bytes (hard stays infinite).
static int setup(void) {
    struct rlimit rl = { LIM, RLIM_INFINITY };
    if (setrlimit(RLIMIT_FSIZE, &rl) != 0) return -1;
    unlink(kPath);
    return open(kPath, O_CREAT | O_TRUNC | O_RDWR, 0644);
}

// Fill the file exactly up to the limit, leaving the offset AT the limit.
static int setup_full(void) {
    const int fd = setup();
    if (fd < 0) return -1;
    if (write(fd, g_buf, LIM) != LIM) return -1;
    return fd;
}

#define EXPECT(cond, ...) do { if (!(cond)) { printf("  " __VA_ARGS__); printf("\n"); return 1; } } while (0)

// SIG_DFL: the write that starts at the limit must kill us with SIGXFSZ.
static int ph_default(void) {
    const int fd = setup_full();
    EXPECT(fd >= 0, "default: setup failed errno=%d", errno);
    errno = 0;
    const ssize_t r = write(fd, g_buf, 1);
    printf("  default: survived the limit (write=%zd errno=%d), no SIGXFSZ\n", r, errno);
    return 1;
}

// Handler: runs before write() returns, which then reports -1/EFBIG.
static int ph_handler(void) {
    handler_on();
    const int fd = setup_full();
    EXPECT(fd >= 0, "handler: setup failed errno=%d", errno);
    errno = 0;
    const ssize_t r = write(fd, g_buf, 1);
    const int e = errno;
    EXPECT(r == -1 && e == EFBIG && g_hits == 1,
           "handler: write=%zd errno=%d hits=%d (want -1/EFBIG/1)", r, e, (int)g_hits);
    errno = 0;
    const ssize_t p = pwrite(fd, g_buf, 8, LIM + 100);
    const int pe = errno;
    EXPECT(p == -1 && pe == EFBIG && g_hits == 2,
           "handler: pwrite=%zd errno=%d hits=%d (want -1/EFBIG/2)", p, pe, (int)g_hits);
    return 0;
}

// SIG_IGN: EFBIG, no death.
static int ph_ignore(void) {
    signal(SIGXFSZ, SIG_IGN);
    const int fd = setup_full();
    EXPECT(fd >= 0, "ignore: setup failed errno=%d", errno);
    errno = 0;
    const ssize_t r = write(fd, g_buf, 1);
    EXPECT(r == -1 && errno == EFBIG, "ignore: write=%zd errno=%d (want -1/EFBIG)", r, errno);
    return 0;
}

// Short writes and zero-length writes never signal.
static int ph_short(void) {
    handler_on();
    const int fd = setup();
    EXPECT(fd >= 0, "short: setup failed errno=%d", errno);
    EXPECT(lseek(fd, LIM - 10, SEEK_SET) == LIM - 10, "short: lseek failed");
    const ssize_t r = write(fd, g_buf, 100);
    EXPECT(r == 10 && g_hits == 0, "short: straddling write=%zd hits=%d (want 10/0)", r, (int)g_hits);
    EXPECT(lseek(fd, 0, SEEK_SET) == 0, "short: rewind failed");
    struct iovec iov[2] = { { g_buf, LIM }, { g_buf, 10 } };
    const ssize_t v = writev(fd, iov, 2);
    EXPECT(v == LIM && g_hits == 0, "short: writev=%zd hits=%d (want %d/0)", v, (int)g_hits, LIM);
    EXPECT(lseek(fd, LIM + 100, SEEK_SET) == LIM + 100, "short: lseek past limit failed");
    const ssize_t z = write(fd, g_buf, 0);
    EXPECT(z == 0 && g_hits == 0, "short: zero-length write=%zd hits=%d (want 0/0)", z, (int)g_hits);
    return 0;
}

// Growing past the limit via truncate/ftruncate/fallocate: EFBIG + SIGXFSZ.
// Growing TO the limit, shrinking, and in-limit fallocate stay legal.
static int ph_grow(void) {
    handler_on();
    const int fd = setup();
    EXPECT(fd >= 0, "grow: setup failed errno=%d", errno);
    EXPECT(ftruncate(fd, LIM) == 0 && g_hits == 0,
           "grow: ftruncate to exactly the limit failed errno=%d hits=%d", errno, (int)g_hits);
    errno = 0;
    int r = ftruncate(fd, LIM + 1);
    EXPECT(r == -1 && errno == EFBIG && g_hits == 1,
           "grow: ftruncate(LIM+1)=%d errno=%d hits=%d (want -1/EFBIG/1)", r, errno, (int)g_hits);
    EXPECT(ftruncate(fd, 10) == 0 && g_hits == 1, "grow: shrinking ftruncate failed errno=%d", errno);
    errno = 0;
    r = truncate(kPath, 2 * LIM);
    EXPECT(r == -1 && errno == EFBIG && g_hits == 2,
           "grow: truncate(2*LIM)=%d errno=%d hits=%d (want -1/EFBIG/2)", r, errno, (int)g_hits);
    errno = 0;
    long f = syscall(SYS_fallocate, fd, 0, 0L, (long)(2 * LIM));
    EXPECT(f == -1 && errno == EFBIG && g_hits == 3,
           "grow: fallocate(2*LIM)=%ld errno=%d hits=%d (want -1/EFBIG/3)", f, errno, (int)g_hits);
    f = syscall(SYS_fallocate, fd, 0, 0L, 100L);
    EXPECT(f == 0 && g_hits == 3, "grow: in-limit fallocate=%ld errno=%d hits=%d", f, errno, (int)g_hits);
    return 0;
}

// Blocked: the write still fails EFBIG, SIGXFSZ stays pending, and the handler
// installed before the unblock runs as soon as it is unblocked.
static int ph_blocked(void) {
    const int fd = setup_full();
    EXPECT(fd >= 0, "blocked: setup failed errno=%d", errno);
    sigset_t s;
    sigemptyset(&s);
    sigaddset(&s, SIGXFSZ);
    sigprocmask(SIG_BLOCK, &s, 0);
    errno = 0;
    const ssize_t r = write(fd, g_buf, 1);
    EXPECT(r == -1 && errno == EFBIG, "blocked: write=%zd errno=%d (want -1/EFBIG)", r, errno);
    sigset_t p;
    sigemptyset(&p);
    sigpending(&p);
    EXPECT(sigismember(&p, SIGXFSZ) == 1, "blocked: SIGXFSZ not pending after the failed write");
    handler_on();
    sigprocmask(SIG_UNBLOCK, &s, 0);
    EXPECT(g_hits == 1, "blocked: handler did not run on unblock (hits=%d)", (int)g_hits);
    return 0;
}

static int run(int (*phase)(void), const char *name) {
    const pid_t c = fork();
    if (c < 0) { printf("XFSZ phase %s: fork failed\n", name); return 1; }
    if (c == 0) _exit(phase());
    int st = 0;
    if (waitpid(c, &st, 0) != c) { printf("XFSZ phase %s: waitpid failed\n", name); return 1; }
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return 0;
    printf("XFSZ phase %s: status 0x%x\n", name, st);
    return 1;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    memset(g_buf, 'x', sizeof g_buf);
    int fails = 0;

    const pid_t c = fork();
    if (c < 0) { printf("XFSZ FAIL fork\n"); return 1; }
    if (c == 0) _exit(ph_default());
    int st = 0;
    if (waitpid(c, &st, 0) != c || !WIFSIGNALED(st) || WTERMSIG(st) != SIGXFSZ) {
        printf("XFSZ phase default: status 0x%x (want WIFSIGNALED(SIGXFSZ=%d))\n", st, SIGXFSZ);
        fails++;
    }
    fails += run(ph_handler, "handler");
    fails += run(ph_ignore, "ignore");
    fails += run(ph_short, "short");
    fails += run(ph_grow, "grow");
    fails += run(ph_blocked, "blocked");
    unlink(kPath);

    if (fails == 0) {
        printf("XFSZ PASS (default kills, handler/pending/ignore EFBIG, short writes silent, truncate/fallocate limited)\n");
        return 0;
    }
    printf("XFSZ FAIL (%d phase(s))\n", fails);
    return 1;
}
