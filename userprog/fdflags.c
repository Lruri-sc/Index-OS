/* Descriptor flags and file status flags: which belong to the descriptor, which
 * to the open file description, and who sets them.
 *
 *  - FD_CLOEXEC is the DESCRIPTOR's. open(O_CLOEXEC), pipe2(O_CLOEXEC),
 *    socket(SOCK_CLOEXEC), ... set it on the descriptors they return; those are
 *    gone in the program that execve starts. dup, dup2 and fcntl(F_DUPFD) give a
 *    descriptor WITHOUT it, dup3(O_CLOEXEC) and fcntl(F_DUPFD_CLOEXEC) one with
 *    it. (A dup that copies the flag closes the very descriptor a program had
 *    just duplicated for the image it was about to run.)
 *  - The status flags (O_NONBLOCK, O_APPEND) and the access mode are the
 *    DESCRIPTION's: every duplicate and every forked copy shows and changes the
 *    same ones. open(O_NONBLOCK) and pipe2(O_NONBLOCK) set them at creation,
 *    fcntl(F_SETFL) and ioctl(FIONBIO) later.
 *  - The use everything else rests on: a parent learns that its child's execve
 *    succeeded by reading end-of-file from a close-on-exec pipe. Python's
 *    subprocess, Go's os/exec, git and every other "spawn and report the exec
 *    error" implementation do this; when O_CLOEXEC is not honoured they wait
 *    until the child program EXITS.
 * Linux fs/open.c, fs/pipe.c (do_pipe2), fs/file.c (ksys_dup3, f_dupfd,
 * do_close_on_exec), fs/fcntl.c (setfl), fs/ioctl.c (FIONBIO, FIOCLEX).
 *
 *  - A descriptor that is not open is an error: close, fstat and fcntl on it
 *    fail with EBADF. And descriptors 0, 1 and 2 are ordinary descriptors:
 *    fstat says what each one IS -- a file with its size when the shell
 *    redirected it, a pipe in a pipeline -- not "a terminal" whatever it is.
 *  - An open file description lives exactly as long as some descriptor (or a
 *    descriptor in flight over a unix socket) names it: after a storm of dup,
 *    fork, exec and descriptor passing the kernel's count of descriptions in
 *    use is back where it started (/proc/index_resources, Index's own counter).
 *
 * The file is its own exec target: `fdflags --open FD...` prints which of the
 * given descriptors are open and exits.
 * Success marker: FDFLAGS PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SELF "/bin/fdflags"

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static int cloexec(int fd) { return (fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0; }
static int nonblock(int fd) { return (fcntl(fd, F_GETFL) & O_NONBLOCK) != 0; }
static int accmode(int fd) { return fcntl(fd, F_GETFL) & O_ACCMODE; }

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* exec SELF --open <fds...>; returns a bitmask: bit i set = fds[i] was open there. */
static int open_after_exec(const int *fds, int n) {
    int rep[2];
    if (pipe(rep)) return -1;
    const pid_t c = fork();
    if (c == 0) {
        char arg[16][12];
        char *argv[20];
        int a = 0;
        argv[a++] = (char *)"fdflags";
        argv[a++] = (char *)"--open";
        dup2(rep[1], 1); /* the report goes to the helper's stdout */
        for (int i = 0; i < n && i < 16; ++i) {
            snprintf(arg[i], sizeof arg[i], "%d", fds[i]);
            argv[a++] = arg[i];
        }
        argv[a] = NULL;
        execv(SELF, argv);
        _exit(99);
    }
    close(rep[1]);
    char buf[64] = {0};
    const long got = read(rep[0], buf, sizeof buf - 1);
    close(rep[0]);
    int st = 0;
    waitpid(c, &st, 0);
    if (got <= 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return -1;
    int mask = 0;
    for (int i = 0; i < n; ++i)
        if (buf[i] == '1') mask |= 1 << i;
    return mask;
}

/* ---- 1. open and pipe2 ------------------------------------------------------------ */
static int case_creation_flags(void) {
    const int plain = open("/bin/busybox", O_RDONLY);
    const int ce = open("/bin/busybox", O_RDONLY | O_CLOEXEC);
    int p[2], pc[2], pn[2];
    if (plain < 0 || ce < 0 || pipe(p) || pipe2(pc, O_CLOEXEC) || pipe2(pn, O_NONBLOCK)) return 2;
    char b;
    const long empty = read(pn[0], &b, 1);
    const int empty_errno = errno;
    printf("    FD_CLOEXEC: open %d, open(O_CLOEXEC) %d, pipe %d/%d, pipe2(O_CLOEXEC) %d/%d, "
           "pipe2(O_NONBLOCK) %d/%d\n", cloexec(plain), cloexec(ce), cloexec(p[0]), cloexec(p[1]),
           cloexec(pc[0]), cloexec(pc[1]), cloexec(pn[0]), cloexec(pn[1]));
    CHECK(!cloexec(plain) && cloexec(ce), "open: FD_CLOEXEC %d without the flag, %d with it", cloexec(plain),
          cloexec(ce));
    CHECK(!cloexec(p[0]) && !cloexec(p[1]), "pipe() set FD_CLOEXEC");
    CHECK(cloexec(pc[0]) && cloexec(pc[1]), "pipe2(O_CLOEXEC) did not set FD_CLOEXEC");
    CHECK(!cloexec(pn[0]) && !cloexec(pn[1]), "pipe2(O_NONBLOCK) set FD_CLOEXEC");
    CHECK(nonblock(pn[0]) && nonblock(pn[1]), "pipe2(O_NONBLOCK): F_GETFL does not show O_NONBLOCK");
    CHECK(!nonblock(p[0]) && !nonblock(pc[0]), "a pipe without O_NONBLOCK shows it in F_GETFL");
    CHECK(empty == -1 && empty_errno == EAGAIN, "read from an empty non-blocking pipe: %ld errno %d", empty,
          empty_errno);
    int px[2];
    CHECK(pipe2(px, 0x4) == -1 && errno == EINVAL, "pipe2 accepted an unknown flag");
    /* The access mode is what was asked for. */
    const int wo = open("/tmp/fdflags.w", O_WRONLY | O_CREAT | O_TRUNC, 0600);
    const int rw = open("/tmp/fdflags.w", O_RDWR);
    const int nb = open("/tmp/fdflags.w", O_RDONLY | O_NONBLOCK);
    printf("    access modes: read-only open %d, write-only %d, read-write %d, pipe ends %d/%d\n", accmode(plain),
           accmode(wo), accmode(rw), accmode(p[0]), accmode(p[1]));
    CHECK(accmode(plain) == O_RDONLY && accmode(wo) == O_WRONLY && accmode(rw) == O_RDWR,
          "F_GETFL access modes %d %d %d, want %d %d %d", accmode(plain), accmode(wo), accmode(rw), O_RDONLY,
          O_WRONLY, O_RDWR);
    CHECK(accmode(p[0]) == O_RDONLY && accmode(p[1]) == O_WRONLY, "pipe ends: %d/%d, want %d/%d", accmode(p[0]),
          accmode(p[1]), O_RDONLY, O_WRONLY);
    CHECK(nb >= 0 && nonblock(nb) && !nonblock(rw), "open(O_NONBLOCK): F_GETFL %#x, plain open %#x",
          fcntl(nb, F_GETFL), fcntl(rw, F_GETFL));
    unlink("/tmp/fdflags.w");
    const int fds[] = {plain, ce, p[0], p[1], pc[0], pc[1], pn[0], pn[1]};
    const int mask = open_after_exec(fds, 8);
    printf("    open in the exec'd program (bit per descriptor above): %#x\n", mask);
    CHECK(mask == 0xcd, "after exec: %#x, want 0xcd (the O_CLOEXEC ones closed, all others open)", mask);
    return g_wrong;
}

/* ---- 2. duplicates ---------------------------------------------------------------- */
static int case_duplicates(void) {
    const int ce = open("/bin/busybox", O_RDONLY | O_CLOEXEC);
    if (ce < 0) return 2;
    fcntl(ce, F_SETFD, FD_CLOEXEC); /* close-on-exec whatever open() made of the flag */
    const int d = dup(ce);
    const int d2 = dup2(ce, 40);
    const int d3 = dup3(ce, 41, 0);
    const int d3c = dup3(ce, 42, O_CLOEXEC);
    const int f = fcntl(ce, F_DUPFD, 43);
    const int fc = fcntl(ce, F_DUPFD_CLOEXEC, 44);
    printf("    FD_CLOEXEC on duplicates of a close-on-exec descriptor: dup %d, dup2 %d, dup3(0) %d, "
           "dup3(O_CLOEXEC) %d, F_DUPFD %d, F_DUPFD_CLOEXEC %d\n", cloexec(d), cloexec(d2), cloexec(d3),
           cloexec(d3c), cloexec(f), cloexec(fc));
    CHECK(d >= 0 && !cloexec(d), "dup copied FD_CLOEXEC");
    CHECK(d2 == 40 && !cloexec(d2), "dup2 copied FD_CLOEXEC");
    CHECK(d3 == 41 && !cloexec(d3), "dup3 without O_CLOEXEC set FD_CLOEXEC");
    CHECK(d3c == 42 && cloexec(d3c), "dup3(O_CLOEXEC) did not set FD_CLOEXEC");
    CHECK(f >= 43 && !cloexec(f), "F_DUPFD copied FD_CLOEXEC");
    CHECK(fc >= 44 && cloexec(fc), "F_DUPFD_CLOEXEC did not set FD_CLOEXEC");
    CHECK(cloexec(ce), "the original lost FD_CLOEXEC");
    errno = 0;
    CHECK(dup3(ce, ce, 0) == -1 && errno == EINVAL, "dup3 onto the same descriptor: errno %d, want EINVAL", errno);
    errno = 0;
    CHECK(dup3(ce, 45, O_NONBLOCK) == -1 && errno == EINVAL, "dup3 with a flag other than O_CLOEXEC: errno %d",
          errno);
    CHECK(dup2(ce, ce) == ce, "dup2 onto the same descriptor must return it");
    /* Clearing and setting the flag by hand; it stays the descriptor's own. */
    CHECK(fcntl(d3c, F_SETFD, 0) == 0 && !cloexec(d3c), "F_SETFD could not clear FD_CLOEXEC");
    CHECK(fcntl(d, F_SETFD, FD_CLOEXEC) == 0 && cloexec(d), "F_SETFD could not set FD_CLOEXEC");
    CHECK(!cloexec(d2) && cloexec(ce), "F_SETFD on one duplicate changed another");
    const int fds[] = {ce, d, d2, d3, d3c, f, fc};
    const int mask = open_after_exec(fds, 7);
    printf("    open in the exec'd program: %#x\n", mask);
    /* ce closed, d closed (set by hand), d2 d3 open, d3c open (cleared), f open, fc closed */
    CHECK(mask == 0x3c, "after exec: %#x, want 0x3c", mask);
    return g_wrong;
}

/* ---- 3. fork keeps the flags; the exec-status pipe -------------------------------- */
static int case_fork(void) {
    int pc[2];
    if (pipe2(pc, O_CLOEXEC | O_NONBLOCK)) return 2;
    const pid_t c = fork();
    if (c == 0) {
        char b;
        const int ok = cloexec(pc[0]) && cloexec(pc[1]) && nonblock(pc[0]) && read(pc[0], &b, 1) == -1 &&
                       errno == EAGAIN;
        _exit(ok ? 0 : 1);
    }
    int st = 0;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the forked child saw different descriptor flags");
    close(pc[0]);
    close(pc[1]);

    /* The parent of a spawned program reads end-of-file from a close-on-exec
     * pipe as soon as the child's execve succeeds -- not when the program ends. */
    int status_pipe[2];
    if (pipe2(status_pipe, O_CLOEXEC)) return 2;
    const long t0 = now_ms();
    const pid_t e = fork();
    if (e == 0) {
        close(status_pipe[0]);
        char *argv[] = {(char *)"busybox", (char *)"sleep", (char *)"3", NULL};
        execv("/bin/busybox", argv);
        const int err = errno;
        write(status_pipe[1], &err, sizeof err); /* exec failed: report why */
        _exit(127);
    }
    close(status_pipe[1]);
    int err = 0;
    const long n = read(status_pipe[0], &err, sizeof err);
    const long waited = now_ms() - t0;
    printf("    read on the exec-status pipe returned %ld after %ld ms (the program runs for 3000 ms)\n", n, waited);
    CHECK(n == 0, "exec-status pipe: read returned %ld (errno from the child %d)", n, err);
    CHECK(waited < 1500, "the parent learned of the exec only after %ld ms: the pipe stayed open in the new program",
          waited);
    kill(e, SIGKILL);
    waitpid(e, &st, 0);
    close(status_pipe[0]);
    return g_wrong;
}

/* ---- 4. status flags are the description's --------------------------------------- */
static int case_status_flags(void) {
    int p[2];
    if (pipe(p)) return 2;
    const int d = dup(p[0]);
    char b;
    /* Set through the duplicate, seen (and obeyed) through the original. */
    CHECK(fcntl(d, F_SETFL, O_NONBLOCK) == 0, "F_SETFL failed");
    printf("    O_NONBLOCK set through a duplicate: original %d, duplicate %d\n", nonblock(p[0]), nonblock(d));
    CHECK(nonblock(p[0]) && nonblock(d), "O_NONBLOCK set on a duplicate is not on the original");
    errno = 0;
    CHECK(read(p[0], &b, 1) == -1 && errno == EAGAIN, "read through the original: errno %d, want EAGAIN", errno);
    CHECK(!nonblock(p[1]), "the pipe's other end became non-blocking too");
    /* FD_CLOEXEC, by contrast, is each descriptor's own. */
    CHECK(fcntl(d, F_SETFD, FD_CLOEXEC) == 0 && cloexec(d) && !cloexec(p[0]),
          "FD_CLOEXEC set on a duplicate shows on the original");
    /* Cleared through the original, cleared on the duplicate. */
    CHECK(fcntl(p[0], F_SETFL, 0) == 0 && !nonblock(d), "clearing O_NONBLOCK on the original left it on the duplicate");
    /* A forked child changes the same description. */
    const pid_t c = fork();
    if (c == 0) _exit(fcntl(p[0], F_SETFL, O_NONBLOCK) == 0 ? 0 : 1);
    int st = 0;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0 && nonblock(p[0]) && nonblock(d),
          "O_NONBLOCK set by a forked child is not seen by the parent");
    /* ioctl(FIONBIO) is the same switch. */
    int off = 0, on = 1;
    CHECK(ioctl(p[0], FIONBIO, &off) == 0 && !nonblock(p[0]) && !nonblock(d), "FIONBIO(0) did not clear O_NONBLOCK");
    CHECK(ioctl(d, FIONBIO, &on) == 0 && nonblock(p[0]), "FIONBIO(1) did not set O_NONBLOCK");
    errno = 0;
    CHECK(read(p[0], &b, 1) == -1 && errno == EAGAIN, "after FIONBIO(1): errno %d, want EAGAIN", errno);
    /* ioctl(FIOCLEX / FIONCLEX) set and clear FD_CLOEXEC. */
    CHECK(ioctl(p[1], FIOCLEX) == 0 && cloexec(p[1]), "FIOCLEX did not set FD_CLOEXEC");
    CHECK(ioctl(p[1], FIONCLEX) == 0 && !cloexec(p[1]), "FIONCLEX did not clear FD_CLOEXEC");
    /* The same for a socket pair. */
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 2;
    const int sd = dup(sv[0]);
    CHECK(accmode(sv[0]) == O_RDWR, "a socket's access mode is %d", accmode(sv[0]));
    CHECK(fcntl(sd, F_SETFL, O_NONBLOCK) == 0 && nonblock(sv[0]) && !nonblock(sv[1]),
          "socket: O_NONBLOCK through a duplicate: %d / other end %d", nonblock(sv[0]), nonblock(sv[1]));
    errno = 0;
    CHECK(read(sv[0], &b, 1) == -1 && errno == EAGAIN, "socket read: errno %d, want EAGAIN", errno);
    /* A closed descriptor has no flags. */
    errno = 0;
    CHECK(fcntl(62, F_GETFL) == -1 && errno == EBADF, "F_GETFL on a closed descriptor: errno %d", errno);
    errno = 0;
    CHECK(fcntl(62, F_GETFD) == -1 && errno == EBADF, "F_GETFD on a closed descriptor: errno %d", errno);
    return g_wrong;
}

/* ---- 5. every descriptor maker honours its close-on-exec flag ---------------------- */
static int case_makers(void) {
    int fds[16], want_open = 0, n = 0;
    const char *names[16];
#define ADD(name, fd, stays_open) \
    do { names[n] = name; fds[n] = (fd); if (stays_open) want_open |= 1 << n; ++n; } while (0)
    int sv[2], svc[2];
    sigset_t ss;
    sigemptyset(&ss);
    sigaddset(&ss, SIGUSR1);
    ADD("socket", socket(AF_UNIX, SOCK_STREAM, 0), 1);
    ADD("socket(SOCK_CLOEXEC)", socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), 0);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, svc)) return 2;
    ADD("socketpair", sv[0], 1);
    ADD("socketpair(SOCK_CLOEXEC)", svc[1], 0);
    ADD("epoll_create1(0)", epoll_create1(0), 1);
    ADD("epoll_create1(EPOLL_CLOEXEC)", epoll_create1(EPOLL_CLOEXEC), 0);
    ADD("eventfd(0)", eventfd(0, 0), 1);
    ADD("eventfd(EFD_CLOEXEC)", eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK), 0);
    ADD("timerfd_create(TFD_CLOEXEC)", timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC), 0);
    ADD("signalfd(SFD_CLOEXEC)", signalfd(-1, &ss, SFD_CLOEXEC), 0);
    ADD("inotify_init1(IN_CLOEXEC)", inotify_init1(IN_CLOEXEC), 0);
    /* accept4 */
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof sa);
    sa.sun_family = AF_UNIX;
    strcpy(sa.sun_path, "/tmp/fdflags.sock");
    unlink(sa.sun_path);
    const int ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    const int cs = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) || listen(ls, 4) || connect(cs, (struct sockaddr *)&sa, sizeof sa))
        return 2;
    ADD("accept4(SOCK_CLOEXEC)", accept4(ls, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK), 0);
    unlink(sa.sun_path);
#undef ADD
    for (int i = 0; i < n; ++i) {
        CHECK(fds[i] >= 0, "%s failed (errno %d)", names[i], errno);
        const int want = !(want_open & (1 << i));
        CHECK(fds[i] < 0 || cloexec(fds[i]) == want, "%s: FD_CLOEXEC is %d", names[i], cloexec(fds[i]));
    }
    CHECK(nonblock(fds[7]) && nonblock(fds[n - 1]) && !nonblock(fds[6]), "the NONBLOCK flags of eventfd / accept4");
    /* A duplicate of a close-on-exec one stays open across exec. */
    const int keep = dup(fds[1]);
    CHECK(keep >= 0 && !cloexec(keep), "dup of a SOCK_CLOEXEC socket is close-on-exec");
    fds[n] = keep;
    want_open |= 1 << n;
    ++n;
    const int mask = open_after_exec(fds, n);
    printf("    %d descriptors; open in the exec'd program: %#x (want %#x)\n", n, mask, want_open);
    CHECK(mask == want_open, "after exec: %#x, want %#x", mask, want_open);
    return g_wrong;
}

/* ---- 6. descriptions are released with their last name ---------------------------- */
static long resource(const char *key) {
    char buf[1024];
    const int fd = open("/proc/index_resources", O_RDONLY);
    if (fd < 0) return -1;
    const long n = read(fd, buf, sizeof buf - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = 0;
    const char *p = strstr(buf, key);
    return p ? atol(p + strlen(key)) : -1;
}

static int pass_fd(int from, int to, int fd) {
    char dummy = 'X', got = 0;
    struct iovec iov = {&dummy, 1};
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof cbuf);
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof cbuf;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(int));
    if (sendmsg(from, &msg, 0) != 1) return -1;
    memset(cbuf, 0, sizeof cbuf);
    memset(&msg, 0, sizeof msg);
    iov.iov_base = &got;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof cbuf;
    if (recvmsg(to, &msg, MSG_CMSG_CLOEXEC) != 1) return -1;
    c = CMSG_FIRSTHDR(&msg);
    if (c == NULL || c->cmsg_type != SCM_RIGHTS) return -1;
    int r = -1;
    memcpy(&r, CMSG_DATA(c), sizeof(int));
    return r;
}

static int case_released(void) {
    const long before = resource("open_files: ");
    const long odd_before = resource("open_file_oddities: ");
    int passed_cloexec = 1, passed_plain = 1;
    for (int round = 0; round < 24; ++round) {
        int p[2], sv[2];
        if (pipe2(p, O_CLOEXEC) || socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 2;
        const int f = open("/bin/busybox", O_RDONLY | O_CLOEXEC);
        const int d1 = dup(f), d2 = dup2(p[0], 45), d3 = fcntl(sv[0], F_DUPFD_CLOEXEC, 46);
        const pid_t c = fork();
        if (c == 0) {
            close(f);
            dup(d1);
            dup(p[1]);
            if (round & 1) { /* every other child also goes through exec */
                char *argv[] = {(char *)"fdflags", (char *)"--open", (char *)"3", NULL};
                const int nul = open("/dev/null", O_WRONLY);
                dup2(nul, 1);
                execv(SELF, argv);
            }
            _exit(0);
        }
        /* The same open file under one more name, by way of a unix socket; and
         * one left in flight when the socket closes. */
        const int r = pass_fd(sv[0], sv[1], f);
        if (r < 0 || !cloexec(r)) passed_cloexec = 0; /* MSG_CMSG_CLOEXEC */
        char dummy = 'Y';
        struct iovec iov = {&dummy, 1};
        char cbuf[CMSG_SPACE(sizeof(int))];
        memset(cbuf, 0, sizeof cbuf);
        struct msghdr msg;
        memset(&msg, 0, sizeof msg);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof cbuf;
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &d1, sizeof(int));
        if (sendmsg(sv[0], &msg, 0) != 1) passed_plain = 0; /* never received */
        int st = 0;
        waitpid(c, &st, 0);
        close(p[0]); close(p[1]); close(sv[0]); close(sv[1]);
        close(f); close(d1); close(d2); close(d3); close(r);
    }
    /* A child that was killed releases its descriptors a few ticks later. */
    long after = -1;
    for (int i = 0; i < 200; ++i) {
        after = resource("open_files: ");
        if (after == before) break;
        usleep(10000);
    }
    const long odd_after = resource("open_file_oddities: ");
    printf("    open file descriptions in use: %ld before, %ld after 24 rounds; inconsistencies %ld\n", before, after,
           odd_after);
    CHECK(before > 0, "/proc/index_resources has no open_files line");
    CHECK(after == before, "descriptions in use went from %ld to %ld", before, after);
    CHECK(odd_before == 0 && odd_after == 0, "the kernel counted %ld -> %ld inconsistencies", odd_before, odd_after);
    CHECK(passed_cloexec, "a descriptor received with MSG_CMSG_CLOEXEC is not close-on-exec");
    CHECK(passed_plain, "sendmsg with a descriptor failed");
    /* Without MSG_CMSG_CLOEXEC the received descriptor is not close-on-exec,
     * even when the sender's was. */
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 2;
    const int ce = open("/bin/busybox", O_RDONLY | O_CLOEXEC);
    char dummy = 'Z', got = 0;
    struct iovec iov = {&dummy, 1};
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof cbuf);
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof cbuf;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &ce, sizeof(int));
    CHECK(sendmsg(sv[0], &msg, 0) == 1, "sendmsg failed");
    memset(cbuf, 0, sizeof cbuf);
    memset(&msg, 0, sizeof msg);
    iov.iov_base = &got;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof cbuf;
    CHECK(recvmsg(sv[1], &msg, 0) == 1, "recvmsg failed");
    cm = CMSG_FIRSTHDR(&msg);
    int r = -1;
    if (cm != NULL && cm->cmsg_type == SCM_RIGHTS) memcpy(&r, CMSG_DATA(cm), sizeof(int));
    CHECK(r >= 0 && cloexec(ce) && !cloexec(r), "received from a close-on-exec sender: FD_CLOEXEC %d on the new one",
          r >= 0 ? cloexec(r) : -1);
    return g_wrong;
}

/* ---- 7. closed descriptors; the standard descriptors ------------------------------ */
static int case_not_open(void) {
    struct stat st;
    errno = 0;
    CHECK(close(62) == -1 && errno == EBADF, "close of a descriptor that is not open: errno %d, want EBADF", errno);
    errno = 0;
    CHECK(close(-1) == -1 && errno == EBADF, "close(-1): errno %d", errno);
    const int fd = open("/bin/busybox", O_RDONLY);
    CHECK(fd >= 0 && close(fd) == 0, "close of an open descriptor failed");
    errno = 0;
    CHECK(close(fd) == -1 && errno == EBADF, "closing a descriptor twice: errno %d, want EBADF", errno);
    errno = 0;
    CHECK(fstat(fd, &st) == -1 && errno == EBADF, "fstat of a closed descriptor: errno %d, want EBADF", errno);
    errno = 0;
    CHECK(fcntl(fd, F_GETOWN) == -1 && errno == EBADF, "fcntl(F_GETOWN) on a closed descriptor: errno %d", errno);
    errno = 0;
    CHECK(fcntl(fd, F_DUPFD, 0) == -1 && errno == EBADF, "F_DUPFD of a closed descriptor: errno %d", errno);
    errno = 0;
    CHECK(dup(fd) == -1 && errno == EBADF, "dup of a closed descriptor: errno %d", errno);
    errno = 0;
    CHECK(lseek(fd, 0, SEEK_CUR) == -1 && errno == EBADF, "lseek on a closed descriptor: errno %d", errno);
    /* lseek: what cannot be a position is refused. */
    const int f = open("/bin/busybox", O_RDONLY);
    errno = 0;
    CHECK(lseek(f, -1, SEEK_SET) == -1 && errno == EINVAL, "lseek to -1: errno %d, want EINVAL", errno);
    errno = 0;
    CHECK(lseek(f, 0, 77) == -1 && errno == EINVAL, "lseek with an unknown whence: errno %d", errno);
    CHECK(lseek(f, 10, SEEK_SET) == 10 && lseek(f, -4, SEEK_CUR) == 6, "lseek SEEK_SET / SEEK_CUR");
    int p[2];
    if (pipe(p)) return 2;
    errno = 0;
    CHECK(lseek(p[0], 0, SEEK_CUR) == -1 && errno == ESPIPE, "lseek on a pipe: errno %d, want ESPIPE", errno);
    CHECK(fcntl(p[1], F_GETPIPE_SZ) == 65536, "F_GETPIPE_SZ = %d", fcntl(p[1], F_GETPIPE_SZ));
    /* The console is a character device under any number. */
    struct stat con, con_dup;
    const int d = dup(1);
    CHECK(fstat(1, &con) == 0 && fstat(d, &con_dup) == 0 && (con.st_mode & S_IFMT) == (con_dup.st_mode & S_IFMT),
          "a duplicate of descriptor 1 has another file type: %o / %o", con.st_mode, con_dup.st_mode);
    /* Descriptors 0 and 1 after the redirections a shell makes. */
    struct stat real;
    if (stat("/bin/busybox", &real)) return 2;
    const pid_t c = fork();
    if (c == 0) {
        struct stat in, out;
        const int file = open("/bin/busybox", O_RDONLY);
        if (dup2(file, 0) != 0 || dup2(p[1], 1) != 1) _exit(2);
        if (fstat(0, &in) || fstat(1, &out)) _exit(3);
        if (!S_ISREG(in.st_mode) || in.st_size != real.st_size || in.st_ino != real.st_ino) _exit(4);
        if (!S_ISFIFO(out.st_mode)) _exit(5);
        _exit(0);
    }
    int stc = 0;
    waitpid(c, &stc, 0);
    printf("    fstat(0) on a file and fstat(1) on a pipe, in a child: exit %d (0 = file with its size / FIFO)\n",
           WIFEXITED(stc) ? WEXITSTATUS(stc) : -1);
    CHECK(WIFEXITED(stc) && WEXITSTATUS(stc) == 0,
          "exit %d: 4 = descriptor 0 is not the regular file it was redirected to, 5 = descriptor 1 is not a FIFO",
          WIFEXITED(stc) ? WEXITSTATUS(stc) : -1);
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
    if (argc >= 2 && strcmp(argv[1], "--open") == 0) {
        char out[32];
        int n = 0;
        for (int i = 2; i < argc && n < 30; ++i) out[n++] = fcntl(atoi(argv[i]), F_GETFD) != -1 ? '1' : '0';
        out[n++] = '\n';
        return write(1, out, n) == n ? 0 : 1;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct tcase cases[] = {
        {"open and pipe2 set the flags they are given", case_creation_flags},
        {"duplicates and FD_CLOEXEC", case_duplicates},
        {"fork keeps the flags; the exec-status pipe", case_fork},
        {"status flags are the description's", case_status_flags},
        {"every descriptor maker honours its close-on-exec flag", case_makers},
        {"descriptions are released with their last name", case_released},
        {"a descriptor that is not open; the standard descriptors", case_not_open},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("FDFLAGS %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
