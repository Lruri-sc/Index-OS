/* Signals the kernel sends by itself, and what a signal says about its sender.
 *
 *  - SIGPIPE: writing to a pipe or stream socket nobody can read from any more
 *    raises SIGPIPE in the writer (and fails with EPIPE if the signal is
 *    ignored, blocked or handled). Its default action ends the writer: that is
 *    what stops the left side of `producer | head -1`. send(MSG_NOSIGNAL)
 *    gets only the EPIPE.
 *  - siginfo: a handler installed with SA_SIGINFO learns who sent the signal
 *    (si_pid, si_uid) and how (si_code: SI_USER for kill, SI_TKILL for tgkill,
 *    SI_QUEUE for sigqueue); sigwaitinfo reports the same.
 *  - SIGCHLD carries the child's pid, what happened to it (si_code: exited,
 *    killed, stopped, continued) and its status.
 *  - poll: a pipe whose last writer is gone reports POLLHUP; a pipe whose last
 *    reader is gone reports POLLERR on the write end; a descriptor that is not
 *    open reports POLLNVAL, and select() refuses it with EBADF.
 *  - madvise(MADV_DONTNEED) drops the pages of a private mapping: anonymous
 *    memory reads back as zeros, a private file mapping as the file. (Memory
 *    allocators give memory back this way and count on the zeros.)
 * Linux kernel/signal.c (send_signal_locked, do_notify_parent, __send_signal's
 * siginfo), fs/pipe.c (pipe_write, pipe_poll), mm/madvise.c.
 * Success marker: SIGSEND PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static volatile sig_atomic_t g_sig;
static siginfo_t g_info;
static void on_plain(int s) { g_sig = s; }
static void on_info(int s, siginfo_t *si, void *u) { (void)u; g_info = *si; g_sig = s; }

static void catch_info(int sig) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_info;
    sa.sa_flags = SA_SIGINFO;
    sigaction(sig, &sa, NULL);
}

static int wait_sig(int sig, int ms) {
    for (int i = 0; i < ms / 5 && g_sig != sig; ++i) usleep(5000);
    return g_sig == sig;
}

/* ---- 1. SIGPIPE --------------------------------------------------------------------- */
static int case_sigpipe(void) {
    int p[2], st = 0;
    /* default action (the read end is closed before the writer exists: no reader, whoever runs first) */
    if (pipe(p)) return 2;
    close(p[0]);
    pid_t c = fork();
    if (c == 0) {
        signal(SIGPIPE, SIG_DFL);
        write(p[1], "x", 1);
        _exit(7); /* still alive */
    }
    close(p[1]);
    waitpid(c, &st, 0);
    printf("    a writer to a pipe with no reader: %s\n",
           WIFSIGNALED(st) ? "ended by a signal" : "went on running");
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGPIPE, "status %#x, want death by SIGPIPE", st);
    /* ignored: only the error */
    if (pipe(p)) return 2;
    close(p[0]);
    signal(SIGPIPE, SIG_IGN);
    errno = 0;
    long w = write(p[1], "x", 1);
    CHECK(w == -1 && errno == EPIPE, "SIGPIPE ignored: write returned %ld errno %d", w, errno);
    /* handled: the handler runs, and the write fails */
    signal(SIGPIPE, on_plain);
    g_sig = 0;
    errno = 0;
    w = write(p[1], "x", 1);
    CHECK(w == -1 && errno == EPIPE && g_sig == SIGPIPE, "SIGPIPE handled: write %ld errno %d, handler saw %d", w,
          errno, (int)g_sig);
    /* writev is a write like any other */
    const struct iovec two[2] = {{"a", 1}, {"b", 1}};
    g_sig = 0;
    errno = 0;
    w = writev(p[1], two, 2);
    CHECK(w == -1 && errno == EPIPE && g_sig == SIGPIPE, "writev: %ld errno %d, handler saw %d", w, errno, (int)g_sig);
    /* blocked: the write fails, the signal waits -- and says it comes from this very process */
    sigset_t pipeset, oldset;
    sigemptyset(&pipeset);
    sigaddset(&pipeset, SIGPIPE);
    sigprocmask(SIG_BLOCK, &pipeset, &oldset);
    g_sig = 0;
    errno = 0;
    w = write(p[1], "x", 1);
    siginfo_t pi;
    memset(&pi, 0, sizeof pi);
    const struct timespec none = {0, 0};
    const int taken = sigtimedwait(&pipeset, &pi, &none);
    CHECK(w == -1 && errno == EPIPE && g_sig == 0 && taken == SIGPIPE, "SIGPIPE blocked: write %ld errno %d, handler saw %d, pending %d",
          w, errno, (int)g_sig, taken);
    CHECK(pi.si_code == SI_USER && pi.si_pid == getpid(), "a blocked SIGPIPE: si_code %d si_pid %d (this process is %d)",
          pi.si_code, pi.si_pid, getpid());
    sigprocmask(SIG_SETMASK, &oldset, NULL);
    close(p[1]);
    /* a stream socket whose peer is gone; MSG_NOSIGNAL */
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 2;
    close(sv[1]);
    g_sig = 0;
    errno = 0;
    w = send(sv[0], "x", 1, MSG_NOSIGNAL);
    CHECK(w == -1 && errno == EPIPE && g_sig == 0, "send(MSG_NOSIGNAL): %ld errno %d, signal %d", w, errno, (int)g_sig);
    errno = 0;
    w = write(sv[0], "x", 1);
    CHECK(w == -1 && errno == EPIPE && g_sig == SIGPIPE, "write to a socket whose peer closed: %ld errno %d, signal %d",
          w, errno, (int)g_sig);
    g_sig = 0;
    errno = 0;
    w = send(sv[0], "x", 1, 0);
    CHECK(w == -1 && errno == EPIPE && g_sig == SIGPIPE, "send() without MSG_NOSIGNAL: %ld errno %d, signal %d", w, errno,
          (int)g_sig);
    close(sv[0]);
    /* a socket that was never connected is not a broken pipe */
    const int lone = socket(AF_UNIX, SOCK_STREAM, 0);
    g_sig = 0;
    errno = 0;
    w = write(lone, "x", 1);
    CHECK(w == -1 && errno == ENOTCONN && g_sig == 0, "write to an unconnected socket: %ld errno %d, signal %d", w, errno,
          (int)g_sig);
    close(lone);
    signal(SIGPIPE, SIG_DFL);
    /* what it is for: `yes | head -n 1` -- the left side stops when the right side is done */
    if (pipe(p)) return 2;
    const pid_t left = fork();
    if (left == 0) {
        alarm(30);
        dup2(p[1], 1);
        close(p[0]); close(p[1]);
        close(2); open("/dev/null", O_WRONLY); /* its complaint, should it survive to make one */
        execl("/bin/busybox", "yes", (char *)NULL);
        _exit(99);
    }
    const pid_t right = fork();
    if (right == 0) {
        alarm(30);
        dup2(p[0], 0);
        close(p[0]); close(p[1]);
        close(1); open("/dev/null", O_WRONLY);
        execl("/bin/busybox", "head", "-n", "1", (char *)NULL);
        _exit(99);
    }
    close(p[0]); close(p[1]);
    int lst = 0, rst = 0;
    waitpid(right, &rst, 0);
    waitpid(left, &lst, 0);
    printf("    yes | head -n 1: head status %#x, yes status %#x (%s)\n", rst, lst,
           WIFSIGNALED(lst) ? "ended by a signal" : "exited by itself");
    CHECK(WIFEXITED(rst) && WEXITSTATUS(rst) == 0, "head status %#x", rst);
    CHECK(WIFSIGNALED(lst) && WTERMSIG(lst) == SIGPIPE, "yes status %#x, want death by SIGPIPE", lst);
    return g_wrong;
}

/* ---- 2. who sent it ----------------------------------------------------------------- */
static int case_sender(void) {
    catch_info(SIGUSR1);
    catch_info(SIGUSR2);
    const pid_t me = getpid();
    /* kill() from a child */
    g_sig = 0;
    pid_t c = fork();
    if (c == 0) { kill(me, SIGUSR1); _exit(0); }
    CHECK(wait_sig(SIGUSR1, 2000), "the signal did not arrive");
    printf("    kill() from pid %d: si_pid %d, si_uid %d, si_code %d\n", c, g_info.si_pid, g_info.si_uid, g_info.si_code);
    CHECK(g_info.si_signo == SIGUSR1 && g_info.si_code == SI_USER && g_info.si_pid == c && g_info.si_uid == getuid(),
          "kill(): si_signo %d si_code %d si_pid %d (sender %d) si_uid %d", g_info.si_signo, g_info.si_code,
          g_info.si_pid, c, g_info.si_uid);
    int st = 0;
    waitpid(c, &st, 0);
    /* tgkill() to oneself */
    g_sig = 0;
    syscall(SYS_tgkill, me, me, SIGUSR2);
    CHECK(g_sig == SIGUSR2 && g_info.si_code == SI_TKILL && g_info.si_pid == me, "tgkill(): signal %d si_code %d si_pid %d",
          (int)g_sig, g_info.si_code, g_info.si_pid);
    /* sigqueue() */
    g_sig = 0;
    union sigval v = {.sival_int = 31337};
    c = fork();
    if (c == 0) { sigqueue(me, SIGUSR1, v); _exit(0); }
    CHECK(wait_sig(SIGUSR1, 2000), "the queued signal did not arrive");
    CHECK(g_info.si_code == SI_QUEUE && g_info.si_value.sival_int == 31337 && g_info.si_pid == c,
          "sigqueue(): si_code %d value %d si_pid %d (sender %d)", g_info.si_code, g_info.si_value.sival_int,
          g_info.si_pid, c);
    waitpid(c, &st, 0);
    /* sigwaitinfo sees the same */
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    sigprocmask(SIG_BLOCK, &set, &old);
    c = fork();
    if (c == 0) { kill(me, SIGUSR2); _exit(0); }
    siginfo_t wi;
    memset(&wi, 0, sizeof wi);
    const struct timespec to = {3, 0};
    const int got = sigtimedwait(&set, &wi, &to);
    CHECK(got == SIGUSR2 && wi.si_pid == c && wi.si_code == SI_USER, "sigtimedwait: %d si_pid %d (sender %d) si_code %d",
          got, wi.si_pid, c, wi.si_code);
    sigprocmask(SIG_SETMASK, &old, NULL);
    waitpid(c, &st, 0);
    return g_wrong;
}

/* ---- 3. SIGCHLD ---------------------------------------------------------------------- */
static int case_sigchld(void) {
    catch_info(SIGCHLD);
    int st = 0;
    /* exited */
    g_sig = 0;
    pid_t c = fork();
    if (c == 0) _exit(21);
    CHECK(wait_sig(SIGCHLD, 3000), "no SIGCHLD for an exited child");
    printf("    child %d exited 21: si_pid %d si_code %d si_status %d\n", c, g_info.si_pid, g_info.si_code,
           g_info.si_status);
    CHECK(g_info.si_pid == c && g_info.si_code == CLD_EXITED && g_info.si_status == 21,
          "exit: si_pid %d (child %d) si_code %d si_status %d", g_info.si_pid, c, g_info.si_code, g_info.si_status);
    waitpid(c, &st, 0);
    /* killed */
    g_sig = 0;
    c = fork();
    if (c == 0) { for (;;) pause(); }
    usleep(20000);
    kill(c, SIGKILL);
    CHECK(wait_sig(SIGCHLD, 3000), "no SIGCHLD for a killed child");
    CHECK(g_info.si_pid == c && g_info.si_code == CLD_KILLED && g_info.si_status == SIGKILL,
          "killed: si_pid %d (child %d) si_code %d si_status %d", g_info.si_pid, c, g_info.si_code, g_info.si_status);
    waitpid(c, &st, 0);
    /* stopped, continued */
    g_sig = 0;
    c = fork();
    if (c == 0) { for (;;) pause(); }
    usleep(20000);
    kill(c, SIGSTOP);
    CHECK(wait_sig(SIGCHLD, 3000), "no SIGCHLD for a stopped child");
    CHECK(g_info.si_pid == c && g_info.si_code == CLD_STOPPED && g_info.si_status == SIGSTOP,
          "stopped: si_pid %d (child %d) si_code %d si_status %d", g_info.si_pid, c, g_info.si_code, g_info.si_status);
    waitpid(c, &st, WUNTRACED);
    g_sig = 0;
    kill(c, SIGCONT);
    CHECK(wait_sig(SIGCHLD, 3000), "no SIGCHLD for a continued child");
    CHECK(g_info.si_pid == c && g_info.si_code == CLD_CONTINUED, "continued: si_pid %d (child %d) si_code %d",
          g_info.si_pid, c, g_info.si_code);
    g_sig = 0;
    kill(c, SIGKILL);
    waitpid(c, &st, 0);
    signal(SIGCHLD, SIG_DFL);
    /* the same through a signalfd */
    sigset_t chld, old;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld, &old);
    const struct timespec no_wait = {0, 0};
    while (sigtimedwait(&chld, NULL, &no_wait) == SIGCHLD) {} /* nothing left over from the children above */
    const int sfd = signalfd(-1, &chld, 0);
    c = fork();
    if (c == 0) _exit(9);
    struct signalfd_siginfo ssi;
    memset(&ssi, 0, sizeof ssi);
    struct pollfd spf = {sfd, POLLIN, 0};
    const int ready = poll(&spf, 1, 5000);
    const long got = ready == 1 ? read(sfd, &ssi, sizeof ssi) : -1;
    CHECK(got == (long)sizeof ssi && ssi.ssi_signo == SIGCHLD && ssi.ssi_pid == (unsigned)c &&
          ssi.ssi_code == CLD_EXITED && ssi.ssi_status == 9,
          "signalfd: read %ld signo %u pid %u (child %d) code %d status %d", got, ssi.ssi_signo, ssi.ssi_pid, c,
          ssi.ssi_code, ssi.ssi_status);
    waitpid(c, &st, 0);
    close(sfd);
    sigprocmask(SIG_SETMASK, &old, NULL);
    return g_wrong;
}

/* ---- 4. poll on a pipe whose other side is gone ------------------------------------- */
static int case_pollhup(void) {
    int p[2];
    char b[8];
    if (pipe(p)) return 2;
    write(p[1], "ab", 2);
    close(p[1]);
    struct pollfd pf = {p[0], POLLIN, 0};
    int r = poll(&pf, 1, 200);
    printf("    read end, data left, writer gone: revents %#x\n", pf.revents);
    CHECK(r == 1 && (pf.revents & POLLIN) && (pf.revents & POLLHUP), "poll %d revents %#x, want POLLIN|POLLHUP", r,
          pf.revents);
    read(p[0], b, 2);
    pf.revents = 0;
    r = poll(&pf, 1, 200);
    CHECK(r == 1 && (pf.revents & POLLHUP), "at end-of-file: poll %d revents %#x, want POLLHUP", r, pf.revents);
    /* asked for nothing: POLLHUP is reported all the same */
    pf.events = 0;
    pf.revents = 0;
    r = poll(&pf, 1, 200);
    CHECK(r == 1 && (pf.revents & POLLHUP), "events = 0: poll %d revents %#x, want POLLHUP", r, pf.revents);
    /* select: readable (a read would not block: it returns 0) */
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(p[0], &rf);
    struct timeval tv = {0, 200000};
    r = select(p[0] + 1, &rf, NULL, NULL, &tv);
    CHECK(r == 1 && FD_ISSET(p[0], &rf), "select on a pipe at end-of-file: %d", r);
    CHECK(read(p[0], b, 1) == 0, "read at end-of-file did not return 0");
    close(p[0]);
    /* the write end when the reader is gone */
    if (pipe(p)) return 2;
    close(p[0]);
    pf.fd = p[1];
    pf.events = POLLOUT;
    pf.revents = 0;
    r = poll(&pf, 1, 200);
    printf("    write end, reader gone: revents %#x\n", pf.revents);
    CHECK(r == 1 && (pf.revents & POLLERR), "poll %d revents %#x, want POLLERR", r, pf.revents);
    close(p[1]);
    /* a live pipe is neither */
    if (pipe(p)) return 2;
    pf.fd = p[0];
    pf.events = POLLIN;
    pf.revents = 0;
    r = poll(&pf, 1, 50);
    CHECK(r == 0 && pf.revents == 0, "an empty live pipe: poll %d revents %#x", r, pf.revents);
    close(p[0]); close(p[1]);
    /* a poll that is already waiting learns of it too: the writer goes ... */
    if (pipe(p)) return 2;
    pid_t c = fork();
    if (c == 0) { close(p[0]); usleep(100000); _exit(0); }
    close(p[1]);
    pf.fd = p[0];
    pf.events = POLLIN;
    pf.revents = 0;
    r = poll(&pf, 1, 10000);
    CHECK(r == 1 && pf.revents == POLLHUP, "waiting on a pipe whose writer then left: poll %d revents %#x, want POLLHUP",
          r, pf.revents);
    /* ... and epoll reports the same */
    const int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN, .data = {.u32 = 77}}, out;
    memset(&out, 0, sizeof out);
    epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev);
    r = epoll_wait(ep, &out, 1, 2000);
    CHECK(r == 1 && (out.events & EPOLLHUP) && out.data.u32 == 77, "epoll on a pipe at end-of-file: %d events %#x", r,
          out.events);
    close(ep);
    close(p[0]);
    int st = 0;
    waitpid(c, &st, 0);
    /* ... or the reader, while the pipe is full */
    if (pipe(p)) return 2;
    fcntl(p[1], F_SETFL, O_NONBLOCK);
    static char fill[4096];
    while (write(p[1], fill, sizeof fill) > 0) {}
    pf.fd = p[1];
    pf.events = POLLOUT;
    pf.revents = 0;
    r = poll(&pf, 1, 50);
    CHECK(r == 0, "a full pipe with a reader is not writable: poll %d revents %#x", r, pf.revents);
    c = fork();
    if (c == 0) { close(p[1]); usleep(100000); _exit(0); }
    close(p[0]);
    pf.revents = 0;
    r = poll(&pf, 1, 10000);
    CHECK(r == 1 && (pf.revents & POLLERR), "waiting on a full pipe whose reader then left: poll %d revents %#x, want POLLERR",
          r, pf.revents);
    close(p[1]);
    waitpid(c, &st, 0);
    /* a descriptor that is not open: poll says so at once, select refuses the call */
    struct pollfd two[2] = {{p[0], POLLIN, 0}, {-1, POLLIN, 0x7f}};
    r = poll(two, 2, 2000);
    printf("    poll on a closed descriptor: %d, revents %#x; on -1: revents %#x\n", r, two[0].revents, two[1].revents);
    CHECK(r == 1 && two[0].revents == POLLNVAL, "poll on a closed descriptor: %d revents %#x, want POLLNVAL", r,
          two[0].revents);
    CHECK(two[1].revents == 0, "a negative descriptor is skipped: revents %#x", two[1].revents);
    FD_ZERO(&rf);
    FD_SET(p[0], &rf);
    tv.tv_sec = 2; tv.tv_usec = 0;
    errno = 0;
    r = select(p[0] + 1, &rf, NULL, NULL, &tv);
    CHECK(r == -1 && errno == EBADF, "select on a closed descriptor: %d errno %d, want EBADF", r, errno);
    return g_wrong;
}

/* ---- 5. madvise(MADV_DONTNEED) ------------------------------------------------------- */
static int case_dontneed(void) {
    const size_t len = 16 * 4096;
    unsigned char *m = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return 2;
    memset(m, 0xAB, len);
    CHECK(madvise(m + 4096, 8 * 4096, MADV_DONTNEED) == 0, "madvise failed: errno %d", errno);
    int zeros = 1, kept = 1;
    for (size_t i = 4096; i < 9 * 4096; ++i) if (m[i] != 0) zeros = 0;
    for (size_t i = 0; i < 4096; ++i) if (m[i] != 0xAB) kept = 0;
    for (size_t i = 9 * 4096; i < len; ++i) if (m[i] != 0xAB) kept = 0;
    printf("    anonymous memory after MADV_DONTNEED: %s; its neighbours: %s\n", zeros ? "zeros" : "OLD CONTENTS",
           kept ? "untouched" : "CHANGED");
    CHECK(zeros, "the pages given back still hold their old contents");
    CHECK(kept, "pages outside the range were changed");
    m[5 * 4096] = 7; /* and it is usable again */
    CHECK(m[5 * 4096] == 7 && m[5 * 4096 + 1] == 0, "the range is not usable after MADV_DONTNEED");
    /* a private file mapping goes back to the file's contents */
    const int fd = open("/tmp/sigsend.map", O_RDWR | O_CREAT | O_TRUNC, 0600);
    char page[4096];
    memset(page, 'F', sizeof page);
    write(fd, page, sizeof page);
    char *f = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (f == MAP_FAILED) return 2;
    f[10] = 'x';
#ifdef MADV_FREE
    /* MADV_FREE is for anonymous memory: refused here, and nothing is lost */
    errno = 0;
    CHECK(madvise(f, 4096, MADV_FREE) == -1 && errno == EINVAL && f[10] == 'x',
          "MADV_FREE on a file mapping: errno %d, byte '%c' (want EINVAL and 'x')", errno, f[10]);
#endif
    CHECK(madvise(f, 4096, MADV_DONTNEED) == 0 && f[10] == 'F', "a private file page after MADV_DONTNEED holds '%c', want 'F'",
          f[10]);
    munmap(f, 4096);
    close(fd);
    unlink("/tmp/sigsend.map");
    /* shared anonymous memory keeps what was written */
    unsigned char *s = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (s == MAP_FAILED) return 2;
    s[100] = 55;
    madvise(s, 4096, MADV_DONTNEED);
    CHECK(s[100] == 55, "shared memory lost its contents (%d)", s[100]);
    /* the heap of a child after fork: copy-on-write pages are dropped, not the parent's */
    memset(m, 0xCD, len);
    const pid_t c = fork();
    if (c == 0) {
        madvise(m, len, MADV_DONTNEED);
        _exit(m[0] == 0 && m[len - 1] == 0 ? 0 : 1);
    }
    int st = 0;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "in a forked child the pages were not zeroed");
    CHECK(m[0] == 0xCD && m[len - 1] == 0xCD, "the child's MADV_DONTNEED changed the parent's memory");
    munmap(m, len);
    errno = 0;
    CHECK(madvise(m, 4096, MADV_DONTNEED) == -1 && errno == ENOMEM, "MADV_DONTNEED on nothing: errno %d, want ENOMEM",
          errno);
    /* a range with a hole in it: what is mapped is given back, and the hole is reported */
    unsigned char *h = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (h == MAP_FAILED) return 2;
    memset(h, 0x55, 4 * 4096);
    munmap(h + 2 * 4096, 4096);
    errno = 0;
    const int holed = madvise(h, 4 * 4096, MADV_DONTNEED);
    CHECK(holed == -1 && errno == ENOMEM && h[0] == 0 && h[4096] == 0 && h[3 * 4096] == 0,
          "a range with a hole: %d errno %d, bytes %d %d %d (want -1 ENOMEM and zeros)", holed, errno, h[0], h[4096],
          h[3 * 4096]);
    munmap(h, 2 * 4096);
    munmap(h + 3 * 4096, 4096);
    /* the heap (brk) is anonymous memory like any other */
    const unsigned long top = (unsigned long)syscall(SYS_brk, 0);
    const unsigned long base = (top + 4095) & ~4095UL;
    if ((unsigned long)syscall(SYS_brk, base + 2 * 4096) == base + 2 * 4096) {
        unsigned char *heap = (unsigned char *)base;
        memset(heap, 0x66, 2 * 4096);
        CHECK(madvise(heap, 2 * 4096, MADV_DONTNEED) == 0 && heap[0] == 0 && heap[2 * 4096 - 1] == 0,
              "the heap after MADV_DONTNEED holds %d / %d", heap[0], heap[2 * 4096 - 1]);
        syscall(SYS_brk, top);
    }
    /* MADV_FREE: the contents become unspecified, the memory stays usable */
    unsigned char *f2 = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (f2 == MAP_FAILED) return 2;
    f2[0] = 9;
#ifdef MADV_FREE
    CHECK(madvise(f2, 4096, MADV_FREE) == 0, "MADV_FREE failed: errno %d", errno);
#endif
    f2[1] = 3;
    CHECK(f2[1] == 3 && (f2[0] == 9 || f2[0] == 0), "after MADV_FREE the page holds %d %d", f2[0], f2[1]);
    munmap(f2, 4096);
    errno = 0;
    CHECK(madvise(s + 1, 4096, MADV_DONTNEED) == -1 && errno == EINVAL,
          "MADV_DONTNEED at an address inside a page: errno %d, want EINVAL", errno);
    munmap(s, 4096);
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
    setpgid(0, 0); /* our own process group: nothing here reaches the shell that started us */
    static const struct tcase cases[] = {
        {"SIGPIPE", case_sigpipe},
        {"who sent the signal", case_sender},
        {"SIGCHLD says what happened", case_sigchld},
        {"poll on a pipe whose other side is gone", case_pollhup},
        {"madvise(MADV_DONTNEED)", case_dontneed},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("SIGSEND %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
