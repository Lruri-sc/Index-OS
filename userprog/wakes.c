// Who sleeps for something is woken when it happens, and nobody else is: every kind of thing that can be waited for,
// in every way there is to wait for it. A second thread goes to sleep, the first one looks that it does, makes it
// happen, and measures. All that time others sleep beside it whom none of this concerns; /proc says how often they
// have been woken.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <pthread.h>
#include <pty.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/prctl.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define BIT(s) (1ULL << ((s) - 1))
#ifndef EPOLLEXCLUSIVE
#define EPOLLEXCLUSIVE (1u << 28)
#endif
enum { FUTEX_WAIT_ = 0, FUTEX_WAKE_ = 1, FUTEX_WAIT_PRIVATE_ = 128, FUTEX_WAKE_PRIVATE_ = 129, FUTEX_CMP_REQUEUE_PRIVATE_ = 132 };
enum { kAnyError = -9999, kAnything = -9998, kLong = 1500 }; // (ms, after which nobody comes any more)

static int bad, cases;
static void wrong(const char *form, ...) {
    va_list a;
    va_start(a, form);
    printf("wakes: ");
    vprintf(form, a);
    printf("\n");
    va_end(a);
    bad++;
}
static long now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}
static void nap(long us) {
    struct timespec t = {us / 1000000, us % 1000000 * 1000};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}
#define UNTIL(is, ms) ({ const long till_ = now_us() + (ms) * 1000L; int is_; while (!(is_ = !!(is)) && now_us() < till_) nap(200); is_; })
static pid_t tid(void) { return (pid_t)syscall(SYS_gettid); }
static void quit(const char *what) {
    printf("wakes: %s: %s\nWAKES FAIL\n", what, strerror(errno));
    exit(1);
}
static long word(const char *path, const char *name) { // of a file of lines "name:	number"
    char b[4096];
    const int f = open(path, O_RDONLY | O_CLOEXEC);
    const ssize_t n = f < 0 ? -1 : read(f, b, sizeof b - 1);
    if (f >= 0) close(f);
    if (n <= 0) return -1;
    b[n] = 0;
    const char *at = strstr(b, name);
    return at != 0 ? strtol(at + strlen(name), 0, 10) : -1;
}
static long slept(pid_t p, pid_t t) { // how often it has gone to sleep
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/task/%d/status", p, t);
    return word(path, "\nvoluntary_ctxt_switches:\t");
}
static char state(pid_t p, pid_t t) {
    char path[64], b[512];
    snprintf(path, sizeof path, "/proc/%d/task/%d/stat", p, t);
    const int f = open(path, O_RDONLY | O_CLOEXEC);
    const ssize_t n = f < 0 ? -1 : read(f, b, sizeof b - 1);
    if (f >= 0) close(f);
    if (n <= 0) return '?';
    b[n] = 0;
    const char *at = strrchr(b, ')');
    return at != 0 && at[1] == ' ' ? at[2] : '?';
}

// ---- the things -----------------------------------------------------------------------------
struct Thing {
    int fd;      // this one is waited for
    int far;     // ... and here it is made to happen
    int also, id;
    pid_t child;
    uint32_t *word;
    union { char name[108]; struct sockaddr_in in; struct sockaddr_un un; } at;
    socklen_t at_len;
};
static struct Thing it;
static char junk[1 << 16];

static void nonblock(int fd, int on) {
    const int f = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, on ? f | O_NONBLOCK : f & ~O_NONBLOCK);
}
static void fill(int fd) { // until nothing goes in any more
    nonblock(fd, 1);
    for (size_t n = sizeof junk; n != 0;) if (write(fd, junk, n) <= 0) n /= 2;
    nap(1000);
    while (write(fd, junk, 1) > 0) {}
    nonblock(fd, 0);
}
static void drain(int fd) {
    nonblock(fd, 1);
    for (int quiet = 0; quiet < 4;) {
        if (read(fd, junk, sizeof junk) > 0) quiet = 0;
        else quiet++, nap(300);
    }
    nonblock(fd, 0);
}
static void both(int t[2]) { it.fd = t[0]; it.far = t[1]; }
static void ends(int r, const char *what) { if (r < 0) quit(what); }

static void a_pipe(void) { int p[2]; ends(pipe2(p, O_CLOEXEC), "pipe"); both(p); }
static void full_pipe(void) { int p[2]; ends(pipe2(p, O_CLOEXEC), "pipe"); fill(p[1]); it.fd = p[1]; it.far = p[0]; }
static void a_pair(void) { int p[2]; ends(socketpair(AF_UNIX, SOCK_STREAM, 0, p), "socketpair"); both(p); }
static void full_pair(void) { a_pair(); fill(it.fd); }
static void a_datagram_pair(void) { int p[2]; ends(socketpair(AF_UNIX, SOCK_DGRAM, 0, p), "socketpair"); both(p); }
static int abstract(const char *name) {
    memset(&it.at, 0, sizeof it.at);
    it.at.un.sun_family = AF_UNIX;
    snprintf(it.at.un.sun_path + 1, 60, "wakes-%s-%d", name, getpid());
    it.at_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + strlen(it.at.un.sun_path + 1));
    return 0;
}
static void a_listener(void) {
    abstract("listens");
    it.fd = socket(AF_UNIX, SOCK_STREAM, 0);
    ends(bind(it.fd, (void *)&it.at, it.at_len), "bind");
    ends(listen(it.fd, 0), "listen");
}
static void a_full_listener(void) { // one waits there already, and more it does not let wait
    a_listener();
    it.far = it.fd;
    it.also = socket(AF_UNIX, SOCK_STREAM, 0);
    ends(connect(it.also, (void *)&it.at, it.at_len), "connect");
    it.fd = socket(AF_UNIX, SOCK_STREAM, 0);
}
static void a_full_mailbox(void) { // that does not write back
    abstract("mail");
    it.far = socket(AF_UNIX, SOCK_DGRAM, 0);
    ends(bind(it.far, (void *)&it.at, it.at_len), "bind");
    it.fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    ends(connect(it.fd, (void *)&it.at, it.at_len), "connect");
    nonblock(it.fd, 1);
    while (send(it.fd, junk, 100, 0) > 0) {}
    while (send(it.fd, junk, 1, 0) > 0) {}
    nonblock(it.fd, 0);
}
static void tcp_listener(void) {
    memset(&it.at, 0, sizeof it.at);
    it.at.in.sin_family = AF_INET;
    it.at.in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    it.at_len = sizeof it.at.in;
    it.fd = socket(AF_INET, SOCK_STREAM, 0);
    ends(bind(it.fd, (void *)&it.at.in, it.at_len), "bind");
    ends(listen(it.fd, 4), "listen");
    ends(getsockname(it.fd, (void *)&it.at.in, &it.at_len), "getsockname");
}
static void tcp(void) {
    tcp_listener();
    const int l = it.fd;
    it.far = socket(AF_INET, SOCK_STREAM, 0);
    ends(connect(it.far, (void *)&it.at.in, it.at_len), "connect");
    ends(it.fd = accept(l, 0, 0), "accept");
    close(l);
}
static void full_tcp(void) { tcp(); fill(it.fd); }
static void small_full_tcp(void) {
    const int few = 4096;
    tcp();
    setsockopt(it.fd, SOL_SOCKET, SO_SNDBUF, &few, sizeof few);
    fill(it.fd);
}
static void tcp_with_a_little(void) { // five bytes are there, and that is too few
    const int low = 10;
    tcp();
    setsockopt(it.fd, SOL_SOCKET, SO_RCVLOWAT, &low, sizeof low);
    if (write(it.far, junk, 5) != 5) quit("write");
    nap(1000);
}
static void udp(void) {
    memset(&it.at, 0, sizeof it.at);
    it.at.in.sin_family = AF_INET;
    it.at.in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    it.at_len = sizeof it.at.in;
    it.far = socket(AF_INET, SOCK_DGRAM, 0);
    ends(bind(it.far, (void *)&it.at.in, it.at_len), "bind");
    ends(getsockname(it.far, (void *)&it.at.in, &it.at_len), "getsockname");
    it.fd = socket(AF_INET, SOCK_DGRAM, 0);
    ends(connect(it.fd, (void *)&it.at.in, it.at_len), "connect");
    struct sockaddr_in me;
    socklen_t n = sizeof me;
    getsockname(it.fd, (void *)&me, &n);
    ends(connect(it.far, (void *)&me, n), "connect");
}
static void udp_to_nobody(void) { udp(); close(it.far); it.far = -1; }
static void route(void) {
    struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_LINK};
    ends(it.fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), "netlink");
    ends(bind(it.fd, (void *)&a, sizeof a), "bind");
    ends(it.far = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE), "netlink");
}
static void counter(void) { ends(it.fd = it.far = eventfd(0, 0), "eventfd"); }
static void full_counter(void) {
    const uint64_t most = UINT64_MAX - 1;
    counter();
    if (write(it.fd, &most, 8) != 8) quit("eventfd");
}
static void timer(void) { ends(it.fd = it.far = timerfd_create(CLOCK_MONOTONIC, 0), "timerfd"); }
static int listens_to(int fd, uint64_t set) { return (int)syscall(SYS_signalfd4, fd, &set, 8, 0); }
static void signals(void) { ends(it.fd = it.far = listens_to(-1, BIT(SIGUSR2)), "signalfd"); }
static void other_signals(void) { signals(); kill(getpid(), SIGWINCH); }
static void watch(void) {
    ends(it.fd = inotify_init1(0), "inotify");
    ends(it.id = inotify_add_watch(it.fd, "/tmp/wakes", IN_CREATE | IN_DELETE), "inotify_add_watch");
}
static void mode(int fd, int canon, int echo, int least) {
    struct termios t;
    tcgetattr(fd, &t);
    t.c_lflag &= ~(tcflag_t)(ICANON | ECHO | ISIG);
    if (canon) t.c_lflag |= ICANON;
    if (echo) t.c_lflag |= ECHO;
    t.c_oflag &= ~(tcflag_t)OPOST;
    t.c_cc[VMIN] = (cc_t)least;
    t.c_cc[VTIME] = 0;
    tcsetattr(fd, TCSANOW, &t);
}
static void slave(void) { ends(openpty(&it.far, &it.fd, 0, 0, 0), "openpty"); mode(it.fd, 1, 0, 1); }
static void master(void) { ends(openpty(&it.fd, &it.far, 0, 0, 0), "openpty"); mode(it.far, 0, 0, 1); }
static void echoing(void) { ends(openpty(&it.fd, &it.far, 0, 0, 0), "openpty"); mode(it.far, 1, 1, 1); }
static void wants_five(void) { slave(); mode(it.fd, 0, 0, 5); if (write(it.far, "abc", 3) != 3) quit("write"); }
static void half_a_line(void) { slave(); if (write(it.far, "abc", 3) != 3) quit("write"); }
static void stopped(void) { slave(); tcflow(it.fd, TCOOFF); }
static void full_slave(void) { slave(); mode(it.fd, 0, 0, 1); fill(it.fd); }
static void full_master(void) { master(); fill(it.fd); }

// ---- what happens to them ---------------------------------------------------------------------
static void says(int fd, const char *what) { if (write(fd, what, strlen(what)) < 0) wrong("write: %s", strerror(errno)); }
static void data(void) { says(it.far, "x"); }
static void a_line(void) { says(it.far, "x\n"); }
static void goes(void) { close(it.far); it.far = -1; }
static void resets(void) { const struct linger l = {1, 0}; setsockopt(it.far, SOL_SOCKET, SO_LINGER, &l, sizeof l); goes(); }
static void they_are_done(void) { shutdown(it.far, SHUT_WR); }
static void we_do_not_read(void) { shutdown(it.fd, SHUT_RD); }
static void we_do_not_write(void) { shutdown(it.fd, SHUT_WR); }
static void we_are_done(void) { shutdown(it.fd, SHUT_RDWR); }
static void room(void) { drain(it.far); }
static void one_comes(void) {
    it.also = socket(it.at.un.sun_family, SOCK_STREAM, 0);
    nonblock(it.also, 1);
    if (connect(it.also, (void *)&it.at, it.at_len) != 0 && errno != EINPROGRESS) wrong("connect: %s", strerror(errno));
}
static void lets_one_in(void) { const int c = accept(it.far, 0, 0); if (c < 0) wrong("accept: %s", strerror(errno)); close(c); }
static void few_will_do(void) { const int n = 1; setsockopt(it.fd, SOL_SOCKET, SO_RCVLOWAT, &n, sizeof n); }
static void more_room(void) { const int n = 1 << 20; setsockopt(it.fd, SOL_SOCKET, SO_SNDBUF, &n, sizeof n); }
static void into_nowhere(void) { if (send(it.fd, "x", 1, 0) != 1) wrong("send: %s", strerror(errno)); }
static void a_link_changes(void) {
    static int up;
    struct { struct nlmsghdr h; struct ifinfomsg i; } m = {{sizeof m, RTM_NEWLINK, NLM_F_REQUEST, 1, 0}, {.ifi_index = 1, .ifi_change = IFF_UP}};
    up = !up;
    m.i.ifi_flags = up ? IFF_UP : 0;
    if (send(it.far, &m, sizeof m, 0) != sizeof m) wrong("RTM_NEWLINK: %s", strerror(errno));
}
static void counts(void) { const uint64_t one = 1; if (write(it.fd, &one, 8) != 8) wrong("eventfd: %s", strerror(errno)); }
static void counted(void) { uint64_t n; if (read(it.fd, &n, 8) != 8) wrong("eventfd: %s", strerror(errno)); }
static void soon(void) { const struct itimerspec t = {{0, 0}, {0, 3000000}}; timerfd_settime(it.fd, 0, &t, 0); }
static void a_signal(void) { kill(getpid(), SIGUSR2); }
static void to_that_thread(void);
static void asks_for_others(void) { listens_to(it.fd, BIT(SIGWINCH)); }
static void a_name(void) { close(open("/tmp/wakes/new", O_CREAT | O_WRONLY, 0600)); }
static void forgets(void) { inotify_rm_watch(it.fd, it.id); }
static void one_will_do(void) { mode(it.fd, 0, 0, 1); }
static void goes_on(void) { tcflow(it.fd, TCOON); }
static void thrown_away(void) { tcflush(it.far, TCIFLUSH); }

// ---- ways to wait ---------------------------------------------------------------------------------
static long reads(void) { return read(it.fd, junk, 256); }
static long writes(void) { return write(it.fd, "x", 1); }
static long adds(void) { const uint64_t one = 1; return write(it.fd, &one, 8); }
static long lets_in(void) { const long c = accept(it.fd, 0, 0); if (c >= 0) close((int)c); return c >= 0 ? 0 : c; }
static long calls(void) { return connect(it.fd, (void *)&it.at, it.at_len); }

struct Scene {
    const char *name;
    void (*make)(void);
    void (*happens)(void);
    short asks, tells;    // of poll(): what it asks for, and what must be in the answer. 0: there is nothing to poll
    long (*waits)(void);  // the call that waits for it itself, if there is one,
    long says;            // and what it returns, or -errno
};
static const struct Scene kScenes[] = {
    {"pipe: data", a_pipe, data, POLLIN, POLLIN, reads, 1},
    {"pipe: the writer goes", a_pipe, goes, POLLIN, POLLHUP, reads, 0},
    {"pipe: room", full_pipe, room, POLLOUT, POLLOUT, writes, 1},
    {"pipe: the reader goes", full_pipe, goes, POLLOUT, POLLERR, writes, -EPIPE},
    {"unix stream: data", a_pair, data, POLLIN, POLLIN, reads, 1},
    {"unix stream: the other goes", a_pair, goes, POLLIN, POLLIN | POLLHUP, reads, 0},
    {"unix stream: the other writes no more", a_pair, they_are_done, POLLIN | POLLRDHUP, POLLIN | POLLRDHUP, reads, 0},
    {"unix stream: this one reads no more", a_pair, we_do_not_read, POLLIN, POLLIN, reads, 0},
    {"unix stream: room", full_pair, room, POLLOUT, POLLOUT, writes, 1},
    {"unix stream, full: the other goes", full_pair, goes, POLLOUT, POLLHUP, writes, kAnyError},
    {"unix stream, full: this one writes no more", full_pair, we_do_not_write, 0, 0, writes, -EPIPE},
    {"unix listener: one comes", a_listener, one_comes, POLLIN, POLLIN, lets_in, 0},
    {"unix listener: shut down", a_listener, we_are_done, POLLIN, POLLIN, lets_in, -EINVAL},
    {"unix connect: a place", a_full_listener, lets_one_in, 0, 0, calls, 0},
    {"unix connect: the listener goes", a_full_listener, goes, 0, 0, calls, -ECONNREFUSED},
    {"unix datagram: data", a_datagram_pair, data, POLLIN, POLLIN, reads, 1},
    {"unix datagram: room", a_full_mailbox, room, POLLOUT, POLLOUT, writes, 1},
    {"unix datagram, full: the other goes", a_full_mailbox, goes, POLLOUT, POLLOUT, writes, -ECONNREFUSED},
    {"tcp: data", tcp, data, POLLIN, POLLIN, reads, 1},
    {"tcp: the other goes", tcp, goes, POLLIN | POLLRDHUP, POLLIN | POLLRDHUP, reads, 0},
    {"tcp: the other writes no more", tcp, they_are_done, POLLIN | POLLRDHUP, POLLIN | POLLRDHUP, reads, 0},
    {"tcp: reset", tcp, resets, POLLIN, POLLIN | POLLHUP | POLLERR, reads, -ECONNRESET},
    {"tcp: this one reads no more", tcp, we_do_not_read, POLLIN, POLLIN, reads, 0},
    {"tcp: room", full_tcp, room, POLLOUT, POLLOUT, writes, 1},
    {"tcp, full: this one writes no more", full_tcp, we_do_not_write, POLLOUT, POLLOUT, writes, -EPIPE},
    {"tcp, full: reset", full_tcp, resets, POLLOUT, POLLHUP | POLLERR, writes, -ECONNRESET},
    {"tcp: few will do", tcp_with_a_little, few_will_do, POLLIN, POLLIN, 0, 0},
    {"tcp: more room", small_full_tcp, more_room, POLLOUT, POLLOUT, writes, 1},
    {"tcp listener: one comes", tcp_listener, one_comes, POLLIN, POLLIN, lets_in, 0},
    {"tcp listener: shut down", tcp_listener, we_are_done, POLLIN, POLLHUP, lets_in, -EINVAL},
    {"udp: data", udp, data, POLLIN, POLLIN, reads, 1},
    {"udp: nobody there", udp_to_nobody, into_nowhere, POLLIN, POLLERR, reads, -ECONNREFUSED},
    {"udp: this one reads no more", udp, we_do_not_read, POLLIN, POLLIN, reads, 0},
    {"netlink: a link changes", route, a_link_changes, POLLIN, POLLIN, reads, kAnything},
    {"eventfd: counts", counter, counts, POLLIN, POLLIN, reads, 8},
    {"eventfd: room", full_counter, counted, POLLOUT, POLLOUT, adds, 8},
    {"timerfd: set", timer, soon, POLLIN, POLLIN, reads, 8},
    {"signalfd: to the process", signals, a_signal, POLLIN, POLLIN, reads, sizeof(struct signalfd_siginfo)},
    {"signalfd: to the thread", signals, to_that_thread, POLLIN, POLLIN, reads, sizeof(struct signalfd_siginfo)},
    {"signalfd: asks for others", other_signals, asks_for_others, POLLIN, POLLIN, reads, sizeof(struct signalfd_siginfo)},
    {"inotify: a name", watch, a_name, POLLIN, POLLIN, reads, kAnything},
    {"inotify: forgets", watch, forgets, POLLIN, POLLIN, reads, kAnything},
    {"slave: a line", slave, a_line, POLLIN, POLLIN, reads, 2},
    {"slave: the master goes", slave, goes, POLLIN, POLLHUP, reads, kAnything},
    {"slave: fewer will do", wants_five, one_will_do, POLLIN, POLLIN, 0, 0}, // (a read() that waits already goes on waiting for five)
    {"slave: half a line will do", half_a_line, one_will_do, POLLIN, POLLIN, reads, 3},
    {"slave: goes on", stopped, goes_on, POLLOUT, POLLOUT, writes, 1},
    {"slave: room", full_slave, room, POLLOUT, POLLOUT, writes, 1},
    {"master: output", master, data, POLLIN, POLLIN, reads, 1},
    {"master: echo", echoing, 0, POLLIN, POLLIN, reads, 1},
    {"master: the slave goes", master, goes, POLLIN, POLLHUP, reads, -EIO},
    {"master: room", full_master, room, POLLOUT, POLLOUT, writes, 1},
    {"master: thrown away", full_master, thrown_away, POLLOUT, POLLOUT, writes, 1},
};
static void echoes(void) { says(it.fd, "x"); }

enum Way { kCall, kPoll, kSelect, kEpoll, kEdge, kPollEpoll, kEpollEpoll, kWays };
static const char *const kWayNames[kWays] = {"the call", "ppoll", "pselect6", "epoll", "epoll, edges", "ppoll of an epoll", "epoll of an epoll"};

static const struct Scene *scene;
static enum Way way;
static int inner, outer; // epolls
static volatile int begun, done;
static volatile pid_t sleeper;
static volatile long answer, woke_at;
static volatile int error_was;

static int watches(int fd, uint32_t events) {
    struct epoll_event e = {.events = events, .data.u32 = 7};
    const int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e) != 0) quit("epoll");
    return ep;
}
static long poll_one(int fd, int asks) {
    struct pollfd p = {fd, (short)asks, 0};
    const int r = poll(&p, 1, kLong);
    return r == 1 ? p.revents : r == 0 ? 0 : -1;
}
static long wait_one(int ep) {
    struct epoll_event e[4];
    const int r = epoll_wait(ep, e, 4, kLong);
    return r == 1 ? (long)e[0].events : r;
}
static long select_one(int fd, int asks) {
    fd_set in, out;
    struct timeval t = {kLong / 1000, kLong % 1000 * 1000};
    FD_ZERO(&in);
    FD_ZERO(&out);
    FD_SET(fd, asks & POLLIN ? &in : &out);
    const int r = select(fd + 1, &in, &out, 0, &t);
    return r == 1 ? (FD_ISSET(fd, asks & POLLIN ? &in : &out) ? scene->tells : -2) : r;
}
static void *sleeps(void *x) {
    long r = 0;
    (void)x;
    sleeper = tid();
    begun = 1;
    errno = 0;
    switch (way) {
    case kCall: r = scene->waits(); break;
    case kPoll: r = poll_one(it.fd, scene->asks); break;
    case kSelect: r = select_one(it.fd, scene->asks); break;
    case kEpoll: case kEdge: r = wait_one(inner); break;
    case kPollEpoll: r = poll_one(inner, POLLIN); if (r == POLLIN) r = wait_one(inner); break;
    case kEpollEpoll: r = wait_one(outer); if (r == EPOLLIN) r = wait_one(inner); break;
    default: break;
    }
    woke_at = now_us();
    error_was = errno;
    answer = r;
    __atomic_store_n(&done, 1, __ATOMIC_SEQ_CST);
    return 0;
}
static void to_that_thread(void) { syscall(SYS_tgkill, getpid(), sleeper, SIGUSR2); }
static void nothing(int sig) { (void)sig; }

static long times[1024];
static int measured;
static int by_time(const void *a, const void *b) { return (*(const long *)a > *(const long *)b) - (*(const long *)a < *(const long *)b); }

// Lets the second thread go to sleep, makes it happen, and waits for it. true: it was woken in time.
static int woken(const char *name, const char *how, void (*happens)(void)) {
    pthread_t t;
    begun = done = 0;
    if (pthread_create(&t, 0, sleeps, 0) != 0) quit("pthread_create");
    const int lay = UNTIL(done || (begun && state(getpid(), sleeper) == 'S'), 3000);
    nap(1500);
    const int early = done;
    if (early || !lay) wrong("%s, %s: it does not sleep (%ld, %s)", name, how, answer, strerror(error_was));
    const long from = now_us();
    happens();
    int came = UNTIL(done, kLong - 200);
    if (!came) { // the call has no time of its own: a signal ends it
        for (int i = 0; i < 20 && !UNTIL(done, 300); ++i) syscall(SYS_tgkill, getpid(), sleeper, SIGUSR1);
        if (!done) quit("it cannot be woken at all");
        wrong("%s, %s: nobody has woken it", name, how);
    } else if (!early) {
        const long took = woke_at - from;
        if (measured < 1024) times[measured++] = took;
        if (took > 200000) wrong("%s, %s: woken after %ld us", name, how, took);
    }
    pthread_join(t, 0);
    return came && !early && lay;
}
static void end_scene(void) {
    if (it.fd >= 0) close(it.fd);
    if (it.far >= 0 && it.far != it.fd) close(it.far);
    if (it.also >= 0) close(it.also);
    if (inner >= 0) close(inner);
    if (outer >= 0) close(outer);
    unlink("/tmp/wakes/new");
    // What a signalfd has left waiting.
    const uint64_t set = BIT(SIGUSR2) | BIT(SIGWINCH);
    const struct timespec none = {0, 0};
    siginfo_t info;
    while (syscall(SYS_rt_sigtimedwait, &set, &info, &none, 8) > 0) {}
}
static void begin_scene(void) {
    memset(&it, 0, sizeof it);
    it.fd = it.far = it.also = inner = outer = -1;
}
static void all_scenes(void) {
    for (unsigned s = 0; s < sizeof kScenes / sizeof kScenes[0]; ++s)
        for (way = 0; way < kWays; ++way) {
            scene = &kScenes[s];
            if (way == kCall ? scene->waits == 0 : scene->asks == 0) continue;
            cases++;
            begin_scene();
            scene->make();
            if (way >= kEpoll) inner = watches(it.fd, (uint32_t)scene->asks | (way == kEdge ? EPOLLET : 0u));
            if (way == kEpollEpoll) outer = watches(inner, EPOLLIN);
            if (woken(scene->name, kWayNames[way], scene->happens != 0 ? scene->happens : echoes)) {
                if (way == kCall) {
                    const long is = answer < 0 ? -(long)error_was : answer;
                    if (scene->says == kAnyError ? is >= 0 : scene->says != kAnything && is != scene->says)
                        wrong("%s, %s: %ld (%s) instead of %ld", scene->name, kWayNames[way], is, answer < 0 ? strerror(error_was) : "", scene->says);
                } else if (answer <= 0 || (answer & scene->tells) != scene->tells) {
                    wrong("%s, %s: %lx instead of %x", scene->name, kWayNames[way], answer, scene->tells);
                }
            }
            end_scene();
        }
}

// ---- what is no descriptor -----------------------------------------------------------------------
static struct Scene own;
static void one(const char *name, void (*make)(void), long (*waits)(void), void (*happens)(void), long result) {
    cases++;
    begin_scene();
    own = (struct Scene){name, make, happens, 0, 0, waits, result};
    scene = &own;
    way = kCall;
    make();
    if (woken(name, "the call", happens)) {
        const long is = answer < 0 ? -(long)error_was : answer;
        if (result != kAnything && is != result) wrong("%s: %ld (%s) instead of %ld", name, is, answer < 0 ? strerror(error_was) : "", result);
    }
    end_scene();
}
static void nobody(void) {}
static void fifo(void) { unlink("/tmp/wakes/fifo"); ends(mkfifo("/tmp/wakes/fifo", 0600), "mkfifo"); }
static long opens(int flags) { const int f = open("/tmp/wakes/fifo", flags); if (f >= 0) close(f); return f >= 0 ? 0 : -1; }
static long to_read(void) { return opens(O_RDONLY); }
static long to_write(void) { return opens(O_WRONLY); }
static void a_writer(void) { it.far = open("/tmp/wakes/fifo", O_WRONLY | O_NONBLOCK); if (it.far < 0) wrong("fifo: %s", strerror(errno)); }
static void a_reader(void) { it.far = open("/tmp/wakes/fifo", O_RDONLY | O_NONBLOCK); }
static void before_any_writer(void) { fifo(); ends(it.fd = open("/tmp/wakes/fifo", O_RDONLY | O_NONBLOCK), "fifo"); }
static long polls_in(void) { return poll_one(it.fd, POLLIN); }
static void comes_and_goes(void) { a_writer(); close(it.far); it.far = -1; }
static void comes_and_says(void) { a_writer(); says(it.far, "x"); }

static void locked(void) {
    ends(it.far = open("/tmp/wakes/lock", O_CREAT | O_RDWR, 0600), "open");
    ends(it.fd = open("/tmp/wakes/lock", O_RDWR), "open");
    ends(flock(it.far, LOCK_EX), "flock");
}
static long flocks(void) { return flock(it.fd, LOCK_EX); }
static void unlocks(void) { flock(it.far, LOCK_UN); }
static void to_shared(void) { flock(it.far, LOCK_SH); }
static long flocks_shared(void) { return flock(it.fd, LOCK_SH); }
static struct flock whole(short type) { return (struct flock){.l_type = type, .l_whence = SEEK_SET}; }
static void ofd_locked(void) {
    struct flock l = whole(F_WRLCK);
    ends(it.far = open("/tmp/wakes/lock", O_CREAT | O_RDWR, 0600), "open");
    ends(it.fd = open("/tmp/wakes/lock", O_RDWR), "open");
    ends(fcntl(it.far, F_OFD_SETLK, &l), "F_OFD_SETLK");
}
static long ofd_locks(void) { struct flock l = whole(F_WRLCK); return fcntl(it.fd, F_OFD_SETLKW, &l); }
static void ofd_unlocks(void) { struct flock l = whole(F_UNLCK); fcntl(it.far, F_OFD_SETLK, &l); }
static int ready_[2], word_[2]; // to and from a child
static pid_t child(void) { const pid_t p = fork(); if (p == 0) { prctl(PR_SET_PDEATHSIG, SIGKILL); alarm(30); } return p; }
static void helper(void (*does)(void), void (*then)(void)) { // it does the one, says so, and the other when it is told to
    char c;
    if (pipe2(ready_, O_CLOEXEC) != 0 || pipe2(word_, O_CLOEXEC) != 0) quit("pipe");
    if ((it.child = child()) == 0) {
        does();
        if (write(ready_[1], "x", 1) != 1 || read(word_[0], &c, 1) != 1) _exit(1);
        then();
        pause();
        _exit(0);
    }
    if (read(ready_[0], &c, 1) != 1) quit("the helper");
}
static void helper_goes(void) {
    kill(it.child, SIGKILL);
    waitpid(it.child, 0, 0);
    close(ready_[0]), close(ready_[1]), close(word_[0]), close(word_[1]);
}
static void tell_helper(void) { says(word_[1], "x"); }
static void takes(void) { struct flock l = whole(F_WRLCK); if (fcntl(it.fd, F_SETLK, &l) != 0) _exit(2); }
static void lets_go(void) { struct flock l = whole(F_UNLCK); fcntl(it.fd, F_SETLK, &l); }
static void lets_go_by_closing(void) { close(dup(it.fd)); }
static void leaves(void) { _exit(0); }
static void record_locked(void) { ends(it.fd = open("/tmp/wakes/lock", O_CREAT | O_RDWR, 0600), "open"); helper(takes, lets_go); }
static void record_closed(void) { ends(it.fd = open("/tmp/wakes/lock", O_CREAT | O_RDWR, 0600), "open"); helper(takes, lets_go_by_closing); }
static void record_left(void) { ends(it.fd = open("/tmp/wakes/lock", O_CREAT | O_RDWR, 0600), "open"); helper(takes, leaves); }
static long locks(void) { struct flock l = whole(F_WRLCK); return fcntl(it.fd, F_SETLKW, &l); }

static void semaphore(void) { ends(it.id = semget(IPC_PRIVATE, 1, 0600), "semget"); }
static long semaphores(void) { struct sembuf b = {0, -1, 0}; return semop(it.id, &b, 1); }
static void raises(void) { struct sembuf b = {0, 1, 0}; semop(it.id, &b, 1); }
static void removes(void) { semctl(it.id, 0, IPC_RMID); }
static void queue(void) { ends(it.id = msgget(IPC_PRIVATE, 0600), "msgget"); }
struct Mail { long type; char text[1024]; };
static long takes_mail(void) { struct Mail m; return msgrcv(it.id, &m, sizeof m.text, 0, 0); }
static void sends_mail(void) { struct Mail m = {1, "x"}; msgsnd(it.id, &m, 5, 0); }
static void full_queue(void) { struct Mail m = {1, "x"}; queue(); while (msgsnd(it.id, &m, sizeof m.text, IPC_NOWAIT) == 0) {} }
static long puts_mail(void) { struct Mail m = {1, "x"}; return msgsnd(it.id, &m, sizeof m.text, 0); }
static void takes_one(void) { struct Mail m; msgrcv(it.id, &m, sizeof m.text, 0, IPC_NOWAIT); }
static void queue_goes(void) { msgctl(it.id, IPC_RMID, 0); }

static uint32_t a_word, another_word;
static uint32_t *shared_word;
static long futex(uint32_t *at, int op, uint32_t value, const void *time, uint32_t *second, uint32_t third) { return syscall(SYS_futex, at, op, value, time, second, third); }
static void a_futex(void) { a_word = another_word = 0; }
static long waits_for_it(void) { return futex(&a_word, FUTEX_WAIT_PRIVATE_, 0, 0, 0, 0); }
static void wakes_it(void) { a_word = 1; if (futex(&a_word, FUTEX_WAKE_PRIVATE_, 1, 0, 0, 0) != 1) wrong("futex: nobody woken"); }
static void moves_it(void) {
    if (futex(&a_word, FUTEX_CMP_REQUEUE_PRIVATE_, 0, (void *)1, &another_word, 0) != 1) wrong("futex: nobody moved");
    if (futex(&a_word, FUTEX_WAKE_PRIVATE_, 9, 0, 0, 0) != 0) wrong("futex: it is still at the first word");
    nap(1000);
    if (done) wrong("futex: awake after a requeue");
    if (futex(&another_word, FUTEX_WAKE_PRIVATE_, 9, 0, 0, 0) != 1) wrong("futex: it is not at the second word");
}
static void wakes_shared(void) { *shared_word = 1; futex(shared_word, FUTEX_WAKE_, 1, 0, 0, 0); }
static void a_shared_futex(void) {
    *shared_word = 0;
    helper(nobody, wakes_shared);
}
static long waits_for_shared(void) { return futex(shared_word, FUTEX_WAIT_, 0, 0, 0, 0); }

static void a_child(void) { helper(nobody, leaves); }
static long awaits(void) { return waitpid(it.child, 0, 0) == it.child ? 0 : -1; }
static long takes_signal(void) { const uint64_t set = BIT(SIGUSR2); siginfo_t i; return syscall(SYS_rt_sigtimedwait, &set, &i, 0, 8); }

static void an_epoll(void) { a_pipe(); inner = epoll_create1(0); says(it.far, "x"); }
static long waits_in_it(void) { const long r = wait_one(inner); return r; }
static void adds_a_ready_one(void) { struct epoll_event e = {.events = EPOLLIN}; epoll_ctl(inner, EPOLL_CTL_ADD, it.fd, &e); }
static void asks_too_little(void) { a_pipe(); says(it.far, "x"); inner = watches(it.fd, 0); }
static void asks_for_more(void) { struct epoll_event e = {.events = EPOLLIN}; epoll_ctl(inner, EPOLL_CTL_MOD, it.fd, &e); }
static void once(void) { a_pipe(); says(it.far, "x"); inner = watches(it.fd, EPOLLIN | EPOLLONESHOT); if (wait_one(inner) != EPOLLIN) wrong("EPOLLONESHOT: nothing the first time"); }

static void the_rest(void) {
    one("fifo: a writer", fifo, to_read, a_writer, 0);
    one("fifo: a reader", fifo, to_write, a_reader, 0);
    one("fifo: a writer has come and gone", before_any_writer, polls_in, comes_and_goes, POLLHUP);
    one("fifo: a writer writes", before_any_writer, polls_in, comes_and_says, POLLIN);
    one("flock: unlocked", locked, flocks, unlocks, 0);
    one("flock: closed", locked, flocks, goes, 0);
    one("flock: shared", locked, flocks_shared, to_shared, 0);
    one("OFD lock: unlocked", ofd_locked, ofd_locks, ofd_unlocks, 0);
    one("OFD lock: closed", ofd_locked, ofd_locks, goes, 0);
    one("record lock: unlocked", record_locked, locks, tell_helper, 0);
    helper_goes();
    one("record lock: another descriptor closed", record_closed, locks, tell_helper, 0);
    helper_goes();
    one("record lock: its process ends", record_left, locks, tell_helper, 0);
    helper_goes();
    one("semop: raised", semaphore, semaphores, raises, 0);
    removes();
    one("semop: removed", semaphore, semaphores, removes, -EIDRM);
    one("msgrcv: a message", queue, takes_mail, sends_mail, 5);
    queue_goes();
    one("msgrcv: removed", queue, takes_mail, queue_goes, -EIDRM);
    one("msgsnd: room", full_queue, puts_mail, takes_one, 0);
    queue_goes();
    one("futex: woken", a_futex, waits_for_it, wakes_it, 0);
    one("futex: moved, then woken", a_futex, waits_for_it, moves_it, 0);
    one("futex: from another process", a_shared_futex, waits_for_shared, tell_helper, 0);
    helper_goes();
    one("waitpid", a_child, awaits, tell_helper, 0);
    helper_goes();
    one("sigtimedwait", nobody, takes_signal, a_signal, SIGUSR2);
    one("epoll: one that is ready is added", an_epoll, waits_in_it, adds_a_ready_one, EPOLLIN);
    one("epoll: more is asked for", asks_too_little, waits_in_it, asks_for_more, EPOLLIN);
    one("epoll: once more", once, waits_in_it, asks_for_more, EPOLLIN);
}

// ---- those whom it does not concern ----------------------------------------------------------------
enum { kBeside = 6 };
static volatile pid_t beside[kBeside];
static void *lies(void *x) {
    const int i = (int)(intptr_t)x;
    int p[2] = {-1, -1};
    static uint32_t never;
    fd_set in;
    struct epoll_event e;
    if ((i == 3 ? socketpair(AF_UNIX, SOCK_STREAM, 0, p) : i < 4 ? pipe(p) : 0) != 0) quit("bystander");
    if (i == 1) p[1] = watches(p[0], EPOLLIN);
    if (i == 5) p[0] = socket(AF_INET, SOCK_STREAM, 0);
    beside[i] = tid();
    for (;;) switch (i) {
        case 0: (void)poll(&(struct pollfd){p[0], POLLIN, 0}, 1, -1); break;
        case 1: (void)epoll_wait(p[1], &e, 1, -1); break;
        case 2: if (read(p[0], &e, 1) < 0) quit("read"); break;
        case 3: FD_ZERO(&in); FD_SET(p[0], &in); (void)select(p[0] + 1, &in, 0, 0, 0); break;
        case 4: (void)futex(&never, FUTEX_WAIT_PRIVATE_, 0, 0, 0, 0); break;
        case 5: (void)poll(&(struct pollfd){p[0], 0, 0}, 0, -1); break;
        }
    return 0;
}
static const char *const kBesideNames[kBeside] = {"poll", "epoll_wait", "read", "select", "futex", "poll of nothing"};

// One that asks for room is not woken because something has come.
static void other_way(void) {
    cases++;
    begin_scene();
    full_pair();
    scene = &(struct Scene){"", 0, 0, POLLOUT, POLLOUT, 0, 0};
    way = kPoll;
    begun = done = 0;
    pthread_t t;
    pthread_create(&t, 0, sleeps, 0);
    if (!UNTIL(begun && state(getpid(), sleeper) == 'S', 2000)) wrong("the other direction: it does not sleep");
    const long before = slept(getpid(), sleeper);
    for (int i = 0; i < 20; ++i) { says(it.far, "x"); nap(300); }
    const long after = slept(getpid(), sleeper);
    if (after != before) wrong("asked for room, and woken %ld times by 20 bytes that came", after - before);
    drain(it.far);
    pthread_join(t, 0);
    if (answer != POLLOUT) wrong("the other direction: %lx", answer);
    end_scene();
}

// Of several that sleep in front of one epoll only one is woken for one edge; and with EPOLLEXCLUSIVE only one of
// several epolls.
static int crowd[4], got_it;
static void *one_of_them(void *x) {
    const int i = (int)(intptr_t)x;
    struct epoll_event e;
    beside[i] = tid();
    if (epoll_wait(crowd[i], &e, 1, 3000) == 1) __atomic_add_fetch(&got_it, 1, __ATOMIC_SEQ_CST);
    return 0;
}
static void only_one(int epolls) {
    pthread_t t[4];
    long before = 0, after = 0;
    cases++;
    begin_scene();
    a_pipe();
    got_it = 0;
    if (!epolls) inner = watches(it.fd, EPOLLIN | EPOLLET);
    for (int i = 0; i < 4; ++i) {
        crowd[i] = epolls ? watches(it.fd, EPOLLIN | EPOLLEXCLUSIVE) : inner;
        beside[i] = 0;
        pthread_create(&t[i], 0, one_of_them, (void *)(intptr_t)i);
        if (!UNTIL(beside[i] != 0 && state(getpid(), beside[i]) == 'S', 2000)) wrong("only one: it does not sleep");
    }
    for (int i = 0; i < 4; ++i) before += slept(getpid(), beside[i]);
    data();
    if (!UNTIL(got_it != 0, 1000)) wrong("only one: nobody was woken");
    nap(20000);
    if (got_it != 1) wrong("%s: one byte has woken %d of 4", epolls ? "EPOLLEXCLUSIVE" : "one epoll", got_it);
    for (int i = 0; i < 4; ++i) if (state(getpid(), beside[i]) == 'S') after += slept(getpid(), beside[i]);
    // (Who has gone is not there any more; the three others have slept once each.)
    if (after > before) wrong("%s: the others have been woken, too (%ld, %ld)", epolls ? "EPOLLEXCLUSIVE" : "one epoll", before, after);
    goes();
    for (int i = 0; i < 4; ++i) {
        pthread_join(t[i], 0);
        if (epolls) close(crowd[i]);
    }
    end_scene();
}

// Many epolls, and many watched by each.
static void many(void) {
    int ep[30], copies[24], open_ = 0;
    struct epoll_event e = {.events = EPOLLIN}, got[64];
    cases++;
    begin_scene();
    a_pipe();
    for (; open_ < 30 && (ep[open_] = epoll_create1(0)) >= 0; ++open_) {}
    if (open_ != 30) wrong("epoll_create1() number %d: %s", open_ + 1, strerror(errno));
    int laid = 0;
    for (int i = 0; i < 24; ++i) copies[i] = dup(it.fd);
    for (int k = 0; k < open_; ++k)
        for (int i = 0; i < 24; ++i) {
            e.data.u32 = (uint32_t)i;
            laid += epoll_ctl(ep[k], EPOLL_CTL_ADD, copies[i], &e) == 0;
        }
    if (laid != 30 * 24) wrong("%d of %d could be watched: %s", laid, 30 * 24, strerror(errno));
    data();
    for (int k = 0; k < open_; ++k) {
        const int n = epoll_wait(ep[k], got, 64, 0);
        if (n != 24) { wrong("epoll %d of %d has %d events instead of 24", k, open_, n); break; }
    }
    for (int i = 0; i < 24; ++i) close(copies[i]);
    for (int k = 0; k < open_; ++k) {
        if (k == 0 && epoll_wait(ep[k], got, 64, 0) != 24) wrong("its copies are closed, the file is not, and the events are gone");
        close(ep[k]);
    }
    end_scene();
}

static void pwait2(void) {
    struct epoll_event e;
    struct timespec t = {0, 2500000};
    cases++;
    begin_scene();
    a_pipe();
    inner = watches(it.fd, EPOLLIN);
#define PWAIT2(ep, time) syscall(441, ep, &e, 1, time, 0, 0)
    long from = now_us(), r = PWAIT2(inner, &t), took = now_us() - from;
    if (r != 0 || took < 2400) wrong("epoll_pwait2 of 2.5 ms: %ld after %ld us (%s)", r, took, r < 0 ? strerror(errno) : "");
    t.tv_nsec = 1000000000;
    if (PWAIT2(inner, &t) != -1 || errno != EINVAL) wrong("epoll_pwait2, 10^9 ns: %s", strerror(errno));
    if (PWAIT2(inner, (void *)8) != -1 || errno != EFAULT) wrong("epoll_pwait2, no time there: %d", errno);
    data();
    if (PWAIT2(inner, 0) != 1 || e.events != EPOLLIN) wrong("epoll_pwait2 with an event: %x", e.events);
    end_scene();
}

int main(void) {
    struct sigaction a = {.sa_handler = nothing};
    pthread_t t;
    long before[kBeside];
    pid_t who[kBeside];
    setvbuf(stdout, 0, _IOLBF, 0);
    setpgid(0, 0);
    alarm(200);
    sigaction(SIGUSR1, &a, 0);
    signal(SIGPIPE, SIG_IGN);
    const uint64_t held = BIT(SIGUSR2) | BIT(SIGWINCH);
    syscall(SYS_rt_sigprocmask, SIG_BLOCK, &held, 0, 8);
    mkdir("/tmp", 0777);
    mkdir("/tmp/wakes", 0700);
    if (unshare(CLONE_NEWNET) != 0) quit("unshare");
    begin_scene(); // (the new network's lo is down)
    route();
    a_link_changes();
    end_scene();
    shared_word = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);

    // The bystanders are another process: nothing here is theirs.
    int tell[2];
    if (pipe(tell) != 0) quit("pipe");
    const pid_t p = child();
    if (p == 0) {
        alarm(200);
        for (intptr_t i = 0; i < kBeside; ++i) if (pthread_create(&t, 0, lies, (void *)i) != 0) _exit(1);
        for (int i = 0; i < kBeside; ++i) UNTIL(beside[i] != 0 && state(getpid(), beside[i]) == 'S', 3000);
        if (write(tell[1], (void *)beside, sizeof beside) < 0) _exit(1);
        for (;;) pause();
    }
    if (read(tell[0], who, sizeof who) != sizeof who) quit("the bystanders");
    nap(30000);
    for (int i = 0; i < kBeside; ++i) before[i] = slept(p, who[i]);
    const long from = now_us();

    all_scenes();
    the_rest();

    const long took = now_us() - from;
    for (int i = 0; i < kBeside; ++i) {
        cases++;
        const long n = slept(p, who[i]) - before[i];
        if (before[i] <= 0 || n != 0) wrong("beside it all, in %s: woken %ld times in %ld ms", kBesideNames[i], n, took / 1000);
    }
    kill(p, SIGKILL);
    waitpid(p, 0, 0);
    close(tell[0]), close(tell[1]);

    other_way();
    only_one(0);
    only_one(1);
    many();
    pwait2();

    qsort(times, (size_t)measured, sizeof times[0], by_time);
    printf("wakes: from the event until it runs: %ld us in the middle, %ld at nine of ten, %ld at most\n",
           times[measured / 2], times[measured * 9 / 10], times[measured - 1]);
    printf("WAKES %s cases=%d wrong=%d\n", bad ? "FAIL" : "PASS", cases, bad);
    return bad != 0;
}
