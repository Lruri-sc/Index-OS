/* SO_RCVTIMEO and SO_SNDTIMEO (socket(7), signal(7)). Each scenario has
 * a separate process. The POSIX timer (as in nbconnect) makes a wait that
 * never ends measurable. Success marker: SOCKTIMEO PASS.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { \
    printf("    WRONG line=%d errno=%d\n", __LINE__, errno); return 1; } } while (0)
static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}
static void nap_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}
static int reap(pid_t c) {
    int st = 0;
    if (waitpid(c, &st, 0) != c) return -1;
    return st;
}
static int so_error(int fd) {
    int e = -1;
    socklen_t l = sizeof e;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &l) != 0) return -errno - 1000;
    return l == sizeof e ? e : -2000;
}
/* A call that must return in time is run under a guard: a timer whose signal
 * (no SA_RESTART) cuts a sleeping call short with EINTR, so "it slept" is a
 * measured result and not a hung test. */
static volatile sig_atomic_t g_guard_hits;
static timer_t g_guard;
static void on_guard(int sig) { (void)sig; ++g_guard_hits; }
static void guard_init(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_guard;
    sigaction(SIGUSR1, &sa, NULL);
    struct sigevent ev;
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_SIGNAL;
    ev.sigev_signo = SIGUSR1;
    if (timer_create(CLOCK_MONOTONIC, &ev, &g_guard) != 0) { printf("    no guard timer: errno %d\n", errno); _exit(3); }
}
static void guard_arm(long ms) {
    struct itimerspec it = {{0, 0}, {ms / 1000, (ms % 1000) * 1000000L}};
    timer_settime(g_guard, 0, &it, NULL);
}
static void guard_disarm(void) {
    struct itimerspec it = {{0, 0}, {0, 0}};
    timer_settime(g_guard, 0, &it, NULL);
}
/* r = the call's result, e = its errno, took = how long it was gone (ms). */
#define GUARDED(limit_ms, expr, r, e, took) \
    do { const long t_ = now_ms(); guard_arm(limit_ms); errno = 0; (r) = (expr); (e) = errno; guard_disarm(); (took) = now_ms() - t_; } while (0)
#define PROMPT(expr, r, e, took) GUARDED(1000, expr, r, e, took)
static long rmsg(int fd, void *buf, unsigned long cap, int flags) {
    struct iovec iov = {buf, cap};
    struct msghdr mh;
    memset(&mh, 0, sizeof mh);
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    return recvmsg(fd, &mh, flags);
}
/* A listener on the loopback, on a port of the kernel's choosing. */
static int listener(int backlog, struct sockaddr_in *at) {
    memset(at, 0, sizeof *at);
    at->sin_family = AF_INET;
    at->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int ls = socket(AF_INET, SOCK_STREAM, 0);
    socklen_t al = sizeof *at;
    if (ls < 0 || bind(ls, (struct sockaddr *)at, sizeof *at) || listen(ls, backlog) ||
        getsockname(ls, (struct sockaddr *)at, &al)) return -1;
    return ls;
}
/* A connected pair over the loopback. */
static int tcp_pair(int *c, int *s) {
    struct sockaddr_in a;
    const int ls = listener(4, &a);
    if (ls < 0) return -1;
    *c = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(*c, (struct sockaddr *)&a, sizeof a)) { close(ls); return -1; }
    struct pollfd pf = {ls, POLLIN, 0};
    if (poll(&pf, 1, 5000) != 1) { close(ls); return -1; }
    *s = accept(ls, NULL, NULL);
    close(ls);
    return *s >= 0 ? 0 : -1;
}

/* Fill a listener's queue with connections nobody accepts until a
 * non-blocking connect() stays unanswered: that one is returned, still in
 * progress (its first connect()'s result and duration through the out
 * pointers). The others go into held[]. -1: none stayed pending. */
static int pending_connect(const struct sockaddr_in *at, int held[], int *nheld, int *first_errno, long *first_ms) {
    *nheld = 0;
    for (int k = 0; k < 12; ++k) {
        const int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (fd < 0) return -1;
        const long t0 = now_ms();
        errno = 0;
        const int r = connect(fd, (const struct sockaddr *)at, sizeof *at);
        const int e = errno;
        const long took = now_ms() - t0;
        if (r == 0) { held[(*nheld)++] = fd; continue; }       /* answered at once */
        if (e != EINPROGRESS) { *first_errno = e; *first_ms = took; close(fd); return -1; }
        struct pollfd pf = {fd, POLLOUT, 0};
        if (poll(&pf, 1, 300) == 1 && (pf.revents & POLLOUT) && so_error(fd) == 0) { held[(*nheld)++] = fd; continue; }
        *first_errno = e;
        *first_ms = took;
        return fd;
    }
    return -1;
}

static int set_ms(int fd, int opt, long ms) {
    struct timeval v = {ms / 1000, (ms % 1000) * 1000};
    return setsockopt(fd, SOL_SOCKET, opt, &v, sizeof v);
}
static int matches(int fd, int opt, long ms) {
    struct timeval v = {7, 9};
    socklen_t len = sizeof v;
    int rc = getsockopt(fd, SOL_SOCKET, opt, &v, &len);
    printf("    fd=%d opt=%d rc=%d len=%u value=%ld.%06ld\n",
           fd, opt, rc, (unsigned)len, (long)v.tv_sec, (long)v.tv_usec);
    return !rc && len == sizeof v && v.tv_sec == ms / 1000 && v.tv_usec == ms % 1000 * 1000;
}
#define PAIR() int sv[2]; CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv)); \
    int s = sv[0], peer = sv[1]
#define MEASURE(label, op) do { g_guard_hits = 0; PROMPT(op, r, e, took); \
    printf("    %s rc=%ld errno=%d ms=%ld guard=%d\n", label, r, e, took, (int)g_guard_hits); \
    CHECK(!g_guard_hits); } while (0)
#define EXPIRES(label, op) do { MEASURE(label, op); \
    CHECK(r == -1 && e == EAGAIN && took >= 200 && took < 600); } while (0)
static int options(void) {
    PAIR();
    int d = dup(s);
    CHECK(d >= 0 && !set_ms(s, SO_RCVTIMEO, 1250) && !set_ms(d, SO_SNDTIMEO, 200));
    CHECK(matches(d, SO_RCVTIMEO, 1250) && matches(s, SO_SNDTIMEO, 200));
    CHECK(matches(peer, SO_RCVTIMEO, 0) && matches(peer, SO_SNDTIMEO, 0));
    pid_t k = fork();
    CHECK(k >= 0);
    if (!k) _exit(set_ms(d, SO_RCVTIMEO, 90) != 0);
    CHECK(!reap(k) && matches(s, SO_RCVTIMEO, 90));
    CHECK(!close(s) && !close(d) && !close(peer));
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
    CHECK(matches(sv[0], SO_RCVTIMEO, 0) && matches(sv[0], SO_SNDTIMEO, 0));
    return 0;
}
static int abi(void) {
    PAIR();
    struct timeval v = {1, 500000};
    socklen_t len = sizeof v.tv_sec;
    CHECK(!setsockopt(s, SOL_SOCKET, 66, &v, sizeof v));
    v.tv_sec = 0; v.tv_usec = 71;
    CHECK(!getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &v, &len));
    CHECK(len == sizeof v.tv_sec && v.tv_sec == 1 && v.tv_usec == 71);
    CHECK(!set_ms(peer, SO_SNDTIMEO, 40) && matches(peer, 67, 40));
    CHECK(setsockopt(s, SOL_SOCKET, 66, &v, 8) == -1 && errno == EINVAL);
    v.tv_usec = 1000000;
    CHECK(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &v, sizeof v) == -1 && errno == EDOM);
    v.tv_usec = -1;
    CHECK(setsockopt(s, SOL_SOCKET, 66, &v, sizeof v) == -1 && errno == EDOM);
    CHECK(matches(s, SO_RCVTIMEO, 1500));
    return 0;
}
static int bad_fd(void) {
    int p[2];
    CHECK(!pipe(p));
    CHECK(set_ms(p[0], SO_RCVTIMEO, 200) == -1 && errno == ENOTSOCK);
    CHECK(!close(p[0]) && set_ms(p[0], SO_SNDTIMEO, 200) == -1 && errno == EBADF);
    return 0;
}
static int copied(int fd) {
    int d = dup(fd);
    if (d < 0 || set_ms(fd, SO_RCVTIMEO, 200) || close(fd)) return -1;
    return d;
}
static int unix_recv(void) {
    PAIR();
    char c; long r, took; int e;
    CHECK(peer >= 0 && (s = copied(s)) >= 0);
    EXPIRES("unix recv", recv(s, &c, 1, 0));
    CHECK(write(peer, "u", 1) == 1 && recv(s, &c, 1, 0) == 1 && c == 'u');
    return 0;
}
static int tcp_recv(void) {
    int s, p, e; char c; long r, took;
    CHECK(!tcp_pair(&p, &s) && (s = copied(s)) >= 0);
    EXPIRES("tcp recv", recv(s, &c, 1, 0));
    return 0;
}
static int udp_recv(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0), e;
    struct sockaddr_in a = {.sin_family=AF_INET, .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    char c; long r, took;
    CHECK(s >= 0 && !bind(s, (struct sockaddr *)&a, sizeof a) && (s = copied(s)) >= 0);
    EXPIRES("udp recvmsg", rmsg(s, &c, 1, 0));
    return 0;
}
static int accept_timeout(void) {
    struct sockaddr_in a;
    int s = listener(4, &a), e; long r, took;
    CHECK(s >= 0 && (s = copied(s)) >= 0);
    EXPIRES("tcp accept", accept(s, NULL, NULL));
    CHECK(!set_ms(s, SO_SNDTIMEO, 250));
    int c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(c >= 0 && !connect(c, (struct sockaddr *)&a, sizeof a));
    int child = accept4(s, NULL, NULL, SOCK_CLOEXEC);
    CHECK(child >= 0 && !set_ms(s, SO_RCVTIMEO, 0));
    CHECK(matches(child, SO_RCVTIMEO, 200) && matches(child, SO_SNDTIMEO, 250));
    return 0;
}
static int connect_timeout(void) {
    struct sockaddr_in a;
    int ls = listener(4, &a), held[12], n, e, first;
    long r, took, ms;
    CHECK(ls >= 0);
    int pending = pending_connect(&a, held, &n, &first, &ms);
    CHECK(pending >= 0 && n && !close(pending));
    int s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(s >= 0 && !set_ms(s, SO_SNDTIMEO, 200));
    MEASURE("tcp connect", connect(s, (struct sockaddr *)&a, sizeof a));
    CHECK(r == -1 && e == EINPROGRESS && took >= 200 && took < 600);
    CHECK(accept(ls, NULL, NULL) >= 0);
    struct pollfd pf = {s, POLLOUT, 0};
    CHECK(poll(&pf, 1, 5000) == 1 && (pf.revents & POLLOUT) && !so_error(s));
    CHECK(send(s, "z", 1, MSG_NOSIGNAL) == 1);
    return 0;
}
static int nonblocking(void) {
    PAIR();
    int e; char c; long r, took;
    CHECK(peer >= 0 && !set_ms(s, SO_RCVTIMEO, 200));
    MEASURE("per call", recv(s, &c, 1, MSG_DONTWAIT));
    CHECK(r == -1 && e == EAGAIN && took < 100);
    CHECK(!fcntl(s, F_SETFL, O_NONBLOCK));
    MEASURE("descriptor", read(s, &c, 1));
    CHECK(r == -1 && e == EAGAIN && took < 100);
    return 0;
}
static int data_first(void) {
    PAIR();
    char c; long r, took; int e;
    CHECK(!set_ms(s, SO_RCVTIMEO, 200));
    pid_t k = fork();
    CHECK(k >= 0);
    if (!k) {
        nap_ms(40); if (write(peer, "a", 1) != 1) _exit(1);
        nap_ms(300); _exit(write(peer, "b", 1) != 1);
    }
    MEASURE("early", read(s, &c, 1));
    CHECK(r == 1 && c == 'a' && took < 180);
    CHECK(!set_ms(s, SO_RCVTIMEO, 0));
    MEASURE("untimed", read(s, &c, 1));
    CHECK(r == 1 && c == 'b' && took >= 200 && !reap(k));
    return 0;
}
static int short_reads(void) {
    PAIR();
    CHECK(peer >= 0 && !set_ms(s, SO_RCVTIMEO, 20));
    char c;
    struct iovec iov = {&c, 1};
    long best = 1000, worst = 0, r, took;
    int late = 0, e;
    for (int k = 0; k < 12; ++k) {
        g_guard_hits = 0;
        PROMPT(readv(s, &iov, 1), r, e, took);
        CHECK(!g_guard_hits && r == -1 && e == EAGAIN && took >= 20);
        if (took < best) best = took;
        if (took > worst) worst = took;
        if (took >= 30) ++late;
    }
    printf("    readv 12x20ms best=%ld worst=%ld late=%d\n", best, worst, late);
    CHECK(late <= 2);
    return 0;
}
static int wait_all(void) {
    PAIR();
    char buf[4] = {0};
    int e; long r, took;
    CHECK(!set_ms(s, SO_RCVTIMEO, 200) && write(peer, "a", 1) == 1);
    pid_t k = fork();
    CHECK(k >= 0);
    if (!k) {
        nap_ms(140);
        // Clearing a finite timeout also leaves this call's deadline alone.
        _exit(set_ms(s, SO_RCVTIMEO, 0) || write(peer, "b", 1) != 1);
    }
    MEASURE("waitall", recv(s, buf, 4, MSG_WAITALL));
    CHECK(!reap(k) && r == 2 && !memcmp(buf, "ab", 2) && took >= 200 && took < 310);
    CHECK(write(peer, "c", 1) == 1 && recv(s, buf, 1, MSG_WAITALL) == 1 && buf[0] == 'c');
    return 0;
}
static char block[131072], seen[sizeof block];
static int full(void) {
    PAIR();
    long r, took, count = 0; int e;
    CHECK(peer >= 0 && !set_ms(s, SO_SNDTIMEO, 200));
    while ((r = send(s, block, sizeof block, MSG_DONTWAIT)) > 0) {
        count += r; CHECK(count <= (16L << 20));
    }
    CHECK(count && r == -1 && errno == EAGAIN);
    printf("    queued=%ld\n", count);
    EXPIRES("unix send", send(s, "x", 1, 0));
    struct iovec iov = {(void *)"x", 1};
    struct msghdr mh = {.msg_iov=&iov, .msg_iovlen=1};
    EXPIRES("unix sendmsg", sendmsg(s, &mh, 0));
    return 0;
}
static int partial(int tcp, int vector) {
    int s, peer, sv[2], e; long r, took;
    const int small = 20000; /* (left alone, all of it has room) */
    if (tcp) { CHECK(!tcp_pair(&s, &peer) && !setsockopt(peer, SOL_SOCKET, SO_RCVBUF, &small, 4)); }
    else { CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv)); s = sv[0]; peer = sv[1]; }
    CHECK(!setsockopt(s, SOL_SOCKET, SO_SNDBUF, &small, 4));
    int d = dup(s);
    CHECK(d >= 0 && !set_ms(s, SO_SNDTIMEO, 200) && !close(s));
    size_t n = sizeof block;
    for (size_t i = 0; i < n; ++i) block[i] = (char)(i * 19 + 1);
    struct iovec iov[] = {{block, 123}, {block + 123, n - 123}};
    MEASURE(tcp ? "tcp send" : vector ? "unix writev" : "unix write",
            tcp ? send(d, block, n, 0) : vector ? writev(d, iov, 2) : write(d, block, n));
    CHECK(r > 0 && (size_t)r < n && took >= 200 && took < 600);
    CHECK(!set_ms(peer, SO_RCVTIMEO, 1000));
    CHECK(recv(peer, seen, r, MSG_WAITALL) == r && !memcmp(block, seen, r));
    CHECK(recv(peer, seen, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    return 0;
}
static int unix_write(void) { return partial(0, 0); }
static int unix_writev(void) { return partial(0, 1); }
static int tcp_send(void) { return partial(1, 0); }
static volatile sig_atomic_t hits;
static void interrupt(int sig) { (void)sig; ++hits; }
static int restart(void) {
    PAIR();
    char c; int e; long r, took;
    struct sigaction sa = {.sa_handler=interrupt, .sa_flags=SA_RESTART};
    CHECK(!sigaction(SIGUSR2, &sa, NULL) && !set_ms(s, SO_RCVTIMEO, 200));
    pid_t parent = getpid(), k = fork();
    CHECK(k >= 0);
    if (!k) {
        nap_ms(60); if (kill(parent, SIGUSR2)) _exit(1);
        nap_ms(300); _exit(write(peer, "s", 1) != 1);
    }
    MEASURE("timed SA_RESTART", read(s, &c, 1));
    CHECK(!reap(k) && hits == 1 && r == -1 && e == EINTR && took < 200);
    CHECK(read(s, &c, 1) == 1 && c == 's');
    return 0;
}
static int boundaries(void) {
    PAIR();
    int e; long r, took;
    struct timeval neg = {-1, 0};
    CHECK(!setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &neg, sizeof neg));
    CHECK(matches(s, SO_RCVTIMEO, 0));
    char c;
    MEASURE("negative", read(s, &c, 1));
    CHECK(r == -1 && e == EAGAIN && took < 100);
    CHECK(write(peer, "x", 1) == 1 && read(s, &c, 1) == 1 && c == 'x');
    socklen_t cap = 0;
    CHECK(!getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, NULL, &cap) && cap == 0);
    cap = sizeof neg;
    CHECK(getsockopt(s, SOL_SOCKET, SO_RCVTIMEO, NULL, &cap) == -1 && errno == 14);
    CHECK(setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, NULL, sizeof neg) == -1 && errno == 14);
    return 0;
}
static int alias_change(void) {
    PAIR();
    int e; long r, took; char buf[2];
    pid_t k = fork();
    CHECK(k >= 0);
    if (!k) {
        nap_ms(60);
        if (set_ms(s, SO_RCVTIMEO, 50) || write(peer, "a", 1) != 1) _exit(1);
        nap_ms(190); _exit(write(peer, "b", 1) != 1);
    }
    // The original untimed call gets both bytes. Only the next call sees 50ms.
    MEASURE("changed while waiting", recv(s, buf, 2, MSG_WAITALL));
    CHECK(!reap(k) && r == 2 && !memcmp(buf, "ab", 2));
    MEASURE("next call", recv(s, buf, 2, MSG_WAITALL));
    CHECK(r == -1 && e == EAGAIN && took >= 50 && took < 300);
    struct pollfd pf = {s, POLLIN, 0};
    MEASURE("independent poll", poll(&pf, 1, 150));
    CHECK(!r && took >= 150 && took < 500);
    return 0;
}
static int rights(void) {
    PAIR();
    int pipefd[2], d = -1;
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pipefd));
    CHECK(!set_ms(s, SO_RCVTIMEO, 200));
    char marker = 'x';
    struct iovec iov = {&marker, 1};
    union { struct cmsghdr h; char data[CMSG_SPACE(sizeof(int))]; } ctrl = {0};
    struct msghdr msg = {.msg_iov=&iov, .msg_iovlen=1, .msg_control=ctrl.data,
                         .msg_controllen=sizeof ctrl.data};
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS; cm->cmsg_len = CMSG_LEN(sizeof s);
    memcpy(CMSG_DATA(cm), &s, sizeof s);
    CHECK(sendmsg(pipefd[0], &msg, 0) == 1);
    memset(&ctrl, 0, sizeof ctrl);
    CHECK(recvmsg(pipefd[1], &msg, 0) == 1);
    cm = CMSG_FIRSTHDR(&msg);
    CHECK(cm && cm->cmsg_type == SCM_RIGHTS && cm->cmsg_len == CMSG_LEN(sizeof d));
    memcpy(&d, CMSG_DATA(cm), sizeof d);
    CHECK(d != s && matches(d, SO_RCVTIMEO, 200));
    CHECK(!set_ms(d, SO_SNDTIMEO, 90) && matches(s, SO_SNDTIMEO, 90));
    CHECK(!close(s) && write(peer, "y", 1) == 1 && read(d, &marker, 1) == 1 && marker == 'y');
    return 0;
}
static void *replace_fd(void *arg) {
    int *pair = arg;
    nap_ms(80);
    return dup2(pair[1], pair[0]) == pair[0] ? NULL : arg;
}
static int reused(void) {
    PAIR();
    int other[2], e; long r, took, count = 0;
    CHECK(peer >= 0 && !socketpair(AF_UNIX, SOCK_STREAM, 0, other));
    CHECK(!set_ms(s, SO_SNDTIMEO, 200));
    while ((r = send(s, block, sizeof block, MSG_DONTWAIT)) > 0) {
        count += r; CHECK(count <= (16L << 20));
    }
    CHECK(count && r == -1 && errno == EAGAIN);
    int pair[2] = {s, other[0]};
    pthread_t t;
    CHECK(!pthread_create(&t, NULL, replace_fd, pair));
    MEASURE("send across dup2", send(s, "x", 1, MSG_NOSIGNAL));
    void *err = NULL;
    CHECK(!pthread_join(t, &err) && !err);
    CHECK(r == -1 && e == EAGAIN && took >= 200 && took < 600);
    char c;
    CHECK(recv(other[1], &c, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    CHECK(write(s, "n", 1) == 1 && read(other[1], &c, 1) == 1 && c == 'n');
    return 0;
}
/* An address for lo, as `ip addr add IP/BITS dev lo` gives it one. (Nobody can bind to what is not his.) */
static int lo_has(int family,const char *ip,int bits) {
    struct { struct nlmsghdr n; struct ifaddrmsg a; struct rtattr r; unsigned char ip[16]; } q;
    struct { struct nlmsghdr n; struct nlmsgerr e; char more[200]; } a;
    memset(&q,0,sizeof q);
    q.n=(struct nlmsghdr){.nlmsg_type=RTM_NEWADDR,.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK|NLM_F_CREATE|NLM_F_EXCL,.nlmsg_seq=1};
    q.a=(struct ifaddrmsg){.ifa_family=family,.ifa_prefixlen=bits,.ifa_flags=IFA_F_NODAD,.ifa_index=1};
    q.r.rta_type=IFA_LOCAL;
    q.r.rta_len=RTA_LENGTH(family==AF_INET?4:16);
    q.n.nlmsg_len=NLMSG_LENGTH(sizeof q.a)+q.r.rta_len;
    inet_pton(family,ip,q.ip);
    int s=socket(AF_NETLINK,SOCK_RAW,NETLINK_ROUTE);
    int ok=s>=0 && send(s,&q,q.n.nlmsg_len,0)==(ssize_t)q.n.nlmsg_len && recv(s,&a,sizeof a,0)>=(ssize_t)NLMSG_LENGTH(4)
        && a.n.nlmsg_type==NLMSG_ERROR && (!a.e.error || a.e.error==-EEXIST);
    close(s);
    return ok;
}
static int native6(void) {
    CHECK(lo_has(AF_INET6, "fec0::100:0:0:1", 128));
    struct sockaddr_in6 a = {.sin6_family=AF_INET6, .sin6_port=htons(18080)};
    int ls = socket(AF_INET6, SOCK_STREAM, 0), s = socket(AF_INET6, SOCK_STREAM, 0);
    CHECK(ls >= 0 && s >= 0 && inet_pton(AF_INET6, "fec0::100:0:0:1", &a.sin6_addr) == 1);
    CHECK(!bind(ls, (struct sockaddr *)&a, sizeof a) && !listen(ls, 4));
    CHECK(!set_ms(ls, SO_RCVTIMEO, 200) && !set_ms(s, SO_SNDTIMEO, 200));
    const int small = 20000;
    CHECK(!setsockopt(s, SOL_SOCKET, SO_SNDBUF, &small, 4) && !setsockopt(ls, SOL_SOCKET, SO_RCVBUF, &small, 4));
    CHECK(!connect(s, (struct sockaddr *)&a, sizeof a));
    int p = accept(ls, NULL, NULL), e; char c; long r, took;
    CHECK(p >= 0);
    EXPIRES("native6 recv", recv(p, &c, 1, 0));
    EXPIRES("native6 recvmsg", rmsg(p, &c, 1, 0));
    struct iovec part = {(void *)"m", 1};
    struct msghdr msg = {.msg_iov=&part, .msg_iovlen=1};
    CHECK(sendmsg(s, &msg, 0) == 1);
    CHECK(recv(p, &c, 1, MSG_PEEK) == 1 && c == 'm');
    CHECK(rmsg(p, &c, 1, 0) == 1 && c == 'm');
    MEASURE("native6 send", send(s, block, sizeof block, 0));
    CHECK(r > 0 && r < (long)sizeof block && took >= 200 && took < 600);
    struct pollfd pf = {s, POLLOUT, 0};
    CHECK(!poll(&pf, 1, 0));
    EXPIRES("native6 write", write(s, "v", 1));
    EXPIRES("native6 sendmsg", sendmsg(s, &msg, 0));
    /* (it may write again when a good part of the buffer is free, not at the first byte) */
    for (int k = 0; k < 200 && !(poll(&pf, 1, 0) == 1 && (pf.revents & POLLOUT)); ++k)
        if (recv(p, seen, sizeof seen, MSG_DONTWAIT) < 0) usleep(5000);
    CHECK((pf.revents & POLLOUT) && send(s, "v", 1, MSG_DONTWAIT) == 1);
    return 0;
}
static const struct {const char *name; int (*run)(void);} cases[] = {
    {"shared options", options}, {"timeval ABI", abi}, {"invalid fd", bad_fd},
    {"unix recv", unix_recv}, {"tcp recv", tcp_recv}, {"udp recvmsg", udp_recv},
    {"accept", accept_timeout}, {"connect", connect_timeout},
    {"nonblocking", nonblocking}, {"early then untimed", data_first},
    {"short readv", short_reads}, {"partial receive", wait_all}, {"full", full},
    {"partial write", unix_write}, {"partial writev", unix_writev}, {"partial send", tcp_send},
    {"signal", restart}, {"boundaries", boundaries}, {"alias change", alias_change},
    {"rights", rights}, {"fd reuse", reused}, {"native6", native6},
};
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int failed = 0, n = sizeof cases / sizeof cases[0];
    for (int i = 0; i < n; ++i) {
        printf("  %s\n", cases[i].name);
        pid_t k = fork();
        if (!k) { alarm(90); guard_init(); _exit(cases[i].run()); }
        int st = k < 0 ? -1 : reap(k);
        if (st) { printf("  WRONG %s status=%d\n", cases[i].name, st); ++failed; }
    }
    printf("SOCKTIMEO %s cases=%d failures=%d\n", failed ? "FAIL" : "PASS", n, failed);
    return failed != 0;
}
