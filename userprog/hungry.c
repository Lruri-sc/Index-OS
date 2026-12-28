/* Memory that is used up: who has to go, and who hears nothing of it.
 *
 * Whoever happened to need a page when there was none used to die of it, be it a daemon with 200 KB, while the program that had taken
 * everything went on; system calls failed with ENOMEM, or worse with EFAULT, for programs that had done nothing wrong; what programs had
 * mapped of files was never given back; /proc/<pid>/oom_score_adj was a number that nobody looked at. Now the files' pages go first, and
 * then the process that has most (Linux 6.12: mm/oom_kill.c, mm/vmscan.c); everybody else goes on as if nothing had been.
 *
 *   refused   some fifty things that programs do, each of them once for every single piece of memory that the kernel asks for on the way: that
 *             one is refused. (prctl('IDHD', n): root only.) Nothing of it is to be seen, and nothing is to be left over.
 *   piece     what one write() puts into a pipe arrives in one piece, though memory had to be found in the middle of it.
 *   glutton   one takes all there is; another works on beside it, and must not notice.
 *   choice    in which order they go: by size, by the wish of /proc/<pid>/oom_score_adj, and some never.
 *   many      forty of them, who together want more than there is.
 *   files     a file that is mapped: its pages go and come back as they were; what is locked stays.
 *   word      a futex in a page that has gone and come back meanwhile.
 *   cgroup    memory.max: the same within a cgroup, and nobody outside of it.
 *   alone     nobody may be ended: a system call is told; a program waits.
 *   caller    vm.oom_kill_allocating_task.
 * Every group runs in a process of its own.   hungry [group [scene]]
 * Success marker: HUNGRY PASS. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <pty.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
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
#include <sys/mount.h>
#include <sys/msg.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define KB 1024L
#define MB (1024L * KB)
#define PAGE 4096L
#define DISK "/hungry"          /* on the disk */
#define MEM "/hungry/mem"       /* a tmpfs of its own */
#define CG "/sys/fs/cgroup/hungry"

static struct {
    atomic_int cases, wrong, told, go, there, bad, stop;
    atomic_long asked, where, error, work, n[8];
    int word;
} *S;
static void result(int is, int line, const char *form, ...) {
    atomic_fetch_add(&S->cases, 1);
    if (is) return;
    atomic_fetch_add(&S->wrong, 1);
    if (atomic_fetch_add(&S->told, 1) >= 60) return; /* (of one group) */
    char what[400];
    va_list l;
    va_start(l, form);
    vsnprintf(what, sizeof what, form, l);
    va_end(l);
    printf("    wrong (line %d): %s\n", line, what);
    fflush(stdout);
}
#define OK(is, ...) result(!!(is), __LINE__, __VA_ARGS__)
#define NO(call, error) do { errno = 0; const long r_ = (long)(call); const int e_ = errno; result(r_ == -1 && e_ == (error), __LINE__, "%s: %ld (%s), not %s", #call, r_, strerror(e_), #error); } while (0)
#define IS(call, value) do { errno = 0; const long r_ = (long)(call); const int e_ = errno; const long v_ = (long)(value); result(r_ == v_, __LINE__, "%s: %ld (%s), not %ld", #call, r_, strerror(e_), v_); } while (0)
#define NEED(is) do { const int i_ = !!(is); const int e_ = errno; result(i_, __LINE__, "%s: %s", #is, strerror(e_)); if (!i_) return; } while (0)
static long us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000 + t.tv_nsec / 1000; }
static void nap(long n) { struct timespec t = {n / 1000000, n % 1000000 * 1000}; nanosleep(&t, 0); }
static pid_t child(void) { fflush(stdout); const pid_t p = fork(); if (p == 0) alarm(200); return p; }
static int ended(pid_t p) { int status = -1; return waitpid(p, &status, 0) == p ? status : -1; }
static int killed(int status) { return WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL; }
static int wait_for(atomic_int *what, int n, long ms) { for (const long until = us() + ms * 1000; atomic_load(what) < n;) { if (us() > until) return 0; nap(500); } return 1; }

static char g_text[65536];
static const char *all_of(const char *path) {
    const int f = open(path, O_RDONLY | O_CLOEXEC);
    long n = 0, r;
    while (f >= 0 && n < (long)sizeof g_text - 1 && (r = read(f, g_text + n, sizeof g_text - 1 - (size_t)n)) > 0) n += r;
    if (f >= 0) close(f);
    g_text[n] = 0;
    return g_text;
}
static const char *said(const char *path, const char *name) { /* what stands behind the name in a file of /proc */
    char *const p = strstr(all_of(path), name);
    if (!p) return "";
    p[strcspn(p, "\n")] = 0;
    return p + strlen(name) + strspn(p + strlen(name), " \t");
}
static int put(const char *path, const char *form, ...) {
    char text[100];
    va_list l;
    va_start(l, form);
    const int n = vsnprintf(text, sizeof text, form, l);
    va_end(l);
    const int f = open(path, O_WRONLY | O_CLOEXEC | (strncmp(path, "/sys/fs/cgroup", 14) ? 0 : O_CREAT), 0644);
    const long r = f >= 0 ? write(f, text, (size_t)n) : -1;
    const int e = errno;
    if (f >= 0) close(f);
    errno = e;
    return r == n ? 0 : -1;
}
static long total(void) { return atol(said("/proc/meminfo", "MemTotal:")) * KB; }
static long available(void) { return atol(said("/proc/meminfo", "MemAvailable:")) * KB; }
static long ended_for_it(void) { return atol(said("/proc/vmstat", "oom_kill ")); }
static uint32_t mix(uint32_t x) { x ^= x << 13; x ^= x >> 17; return x ^ x << 5; }
static void fill(void *p, long n, uint32_t salt) { uint32_t *w = p, x = salt * 2654435761u | 1; for (long i = 0; i < n / 4; i++) w[i] = x = mix(x); }
static long differs(const void *p, long n, uint32_t salt) { const uint32_t *w = p; uint32_t x = salt * 2654435761u | 1; for (long i = 0; i < n / 4; i++) if (w[i] != (x = mix(x))) return i * 4; return -1; }
static char *some(long bytes) { char *const p = mmap(0, (size_t)bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0); return p == MAP_FAILED ? 0 : p; }

/* Everything in a directory, but not what is mounted in it. */
struct entry { uint64_t ino, off; unsigned short len; unsigned char type; char name[]; };
static void wipe(const char *dir) {
    char b[4096], path[400];
    const int f = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    long n;
    while (f >= 0 && (n = syscall(SYS_getdents64, f, b, sizeof b)) > 0)
        for (long at = 0; at < n;) {
            const struct entry *const e = (const void *)(b + at);
            at += e->len;
            if (!strcmp(e->name, ".") || !strcmp(e->name, "..")) continue;
            snprintf(path, sizeof path, "%s/%s", dir, e->name);
            if (!strcmp(path, MEM)) continue;
            if (unlink(path) != 0 && errno == EISDIR) { wipe(path); rmdir(path); }
        }
    if (f >= 0) close(f);
}

/* ---- every piece of memory refused once ---- */
#define IDHD 0x49444844
#define IDNT 0x49444e54L
static long g_n; /* which one, from arm() on; 0: none */
static void arm(void) { prctl(IDHD, g_n ? g_n : 1000000000L, 0, 0, 0); }
static void disarm(void) { atomic_store(&S->asked, prctl(IDHD, 0, 0, 0, 0)); }
#define MUST(is) do { atomic_store(&S->where, __LINE__); errno = 0; if (!(is)) { const int e_ = errno; disarm(); atomic_store(&S->error, e_); return -1; } } while (0)
static char g_a[256 * 1024], g_b[256 * 1024];

static int a_file(const char *name, int flags) { return open(name, O_RDWR | O_CREAT | O_EXCL | flags, 0644); }
static int create_in(const char *name) {
    arm();
    int f;
    MUST((f = a_file(name, 0)) >= 0);
    MUST(close(f) == 0);
    MUST(unlink(name) == 0);
    return 0;
}
static int s_create(void) { return create_in(DISK "/f"); }
static int s_create_mem(void) { return create_in(MEM "/f"); }
static int dirs_in(const char *d) {
    char a[100], b[100];
    struct stat st;
    snprintf(a, sizeof a, "%s/d", d);
    snprintf(b, sizeof b, "%s/d/e", d);
    arm();
    MUST(mkdir(a, 0755) == 0);
    MUST(mkdir(b, 0755) == 0);
    MUST(stat(b, &st) == 0 && S_ISDIR(st.st_mode));
    MUST(rmdir(b) == 0);
    MUST(rmdir(a) == 0);
    return 0;
}
static int s_dirs(void) { return dirs_in(DISK); }
static int s_dirs_mem(void) { return dirs_in(MEM); }
static int names_in(const char *d) {
    char a[100], b[100], c[100], says[300], back[300];
    int f;
    snprintf(a, sizeof a, "%s/a", d);
    snprintf(b, sizeof b, "%s/b", d);
    snprintf(c, sizeof c, "%s/c", d);
    memset(says, 'x', 200);
    says[200] = 0;
    MUST((f = a_file(a, 0)) >= 0 && close(f) == 0 && (f = a_file(c, 0)) >= 0 && close(f) == 0);
    arm();
    MUST(link(a, b) == 0);
    MUST(rename(b, c) == 0); /* over another one */
    MUST(rename(a, b) == 0);
    MUST(symlink("short", a) == 0);
    MUST(readlink(a, back, sizeof back) == 5);
    MUST(unlink(a) == 0);
    MUST(symlink(says, a) == 0);
    MUST(readlink(a, back, sizeof back) == 200);
    MUST(mknod(MEM "/fifo", S_IFIFO | 0600, 0) == 0);
    MUST(unlink(MEM "/fifo") == 0);
    MUST(unlink(a) == 0 && unlink(b) == 0 && unlink(c) == 0);
    return 0;
}
static int s_names(void) { return names_in(DISK); }
static int s_names_mem(void) { return names_in(MEM); }
static int about_in(const char *d) {
    char a[100];
    struct stat st;
    const struct timespec t[2] = {{1000, 5}, {2000, 6}};
    int f;
    snprintf(a, sizeof a, "%s/a", d);
    MUST((f = a_file(a, 0)) >= 0);
    arm();
    MUST(chmod(a, 0600) == 0);
    MUST(chown(a, 5, 6) == 0);
    MUST(utimensat(AT_FDCWD, a, t, 0) == 0);
    MUST(fchmod(f, 0640) == 0);
    MUST(fchown(f, 7, 8) == 0);
    MUST(futimens(f, t) == 0);
    MUST(stat(a, &st) == 0 && st.st_mode == (S_IFREG | 0640) && st.st_uid == 7 && st.st_gid == 8 && st.st_mtime == 2000);
    return 0;
}
static int s_about(void) { return about_in(DISK); }
static int s_about_mem(void) { return about_in(MEM); }
static int contents_in(const char *d, int flags) {
    char a[100];
    struct stat st;
    int f;
    snprintf(a, sizeof a, "%s/a", d);
    fill(g_a, 100000, 1);
    MUST((f = a_file(a, flags)) >= 0);
    arm();
    MUST(write(f, g_a, 100000) == 100000);
    MUST(pwrite(f, g_a, 5000, 300000) == 5000);
    MUST(fsync(f) == 0);
    MUST(pread(f, g_b, 100000, 0) == 100000 && !memcmp(g_a, g_b, 100000));
    MUST(ftruncate(f, 70001) == 0);
    MUST(ftruncate(f, 90000) == 0);
    MUST(fstat(f, &st) == 0 && st.st_size == 90000);
    MUST(pread(f, g_b, 100000, 0) == 90000 && !memcmp(g_a, g_b, 70001) && g_b[70001] == 0 && g_b[89999] == 0);
    MUST(close(f) == 0);
    MUST(unlink(a) == 0);
    return 0;
}
static int s_contents(void) { return contents_in(DISK, 0); }
static int s_contents_sync(void) { return contents_in(DISK, O_SYNC); }
static int s_contents_mem(void) { return contents_in(MEM, 0); }
static int s_holes(void) {
    int f;
    MUST((f = a_file(MEM "/a", 0)) >= 0);
    arm();
    MUST(fallocate(f, 0, 0, 200000) == 0);
    MUST(pwrite(f, "x", 1, 150000) == 1);
    MUST(fallocate(f, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, 100000, 60000) == 0);
    MUST(pread(f, g_b, 1, 150000) == 1 && g_b[0] == 0);
    MUST(fallocate(f, FALLOC_FL_KEEP_SIZE, 200000, 50000) == 0);
    return 0;
}
static int s_list(void) {
    char name[100];
    int f, n = 0;
    MUST(mkdir(MEM "/l", 0755) == 0);
    for (int i = 0; i < 60; i++) { snprintf(name, sizeof name, MEM "/l/%d", i); MUST((f = a_file(name, 0)) >= 0 && close(f) == 0); }
    arm();
    MUST((f = open(MEM "/l", O_RDONLY | O_DIRECTORY)) >= 0);
    for (long r; (r = syscall(SYS_getdents64, f, g_b, 1000)) != 0;) {
        MUST(r > 0);
        for (long at = 0; at < r; at += ((struct entry *)(g_b + at))->len) n++;
    }
    MUST(n == 62);
    MUST(chdir(MEM "/l") == 0);
    MUST(getcwd(g_b, 1000) != 0 && !strcmp(g_b, MEM "/l"));
    MUST(access("5", R_OK) == 0);
    MUST(chdir("/") == 0);
    return 0;
}
static int s_proc(void) {
    static const char *const what[] = {"/proc/self/status", "/proc/self/maps", "/proc/self/stat", "/proc/self/cmdline", "/proc/self/environ", "/proc/self/mountinfo", "/proc/self/limits", "/proc/self/smaps_rollup",
                                       "/proc/meminfo", "/proc/stat", "/proc/net/tcp", "/proc/net/unix", "/proc/locks", "/proc/index_resources", "/proc/sys/kernel/hostname", "/sys/devices/system/cpu/online"};
    arm();
    for (unsigned i = 0; i < sizeof what / sizeof *what; i++) {
        int f;
        long r, n = 0;
        MUST((f = open(what[i], O_RDONLY)) >= 0);
        while ((r = read(f, g_b, sizeof g_b)) > 0) n += r;
        MUST(r == 0);
        MUST(n > 0 || i == 12);
        MUST(close(f) == 0);
    }
    MUST(readlink("/proc/self/exe", g_b, 1000) > 0);
    MUST(readlink("/proc/self/fd/1", g_b, 1000) > 0);
    int f;
    MUST((f = open("/proc", O_RDONLY | O_DIRECTORY)) >= 0);
    MUST(syscall(SYS_getdents64, f, g_b, sizeof g_b) > 100);
    return 0;
}
static int s_pipe(void) {
    int p[2], q[2];
    fill(g_a, 65536, 2);
    arm();
    MUST(pipe2(p, O_NONBLOCK) == 0);
    MUST(write(p[1], g_a, 65536) == 65536);
    MUST(read(p[0], g_b, 65536) == 65536 && !memcmp(g_a, g_b, 65536));
    MUST(fcntl(p[1], F_SETPIPE_SZ, 1 << 20) == 1 << 20);
    MUST(pipe(q) == 0);
    MUST(write(q[1], "abc", 3) == 3);
    MUST(read(q[0], g_b, 10) == 3);
    MUST(mkfifo(DISK "/p", 0600) == 0);
    MUST((q[0] = open(DISK "/p", O_RDWR)) >= 0);
    MUST(write(q[0], "abcd", 4) == 4);
    MUST(read(q[0], g_b, 10) == 4);
    return 0;
}
static int unix_of(int type) {
    int p[2], s, c, a;
    struct sockaddr_un at = {AF_UNIX, MEM "/s"};
    fill(g_a, 60000, 3);
    arm();
    MUST(socketpair(AF_UNIX, type | SOCK_NONBLOCK, 0, p) == 0);
    MUST(send(p[0], g_a, 60000, 0) == 60000);
    MUST(recv(p[1], g_b, sizeof g_b, 0) == 60000 && !memcmp(g_a, g_b, 60000));
    MUST((s = socket(AF_UNIX, type, 0)) >= 0);
    MUST(bind(s, (void *)&at, sizeof at) == 0);
    MUST((c = socket(AF_UNIX, type, 0)) >= 0);
    if (type != SOCK_DGRAM) MUST(listen(s, 5) == 0);
    MUST(connect(c, (void *)&at, sizeof at) == 0);
    a = s;
    if (type != SOCK_DGRAM) MUST((a = accept4(s, 0, 0, SOCK_CLOEXEC)) >= 0);
    MUST(send(c, "hello", 5, 0) == 5);
    MUST(recv(a, g_b, 100, 0) == 5);
    return 0;
}
static int s_unix_stream(void) { return unix_of(SOCK_STREAM); }
static int s_unix_dgram(void) { return unix_of(SOCK_DGRAM); }
static int s_unix_packet(void) { return unix_of(SOCK_SEQPACKET); }
static int s_hands(void) { /* descriptors that go through a socket */
    int p[2], f[20];
    char room[CMSG_SPACE(sizeof f)];
    struct iovec v = {g_a, 3000};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = room, .msg_controllen = sizeof room};
    fill(g_a, 3000, 4);
    MUST(socketpair(AF_UNIX, SOCK_STREAM, 0, p) == 0);
    for (int i = 0; i < 20; i++) MUST((f[i] = memfd_create("x", 0)) >= 0);
    arm();
    memset(room, 0, sizeof room);
    struct cmsghdr *const h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET, h->cmsg_type = SCM_RIGHTS, h->cmsg_len = CMSG_LEN(sizeof f);
    memcpy(CMSG_DATA(h), f, sizeof f);
    MUST(sendmsg(p[0], &m, 0) == 3000);
    memset(room, 0, sizeof room);
    v.iov_base = g_b;
    m.msg_controllen = sizeof room;
    MUST(recvmsg(p[1], &m, 0) == 3000 && !memcmp(g_a, g_b, 3000));
    MUST(CMSG_FIRSTHDR(&m)->cmsg_len == CMSG_LEN(sizeof f) && (m.msg_flags & MSG_CTRUNC) == 0);
    memcpy(f, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof f);
    for (int i = 0; i < 20; i++) MUST(fcntl(f[i], F_GETFD) == 0);
    return 0;
}
static int s_tcp(void) {
    int s, c, a;
    const int one = 1;
    const struct linger none = {1, 0};
    struct sockaddr_in at = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
    socklen_t n = sizeof at;
    fill(g_a, 50000, 5);
    arm();
    MUST((s = socket(AF_INET, SOCK_STREAM, 0)) >= 0);
    MUST(bind(s, (void *)&at, sizeof at) == 0);
    MUST(listen(s, 5) == 0);
    MUST(getsockname(s, (void *)&at, &n) == 0);
    MUST((c = socket(AF_INET, SOCK_STREAM, 0)) >= 0);
    MUST(setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) == 0);
    MUST(connect(c, (void *)&at, sizeof at) == 0);
    MUST((a = accept(s, 0, 0)) >= 0);
    MUST(send(c, g_a, 50000, 0) == 50000);
    MUST(recv(a, g_b, 50000, MSG_WAITALL) == 50000 && !memcmp(g_a, g_b, 50000));
    MUST(setsockopt(c, SOL_SOCKET, SO_LINGER, &none, sizeof none) == 0); /* (nothing is to stay behind) */
    MUST(close(c) == 0);
    return 0;
}
static int s_udp(void) {
    int s, c;
    struct sockaddr_in at = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
    socklen_t n = sizeof at;
    fill(g_a, 30000, 6);
    arm();
    MUST((s = socket(AF_INET, SOCK_DGRAM, 0)) >= 0);
    MUST(bind(s, (void *)&at, sizeof at) == 0);
    MUST(getsockname(s, (void *)&at, &n) == 0);
    MUST((c = socket(AF_INET6, SOCK_DGRAM, 0)) >= 0);
    MUST(close(c) == 0);
    MUST((c = socket(AF_INET, SOCK_DGRAM, 0)) >= 0);
    MUST(sendto(c, g_a, 30000, 0, (void *)&at, sizeof at) == 30000);
    MUST(recv(s, g_b, sizeof g_b, MSG_DONTWAIT) == 30000 && !memcmp(g_a, g_b, 30000));
    return 0;
}
static int s_netlink(void) {
    struct { struct nlmsghdr h; struct ifinfomsg i; } ask = {{sizeof ask, RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, 1, 0}, {AF_UNSPEC}};
    struct ifconf c = {sizeof g_b, {g_b}};
    int s, u;
    arm();
    MUST((s = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)) >= 0);
    MUST(send(s, &ask, sizeof ask, 0) == sizeof ask);
    MUST(recv(s, g_b, sizeof g_b, 0) > 100);
    MUST((u = socket(AF_INET, SOCK_DGRAM, 0)) >= 0);
    MUST(ioctl(u, SIOCGIFCONF, &c) == 0 && c.ifc_len > 0);
    return 0;
}
static int event_from(int i) { /* an event, or word that some have been lost (Linux: the same) */
    const struct inotify_event *const e = (const void *)g_b;
    const long n = read(i, g_b, 1000);
    return n == 32 || (n == 16 && e->wd == -1 && e->mask == IN_Q_OVERFLOW);
}
static int s_events(void) {
    int e, v, t, g, i, p[2];
    struct epoll_event w = {EPOLLIN, {.fd = 7}}, got[4];
    const struct itimerspec at = {{0, 0}, {0, 1000}};
    const uint64_t one = 1;
    uint64_t back;
    sigset_t m;
    sigemptyset(&m);
    sigaddset(&m, SIGUSR1);
    MUST(sigprocmask(SIG_BLOCK, &m, 0) == 0);
    arm();
    MUST((e = epoll_create1(0)) >= 0);
    MUST((v = eventfd(0, 0)) >= 0);
    MUST((t = timerfd_create(CLOCK_MONOTONIC, 0)) >= 0);
    MUST((g = signalfd(-1, &m, 0)) >= 0);
    MUST((i = inotify_init1(0)) >= 0);
    MUST(pipe(p) == 0);
    MUST(epoll_ctl(e, EPOLL_CTL_ADD, v, &w) == 0);
    MUST(epoll_ctl(e, EPOLL_CTL_ADD, t, &w) == 0);
    MUST(epoll_ctl(e, EPOLL_CTL_ADD, g, &w) == 0);
    MUST(epoll_ctl(e, EPOLL_CTL_ADD, i, &w) == 0);
    MUST(epoll_ctl(e, EPOLL_CTL_ADD, p[0], &w) == 0);
    MUST(write(v, &one, 8) == 8);
    MUST(epoll_wait(e, got, 4, 1000) == 1);
    MUST(read(v, &back, 8) == 8 && back == 1);
    MUST(timerfd_settime(t, 0, &at, 0) == 0);
    MUST(read(t, &back, 8) == 8 && back == 1);
    MUST(inotify_add_watch(i, MEM, IN_CREATE | IN_DELETE) == 1);
    const int f = open(MEM "/n", O_RDWR | O_CREAT, 0600);
    MUST(f >= 0);
    MUST(event_from(i));
    MUST(unlink(MEM "/n") == 0);
    MUST(event_from(i));
    MUST(inotify_rm_watch(i, 1) == 0);
    MUST(kill(getpid(), SIGUSR1) == 0);
    MUST(read(g, g_b, 128) == 128);
    return 0;
}
static int s_polls(void) {
    static struct pollfd p[300];
    int v;
    fd_set r;
    struct timeval none = {0, 0};
    MUST((v = eventfd(1, 0)) >= 0);
    for (int i = 0; i < 300; i++) p[i] = (struct pollfd){v, POLLIN, 0};
    arm();
    MUST(poll(p, 300, 0) == 300);
    FD_ZERO(&r);
    FD_SET(v, &r);
    MUST(select(v + 1, &r, 0, 0, &none) == 1);
    MUST(read(v, g_b, 8) == 8);
    MUST(poll(p, 300, 2) == 0);
    return 0;
}
static int s_memory(void) {
    arm();
    char *p, *q;
    MUST((p = mmap(0, MB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)) != MAP_FAILED);
    for (long i = 0; i < MB; i += PAGE) p[i] = (char)(i / PAGE);
    MUST(mprotect(p + 10 * PAGE, 5 * PAGE, PROT_READ) == 0);
    MUST(mprotect(p + 20 * PAGE, 5 * PAGE, PROT_NONE) == 0);
    MUST(munmap(p + 40 * PAGE, PAGE) == 0);
    MUST(madvise(p + 50 * PAGE, 3 * PAGE, MADV_DONTNEED) == 0);
    MUST(p[50 * PAGE] == 0 && p[39 * PAGE] == 39 && p[10 * PAGE] == 10);
    MUST((q = mremap(p + 100 * PAGE, 10 * PAGE, 3 * MB, MREMAP_MAYMOVE)) != MAP_FAILED);
    MUST(q[0] == 100 && q[9 * PAGE] == 109 && q[2 * MB] == 0);
    MUST(mlock(q, 20 * PAGE) == 0);
    unsigned char in[20];
    MUST(mincore(q, 20 * PAGE, in) == 0 && in[19] == 1);
    MUST(munlock(q, 20 * PAGE) == 0);
    MUST((p = mmap(0, 4 * MB, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0)) != MAP_FAILED);
    MUST(munmap(p, 4 * MB) == 0);
    const long end = syscall(SYS_brk, 0);
    MUST(syscall(SYS_brk, end + 100000) == end + 100000);
    ((char *)end)[90000] = 1;
    return 0;
}
static int map_in(const char *d) {
    char a[100];
    int f;
    char *p, *q;
    snprintf(a, sizeof a, "%s/a", d);
    fill(g_a, 100000, 7);
    MUST((f = a_file(a, 0)) >= 0 && write(f, g_a, 100000) == 100000);
    arm();
    MUST((p = mmap(0, 100000, PROT_READ | PROT_WRITE, MAP_PRIVATE, f, 0)) != MAP_FAILED);
    MUST((q = mmap(0, 100000, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0)) != MAP_FAILED);
    MUST(!memcmp(p, g_a, 100000));
    q[70000] ^= 1;
    MUST(p[70000] == q[70000]);
    p[70000] ^= 1;
    MUST(p[70000] != q[70000]);
    MUST(msync(q, 100000, MS_SYNC) == 0);
    MUST(pread(f, g_b, 100000, 0) == 100000 && g_b[70000] == (g_a[70000] ^ 1));
    MUST(ftruncate(f, 50000) == 0);
    MUST(munmap(p, 100000) == 0 && munmap(q, 100000) == 0);
    return 0;
}
static int s_maps(void) { return map_in(DISK); }
static int s_maps_mem(void) { return map_in(MEM); }
static int s_children(void) {
    int st;
    pid_t p;
    arm();
    MUST((p = fork()) >= 0);
    if (p == 0) _exit(7);
    MUST(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 7);
    MUST((p = vfork()) >= 0);
    if (p == 0) _exit(8);
    MUST(waitpid(p, &st, 0) == p && WEXITSTATUS(st) == 8);
    return 0;
}
static void *thread_of(void *x) { return (char *)x + 1; }
static int s_threads(void) {
    pthread_t t[3];
    void *r;
    arm();
    for (long i = 0; i < 3; i++) MUST((errno = pthread_create(&t[i], 0, thread_of, (void *)i)) == 0);
    for (long i = 0; i < 3; i++) MUST(pthread_join(t[i], &r) == 0 && r == (void *)(i + 1));
    return 0;
}
static int s_exec(void) { /* (the other side: run()) */
    int p[2], st;
    long said_[2] = {-1, -1};
    char n[30], *argv[40] = {"hungry", "--run", n, 0};
    MUST(pipe(p) == 0);
    snprintf(n, sizeof n, "%d", p[1]);
    for (int i = 3; i < 39; i++) argv[i] = g_a + 5000 * (i - 3), memset(argv[i], 'a', 4999), argv[i][4999] = 0;
    const pid_t c = fork();
    MUST(c >= 0);
    if (c == 0) {
        arm();
        execve("/proc/self/exe", argv, environ);
        const long e[2] = {-errno, 0};
        disarm();
        _exit(write(p[1], e, sizeof e) != sizeof e);
    }
    close(p[1]);
    const long r = read(p[0], said_, sizeof said_);
    MUST(waitpid(c, &st, 0) == c && st == 0);
    MUST(r == sizeof said_);
    if (said_[0] < 0) errno = (int)-said_[0];
    if (said_[0] < 0) { atomic_store(&S->asked, 0); atomic_store(&S->where, __LINE__); atomic_store(&S->error, errno); return -1; }
    atomic_store(&S->asked, said_[0]);
    return said_[1] == 36 * 4999 ? 1 : -1; /* 1: S->asked is known already */
}
static int run(int argc, char **argv) {
    const long asked = prctl(IDHD, 0, 0, 0, 0);
    long e[2] = {asked, 0};
    if (argv[2][0] == '/') argc--, argv++; /* (as a script it has its own name first) */
    for (int i = 3; i < argc; i++) e[1] += (long)strlen(argv[i]);
    return write(atoi(argv[2]), e, sizeof e) != sizeof e;
}
static volatile int g_struck;
static void handler(int s) { g_struck += s; }
static int s_signals(void) {
    const struct sigaction a = {.sa_handler = handler};
    const struct itimerval soon = {{0, 0}, {0, 1000}};
    struct sigevent v = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGRTMIN + 1};
    const struct itimerspec at = {{0, 0}, {0, 1000}};
    siginfo_t info;
    sigset_t m;
    timer_t t;
    const stack_t st = {.ss_sp = g_a, .ss_size = 65536};
    sigemptyset(&m);
    sigaddset(&m, SIGRTMIN + 1);
    arm();
    MUST(sigaction(SIGUSR1, &a, 0) == 0);
    MUST(sigaltstack(&st, 0) == 0);
    MUST(raise(SIGUSR1) == 0 && g_struck == SIGUSR1);
    MUST(sigprocmask(SIG_BLOCK, &m, 0) == 0);
    for (int i = 0; i < 20; i++) MUST(sigqueue(getpid(), SIGRTMIN + 1, (union sigval){.sival_int = i}) == 0);
    for (int i = 0; i < 20; i++) MUST(sigwaitinfo(&m, &info) == SIGRTMIN + 1 && info.si_value.sival_int == i);
    MUST(timer_create(CLOCK_MONOTONIC, &v, &t) == 0);
    MUST(timer_settime(t, 0, &at, 0) == 0);
    MUST(sigwaitinfo(&m, &info) == SIGRTMIN + 1 && info.si_code == SI_TIMER);
    MUST(timer_delete(t) == 0);
    MUST(sigaction(SIGALRM, &a, 0) == 0);
    MUST(setitimer(ITIMER_REAL, &soon, 0) == 0);
    while (g_struck != SIGUSR1 + SIGALRM) nap(500);
    return 0;
}
static int s_locks(void) {
    struct flock l = {F_WRLCK, SEEK_SET, 0, 100}, m = {F_UNLCK, SEEK_SET, 40, 10};
    int f, g;
    MUST((f = a_file(MEM "/a", 0)) >= 0 && (g = open(MEM "/a", O_RDWR)) >= 0);
    arm();
    MUST(fcntl(f, F_SETLK, &l) == 0);
    MUST(fcntl(f, F_SETLK, &m) == 0);
    m.l_type = F_RDLCK, m.l_start = 200;
    MUST(fcntl(g, F_OFD_SETLK, &m) == 0);
    MUST(fcntl(f, F_GETLK, &l) == 0);
    MUST(flock(f, LOCK_EX) == 0);
    MUST(flock(g, LOCK_SH | LOCK_NB) == -1 && errno == EWOULDBLOCK);
    MUST(flock(f, LOCK_UN) == 0);
    return 0;
}
static int s_sysv(void) {
    struct sembuf up[2] = {{0, 1, SEM_UNDO}, {1, 2, 0}};
    struct { long type; char text[3000]; } m = {5, "x"};
    int s, q, h;
    char *p;
    arm();
    MUST((s = semget(IPC_PRIVATE, 5, 0600)) >= 0);
    MUST(semop(s, up, 2) == 0);
    MUST(semctl(s, 1, GETVAL) == 2);
    MUST(semctl(s, 0, IPC_RMID) == 0);
    MUST((q = msgget(IPC_PRIVATE, 0600)) >= 0);
    MUST(msgsnd(q, &m, 3000, 0) == 0);
    MUST(msgrcv(q, &m, 3000, 0, 0) == 3000);
    MUST(msgctl(q, IPC_RMID, 0) == 0);
    MUST((h = shmget(IPC_PRIVATE, 50000, 0600)) >= 0);
    MUST((p = shmat(h, 0, 0)) != (void *)-1);
    MUST(shmctl(h, IPC_RMID, 0) == 0);
    memset(p, 1, 50000);
    MUST(shmdt(p) == 0);
    return 0;
}
static int s_terminal(void) {
    int m, s;
    struct winsize w = {10, 20, 0, 0};
    arm();
    MUST(openpty(&m, &s, 0, 0, &w) == 0);
    MUST(write(m, "hello\n", 6) == 6);
    MUST(read(s, g_b, 100) == 6);
    MUST(write(s, "x", 1) == 1);
    MUST(read(m, g_b, 100) > 0);
    MUST(ioctl(s, TIOCGWINSZ, &w) == 0 && w.ws_col == 20);
    /* No number is free for the other side: then that has not been opened, and the master does not hear that nobody has it any more. */
    const int bare = open("/dev/ptmx", O_RDWR | O_NOCTTY), off = 0;
    struct rlimit l, none;
    struct pollfd at = {bare, POLLIN, 0};
    MUST(bare >= 0 && ioctl(bare, TIOCSPTLCK, &off) == 0 && getrlimit(RLIMIT_NOFILE, &l) == 0);
    none = l, none.rlim_cur = 0;
    MUST(setrlimit(RLIMIT_NOFILE, &none) == 0);
    const int r = ioctl(bare, TIOCGPTPEER, O_RDWR | O_NOCTTY), e = errno;
    MUST(setrlimit(RLIMIT_NOFILE, &l) == 0);
    MUST(r == -1 && e == EMFILE && poll(&at, 1, 0) == 0);
    const int peer = ioctl(bare, TIOCGPTPEER, O_RDWR | O_NOCTTY);
    MUST(peer >= 0);
    MUST(close(peer) == 0 && poll(&at, 1, 0) == 1 && (at.revents & POLLHUP) != 0);
    return 0;
}
static int s_spaces(void) { /* namespaces and mounts */
    char b[100];
    arm();
    MUST(unshare(CLONE_NEWNS) == 0);
    MUST(mkdir(MEM "/m", 0755) == 0 && mkdir(MEM "/o", 0755) == 0);
    MUST(mount("t", MEM "/m", "tmpfs", 0, "size=1m") == 0);
    MUST(mount(MEM "/m", MEM "/o", 0, MS_BIND, 0) == 0);
    MUST(umount(MEM "/o") == 0);
    MUST(umount(MEM "/m") == 0);
    MUST(unshare(CLONE_NEWIPC) == 0);
    MUST(gethostname(b, sizeof b) == 0); /* (of UTS and user namespaces there are only 31 for as long as the machine runs) */
    MUST(unshare(CLONE_NEWNET) == 0);
    int s;
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    MUST((s = socket(AF_INET, SOCK_DGRAM, 0)) >= 0);
    MUST(ioctl(s, SIOCSIFFLAGS, &r) == 0);
    MUST(unshare(CLONE_FS | CLONE_FILES) == 0);
    MUST(unshare(CLONE_NEWPID) == 0);
    const pid_t p = fork();
    MUST(p >= 0);
    if (p == 0) _exit(getpid() != 1);
    int st;
    MUST(waitpid(p, &st, 0) == p && st == 0);
    return 0;
}
static int s_first(void) { /* the first one in a new namespace, just when the table of numbers around it needs another piece */
    pid_t p;
    int st;
    do {
        p = fork();
        if (p == 0) _exit(0);
        MUST(p > 0 && waitpid(p, &st, 0) == p);
    } while (p % 64 != 63);
    arm();
    MUST(unshare(CLONE_NEWPID) == 0);
    MUST((p = fork()) >= 0);
    if (p == 0) _exit(getpid() != 1);
    MUST(waitpid(p, &st, 0) == p && st == 0);
    return 0;
}
static int s_self(void) {
    const struct rlimit l = {500, 1000};
    gid_t g[20];
    for (int i = 0; i < 20; i++) g[i] = (gid_t)(100 + i);
    arm();
    MUST(setsid() > 0 || errno == EPERM);
    MUST(setgroups(20, g) == 0);
    MUST(getgroups(20, g) == 20);
    MUST(setrlimit(RLIMIT_NOFILE, &l) == 0);
    MUST(prctl(PR_SET_NAME, "quiet") == 0);
    MUST(setpriority(PRIO_PROCESS, 0, 3) == 0);
    disarm(); /* (nobody else may) */
    MUST(setresgid(1000, 1000, 1000) == 0);
    MUST(setresuid(1000, 1000, 1000) == 0);
    return 1;
}
static int s_numbers(void) { /* a large table of descriptors */
    int f;
    MUST((f = eventfd(0, 0)) >= 0);
    arm();
    MUST(dup2(f, 1000) == 1000);
    MUST(fcntl(f, F_DUPFD, 600) == 600);
    MUST(dup(f) >= 0);
    const pid_t p = fork();
    MUST(p >= 0);
    if (p == 0) _exit(fcntl(1000, F_GETFD) != 0);
    int st;
    MUST(waitpid(p, &st, 0) == p && st == 0);
    MUST(syscall(SYS_close_range, 500, 2000, 0) == 0);
    return 0;
}
static int s_vectors(void) {
    static struct iovec v[1024], w[1024];
    static struct mmsghdr m[50];
    int f, p[2];
    fill(g_a, 102400, 8);
    for (int i = 0; i < 1024; i++) v[i] = (struct iovec){g_a + 100 * i, 100}, w[i] = (struct iovec){g_b + 100 * i, 100};
    MUST((f = a_file(MEM "/a", 0)) >= 0);
    MUST(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, p) == 0);
    arm();
    MUST(writev(f, v, 1024) == 102400);
    MUST(preadv(f, w, 1024, 0) == 102400 && !memcmp(g_a, g_b, 102400));
    for (int i = 0; i < 8; i++) m[i].msg_hdr = (struct msghdr){.msg_iov = v + 10 * i, .msg_iovlen = 10};
    MUST(sendmmsg(p[0], m, 8, 0) == 8);
    for (int i = 0; i < 8; i++) m[i].msg_hdr = (struct msghdr){.msg_iov = w + 10 * i, .msg_iovlen = 10};
    MUST(recvmmsg(p[1], m, 8, 0, 0) == 8 && m[7].msg_len == 1000);
    return 0;
}
static int s_words(void) { /* futexes, private and shared */
    const struct timespec soon = {0, 200000};
    int *const w = mmap(0, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    static int mine;
    MUST(w != MAP_FAILED);
    arm();
    MUST(syscall(SYS_futex, w, FUTEX_WAIT, 0, &soon, 0, 0) == -1 && errno == ETIMEDOUT);
    MUST(syscall(SYS_futex, &mine, FUTEX_WAIT_PRIVATE, 0, &soon, 0, 0) == -1 && errno == ETIMEDOUT);
    MUST(syscall(SYS_futex, w, FUTEX_WAIT, 1, &soon, 0, 0) == -1 && errno == EAGAIN);
    MUST(syscall(SYS_futex, w, FUTEX_WAKE, 1, 0, 0, 0) == 0);
    return 0;
}
static int s_tracer(void) {
    int st;
    const pid_t p = fork();
    MUST(p >= 0);
    if (p == 0) for (;;) pause();
    arm();
    MUST(ptrace(PTRACE_ATTACH, p, 0, 0) == 0);
    MUST(waitpid(p, &st, 0) == p && WIFSTOPPED(st));
    errno = 0;
    const long word = ptrace(PTRACE_PEEKDATA, p, &g_n, 0);
    const int e = errno; /* (MUST() sets it to 0 first) */
    MUST(e == 0 && word == g_n);
    MUST(ptrace(PTRACE_POKEDATA, p, &g_n, 5) == 0);
    MUST(ptrace(PTRACE_CONT, p, 0, 0) == 0);
    MUST(kill(p, SIGKILL) == 0);
    MUST(waitpid(p, &st, 0) == p && killed(st));
    return 0;
}
static int s_list_long(void) { /* a directory whose table has to grow */
    char name[100];
    int f;
    MUST(mkdir(MEM "/l", 0755) == 0);
    arm();
    for (int i = 0; i < 140; i++) { snprintf(name, sizeof name, MEM "/l/%d", i); MUST((f = a_file(name, 0)) >= 0 && close(f) == 0); }
    for (int i = 0; i < 140; i++) { snprintf(name, sizeof name, MEM "/l/%d", i); MUST(unlink(name) == 0); }
    MUST(rmdir(MEM "/l") == 0);
    return 0;
}
static int s_far(void) { /* a file whose tree has to grow */
    int f;
    MUST((f = a_file(MEM "/a", 0)) >= 0);
    MUST(write(f, "a", 1) == 1);
    arm();
    for (long at = 1000000; at < 1L << 42; at *= 40) MUST(pwrite(f, "x", 1, at) == 1 && pread(f, g_b, 1, at) == 1 && g_b[0] == 'x');
    MUST(ftruncate(f, 1) == 0);
    MUST(pread(f, g_b, 5, 0) == 1 && g_b[0] == 'a');
    return 0;
}
static int s_split(void) { /* mappings that are cut in two, from all sides */
    char *p, *q;
    arm();
    MUST((p = mmap(0, 100 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)) != MAP_FAILED);
    memset(p, 1, 100 * PAGE);
    MUST(mmap(p + 10 * PAGE, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == p + 10 * PAGE);
    MUST(p[9 * PAGE] == 1 && p[10 * PAGE] == 0 && p[11 * PAGE] == 1);
    MUST((q = mremap(p + 20 * PAGE, 5 * PAGE, 50 * PAGE, MREMAP_MAYMOVE)) != MAP_FAILED && q[4 * PAGE] == 1 && q[5 * PAGE] == 0);
    MUST(mremap(p + 40 * PAGE, 5 * PAGE, 2 * PAGE, 0) == p + 40 * PAGE);
    MUST(mremap(p + 60 * PAGE, 5 * PAGE, 5 * PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, q + 10 * PAGE) == q + 10 * PAGE && q[14 * PAGE] == 1);
    MUST(mremap(p + 70 * PAGE, 5 * PAGE, 5 * PAGE, MREMAP_MAYMOVE | MREMAP_DONTUNMAP) != MAP_FAILED);
    MUST(madvise(p + 80 * PAGE, PAGE, MADV_DONTFORK) == 0);
    MUST(munmap(p + 90 * PAGE, PAGE) == 0);
    const long end = syscall(SYS_brk, 0);
    MUST(syscall(SYS_brk, end + 9 * PAGE) == end + 9 * PAGE);
    MUST(mprotect((void *)((end + 2 * PAGE) & -PAGE), PAGE, PROT_READ) == 0);
    MUST(syscall(SYS_brk, end + 12 * PAGE) == end + 12 * PAGE);
    MUST(syscall(SYS_brk, end) == end);
    return 0;
}
static void *runs(void *x) { /* (another thread than the first: the trial is this one's) */
    arm();
    execve("/proc/self/exe", x, environ);
    _exit(8);
}
static int exec_of(int how) {
    int p[2], st;
    long said_[2] = {-1, -1};
    char n[30], *argv[] = {how == 1 ? MEM "/script" : "hungry", how == 1 ? n : "--run", how == 1 ? "abcdef" : n, how == 1 ? 0 : "abcdef", 0};
    MUST(pipe(p) == 0);
    snprintf(n, sizeof n, "%d", p[1]);
    if (how == 1) {
        const int f = open(MEM "/script", O_WRONLY | O_CREAT | O_EXCL, 0755);
        MUST(f >= 0 && write(f, "#!/bin/hungry --run\n", 20) == 20 && close(f) == 0);
    }
    const pid_t c = fork();
    MUST(c >= 0);
    if (c == 0) {
        pthread_t t;
        if (how == 2) for (pthread_create(&t, 0, runs, argv);;) pause();
        arm();
        execve(argv[0], argv, environ);
        const long e[2] = {-errno, 0};
        disarm();
        _exit(write(p[1], e, sizeof e) != sizeof e);
    }
    close(p[1]);
    const long r = read(p[0], said_, sizeof said_);
    MUST(waitpid(c, &st, 0) == c && st == 0);
    MUST(r == sizeof said_ && said_[0] >= 0 && said_[1] == 6);
    atomic_store(&S->asked, said_[0]);
    return 1;
}
static int s_script(void) { return exec_of(1); }
static int s_exec_beside(void) { return exec_of(2); }
static int s_exec_shared(void) { /* a table of handlers and descriptors that a child has as well */
    int st;
    arm();
    const pid_t c = (pid_t)syscall(SYS_clone, CLONE_FILES | CLONE_FS | SIGCHLD, 0, 0, 0, 0);
    MUST(c >= 0);
    if (c == 0) {
        prctl(IDHD, g_n ? g_n : 1000000000L, 0, 0, 0);
        char *argv[] = {"true", 0};
        execve("/bin/true", argv, environ);
        _exit(9);
    }
    MUST(waitpid(c, &st, 0) == c && st == 0);
    return 0;
}
static int s_sysv_new(void) { /* the first of each kind in a namespace, and waiting */
    struct sembuf ops[20];
    const struct timespec soon = {0, 300000};
    struct { long type; char text[100]; } m = {5, "x"};
    unsigned short v[50] = {1, 2, 3};
    int s, q, h;
    MUST(unshare(CLONE_NEWIPC) == 0);
    arm();
    MUST((s = semget(IPC_PRIVATE, 50, 0600)) >= 0);
    MUST(semctl(s, 0, SETALL, v) == 0);
    MUST(semctl(s, 0, GETALL, v) == 0 && v[2] == 3);
    for (int i = 0; i < 20; i++) ops[i] = (struct sembuf){(unsigned short)i, -5, 0};
    MUST(semtimedop(s, ops, 20, &soon) == -1 && errno == EAGAIN);
    MUST((q = msgget(IPC_PRIVATE, 0600)) >= 0);
    MUST(msgsnd(q, &m, 100, 0) == 0);
    MUST((h = shmget(IPC_PRIVATE, 5000, 0600)) >= 0);
    MUST(shmctl(h, IPC_RMID, 0) == 0 && msgctl(q, IPC_RMID, 0) == 0 && semctl(s, 0, IPC_RMID) == 0);
    return 0;
}
static int s_wide(void) { /* select() with large sets */
    static unsigned long r[64];
    const struct rlimit l = {4000, 4000};
    struct timeval none = {0, 0};
    int v;
    MUST(setrlimit(RLIMIT_NOFILE, &l) == 0);
    MUST((v = eventfd(1, 0)) >= 0 && dup2(v, 3000) == 3000);
    arm();
    r[3000 / 64] |= 1ul << 3000 % 64;
    MUST(select(3001, (fd_set *)r, 0, 0, &none) == 1 && r[3000 / 64] == 1ul << 3000 % 64);
    return 0;
}
static int s_account(void) { /* the first things of a user (whoever has the real number; the rights stay) */
    int p[2];
    arm();
    MUST(setresuid(10000 + (uid_t)getpid(), 0, 0) == 0);
    MUST(pipe(p) == 0);
    MUST(inotify_init() >= 0);
    const pid_t c = fork();
    MUST(c >= 0);
    if (c == 0) _exit(0);
    int st;
    MUST(waitpid(c, &st, 0) == c && st == 0);
    return 0;
}
static int s_pieces(void) { /* readv() and writev() where the pieces are kept while it waits */
    uint64_t n[4] = {3, 4, 0, 0};
    struct iovec v[2] = {{n, 8}, {n + 1, 8}}, w[2] = {{n + 2, 4}, {(char *)(n + 2) + 4, 4}};
    struct termios t;
    int e, m, s;
    MUST(openpty(&m, &s, 0, 0, 0) == 0 && tcgetattr(s, &t) == 0);
    cfmakeraw(&t);
    MUST(tcsetattr(s, TCSANOW, &t) == 0);
    arm();
    MUST((e = eventfd(0, 0)) >= 0);
    MUST(writev(e, v, 2) == 16);
    MUST(readv(e, w, 2) == 8 && n[2] == 7);
    MUST(write(m, "abcdef", 6) == 6);
    MUST(readv(s, w, 2) == 6 && !memcmp(n + 2, "abcdef", 6));
    return 0;
}
static int peek_of(int type) { /* descriptors that are looked at and stay */
    int p[2], f[2], got[2];
    char room[CMSG_SPACE(sizeof f)];
    struct iovec v = {g_b, 100};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = room, .msg_controllen = sizeof room};
    MUST(socketpair(AF_UNIX, type, 0, p) == 0 && pipe(f) == 0);
    memset(room, 0, sizeof room);
    struct cmsghdr *const h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET, h->cmsg_type = SCM_RIGHTS, h->cmsg_len = CMSG_LEN(sizeof f);
    memcpy(CMSG_DATA(h), f, sizeof f);
    arm();
    MUST(sendmsg(p[0], &m, 0) == 100);
    for (int i = 0; i < 2; i++) {
        memset(room, 0, sizeof room);
        m.msg_controllen = sizeof room;
        MUST(recvmsg(p[1], &m, i == 0 ? MSG_PEEK : 0) == 100);
        MUST(CMSG_FIRSTHDR(&m) && CMSG_FIRSTHDR(&m)->cmsg_len == CMSG_LEN(sizeof f) && (m.msg_flags & MSG_CTRUNC) == 0);
        memcpy(got, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof got);
        MUST(write(got[1], "x", 1) == 1 && read(got[0], room, 1) == 1);
    }
    return 0;
}
static int s_peek(void) { return peek_of(SOCK_DGRAM); }
static int s_peek_stream(void) { return peek_of(SOCK_STREAM); }
static int s_parts(void) { /* a datagram that comes in two pieces */
    struct { unsigned char ip[20]; unsigned char data[1480]; } a = {{0x45, 0, 0, 0, 0, 0, 0x20, 0, 64, 17, 0, 0, 127, 0, 0, 1, 127, 0, 0, 1}, {0}}, b = a;
    struct sockaddr_in at = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
    socklen_t n = sizeof at;
    int r, s;
    fill(g_a, 2000, 4);
    MUST((s = socket(AF_INET, SOCK_DGRAM, 0)) >= 0);
    MUST(bind(s, (void *)&at, sizeof at) == 0 && getsockname(s, (void *)&at, &n) == 0);
    const unsigned char head[8] = {0, 9, (unsigned char)(ntohs(at.sin_port) >> 8), (unsigned char)ntohs(at.sin_port), 2008 >> 8, 2008 & 255, 0, 0};
    memcpy(a.data, head, 8), memcpy(a.data + 8, g_a, 1472), memcpy(b.data, g_a + 1472, 528);
    b.ip[6] = 0, b.ip[7] = 185;
    arm();
    MUST((r = socket(AF_INET, SOCK_RAW, IPPROTO_RAW)) >= 0);
    for (int i = 0; ; i++) { /* (one that finds no memory on its way is lost) */
        a.ip[4] = b.ip[4] = (unsigned char)getpid(), a.ip[5] = b.ip[5] = (unsigned char)i;
        MUST(i < 5 && sendto(r, &a, 1500, 0, (void *)&at, sizeof at) == 1500);
        MUST(sendto(r, &b, 548, 0, (void *)&at, sizeof at) == 548);
        const long got = recv(s, g_b, sizeof g_b, MSG_DONTWAIT);
        const int why = errno; /* (MUST() sets it to 0 first) */
        if (got == 2000) break;
        MUST(got == -1 && why == EAGAIN);
    }
    MUST(!memcmp(g_a, g_b, 2000));
    return 0;
}
static int s_core(void) { /* the file that is left of a program */
    struct stat st;
    int how;
    MUST(chdir(MEM) == 0);
    const struct rlimit l = {RLIM_INFINITY, RLIM_INFINITY};
    MUST(setrlimit(RLIMIT_CORE, &l) == 0);
    const pid_t c = fork();
    MUST(c >= 0);
    if (c == 0) { arm(); abort(); }
    MUST(waitpid(c, &how, 0) == c && WIFSIGNALED(how) && WTERMSIG(how) == SIGABRT);
    disarm();
    MUST(WCOREDUMP(how) && stat("core", &st) == 0 && st.st_size > 1000);
    MUST(chdir("/") == 0);
    return 1;
}
static int s_net(void) { /* links, routes, groups, and datagrams in pieces */
    struct ifreq r = {.ifr_name = "lo", .ifr_flags = IFF_UP | IFF_RUNNING};
    struct { struct nlmsghdr h; struct rtmsg r; struct rtattr a; struct in_addr to; struct rtattr b; int by; } way = {
        {sizeof way, RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK, 1, 0},
        {.rtm_family = AF_INET, .rtm_dst_len = 24, .rtm_table = RT_TABLE_MAIN, .rtm_protocol = RTPROT_BOOT, .rtm_scope = RT_SCOPE_LINK, .rtm_type = RTN_UNICAST},
        {8, RTA_DST}, {htonl(0x0a090800)}, {8, RTA_OIF}, 1};
    struct sockaddr_in at = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
    struct ip_mreq in = {{htonl(0xe0010203)}, {htonl(INADDR_LOOPBACK)}};
    socklen_t n = sizeof at;
    int s, k;
    fill(g_a, 30000, 9);
    arm();
    MUST(unshare(CLONE_NEWNET) == 0);
    MUST((s = socket(AF_INET, SOCK_DGRAM, 0)) >= 0);
    MUST(ioctl(s, SIOCSIFFLAGS, &r) == 0);
    r.ifr_mtu = 1500;
    MUST(ioctl(s, SIOCSIFMTU, &r) == 0);
    MUST((k = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)) >= 0);
    MUST(send(k, &way, sizeof way, 0) == sizeof way);
    MUST(recv(k, g_b, sizeof g_b, 0) >= 36 && *(int *)(g_b + 16) == 0);
    MUST(bind(s, (void *)&at, sizeof at) == 0);
    MUST(getsockname(s, (void *)&at, &n) == 0);
    MUST(setsockopt(s, IPPROTO_IP, IP_ADD_MEMBERSHIP, &in, sizeof in) == 0);
    for (int i = 0; ; i++) { /* (a datagram of which a piece finds no memory on its way is lost: UDP) */
        MUST(i < 5 && sendto(s, g_a, 30000, 0, (void *)&at, sizeof at) == 30000);
        const long got = recv(s, g_b, sizeof g_b, MSG_DONTWAIT);
        const int why = errno;
        if (got == 30000) break;
        MUST(got == -1 && why == EAGAIN);
    }
    MUST(!memcmp(g_a, g_b, 30000));
    way.h.nlmsg_type = RTM_DELROUTE;
    MUST(send(k, &way, sizeof way, 0) == sizeof way);
    MUST(recv(k, g_b, sizeof g_b, 0) >= 36 && *(int *)(g_b + 16) == 0);
    return 0;
}
static char *put_attr(char *to, int type, const void *what, int n) {
    const struct rtattr a = {(unsigned short)(4 + n), (unsigned short)type};
    memcpy(to, &a, 4);
    memcpy(to + 4, what, (size_t)n);
    return to + ((4 + n + 3) & ~3);
}
static int told_by(int k, int seq) { /* the answer to a request, behind news that may be missing (Linux: the same) */
    for (;;) {
        const long n = recv(k, g_b, sizeof g_b, 0);
        if (n < 0 && errno == ENOBUFS) continue;
        if (n < 36) return -1000;
        const struct nlmsghdr *const h = (const void *)g_b;
        if (h->nlmsg_type == NLMSG_ERROR && (int)h->nlmsg_seq == seq) return *(int *)(g_b + 16);
    }
}
static int s_pair(void) { /* two links that belong together, their addresses, ways and neighbours, and somebody who listens */
    struct { struct nlmsghdr h; struct ifinfomsg i; char more[100]; } l = {{0, RTM_NEWLINK, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK, 1, 0}, {.ifi_flags = IFF_UP, .ifi_change = IFF_UP}, {0}};
    struct { struct nlmsghdr h; struct ndmsg n; char more[40]; } b = {{0, RTM_NEWNEIGH, NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK, 2, 0}, {.ndm_family = AF_INET, .ndm_state = NUD_PERMANENT}, {0}};
    struct sockaddr_nl at = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE};
    struct sockaddr_in to = {AF_INET, htons(9), {htonl(0x0a010103)}};
    struct ifreq r = {.ifr_name = "one"};
    struct sockaddr_in *const mine = (void *)&r.ifr_addr;
    const struct in_addr there = {htonl(0x0a010102)};
    char in[30], *e;
    int k, s;
    e = put_attr(in, 1 /* IFLA_INFO_KIND */, "veth", 5);
    char *end = put_attr(l.more, IFLA_IFNAME, "one", 4);
    end = put_attr(end, IFLA_LINKINFO, in, (int)(e - in));
    l.h.nlmsg_len = (unsigned)(end - (char *)&l);
    end = put_attr(b.more, NDA_DST, &there, 4);
    end = put_attr(end, NDA_LLADDR, "\2\0\0\0\0\7", 6);
    b.h.nlmsg_len = (unsigned)(end - (char *)&b);
    arm();
    MUST(unshare(CLONE_NEWNET) == 0);
    MUST((k = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)) >= 0);
    MUST(bind(k, (void *)&at, sizeof at) == 0);
    MUST(send(k, &l, l.h.nlmsg_len, 0) == (long)l.h.nlmsg_len);
    MUST(told_by(k, 1) == 0);
    MUST((s = socket(AF_INET, SOCK_DGRAM, 0)) >= 0);
    *mine = (struct sockaddr_in){AF_INET, 0, {htonl(0x0a010101)}};
    MUST(ioctl(s, SIOCSIFADDR, &r) == 0);
    *mine = (struct sockaddr_in){AF_INET, 0, {htonl(0xffffff00)}};
    MUST(ioctl(s, SIOCSIFNETMASK, &r) == 0);
    memcpy(r.ifr_name, "veth0", 6);
    r.ifr_flags = IFF_UP;
    MUST(ioctl(s, SIOCSIFFLAGS, &r) == 0);
    memcpy(r.ifr_name, "one", 4);
    MUST(ioctl(s, SIOCGIFINDEX, &r) == 0);
    b.n.ndm_ifindex = r.ifr_ifindex;
    MUST(send(k, &b, b.h.nlmsg_len, 0) == (long)b.h.nlmsg_len);
    MUST(told_by(k, 2) == 0);
    MUST(sendto(s, "x", 1, 0, (void *)&to, sizeof to) == 1); /* (to nobody: there is a way) */
    r.ifr_flags = 0;
    MUST(ioctl(s, SIOCSIFFLAGS, &r) == 0);
    MUST(sendto(s, "x", 1, 0, (void *)&to, sizeof to) == -1 && errno == ENETUNREACH);
    r.ifr_flags = IFF_UP;
    MUST(ioctl(s, SIOCSIFFLAGS, &r) == 0);
    MUST(sendto(s, "x", 1, 0, (void *)&to, sizeof to) == 1);
    l.h.nlmsg_type = RTM_DELLINK, l.h.nlmsg_seq = 3;
    MUST(send(k, &l, l.h.nlmsg_len, 0) == (long)l.h.nlmsg_len);
    MUST(told_by(k, 3) == 0);
    memcpy(r.ifr_name, "veth0", 6);
    MUST(ioctl(s, SIOCGIFINDEX, &r) == -1 && errno == ENODEV);
    return 0;
}
static int s_text(void) { /* a long text about oneself */
    char *const p = mmap(0, 400 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    MUST(p != MAP_FAILED);
    for (int i = 0; i < 400; i += 2) MUST(mprotect(p + i * PAGE, PAGE, PROT_READ) == 0);
    arm();
    const char *t = all_of("/proc/self/maps");
    int n = 0;
    for (; *t; t++) n += *t == '\n';
    MUST(n > 400 && n < 420);
    t = all_of("/proc/self/smaps");
    MUST(strlen(t) == sizeof g_text - 1);
    MUST(strlen(all_of("/proc/self/environ")) > 0 && strlen(all_of("/proc/mounts")) > 100);
    return 0;
}
static int s_late(void) { /* TCP over a line on which something is overtaken */
    int s, c, a;
    const int one = 1;
    const struct linger none = {1, 0};
    struct sockaddr_in at = {AF_INET, 0, {htonl(INADDR_LOOPBACK)}};
    socklen_t n = sizeof at;
    fill(g_a, 60000, 5);
    MUST((s = socket(AF_INET, SOCK_STREAM, 0)) >= 0);
    MUST(listen(s, 5) == 0);
    MUST(getsockname(s, (void *)&at, &n) == 0);
    MUST((c = socket(AF_INET, SOCK_STREAM, 0)) >= 0);
    MUST(setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) == 0);
    MUST(connect(c, (void *)&at, sizeof at) == 0);
    MUST((a = accept(s, 0, 0)) >= 0);
    MUST(prctl(IDNT, 0, 0, 200, 7) == 0);
    arm();
    for (int i = 0; i < 20; i++) MUST(send(c, g_a + 3000 * i, 3000, 0) == 3000);
    MUST(recv(a, g_b, 60000, MSG_WAITALL) == 60000 && !memcmp(g_a, g_b, 60000));
    MUST(prctl(IDNT, 0, 0, 0, 1) == 0);
    MUST(setsockopt(c, SOL_SOCKET, SO_LINGER, &none, sizeof none) == 0);
    MUST(close(c) == 0);
    return 0;
}
static int s_seventy(void) { /* a table of numbers that has to grow */
    int st;
    MUST(unshare(CLONE_NEWPID) == 0);
    const pid_t p = fork();
    MUST(p >= 0);
    if (p == 0) {
        for (int i = 0; i < 61; i++) if (fork() == 0) _exit(0);
        prctl(IDHD, g_n ? g_n : 1000000000L, 0, 0, 0);
        for (int i = 0; i < 3; i++) { const pid_t c = fork(); if (c == 0) _exit(0); if (c < 0) _exit(9); }
        atomic_store(&S->asked, prctl(IDHD, 0, 0, 0, 0));
        for (int i = 0; i < 64; i++) if (wait(&st) < 0 || st != 0) _exit(8);
        _exit(0);
    }
    MUST(waitpid(p, &st, 0) == p && st == 0);
    return 1;
}
static int s_group(void) {
    MUST(mkdir(CG, 0755) == 0 || errno == EEXIST);
    arm();
    MUST(mkdir(CG "/a", 0755) == 0);
    MUST(put(CG "/a/pids.max", "100") == 0);
    MUST(put(CG "/a/cgroup.procs", "0") == 0);
    MUST(put("/sys/fs/cgroup/cgroup.procs", "0") == 0);
    MUST(unlink(CG "/a/pids.max") == 0 && unlink(CG "/a/cgroup.procs") == 0);
    MUST(rmdir(CG "/a") == 0);
    return 0;
}

static const struct { const char *name; int (*act)(void); int stays; } g_scenes[] = { /* `stays`: a network namespace leaves its links behind, a user an account */
    {"create", s_create}, {"create-mem", s_create_mem}, {"dirs", s_dirs}, {"dirs-mem", s_dirs_mem}, {"names", s_names}, {"names-mem", s_names_mem}, {"about", s_about}, {"about-mem", s_about_mem},
    {"contents", s_contents}, {"contents-sync", s_contents_sync}, {"contents-mem", s_contents_mem}, {"holes", s_holes}, {"list", s_list}, {"proc", s_proc}, {"pipe", s_pipe}, {"unix-stream", s_unix_stream},
    {"unix-dgram", s_unix_dgram}, {"unix-packet", s_unix_packet}, {"hands", s_hands}, {"tcp", s_tcp}, {"udp", s_udp}, {"netlink", s_netlink}, {"events", s_events}, {"polls", s_polls}, {"memory", s_memory},
    {"maps", s_maps}, {"maps-mem", s_maps_mem}, {"children", s_children}, {"threads", s_threads}, {"exec", s_exec}, {"signals", s_signals}, {"locks", s_locks}, {"sysv", s_sysv}, {"terminal", s_terminal},
    {"spaces", s_spaces, 1}, {"first", s_first}, {"net", s_net, 1}, {"far", s_far}, {"list-long", s_list_long}, {"split", s_split}, {"script", s_script}, {"exec-beside", s_exec_beside}, {"exec-shared", s_exec_shared},
    {"sysv-new", s_sysv_new}, {"wide", s_wide}, {"account", s_account, 1}, {"pieces", s_pieces}, {"peek", s_peek}, {"peek-stream", s_peek_stream}, {"parts", s_parts, 1 /* (what has not come whole is kept for half a minute) */}, {"core", s_core}, {"pair", s_pair, 1}, {"text", s_text}, {"late", s_late}, {"seventy", s_seventy}, {"self", s_self}, {"numbers", s_numbers}, {"vectors", s_vectors}, {"words", s_words}, {"tracer", s_tracer}, {"group", s_group}};
enum { SCENES = sizeof g_scenes / sizeof *g_scenes };

/* Of what there must not be more after a scene than before it. */
static const char *const g_kinds[] = {"heap_inflight: ", "as_refs_active: ", "mapped_objects: ", "open_files: ", "pipes: ", "pipe_pages: ", "stream_pages: ", "terminals: ", "timers: ", "file_locks: ", "sysv_objects: ", "esper_live: ", "numbers: "};
enum { KINDS = sizeof g_kinds / sizeof *g_kinds };
static void count(long *n) {
    for (int i = 0; i < 2; i++) { close(open(DISK "/x", O_WRONLY | O_CREAT, 0600)); unlink(DISK "/x"); } /* (some things are kept for when there is no memory) */
    sync(); /* (what the journal has is given back then) */
    const char *const t = all_of("/proc/index_resources");
    for (int i = 0; i < KINDS; i++) { const char *const p = strstr(t, g_kinds[i]); n[i] = p ? atol(p + strlen(g_kinds[i])) : -1; }
}
/* One time: refused is the `n`th; 0: none. How often they have asked for some; -1: something was wrong. */
static long once(int scene, long n, char *why, size_t room) {
    atomic_store(&S->asked, -1);
    atomic_store(&S->where, 0);
    const pid_t p = child();
    if (p == 0) {
        g_n = n;
        alarm(20);
        const int r = g_scenes[scene].act();
        if (r == 0) disarm();
        _exit(r < 0 ? 1 : 0);
    }
    const int st = ended(p);
    wipe(MEM);
    wipe(DISK);
    wipe(CG "/a");
    rmdir(CG "/a");
    if (st == 0) return atomic_load(&S->asked);
    if (WIFSIGNALED(st)) snprintf(why, room, "signal %d at line %ld", WTERMSIG(st), atomic_load(&S->where));
    else snprintf(why, room, "line %ld: %s (%ld)", atomic_load(&S->where), strerror((int)atomic_load(&S->error)), (long)atomic_load(&S->error));
    return -1;
}
/* Things of a kind lie in drawers of 64, which stay when they have been made once: the first one in a new drawer. */
static int a_thing(int kind) {
    int p[2];
    sigset_t m;
    switch (kind) {
    case 0: return pipe(p);
    case 1: return eventfd(0, 0);
    case 2: return timerfd_create(CLOCK_MONOTONIC, 0);
    case 3: sigemptyset(&m); sigaddset(&m, SIGUSR1); return signalfd(-1, &m, 0);
    case 4: return epoll_create1(0);
    case 5: return inotify_init();
    case 6: return socket(AF_UNIX, SOCK_DGRAM, 0);
    case 7: return open("/dev/ptmx", O_RDWR | O_NOCTTY);
    default: { const pid_t c = fork(); if (c == 0) for (;;) pause(); return c; }
    }
}
static void drawers(void) {
    static const char *const names[] = {"pipes", "eventfds", "timerfds", "signalfds", "epolls", "inotifies", "sockets", "terminals", "processes"};
    for (int kind = 0; kind < 9; kind++) {
        const pid_t p = child();
        if (p == 0) {
            const struct rlimit l = {4000, 4000};
            static pid_t c[330];
            int bad = setrlimit(RLIMIT_NOFILE, &l) != 0;
            const int most = kind == 5 ? 120 : 330;
            for (int i = 0; i < most; i++) { /* (which one is the drawer's is not known: another one each time) */
                const int border = (i + 9) % 64 <= 10; /* (some of the first 64 may be somebody else's) */
                if (border) prctl(IDHD, (i + 9) / 64, 0, 0, 0);
                c[i] = a_thing(kind);
                if (border) prctl(IDHD, 0, 0, 0, 0);
                if (c[i] < 0 && !bad++) atomic_store(&S->error, errno), atomic_store(&S->where, i);
            }
            for (int i = 0; kind == 8 && i < most; i++) if (c[i] > 0) kill(c[i], SIGKILL), waitpid(c[i], 0, 0);
            _exit(bad != 0);
        }
        OK(ended(p) == 0, "%s: number %ld: %s", names[kind], atomic_load(&S->where), strerror((int)atomic_load(&S->error)));
    }
}
static const char *g_only;
static void refused(void) {
    long all = 0;
    for (pid_t c = 0; c < 4100;) { /* (the kernel's table of process numbers gets one step higher at 4096, once: not while something is counted) */
        c = fork();
        if (c == 0) _exit(0);
        if (c < 0 || waitpid(c, 0, 0) != c) { NEED(!"a child cannot be made"); }
    }
    if (!g_only || !strcmp(g_only, "drawers")) drawers();
    for (int s = 0; s < SCENES; s++) {
        if (g_only && strcmp(g_only, g_scenes[s].name)) continue;
        char why[200] = "", first[200] = "";
        const long since = us();
        long before[KINDS], after[KINDS], asked = 0, bad = 0, at = 0, last = 0;
        for (int i = 0; i < 2; i++) asked = once(s, 0, why, sizeof why);
        OK(asked >= 0, "%s: %s, and nobody was refused anything", g_scenes[s].name, why);
        if (asked < 0) continue;
        count(before);
        long n = 1;
        for (; n <= 3000; n++) {
            const long r = once(s, n, why, sizeof why);
            if (r < 0) {
                if (bad++ == 0) { at = n; memcpy(first, why, sizeof first); }
                if (bad < 6 && g_only) printf("    %s, the %ldth: %s\n", g_scenes[s].name, n, why);
                if (n > asked + 20) break; /* (it is not that one any more) */
                continue;
            }
            if (g_only) { /* which of them leaves something behind? */
                nap(20000);
                count(after);
                if (after[0] != (last ? last : before[0])) printf("    the %ldth: %s%ld before, %ld now\n", n, g_kinds[0], last ? last : before[0], after[0]);
                last = after[0];
            }
            if (r < n) break;
        }
        all += n;
        OK(bad == 0, "%s: %ld of %ld times it is seen, first at the %ldth: %s", g_scenes[s].name, bad, n, at, first);
        int left = 0;
        for (int again = 0; left >= 0 && again < 10; again++) { /* (something may be on its way still) */
            if (again != 0) nap(20000);
            count(after);
            left = -1;
            for (int i = g_scenes[s].stays; i < KINDS; i++) if (after[i] > before[i] && left < 0) left = i; /* (less: something from before has come to its end) */
        }
        OK(left < 0, "%s: %s%ld before, %ld after", g_scenes[s].name, left < 0 ? "" : g_kinds[left], left < 0 ? 0 : before[left], left < 0 ? 0 : after[left]);
        if (g_only || us() - since > 5000000) printf("    %s: asked %ld, tried %ld, %ld ms\n", g_scenes[s].name, asked, n, (us() - since) / 1000);
    }
    printf("    %ld refusals in %d scenes\n", all, SCENES);
}

/* A reader who waits for it gets all of a write() that there is room for, on Linux: the pipe is locked meanwhile. (POSIX promises
 * that for 4096 bytes only, but who tests on Linux never sees anything else.) */
static void piece(void) {
    enum { LONG = 15000, ROUNDS = 1500 };
    int p[2], go[2];
    NEED(pipe(p) == 0 && pipe(go) == 0 && fcntl(p[0], F_SETFL, O_NONBLOCK) == 0);
    const pid_t c = child();
    if (c == 0) {
        fill(g_a, LONG, 7);
        close(go[1]);
        char x;
        for (int i = 0; read(go[0], &x, 1) == 1; i++) {
            prctl(IDHD, 1 + i % 3, 0, 0, 0); /* (it needs three more pages: one of them is refused) */
            const long n = write(p[1], g_a, LONG);
            const long asked = prctl(IDHD, 0, 0, 0, 0);
            if (n != LONG) _exit(2);
            atomic_fetch_add(&S->asked, asked);
        }
        _exit(0);
    }
    close(go[0]);
    int halves = 0, bad = 0;
    long first = 0;
    atomic_store(&S->asked, 0);
    for (int i = 0; i < ROUNDS && !bad; i++) {
        const long until = us() + 5000000;
        long got = 0;
        bad |= write(go[1], "x", 1) != 1;
        while (got < LONG && !bad) {
            const long n = read(p[0], g_b + got, sizeof g_b - (size_t)got);
            if (n > 0 && n < LONG && got == 0) halves++, first = n;
            if (n > 0) got += n;
            else bad |= n == 0 || errno != EAGAIN || us() > until, sched_yield();
        }
        bad |= differs(g_b, LONG, 7) != -1;
    }
    close(go[1]);
    IS(ended(c), 0);
    OK(!bad, "it does not arrive as it was written");
    OK(halves == 0, "%d of %d times a part of it came first, the last time %ld bytes", halves, ROUNDS, first);
    OK(atomic_load(&S->asked) >= ROUNDS, "memory was asked for only %ld times", atomic_load(&S->asked));
}

/* ---- there is none left ---- */
static void eat(long most, long piece) { /* takes it, page by page, and never stops of itself before `most` */
    for (long got = 0; got < most; got += piece) {
        char *const p = some(piece);
        if (!p) _exit(3);
        for (long i = 0; i < piece; i += PAGE) p[i] = 1;
        atomic_store(&S->n[0], got + piece);
    }
}
/* What an ordinary program does all the time. How often something of it went wrong is in S->bad. */
static void ordinary(int me) {
    char name[100];
    static char a[60000], b[60000];
    fill(a, sizeof a, (uint32_t)me);
    const char *what = 0;
#define DO(is) if (!(is)) { what = #is; break; }
    for (int round = 0; !atomic_load(&S->stop); round++) {
        int p[2], f, st;
        snprintf(name, sizeof name, "%s/o%d", round & 1 ? DISK : MEM, me);
        DO((f = open(name, O_RDWR | O_CREAT | O_TRUNC, 0600)) >= 0);
        DO(write(f, a, sizeof a) == sizeof a);
        DO(pread(f, b, sizeof b, 0) == sizeof b && !memcmp(a, b, sizeof a));
        char *const m = mmap(0, sizeof a, PROT_READ, MAP_PRIVATE, f, 0);
        DO(m != MAP_FAILED);
        DO(!memcmp(m, a, sizeof a));
        DO(munmap(m, sizeof a) == 0);
        DO(close(f) == 0);
        DO(unlink(name) == 0);
        DO(pipe(p) == 0);
        const pid_t c = fork();
        DO(c >= 0);
        if (c == 0) { char *const x = some(200000); if (x) memset(x, 1, 200000); _exit(x == 0 || write(p[1], a, 5000) != 5000); }
        DO(read(p[0], b, 5000) == 5000 && !memcmp(a, b, 5000));
        DO(waitpid(c, &st, 0) == c && st == 0);
        DO(close(p[0]) == 0 && close(p[1]) == 0);
        DO(socketpair(AF_UNIX, SOCK_STREAM, 0, p) == 0);
        DO(write(p[0], a, 3000) == 3000 && read(p[1], b, 3000) == 3000);
        DO(close(p[0]) == 0 && close(p[1]) == 0);
        atomic_fetch_add(&S->work, 1);
    }
    if (what && atomic_fetch_add(&S->bad, 1) == 0) printf("    %s: %s\n", what, strerror(errno));
    fflush(stdout);
    _exit(what != 0);
}
static void glutton(void) {
    pid_t o[2];
    for (int i = 0; i < 2; i++) if ((o[i] = child()) == 0) ordinary(i);
    const long before = ended_for_it();
    for (int round = 0; round < 2; round++) {
        const pid_t g = child();
        if (g == 0) { eat(4 * total(), 16 * MB); _exit(4); }
        const int st = ended(g);
        OK(killed(st), "it took %ld MB and ended with %#x", atomic_load(&S->n[0]) / MB, st);
        OK(atomic_load(&S->n[0]) > total() / 2, "it had only %ld of %ld MB", atomic_load(&S->n[0]) / MB, total() / MB);
        char line[60];
        snprintf(line, sizeof line, "Out of memory: Killed process %d (hungry)", (int)g);
        const long until = us() + 2000000;
        while (!strstr(all_of("/proc/kmsg"), line) && us() < until) nap(1000);
        OK(us() < until, "the kernel does not say so: %s", line);
    }
    IS(ended_for_it() - before, 2);
    const long work = atomic_load(&S->work);
    nap(100000);
    OK(atomic_load(&S->work) > work, "the others do not go on");
    atomic_store(&S->stop, 1);
    for (int i = 0; i < 2; i++) IS(ended(o[i]), 0);
    IS(atomic_load(&S->bad), 0);
}

static pid_t holds(long bytes, int wish) { /* somebody who has so much, and does nothing */
    const pid_t p = child();
    if (p != 0) return p;
    if (wish) put("/proc/self/oom_score_adj", "%d", wish);
    char *const m = some(bytes);
    if (!m) _exit(3);
    for (long i = 0; i < bytes; i += PAGE) m[i] = 1;
    atomic_fetch_add(&S->there, 1);
    for (;;) pause();
}
static void choice(void) {
    const long all = total();
    char path[60];
    /* A quarter of all, but it is never to go; a small one that is to go first; one of a tenth; one of a fifth. */
    const pid_t never = holds(all / 4, -1000), first = holds(all / 50, 700), small = holds(all / 10, 0), large = holds(all / 5, 0);
    NEED(wait_for(&S->there, 4, 60000));
    snprintf(path, sizeof path, "/proc/%d/oom_score", never);
    IS(atol(all_of(path)), 0);
    snprintf(path, sizeof path, "/proc/%d/oom_score", first);
    const long a = atol(all_of(path));
    snprintf(path, sizeof path, "/proc/%d/oom_score", large);
    const long b = atol(all_of(path));
    snprintf(path, sizeof path, "/proc/%d/oom_score", small);
    const long c = atol(all_of(path));
    /* (1000 + 1000 * its share + the wish) * 2 / 3 */
    OK(a >= 1140 && a <= 1155 && b >= 798 && b <= 810 && c >= 731 && c <= 743, "oom_score: %ld for the wish of 700 and 2 %%, %ld for 20 %%, %ld for 10 %%", a, b, c);
    /* Somebody who may not be ended takes more and more, and sees who goes. */
    const pid_t eater = child();
    if (eater == 0) {
        put("/proc/self/oom_score_adj", "-1000");
        pid_t order[3];
        int n = 0;
        while (n < 3) {
            char *const p = some(4 * MB);
            if (!p) _exit(1);
            for (long i = 0; i < 4 * MB; i += PAGE) p[i] = 1;
            const pid_t all3[3] = {first, large, small};
            for (int i = 0; i < 3; i++) {
                snprintf(path, sizeof path, "/proc/%d/stat", all3[i]);
                const char *const s = strrchr(all_of(path), ')');
                int known = 0;
                for (int k = 0; k < n; k++) known |= order[k] == all3[i];
                if (!known && (!s || s[2] == 'Z')) order[n++] = all3[i];
            }
        }
        _exit(order[0] == first && order[1] == large && order[2] == small ? 0 : order[0] == first ? 11 : 10);
    }
    IS(ended(eater), 0);
    OK(killed(ended(first)) && killed(ended(large)) && killed(ended(small)), "they have ended otherwise");
    IS(waitpid(never, 0, WNOHANG), 0);
    kill(never, SIGKILL);
    ended(never);
}

static void many(void) {
    enum { N = 40 };
    const long each = total() / 25;
    pid_t p[N];
    const long before = ended_for_it();
    for (int i = 0; i < N; i++)
        if ((p[i] = child()) == 0) {
            char *const m = some(each);
            if (!m) _exit(3);
            fill(m, each, (uint32_t)i);
            atomic_fetch_add(&S->there, 1);
            for (int k = 0; k < 3; k++) { nap(20000); if (differs(m, each, (uint32_t)i) >= 0) _exit(5); }
            _exit(0);
        }
    int good = 0, dead = 0, other = 0;
    for (int i = 0; i < N; i++) { const int st = ended(p[i]); good += st == 0; dead += killed(st); other += st != 0 && !killed(st); }
    OK(other == 0 && good >= 20 && good + dead == N, "%d are through, %d have been ended, %d otherwise", good, dead, other);
    IS(ended_for_it() - before, dead);
}

/* A file of 12 MB, in memory only as far as it is mapped. */
#define FILE_ (12 * MB)
static char *the_file(int *f, int how) {
    if ((*f = open(DISK "/big", O_RDWR | O_CREAT | O_TRUNC, 0600)) < 0) return 0;
    static char b[MB];
    for (long at = 0; at < FILE_; at += MB) { fill(b, MB, (uint32_t)(at / MB)); if (write(*f, b, MB) != MB) return 0; }
    char *const p = mmap(0, FILE_, PROT_READ | PROT_WRITE, how, *f, 0);
    return p == MAP_FAILED ? 0 : p;
}
static long whole(const char *p) { for (long at = 0; at < FILE_; at += MB) { const long d = differs(p + at, MB, (uint32_t)(at / MB)); if (d >= 0) return at + d; } return -1; }
static long resident(const char *p, long n) { static unsigned char in[FILE_ / PAGE]; long r = 0; if (mincore((void *)p, (size_t)n, in)) return -1; for (long i = 0; i < n / PAGE; i++) r += in[i] & 1; return r; }
static void files(void) {
    int f;
    const long before = ended_for_it(), given = atol(said("/proc/vmstat", "pgsteal_direct "));
    char *const p = the_file(&f, MAP_SHARED);
    NEED(p);
    NEED(mlock(p, MB) == 0);
    IS(whole(p), -1);
    p[5 * MB + 100] ^= 1; /* (one page that has been stored to) */
    IS(resident(p, FILE_), FILE_ / PAGE);
    const pid_t g = child();
    if (g == 0) { eat(4 * total(), 16 * MB); _exit(4); }
    OK(killed(ended(g)), "it has ended otherwise");
    IS(ended_for_it() - before, 1);
    OK(atol(said("/proc/vmstat", "pgsteal_direct ")) - given > 1000, "only %ld pages of files were given back", atol(said("/proc/vmstat", "pgsteal_direct ")) - given);
    IS(resident(p, MB), MB / PAGE);
    OK(resident(p + MB, FILE_ - MB) < 1500, "%ld pages of it are there still", resident(p + MB, FILE_ - MB));
    p[5 * MB + 100] ^= 1;
    IS(whole(p), -1);
    char b[PAGE];
    IS(pread(f, b, PAGE, 5 * MB), PAGE);
    IS(b[100], p[5 * MB + 100]);
}

static int cg(const char *what, const char *form, ...) {
    char path[100], text[40];
    va_list l;
    va_start(l, form);
    vsnprintf(text, sizeof text, form, l);
    va_end(l);
    snprintf(path, sizeof path, CG "/%s", what);
    return put(path, "%s", text);
}
static int a_group(long limit) { mkdir(CG, 0755); return cg("memory.max", limit < 0 ? "max" : "%ld", limit) == 0; }
static int join(void) { return cg("cgroup.procs", "0") == 0; }
static int into_group(long limit) { return a_group(limit) && join(); }
static int out_of_group(void) { return put("/sys/fs/cgroup/cgroup.procs", "0"); }

static void word(void) {
    int f;
    char *const p = the_file(&f, MAP_SHARED);
    NEED(p);
    NEED(whole(p) == -1 && fsync(f) == 0);
    munmap(p, FILE_);
    NEED(into_group(6 * MB));
    int *const w = mmap(0, FILE_, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
    NEED(w != MAP_FAILED);
    const int is = w[100];
    const long before = ended_for_it();
    pid_t s[2];
    for (int i = 0; i < 2; i++)
        if ((s[i] = child()) == 0) { /* one at the word itself, one that is moved there from another */
            atomic_fetch_add(&S->there, 1);
            const struct timespec most = {60, 0};
            _exit(syscall(SYS_futex, i == 0 ? w + 100 : w + 2000, FUTEX_WAIT, i == 0 ? is : w[2000], &most, 0, 0) != 0);
        }
    NEED(wait_for(&S->there, 2, 10000));
    nap(100000);
    const volatile char *const c = (char *)w;
    long sum = 0;
    for (int round = 0; round < 3; round++) for (long i = MB; i < FILE_; i += PAGE) sum += c[i];
    OK(resident((char *)w, PAGE) == 0, "its page has never gone (%ld)", sum & 1);
    IS(syscall(SYS_futex, w + 2000, FUTEX_CMP_REQUEUE, 0, 1L, w + 100, w[2000]), 1);
    for (int round = 0; round < 3; round++) for (long i = MB; i < FILE_; i += PAGE) sum += c[i];
    IS(syscall(SYS_futex, w + 100, FUTEX_WAKE, 5, 0, 0, 0), 2);
    for (int i = 0; i < 2; i++) IS(ended(s[i]), 0);
    IS(ended_for_it() - before, 0);
    out_of_group();
}

/* A thread that only waits. When it has ended the kernel sets `word` to 0. */
static long waits(void *top, int *word) {
    register long x8 __asm__("x8") = SYS_clone;
    register long x0 __asm__("x0") = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM | CLONE_CHILD_CLEARTID;
    register long x1 __asm__("x1") = (long)top;
    register long x2 __asm__("x2") = 0;
    register long x3 __asm__("x3") = 0;
    register long x4 __asm__("x4") = (long)word;
    __asm__ volatile("svc #0\n cbnz x0, 2f\n"
                     "1: mov x0, #0\n mov x1, #0\n mov x2, #0\n mov x3, #0\n mov x8, #73\n svc #0\n b 1b\n" /* ppoll() of nothing */
                     "2:\n" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory", "cc");
    return x0;
}
/* Three hundred of them end at once. Each word lies in a page that a child has as well, so that a new one is needed for it, and
   the group has no room for any: the kernel looks for some in the middle of taking away what is dead, and finds more dead. */
static void three_hundred(void) {
    enum { N = 300 };
    NEED(a_group(-1));
    atomic_store(&S->there, 0);
    const pid_t p = child();
    if (p == 0) {
        if (!join()) _exit(9);
        char *const w = some(N * PAGE);
        memset(w, 1, N * PAGE);
        for (int i = 0; i < N; i++) if (waits(g_b + sizeof g_b, (int *)(w + i * PAGE)) < 0) _exit(8);
        const pid_t c = child();
        if (c == 0) { if (out_of_group()) _exit(7); atomic_store(&S->there, 1); for (;;) pause(); }
        atomic_store(&S->n[5], c);
        for (;;) pause();
    }
    NEED(wait_for(&S->there, 1, 20000));
    IS(cg("memory.max", "%ld", 4096L), 0);
    IS(kill(p, SIGKILL), 0);
    OK(killed(ended(p)), "it has ended otherwise");
    IS(cg("memory.max", "max"), 0);
    IS(kill((pid_t)atomic_load(&S->n[5]), SIGKILL), 0);
}
static void cgroup(void) {
    const long before = ended_for_it();
    int f;
    NEED(into_group(64 * MB));
    const pid_t outside = child();
    if (outside == 0) { if (out_of_group()) _exit(2); char *const m = some(100 * MB); memset(m, 1, 100 * MB); atomic_fetch_add(&S->there, 1); for (;;) pause(); }
    const pid_t large = holds(40 * MB, 0);
    NEED(wait_for(&S->there, 2, 30000));
    /* A second one grows. The other one has more when there is no room: that one goes; the next time it is itself. */
    const pid_t grows = child();
    if (grows == 0) { eat(200 * MB, MB); _exit(4); }
    OK(killed(ended(large)), "the larger one has ended otherwise");
    OK(killed(ended(grows)), "the one that grows has ended otherwise");
    OK(atomic_load(&S->n[0]) > 50 * MB && atomic_load(&S->n[0]) <= 64 * MB, "it had %ld MB in the end", atomic_load(&S->n[0]) / MB);
    IS(waitpid(outside, 0, WNOHANG), 0);
    IS(ended_for_it() - before, 2);
    /* Twelve megabytes of a file in eight: nobody has to go. */
    NEED(cg("memory.max", "%ld", 8 * MB) == 0);
    const pid_t reader = child();
    if (reader == 0) { char *const p = the_file(&f, MAP_SHARED); _exit(!p || whole(p) != -1 || whole(p) != -1); }
    IS(ended(reader), 0);
    IS(ended_for_it() - before, 2);
    /* A system call that needs it. */
    const pid_t reads = child();
    if (reads == 0) {
        const int z = open("/dev/zero", O_RDONLY);
        char *const p = some(100 * MB);
        for (long at = 0; at < 100 * MB; at += 256 * KB) if (read(z, p + at, 256 * KB) != 256 * KB) _exit(3);
        _exit(4);
    }
    OK(killed(ended(reads)), "read() into fresh memory has ended otherwise");
    IS(ended_for_it() - before, 3);
    kill(outside, SIGKILL);
    ended(outside);
    out_of_group();
    three_hundred();
}

static void alone(void) {
    IS(put("/proc/self/oom_score_adj", "-1000"), 0); /* (the children get that from here) */
    NEED(a_group(8 * MB)); /* (whoever is in it and needs a page waits as well) */
    const long before = ended_for_it();
    const pid_t p = child();
    if (p == 0) {
        /* (What it needs itself is to be there before: the groups above have had pages of this very program given back.) */
        if (mlockall(MCL_CURRENT) != 0 || !join()) _exit(9);
        const int z = open("/dev/zero", O_RDONLY);
        char *const m = some(20 * MB);
        long r = 0, at = 0;
        while (at < 20 * MB && (r = read(z, m + at, 64 * KB)) == 64 * KB) at += 64 * KB;
        const int told = at <= 8 * MB && (r > 0 || /* (it had some pages before it came into the group) */ (r < 0 && (errno == EFAULT || errno == ENOMEM)));
        atomic_store(&S->n[2], at), atomic_store(&S->n[3], r), atomic_store(&S->n[4], errno);
        atomic_store(&S->there, 1 + told);
        for (long i = 0; i < 16 * MB; i += PAGE) m[i] = 1; /* it waits here for more */
        atomic_store(&S->n[1], us());
        _exit(!told);
    }
    NEED(wait_for(&S->there, 1, 30000));
    OK(atomic_load(&S->there) == 2, "read() after %ld bytes: %ld (%s)", atomic_load(&S->n[2]), atomic_load(&S->n[3]), strerror((int)atomic_load(&S->n[4])));
    nap(300000);
    IS(waitpid(p, 0, WNOHANG), 0);
    IS(atomic_load(&S->n[1]), 0);
    const long now = us();
    IS(cg("memory.max", "max"), 0);
    IS(ended(p), 0);
    OK(atomic_load(&S->n[1]) > now, "it had not waited");
    IS(ended_for_it() - before, 0);
    /* It is ended by a signal all the same. */
    NEED(cg("memory.max", "%ld", 8 * MB) == 0);
    const pid_t q = child();
    if (q == 0) { if (!join()) _exit(9); eat(30 * MB, MB); _exit(4); }
    nap(300000);
    IS(waitpid(q, 0, WNOHANG), 0);
    IS(kill(q, SIGTERM), 0);
    IS(ended(q), SIGTERM);
}

static void caller(void) {
    IS(put("/proc/sys/vm/oom_kill_allocating_task", "1"), 0);
    const pid_t large = holds(total() / 3, 500), eater = child();
    if (eater == 0) { eat(4 * total(), 16 * MB); _exit(4); }
    OK(killed(ended(eater)), "it has ended otherwise");
    IS(waitpid(large, 0, WNOHANG), 0);
    IS(put("/proc/sys/vm/oom_kill_allocating_task", "0"), 0);
    kill(large, SIGKILL);
    ended(large);
}

int main(int argc, char **argv) {
    if (argc > 2 && !strcmp(argv[1], "--run")) return run(argc, argv);
    static const struct { const char *name; void (*run)(void); } groups[] = {
        {"refused", refused}, {"piece", piece}, {"glutton", glutton}, {"choice", choice}, {"many", many}, {"files", files}, {"word", word}, {"cgroup", cgroup}, {"alone", alone}, {"caller", caller}};
    signal(SIGPIPE, SIG_IGN);
    S = mmap(0, sizeof *S, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    mkdir(DISK, 0755);
    mkdir(MEM, 0755);
    if (mount("hungry", MEM, "tmpfs", 0, "size=100m") != 0) { printf("HUNGRY FAIL: no tmpfs: %s\n", strerror(errno)); return 1; }
    if (argc > 2) g_only = argv[2];
    int bad = 0, ran = 0;
    const long there = available();
    for (unsigned g = 0; g < sizeof groups / sizeof *groups; g++) {
        if (argc > 1 && strcmp(argv[1], groups[g].name)) continue;
        const int cases = atomic_load(&S->cases), wrong = atomic_load(&S->wrong);
        const long since = us();
        memset((char *)S + 2 * sizeof(int), 0, sizeof *S - 2 * sizeof(int));
        const pid_t p = child();
        if (p == 0) { setsid(); groups[g].run(); fflush(stdout); _exit(0); }
        const int st = ended(p);
        kill(-p, SIGKILL);
        while (waitpid(-1, 0, WNOHANG) > 0) {}
        if (st != 0) { atomic_fetch_add(&S->cases, 1); atomic_fetch_add(&S->wrong, 1); printf("    the group ended with %#x\n", st); }
        wipe(MEM);
        wipe(DISK);
        wipe(CG);
        rmdir(CG);
        const int w = atomic_load(&S->wrong) - wrong;
        printf("  %-8s %3d cases, wrong %d, %ld ms\n", groups[g].name, atomic_load(&S->cases) - cases, w, (us() - since) / 1000);
        fflush(stdout);
        bad += w != 0;
        ran++;
    }
    printf("  available before %ld MB, after %ld MB\n", there / MB, available() / MB);
    umount(MEM);
    rmdir(MEM);
    rmdir(DISK);
    const int wrong = atomic_load(&S->wrong);
    printf("HUNGRY %s cases=%d wrong=%d (groups %d wrong %d)\n", wrong == 0 && ran ? "PASS" : "FAIL", atomic_load(&S->cases), wrong, ran, bad);
    return wrong != 0;
}
