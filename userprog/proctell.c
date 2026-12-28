// /proc says what is so: about a process and its threads, about the machine, about sockets
// and mounts; and what is written there is done or refused. proctell [part of a group's name]
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int cases, wrong;
static void check(int good, const char *fmt, ...) {
    char s[400];
    va_list a;
    va_start(a, fmt);
    vsnprintf(s, sizeof s, fmt, a);
    va_end(a);
    ++cases;
    if (!good) ++wrong;
    printf("  %s %s\n", good ? "ok   " : "WRONG", s);
    fflush(stdout);
}
static int64_t now_on(clockid_t c) {
    struct timespec t = {-1, 0};
    clock_gettime(c, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}
static void rest_ms(int ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000L};
    while (nanosleep(&t, &t) != 0 && errno == EINTR) {}
}
// The whole of a file, by reads of `piece` bytes; its length, or -errno. A zero comes after it.
static char text[1 << 20], other[1 << 20];
static long by_pieces(const char *path, char *to, size_t cap, size_t piece) {
    const int fd = open(path, O_RDONLY);
    if (fd < 0) return -errno;
    size_t n = 0;
    long r = 0;
    while (n + piece < cap && (r = read(fd, to + n, piece)) > 0) n += (size_t)r;
    const int e = errno;
    close(fd);
    to[n] = 0;
    return r < 0 ? -e : (long)n;
}
static long whole(const char *fmt, ...) {
    char path[300];
    va_list a;
    va_start(a, fmt);
    vsnprintf(path, sizeof path, fmt, a);
    va_end(a);
    text[0] = 0;
    return by_pieces(path, text, sizeof text, 65536);
}
static long put(const char *path, const char *what) { // written in one go: 0 or -errno
    const int fd = open(path, O_WRONLY);
    if (fd < 0) return -errno;
    const long n = (long)strlen(what), r = write(fd, what, (size_t)n);
    const int e = errno;
    close(fd);
    return r == n ? 0 : r < 0 ? -e : -1000;
}
// The rest of the line that begins with `key`, in `text`; "" when there is none.
static const char *after(const char *in, const char *key) {
    static char ring[8][300];
    static int turn;
    char *to = ring[turn++ & 7];
    to[0] = 0;
    const size_t k = strlen(key);
    for (const char *p = in; p && *p; p = strchr(p, '\n'), p = p ? p + 1 : p) {
        if (strncmp(p, key, k) != 0) continue;
        p += k;
        while (*p == ' ' || *p == '\t') ++p;
        size_t n = strcspn(p, "\n");
        if (n > 299) n = 299;
        memcpy(to, p, n);
        to[n] = 0;
        break;
    }
    return to;
}
static long long number(const char *key) {
    const char *s = after(text, key);
    return *s ? strtoll(s, NULL, 0) : -1;
}
static long long hex(const char *key) {
    const char *s = after(text, key);
    return *s ? (long long)strtoull(s, NULL, 16) : -1;
}
static const char *link_of(const char *fmt, ...) {
    static char ring[4][600];
    static int turn;
    char *to = ring[turn++ & 3], path[300];
    va_list a;
    va_start(a, fmt);
    vsnprintf(path, sizeof path, fmt, a);
    va_end(a);
    const long n = readlink(path, to, 599);
    if (n < 0) snprintf(to, 600, "errno %d", errno);
    else to[n] = 0;
    return to;
}
// Field n (from 1) of /proc/.../stat in `text`; what comes after the name is counted from 3.
static long long field(int n) {
    const char *p = strrchr(text, ')');
    if (!p) return -999;
    ++p;
    for (int i = 3; i < n && *p; ++i) {
        ++p;
        while (*p && *p != ' ') ++p;
    }
    return strtoll(p, NULL, 10);
}
static int fields(void) {
    const char *p = strrchr(text, ')');
    int n = 2;
    for (; p && *p; ++p) if (*p == ' ') ++n;
    return n;
}
static char state_of(pid_t p) {
    char b[600], path[64];
    snprintf(path, sizeof path, "/proc/%d/stat", p);
    if (by_pieces(path, b, sizeof b, 500) <= 0) return '?';
    const char *q = strrchr(b, ')');
    return q ? q[2] : '?';
}
static void until_state(pid_t p, char s) {
    for (int i = 0; i < 3000 && state_of(p) != s; ++i) { sched_yield(); if (i > 100) rest_ms(1); }
}
static int reaped(pid_t p) {
    int st = -1;
    while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
    return st;
}
static pid_t sleeper(void) {
    const pid_t p = fork();
    if (p == 0) for (;;) pause();
    until_state(p, 'S');
    return p;
}
static void finish(pid_t p) { kill(p, SIGKILL); reaped(p); }
// `f` in a child of its own; its exit status (0…255), or -signal.
static int apart(int (*f)(void)) {
    fflush(stdout);
    const pid_t p = fork();
    if (p == 0) _exit(f());
    const int st = reaped(p);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st);
}
// (Who has just changed who they are is not to be looked at by others, and their files in /proc
// are root's, until they run a program or say that it does not matter.)
static int as_user(void) { return setgroups(0, NULL) == 0 && setgid(1000) == 0 && setuid(1000) == 0 && prctl(PR_SET_DUMPABLE, 1) == 0; }

// ---- names -----------------------------------------------------------------------------

static volatile int hold;
static pid_t thread_id;
static char thread_link[100];
static void *a_thread(void *x) {
    snprintf(thread_link, sizeof thread_link, "%s", link_of("/proc/thread-self"));
    thread_id = (pid_t)syscall(SYS_gettid);
    while (!hold) usleep(1000);
    return x;
}
static int in_dir(const char *path, const char *name) { // 1 there, 0 not, -1 no such directory
    DIR *d = opendir(path);
    if (!d) return -1;
    int found = 0;
    for (struct dirent *e; (e = readdir(d)) != NULL;) if (strcmp(e->d_name, name) == 0) found = 1;
    closedir(d);
    return found;
}
static void g_names(void) {
    char me[20], want[60];
    struct stat st;
    snprintf(me, sizeof me, "%d", getpid());
    check(strcmp(link_of("/proc/self"), me) == 0 && lstat("/proc/self", &st) == 0 && S_ISLNK(st.st_mode), "/proc/self is a link to %s: %s", me, link_of("/proc/self"));
    snprintf(want, sizeof want, "%s/task/%s", me, me);
    check(strcmp(link_of("/proc/thread-self"), want) == 0, "/proc/thread-self: %s", link_of("/proc/thread-self"));
    check(strcmp(link_of("/proc/mounts"), "self/mounts") == 0 && strcmp(link_of("/proc/net"), "self/net") == 0, "mounts, net: %s, %s", link_of("/proc/mounts"), link_of("/proc/net"));
    pthread_t t;
    pthread_create(&t, NULL, a_thread, NULL);
    while (!__atomic_load_n(&thread_id, __ATOMIC_ACQUIRE)) usleep(1000);
    char tid[20], path[100];
    snprintf(tid, sizeof tid, "%d", thread_id);
    snprintf(want, sizeof want, "%s/task/%s", me, tid);
    check(strcmp(thread_link, want) == 0, "in a thread: %s", thread_link);
    snprintf(path, sizeof path, "/proc/%s/task", me);
    check(in_dir("/proc", me) == 1 && in_dir("/proc", tid) == 0 && in_dir(path, tid) == 1 && in_dir(path, me) == 1, "a thread is listed in task/, not in /proc (%d %d %d %d)",
          in_dir("/proc", me), in_dir("/proc", tid), in_dir(path, tid), in_dir(path, me));
    whole("/proc/%s/status", tid);
    check(number("Tgid:") == getpid() && number("Pid:") == thread_id, "but it is found by its number: Tgid %lld Pid %lld", number("Tgid:"), number("Pid:"));
    snprintf(path, sizeof path, "/proc/%s/task/1", me);
    check(access(path, F_OK) != 0 && errno == ENOENT, "somebody else's thread is not in there");
    hold = 1;
    pthread_join(t, NULL);
    const pid_t c = fork();
    if (c == 0) { as_user(); for (;;) pause(); }
    snprintf(path, sizeof path, "/proc/%d", c);
    for (int i = 0; i < 1000 && (stat(path, &st) != 0 || st.st_uid != 1000 || st.st_gid != 1000); ++i) rest_ms(1);
    check(stat(path, &st) == 0 && st.st_uid == 1000 && st.st_gid == 1000 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0555, "the directory belongs to whose process it is: %u %u %o", st.st_uid, st.st_gid, st.st_mode);
    finish(c);
    check(access(path, F_OK) != 0 && errno == ENOENT, "and is gone with it");
    int odd = 0, seen = 0;
    static const char *const kDirs[] = {"/proc", "/proc/self", "/proc/self/ns", "/proc/sys/kernel", "/proc/self/net"};
    for (unsigned i = 0; i < sizeof kDirs / sizeof *kDirs; ++i) {
        DIR *d = opendir(kDirs[i]);
        if (!d) { ++odd; continue; }
        for (struct dirent *e; (e = readdir(d)) != NULL; ++seen) {
            if (e->d_name[0] == '.') continue;
            snprintf(path, sizeof path, "%s/%s", kDirs[i], e->d_name);
            if (lstat(path, &st) != 0) continue; // (somebody who has ended meanwhile)
            const int type = S_ISDIR(st.st_mode) ? DT_DIR : S_ISLNK(st.st_mode) ? DT_LNK : DT_REG;
            if (e->d_ino != st.st_ino || e->d_type != type) { if (odd++ < 3) printf("    %s: listed as %llu (%d), is %llu (%o)\n", path, (unsigned long long)e->d_ino, e->d_type, (unsigned long long)st.st_ino, st.st_mode); }
        }
        closedir(d);
    }
    check(odd == 0 && seen > 100, "what the directories list is what is there: %d of %d are not", odd, seen);
    struct statfs fs;
    check(statfs("/proc/self/stat", &fs) == 0 && fs.f_type == 0x9fa0, "statfs(): a file system of its own (%lx)", (long)fs.f_type);
    check(open("/proc/self/nothing", O_RDONLY) < 0 && errno == ENOENT, "no such file: %d", errno);
    check(open("/proc/nothing", O_WRONLY | O_CREAT, 0644) < 0 && (errno == ENOENT || errno == EACCES), "nobody makes one: %d", errno);
    check(mkdir("/proc/1/new", 0755) != 0 && unlink("/proc/self/stat") != 0 && rename("/proc/self/stat", "/proc/self/x") != 0, "nor takes one away");
}

// ---- reading ------------------------------------------------------------------------------

static void g_reading(void) {
    for (int i = 0; i < 150; ++i) // (a long file: neighbours that differ)
        mmap(NULL, 4096, i & 1 ? PROT_READ : PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    const long n = whole("/proc/self/maps");
    long lines = 0;
    for (const char *p = text; *p; ++p) lines += *p == '\n';
    const long m = by_pieces("/proc/self/maps", other, sizeof other, 100);
    check(n > 6000 && lines > 150 && m == n && memcmp(text, other, (size_t)n) == 0, "/proc/self/maps: %ld lines, %ld bytes; %ld by pieces of 100", lines, n, m);
    // One text from the first byte to the last, though it would be another one by then.
    int split = 0;
    for (int i = 0; i < 20; ++i) {
        const int fd = open("/proc/sys/kernel/random/uuid", O_RDONLY);
        char u[64] = {0};
        for (int k = 0; k < 37; ++k) if (read(fd, u + k, 1) != 1) split = 100;
        char c;
        if (read(fd, &c, 1) != 0) ++split;
        close(fd);
        if (strlen(u) != 37 || u[14] != '4' || u[8] != '-' || u[13] != '-' || u[36] != '\n' || strchr("89ab", u[19]) == NULL) ++split;
    }
    check(split == 0, "a number that is new at each opening, byte by byte: %d broken", split);
    char a[64] = {0}, b[64] = {0};
    int fd = open("/proc/sys/kernel/random/uuid", O_RDONLY);
    const long r1 = read(fd, a, 63);
    lseek(fd, 0, SEEK_SET);
    const long r2 = read(fd, b, 63);
    check(r1 == 37 && r2 == 37 && strcmp(a, b) != 0, "from the beginning again it is a new one");
    close(fd);
    fd = open("/proc/version", O_RDONLY);
    memset(a, 0, sizeof a);
    memset(b, 0, sizeof b);
    const long p1 = pread(fd, a, 10, 0), at = lseek(fd, 0, SEEK_CUR), p2 = pread(fd, b, 5, 5);
    check(p1 == 10 && at == 0 && p2 == 5 && memcmp(a + 5, b, 5) == 0 && memcmp(a, "Linux vers", 10) == 0, "pread(): %ld %ld %ld \"%.10s\"", p1, at, p2, a);
    check(lseek(fd, 6, SEEK_SET) == 6 && read(fd, b, 7) == 7 && memcmp(b, "version", 7) == 0 && lseek(fd, 0, SEEK_CUR) == 13, "lseek(): \"%.7s\"", b);
    check(lseek(fd, 0, SEEK_END) == -1 && errno == EINVAL, "there is no end to count from: %d", errno);
    struct stat st;
    check(fstat(fd, &st) == 0 && st.st_size == 0 && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0444 && st.st_uid == 0, "its size is 0 (%lld), its mode 0444 (%o)", (long long)st.st_size, st.st_mode);
    close(fd);
    check(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd = open("/proc/version", O_RDONLY), 0) == MAP_FAILED, "it cannot be mapped: %d", errno);
    close(fd);
    // One position for both (a fork), one text for both.
    fd = open("/proc/self/maps", O_RDONLY);
    long got = read(fd, other, 1000);
    const pid_t c = fork();
    if (c == 0) _exit(read(fd, other, 1000) == 1000 && lseek(fd, 0, SEEK_CUR) == 2000 ? 0 : 1);
    const int st2 = reaped(c);
    const long more = read(fd, other + 1000, 1000);
    whole("/proc/self/maps");
    check(got == 1000 && st2 == 0 && more == 1000 && memcmp(text, other, 1000) == 0 && memcmp(text + 2000, other + 1000, 1000) == 0, "two processes read on in one: %ld %d %ld", got, st2, more);
    close(fd);
    const pid_t gone = sleeper();
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/stat", gone);
    fd = open(path, O_RDONLY);
    snprintf(path, sizeof path, "/proc/%d", gone);
    const int dir = open(path, O_RDONLY | O_DIRECTORY);
    finish(gone);
    const long r = read(fd, a, 10);
    const int e = errno;
    check(fd >= 0 && r == -1 && e == ESRCH, "of a process that is gone: %ld, %d", r, e);
    check(dir >= 0 && openat(dir, "stat", O_RDONLY) < 0 && (errno == ENOENT || errno == ESRCH), "and in its directory: %d", errno);
    close(fd);
    close(dir);
}

// ---- a process ----------------------------------------------------------------------------

static int show_me(int argc, char **argv) { // (what "exec" below starts)
    (void)argc, (void)argv;
    write(1, "r", 1);
    for (;;) pause();
}
static void g_words(void) {
    static char big[6000];
    memset(big, 'x', sizeof big - 1);
    int p[2];
    pipe(p);
    const pid_t c = fork();
    if (c == 0) {
        dup2(p[1], 1);
        char *const argv[] = {"a name", "--show", "", big, "last one", NULL}, *const envp[] = {"ONE=1", "EMPTY=", "TWO=zwei drei", NULL};
        chdir("/tmp");
        umask(0137);
        signal(SIGUSR1, SIG_IGN);
        execve("/proc/self/exe", argv, envp);
        _exit(9);
    }
    close(p[1]);
    char r = 0;
    read(p[0], &r, 1);
    close(p[0]);
    static char want[7000];
    size_t n = 0;
    const char *const words[] = {"a name", "--show", "", big, "last one"};
    for (int i = 0; i < 5; ++i) { strcpy(want + n, words[i]); n += strlen(words[i]) + 1; }
    long got = whole("/proc/%d/cmdline", c);
    check(r == 'r' && got == (long)n && memcmp(text, want, n) == 0, "its arguments, as they were given: %ld bytes of %zu", got, n);
    got = whole("/proc/%d/environ", c);
    check(got == 27 && memcmp(text, "ONE=1\0EMPTY=\0TWO=zwei drei", 27) == 0, "its environment: %ld bytes", got);
    check(strcmp(link_of("/proc/%d/cwd", c), "/tmp") == 0 && strcmp(link_of("/proc/%d/root", c), "/") == 0 && strcmp(link_of("/proc/%d/exe", c), link_of("/proc/self/exe")) == 0,
          "where it is and what it runs: %s %s %s", link_of("/proc/%d/cwd", c), link_of("/proc/%d/root", c), link_of("/proc/%d/exe", c));
    whole("/proc/%d/status", c);
    check(strcmp(after(text, "Umask:"), "0137") == 0 && hex("SigIgn:") == 1 << (SIGUSR1 - 1) && hex("SigCgt:") == 0, "Umask %s, SigIgn %s, SigCgt %s", after(text, "Umask:"), after(text, "SigIgn:"), after(text, "SigCgt:"));
    finish(c);
    got = whole("/proc/self/auxv");
    const unsigned long *aux = (const unsigned long *)text;
    unsigned long page = 0, entry = 0, random = 0, uid = 99, end = 1;
    for (long i = 0; i + 1 < got / 8; i += 2) {
        if (aux[i] == AT_PAGESZ) page = aux[i + 1];
        if (aux[i] == AT_ENTRY) entry = aux[i + 1];
        if (aux[i] == AT_RANDOM) random = aux[i + 1];
        if (aux[i] == AT_EUID) uid = aux[i + 1];
        end = aux[i];
    }
    check(got % 16 == 0 && page == 4096 && entry == getauxval(AT_ENTRY) && random == getauxval(AT_RANDOM) && uid == 0 && end == AT_NULL, "the kernel's words to it: %ld bytes, page %lu, entry %lx", got, page, entry);
    prctl(PR_SET_NAME, "a (b) c) d");
    whole("/proc/self/stat");
    check(strstr(text, "(a (b) c) d) R ") != NULL && fields() == 52, "a name with brackets: %.40s, %d fields", text, fields());
    whole("/proc/self/comm");
    check(strcmp(text, "a (b) c) d\n") == 0, "comm: %s", text);
    check(put("/proc/self/comm", "a name that is too long for it\n") == 0 && whole("/proc/self/comm") == 16 && strcmp(text, "a name that is \n") == 0, "a new one: %s", text);
    char name[20] = {0};
    prctl(PR_GET_NAME, name);
    check(strcmp(name, "a name that is ") == 0, "and prctl() knows it: \"%s\"", name);
    check(put("/proc/1/comm", "mine") == -EINVAL, "of somebody else nobody changes it");
    prctl(PR_SET_NAME, "proctell");
}

static void *names_itself(void *x) {
    thread_id = (pid_t)syscall(SYS_gettid);
    while (!hold) usleep(1000);
    prctl(PR_GET_NAME, x);
    return NULL;
}
static void on_signal(int s) { (void)s; }
static void g_state(void) {
    pthread_t t[3];
    char name[20] = {0};
    hold = 0;
    thread_id = 0;
    pthread_create(&t[0], NULL, names_itself, name);
    while (!__atomic_load_n(&thread_id, __ATOMIC_ACQUIRE)) usleep(1000);
    char path[80];
    snprintf(path, sizeof path, "/proc/self/task/%d/comm", thread_id);
    const long w = put(path, "worker");
    whole("/proc/self/status");
    const long long threads = number("Threads:");
    whole("/proc/self/stat");
    const long long in_stat = field(20);
    whole("/proc/self/task/%d/stat", thread_id);
    check(strstr(text, "(worker) ") != NULL && field(4) == getppid(), "a thread that got a name (%ld): %.40s", w, text);
    hold = 1;
    pthread_join(t[0], NULL);
    check(strcmp(name, "worker") == 0 && threads == 2 && in_stat == 2, "it knows it: %s; %lld threads, %lld", name, threads, in_stat);
    whole("/proc/self/status");
    check(number("Threads:") == 1, "one again: %lld", number("Threads:"));

    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    sigaddset(&set, SIGRTMIN + 3);
    sigprocmask(SIG_BLOCK, &set, &old);
    signal(SIGUSR1, on_signal);
    signal(SIGHUP, SIG_IGN);
    kill(getpid(), SIGUSR2);
    whole("/proc/self/status");
    const unsigned long long blocked = 1ull << (SIGUSR2 - 1) | 1ull << (SIGRTMIN + 2), pending = (unsigned long long)(hex("SigPnd:") | hex("ShdPnd:"));
    check((unsigned long long)hex("SigBlk:") == blocked && pending == 1ull << (SIGUSR2 - 1) && hex("SigCgt:") == 1 << (SIGUSR1 - 1) && hex("SigIgn:") == 1,
          "signals: blocked %s, waiting %llx, caught %s, ignored %s", after(text, "SigBlk:"), pending, after(text, "SigCgt:"), after(text, "SigIgn:"));
    signal(SIGUSR2, SIG_IGN);
    sigprocmask(SIG_SETMASK, &old, NULL);
    signal(SIGUSR1, SIG_DFL);
    signal(SIGUSR2, SIG_DFL);
    signal(SIGHUP, SIG_DFL);

    whole("/proc/self/status");
    check(number("Tgid:") == getpid() && number("Pid:") == getpid() && number("PPid:") == getppid() && number("TracerPid:") == 0 && number("FDSize:") >= 64 &&
              strcmp(after(text, "Uid:"), "0\t0\t0\t0") == 0 && strcmp(after(text, "State:"), "R (running)") == 0,
          "status: %lld %lld %lld, Uid %s, %s", number("Tgid:"), number("Pid:"), number("PPid:"), after(text, "Uid:"), after(text, "State:"));
    check(hex("CapEff:") == 0x3fffffffffll && hex("CapBnd:") == 0x3fffffffffll && number("NoNewPrivs:") == 0, "root's capabilities: %s", after(text, "CapEff:"));
    const pid_t c = fork();
    if (c == 0) {
        const gid_t groups[2] = {1000, 77};
        setgroups(2, groups);
        setresgid(1000, 1001, 1002);
        setresuid(1000, 1001, 1002);
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        setpgid(0, 0);
        nice(5);
        for (;;) pause();
    }
    until_state(c, 'S');
    whole("/proc/%d/status", c);
    check(strcmp(after(text, "Uid:"), "1000\t1001\t1002\t1001") == 0 && strcmp(after(text, "Gid:"), "1000\t1001\t1002\t1001") == 0 && strncmp(after(text, "Groups:"), "77 1000", 7) == 0 &&
              hex("CapEff:") == 0 && hex("CapPrm:") == 0 && number("NoNewPrivs:") == 1 && strcmp(after(text, "State:"), "S (sleeping)") == 0,
          "somebody with many ids: %s | %s | %s| %s", after(text, "Uid:"), after(text, "Gid:"), after(text, "Groups:"), after(text, "State:"));
    whole("/proc/%d/stat", c);
    check(field(4) == getpid() && field(5) == c && field(6) == getsid(0) && field(18) == 25 && field(19) == 5 && field(20) == 1 && field(38) == SIGCHLD, "stat: parent %lld group %lld session %lld priority %lld nice %lld threads %lld at its end %lld",
          field(4), field(5), field(6), field(18), field(19), field(20), field(38));
    whole("/proc/%d/wchan", c);
    check(strstr(text, "pause") != NULL || strstr(text, "sigsuspend") != NULL || strstr(text, "poll") != NULL || strstr(text, "schedule") != NULL, "it sleeps in %s", text);
    kill(c, SIGSTOP);
    int st;
    waitpid(c, &st, WUNTRACED);
    whole("/proc/%d/status", c);
    check(strcmp(after(text, "State:"), "T (stopped)") == 0, "stopped: %s", after(text, "State:"));
    kill(c, SIGKILL);
    siginfo_t si;
    waitid(P_PID, (id_t)c, &si, WEXITED | WNOWAIT);
    whole("/proc/%d/status", c);
    const int z = strcmp(after(text, "State:"), "Z (zombie)") == 0 && number("VmSize:") == -1 && number("PPid:") == getpid() && number("FDSize:") == 0;
    whole("/proc/%d/stat", c);
    check(z && state_of(c) == 'Z' && field(23) == 0 && field(24) == 0 && field(52) == SIGKILL, "ended and not asked after: %c, code %lld", state_of(c), field(52));
    const long cmd = whole("/proc/%d/cmdline", c), maps = whole("/proc/%d/maps", c);
    check(cmd == 0 && maps == 0 && strcmp(link_of("/proc/%d/exe", c), "errno 2") == 0, "nothing is left of it: %ld %ld %s", cmd, maps, link_of("/proc/%d/exe", c));
    reaped(c);
    // Since when: in ticks since the machine was started.
    const int64_t t0 = now_on(CLOCK_BOOTTIME) / 10000000;
    const pid_t s = sleeper();
    const int64_t t1 = now_on(CLOCK_BOOTTIME) / 10000000;
    whole("/proc/%d/stat", s);
    check(field(22) >= t0 - 1 && field(22) <= t1 + 1, "started at %lld: between %lld and %lld", field(22), (long long)t0, (long long)t1);
    whole("/proc/self/task/%d/children", getpid());
    check(atoi(text) == s && strchr(text, ' ') != NULL && strchr(text, ' ')[1] == 0, "its children: %s(%d)", text, s);
    finish(s);
}

static int64_t mapped_bytes(const char *maps, int *lines) {
    int64_t sum = 0;
    *lines = 0;
    for (const char *p = maps; p && *p; p = strchr(p, '\n'), p = p ? p + 1 : p) {
        unsigned long long a = 0, b = 0;
        char prot[8];
        if (sscanf(p, "%llx-%llx %7s", &a, &b, prot) == 3) { sum += (int64_t)(b - a); ++*lines; }
    }
    return sum;
}
static const char *mapping_at(const void *v) { // its line in `text`
    static char line[400];
    line[0] = 0;
    for (const char *p = text; p && *p; p = strchr(p, '\n'), p = p ? p + 1 : p) {
        unsigned long long a = 0, b = 0;
        if (sscanf(p, "%llx-%llx ", &a, &b) != 2 || (uintptr_t)v < a || (uintptr_t)v >= b) continue;
        size_t n = strcspn(p, "\n");
        if (n > 399) n = 399;
        memcpy(line, p, n);
        line[n] = 0;
        break;
    }
    return line;
}
static long smaps_of(const void *v, const char *key) { // kB
    const char *at = mapping_at(v);
    const char *p = *at ? strstr(text, at) : NULL;
    const char *k = p ? strstr(p, key) : NULL;
    return k ? strtol(k + strlen(key), NULL, 10) : -1;
}
static int in_bss = 1;
static void g_memory(void) {
    char *a = mmap(NULL, 64 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect(a + 32 * 4096, 4096, PROT_NONE); // (what is beside it is somebody else's)
    for (int i = 0; i < 10; ++i) a[i * 4096] = 1;
    int stack_var = 0, lines = 0;
    const char *heap = malloc(100);
    whole("/proc/self/maps");
    const int64_t bytes = mapped_bytes(text, &lines);
    check(strstr(mapping_at(&stack_var), "[stack]") != NULL && strstr(mapping_at(&stack_var), " rw-p ") != NULL, "the stack: %s", mapping_at(&stack_var));
    check(strstr(mapping_at((void *)(uintptr_t)&g_memory), "r-xp") != NULL && strstr(mapping_at((void *)(uintptr_t)&g_memory), link_of("/proc/self/exe")) != NULL, "this function: %s", mapping_at((void *)(uintptr_t)&g_memory));
    check(strstr(mapping_at(&in_bss), " rw-p ") != NULL && strstr(mapping_at(a), " rw-p 00000000 00:00 0") != NULL && strstr(mapping_at(a + 32 * 4096), " ---p ") != NULL && heap != NULL, "data, memory, a closed page: %s", mapping_at(a + 32 * 4096));
    struct stat st;
    stat("/proc/self/exe", &st);
    unsigned dev_hi = 0, dev_lo = 0;
    unsigned long long ino = 0;
    sscanf(mapping_at((void *)(uintptr_t)&g_memory), "%*s %*s %*s %x:%x %llu", &dev_hi, &dev_lo, &ino);
    check(ino == st.st_ino && makedev(dev_hi, dev_lo) == st.st_dev, "which file it is: %x:%x %llu, stat() %llx %llu", dev_hi, dev_lo, ino, (unsigned long long)st.st_dev, (unsigned long long)st.st_ino);
    whole("/proc/self/statm");
    long m[7] = {0};
    const int n = sscanf(text, "%ld %ld %ld %ld %ld %ld %ld", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], &m[6]);
    whole("/proc/self/stat");
    const long long vsize = field(23), rss = field(24), sp = field(28), code = field(26), code_end = field(27);
    whole("/proc/self/status");
    check(n == 7 && m[0] * 4096 == bytes && vsize == bytes && number("VmSize:") * 1024 == bytes, "one size everywhere: maps %lld, statm %ld, stat %lld, status %lld kB", (long long)bytes, m[0] * 4096, vsize, number("VmSize:"));
    check(m[1] >= 20 && m[1] < 2000 && llabs(rss - m[1]) <= 4 && llabs(number("VmRSS:") / 4 - m[1]) <= 4 && number("RssAnon:") + number("RssFile:") + number("RssShmem:") == number("VmRSS:"),
          "and what is there of it: statm %ld, stat %lld, status %lld kB (%lld + %lld + %lld)", m[1], rss, number("VmRSS:"), number("RssAnon:"), number("RssFile:"), number("RssShmem:"));
    check(sp > (long long)(uintptr_t)&stack_var && sp - (long long)(uintptr_t)&stack_var < 1 << 20 && code <= (long long)(uintptr_t)&g_memory && code_end > (long long)(uintptr_t)&g_memory, "where its stack began and its code is: %llx, %llx-%llx", sp, code, code_end);
    whole("/proc/self/smaps");
    const long rss1 = smaps_of(a, "Rss:"), dirty = smaps_of(a, "Private_Dirty:"), size = smaps_of(a, "Size:");
    check(rss1 == 40 && dirty == 40 && size == 128, "smaps: ten pages of thirty-two written: Rss %ld, Private_Dirty %ld, Size %ld", rss1, dirty, size);
    long sum = 0;
    for (const char *p = text; (p = strstr(p, "\nRss:")) != NULL; ++p) sum += strtol(p + 5, NULL, 10);
    whole("/proc/self/smaps_rollup");
    check(labs(number("Rss:") - sum) <= 32 && sum > 100, "all together: %lld kB, one by one %ld kB", number("Rss:"), sum);
    const pid_t c = fork();
    if (c == 0) for (;;) pause();
    until_state(c, 'S');
    whole("/proc/self/smaps");
    const long shared = smaps_of(a, "Shared_Dirty:") + smaps_of(a, "Shared_Clean:"), pss = smaps_of(a, "Pss:");
    check(shared == 40 && pss == 20, "after a fork they are had by two: %ld shared, a share of %ld", shared, pss);
    finish(c);
    const int64_t before = number("x") + 1;
    (void)before;
    char *big = mmap(NULL, 8 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    whole("/proc/self/status");
    const long long r0 = number("VmRSS:"), s0 = number("VmSize:");
    memset(big, 1, 8 << 20);
    whole("/proc/self/status");
    const long long r1 = number("VmRSS:"), peak = number("VmHWM:");
    munmap(big, 8 << 20);
    whole("/proc/self/status");
    check(llabs(r1 - r0 - 8192) <= 64 && llabs(number("VmRSS:") - r0) <= 64 && peak >= r1 && number("VmHWM:") >= r1 && s0 - number("VmSize:") == 8192,
          "eight megabytes come and go: %lld, %lld, %lld kB; at most %lld", r0, r1, number("VmRSS:"), number("VmHWM:"));
    // limits
    struct rlimit lim = {100, 200}, was;
    getrlimit(RLIMIT_NPROC, &was);
    setrlimit(RLIMIT_NPROC, &lim);
    whole("/proc/self/limits");
    char want[100];
    snprintf(want, sizeof want, "%-20s %-20s %-10s", "100", "200", "processes");
    check(strcmp(after(text, "Max processes"), want) == 0 && strncmp(after(text, "Max cpu time"), "unlimited            unlimited            seconds", 49) == 0, "limits: %s", after(text, "Max processes"));
    setrlimit(RLIMIT_NPROC, &was);
}

// ---- what it reads and writes, what it has open --------------------------------------------

static void g_files(void) {
    static char block[10000];
    int p[2];
    pipe(p);
    long long before[4], later[4];
    const char *const keys[4] = {"rchar:", "wchar:", "syscr:", "syscw:"};
    whole("/proc/self/io");
    for (int i = 0; i < 4; ++i) before[i] = number(keys[i]);
    for (int i = 0; i < 5; ++i) { write(p[1], block, 10000); read(p[0], block, 10000); }
    read(-1, block, 1);
    whole("/proc/self/io");
    for (int i = 0; i < 4; ++i) later[i] = number(keys[i]) - before[i];
    // (The first reading of the file itself counts, too: some hundred bytes, two calls.)
    check(before[0] >= 0 && later[0] >= 50000 && later[0] < 51000 && later[1] == 50000 && later[2] >= 6 && later[2] <= 9 && later[3] == 5, "io: read %lld in %lld, written %lld in %lld", later[0], later[2], later[1], later[3]);
    const int fd = open("/tmp/proctell.file", O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC | O_APPEND, 0600);
    write(fd, block, 1234);
    whole("/proc/self/fdinfo/%d", fd);
    check(number("pos:") == 1234 && number("flags:") == (O_RDWR | O_APPEND | O_CLOEXEC | 0400000 /*O_LARGEFILE on arm64*/) && number("mnt_id:") > 0, "a descriptor: at %s, flags %s, mount %s", after(text, "pos:"), after(text, "flags:"), after(text, "mnt_id:"));
    flock(fd, LOCK_EX);
    struct stat st;
    fstat(fd, &st);
    char want[60];
    snprintf(want, sizeof want, "%02x:%02x:%llu 0 EOF", major(st.st_dev), minor(st.st_dev), (unsigned long long)st.st_ino);
    whole("/proc/self/fdinfo/%d", fd);
    check(strstr(after(text, "lock:"), "FLOCK  ADVISORY  WRITE") != NULL && strstr(after(text, "lock:"), want) != NULL, "with a lock: %s (%s)", after(text, "lock:"), want);
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 10, .l_len = 5};
    fcntl(fd, F_SETLK, &l);
    whole("/proc/locks");
    char mine[60];
    snprintf(mine, sizeof mine, "POSIX  ADVISORY  WRITE %d ", getpid());
    snprintf(want, sizeof want, ":%llu 10 14", (unsigned long long)st.st_ino);
    check(strstr(text, mine) != NULL && strstr(text, want) != NULL && strstr(text, "FLOCK  ADVISORY  WRITE ") != NULL, "/proc/locks:\n%s", text);
    check(strcmp(link_of("/proc/self/fd/%d", fd), "/tmp/proctell.file") == 0, "its name: %s", link_of("/proc/self/fd/%d", fd));
    unlink("/tmp/proctell.file");
    check(strcmp(link_of("/proc/self/fd/%d", fd), "/tmp/proctell.file (deleted)") == 0, "without one: %s", link_of("/proc/self/fd/%d", fd));
    close(fd);
    const int ev = eventfd(77, EFD_NONBLOCK);
    whole("/proc/self/fdinfo/%d", ev);
    check(hex("eventfd-count:") == 77 && strcmp(link_of("/proc/self/fd/%d", ev), "anon_inode:[eventfd]") == 0, "an eventfd: %s, %s", after(text, "eventfd-count:"), link_of("/proc/self/fd/%d", ev));
    char name[60];
    fstat(p[0], &st);
    snprintf(name, sizeof name, "pipe:[%llu]", (unsigned long long)st.st_ino);
    check(strcmp(link_of("/proc/self/fd/%d", p[0]), name) == 0, "a pipe: %s, %s", link_of("/proc/self/fd/%d", p[0]), name);
    snprintf(name, sizeof name, "/proc/self/fd/%d", p[0]);
    struct stat r, w;
    lstat(name, &r);
    snprintf(name, sizeof name, "/proc/self/fd/%d", p[1]);
    lstat(name, &w);
    check(S_ISLNK(r.st_mode) && (r.st_mode & 0777) == 0500 && (w.st_mode & 0777) == 0300 && r.st_size == 64, "the links say for what it is open: %o %o, size %lld", r.st_mode, w.st_mode, (long long)r.st_size);
    check(whole("/proc/self/fdinfo/63") == -ENOENT && strcmp(link_of("/proc/self/fd/63"), "errno 2") == 0, "one that is not open");
    close(ev);
    close(p[0]);
    close(p[1]);
    whole("/proc/self/cgroup");
    check(strcmp(text, "0::/\n") == 0, "its control group: %s", text);
}

// ---- wishes ------------------------------------------------------------------------------------

static int oom_as_user(void) {
    if (put("/proc/self/oom_score_adj", "300") != 0 || setgid(1000) != 0 || setuid(1000) != 0) return 1;
    if (put("/proc/self/oom_score_adj", "400") != -EACCES || prctl(PR_SET_DUMPABLE, 1) != 0) return 6;
    if (put("/proc/self/oom_score_adj", "400") != 0) return 2;
    if (put("/proc/self/oom_score_adj", "100") != -EACCES) return 3;
    if (put("/proc/self/oom_score_adj", "1001") != -EINVAL || put("/proc/self/oom_score_adj", "x") != -EINVAL) return 4;
    const pid_t c = sleeper();
    whole("/proc/%d/oom_score_adj", c);
    finish(c);
    return strcmp(text, "400\n") == 0 ? 0 : 5;
}
static int other_users_files(void) {
    static const char *const kShut[] = {"environ", "maps", "smaps", "io", "auxv", "cwd", "exe", "root", "fd", "fdinfo", "ns", "ns/uts", "personality"};
    static const char *const kOpen[] = {"stat", "status", "statm", "cmdline", "comm", "limits", "cgroup", "mounts", "oom_score", "wchan"};
    if (!as_user()) return 1;
    char path[100], b[600];
    for (unsigned i = 0; i < sizeof kShut / sizeof *kShut; ++i) {
        snprintf(path, sizeof path, "/proc/1/%s", kShut[i]);
        const int fd = open(path, O_RDONLY);
        // (The names of the namespaces are no secret.)
        if (strcmp(kShut[i], "ns") == 0) { close(fd); continue; }
        if (fd >= 0 || errno != EACCES) { printf("    %s: %d, errno %d\n", path, fd, errno); fflush(stdout); return 2; }
    }
    for (unsigned i = 0; i < sizeof kOpen / sizeof *kOpen; ++i) {
        snprintf(path, sizeof path, "/proc/1/%s", kOpen[i]);
        const int fd = open(path, O_RDONLY);
        if (fd < 0 || read(fd, b, sizeof b) < 0) { printf("    %s: %d, errno %d\n", path, fd, errno); fflush(stdout); return 3; }
        close(fd);
    }
    if (strcmp(link_of("/proc/1/exe"), "errno 13") != 0 || strcmp(link_of("/proc/1/ns/uts"), "errno 13") != 0) return 4;
    whole("/proc/1/stat");
    if (field(26) > 1 || field(28) != 0) return 5; // where things are in its memory
    if (open("/proc/kmsg", O_RDONLY) >= 0) return 6;
    if (open("/proc/sys/kernel/hostname", O_WRONLY) >= 0 || errno != EACCES) return 7;
    return 0;
}
static void g_rights(void) {
    whole("/proc/self/oom_score_adj");
    check(strcmp(text, "0\n") == 0, "oom_score_adj: %s", text);
    int r = apart(oom_as_user);
    check(r == 0, "everybody may offer themselves, and only root takes it back (%d)", r);
    r = apart(other_users_files);
    check(r == 0, "what an ordinary user sees of init (%d)", r);
}

// ---- namespaces -----------------------------------------------------------------------------------

static int spaces(void) {
    struct stat a, b;
    char was[60], path[60];
    snprintf(was, sizeof was, "%s", link_of("/proc/self/ns/uts"));
    if (strncmp(was, "uts:[", 5) != 0 || stat("/proc/self/ns/uts", &a) != 0 || strtoull(was + 5, NULL, 10) != a.st_ino) return 1;
    if (strcmp(link_of("/proc/1/ns/uts"), was) != 0) return 2;
    const int old = open("/proc/self/ns/uts", O_RDONLY | O_CLOEXEC);
    if (old < 0) return 3;
    if (unshare(CLONE_NEWUTS) != 0 || sethostname("elsewhere", 9) != 0) return 4;
    if (strcmp(link_of("/proc/self/ns/uts"), was) == 0 || stat("/proc/self/ns/uts", &b) != 0 || b.st_ino == a.st_ino || a.st_dev != b.st_dev) return 5;
    whole("/proc/sys/kernel/hostname");
    if (strcmp(text, "elsewhere\n") != 0) return 6;
    whole("/proc/1/ns/uts");
    snprintf(path, sizeof path, "%s", link_of("/proc/self/fd/%d", old));
    if (strcmp(path, was) != 0) return 7;
    if (setns(old, CLONE_NEWNET) == 0 || errno != EINVAL) return 8;
    if (setns(old, CLONE_NEWUTS) != 0 || strcmp(link_of("/proc/self/ns/uts"), was) != 0) return 9;
    whole("/proc/sys/kernel/hostname");
    if (strcmp(text, "elsewhere\n") == 0) return 10;
    static const char *const kAll[] = {"cgroup", "ipc", "mnt", "net", "pid", "pid_for_children", "time", "time_for_children", "user", "uts"};
    for (unsigned i = 0; i < sizeof kAll / sizeof *kAll; ++i)
        if (strstr(link_of("/proc/self/ns/%s", kAll[i]), ":[4026531") == NULL) return 11;
    if (setns(0, 0) == 0 || (errno != EINVAL && errno != EBADF) || setns(60, 0) == 0 || errno != EBADF) return 12;
    return 0;
}
static int maps_of_ids(void) {
    if (!as_user() || unshare(CLONE_NEWUSER) != 0) return 1;
    if (put("/proc/self/uid_map", "0 0 1\n") != -EPERM) return 2;       // root is not theirs to map
    if (put("/proc/self/uid_map", "0 1000 2\n") != -EPERM) return 3;    // nor a neighbour
    if (put("/proc/self/uid_map", "0 1000 x\n") != -EINVAL) return 4;
    if (put("/proc/self/uid_map", "0 1000 1\n") != 0) return 5;
    if (put("/proc/self/uid_map", "0 1000 1\n") != -EPERM) return 6;    // once
    if (put("/proc/self/gid_map", "0 1000 1\n") != -EPERM) return 7;    // not before they give up setgroups()
    whole("/proc/self/setgroups");
    if (strcmp(text, "allow\n") != 0) return 8;
    if (put("/proc/self/setgroups", "no") != -EINVAL || put("/proc/self/setgroups", "deny") != 0) return 9;
    if (put("/proc/self/gid_map", "0 1000 1\n") != 0) return 10;
    if (put("/proc/self/setgroups", "allow") != -EPERM) return 11;
    if (setgroups(0, NULL) == 0 || errno != EPERM) return 12;
    whole("/proc/self/uid_map");
    unsigned a = 9, b = 9, c = 9;
    if (sscanf(text, "%u %u %u", &a, &b, &c) != 3 || a != 0 || b != 1000 || c != 1 || strlen(text) != 33) return 13;
    if (getuid() != 0 || getgid() != 0) return 14;
    whole("/proc/self/status");
    return strcmp(after(text, "Uid:"), "0\t0\t0\t0") == 0 ? 0 : 15;
}
static int map_of_a_child(void) { // the way of newuidmap: who made it says who is who in there
    int p[2], q[2];
    if (pipe(p) != 0 || pipe(q) != 0) return 1;
    const pid_t c = fork();
    if (c == 0) {
        char x;
        if (unshare(CLONE_NEWUSER) != 0) _exit(1);
        write(p[1], "u", 1);
        read(q[0], &x, 1);
        _exit(getuid() == 5 && getgid() == 6 ? 0 : 2);
    }
    char x, path[60];
    if (read(p[0], &x, 1) != 1) return 2;
    snprintf(path, sizeof path, "/proc/%d/uid_map", c);
    const long u = put(path, "5 0 1");
    snprintf(path, sizeof path, "/proc/%d/gid_map", c);
    const long g = put(path, "6 0 1");
    write(q[1], "x", 1);
    const int st = reaped(c);
    return u != 0 ? 3 : g != 0 ? 4 : st != 0 ? 5 : 0;
}
static int clocks_ahead(void) {
    if (put("/proc/self/timens_offsets", "monotonic 100 0") == 0) return 1; // not of the first one
    if (unshare(CLONE_NEWTIME) != 0) return 2;
    if (put("/proc/self/timens_offsets", "monotonic 1000 x") != -EINVAL || put("/proc/self/timens_offsets", "tai 1000 0") != -EINVAL) return 3;
    const long r = put("/proc/self/timens_offsets", "monotonic 1000 0\nboottime 1000 0\n");
    if (r != 0) return 4;
    whole("/proc/self/timens_offsets");
    long s1 = 0, s2 = 0, n1 = 9, n2 = 9;
    if (sscanf(text, "monotonic %ld %ld\nboottime %ld %ld\n", &s1, &n1, &s2, &n2) != 4 || s1 != 1000 || s2 != 1000 || n1 != 0 || n2 != 0) return 5;
    const int64_t here = now_on(CLOCK_MONOTONIC);
    const pid_t c = fork();
    if (c == 0) {
        const int64_t t = now_on(CLOCK_MONOTONIC);
        // (As Linux has it, only the children are in there. Here the caller is, too: known.)
        _exit(t >= 1000000000000 && t - here < 1010000000000 ? 0 : 1);
    }
    return reaped(c) == 0 ? 0 : 6;
}
static int numbers_inside(void) {
    if (unshare(CLONE_NEWPID) != 0) return 1;
    int p[2];
    pipe(p);
    const pid_t c = fork();
    if (c == 0) {
        if (fork() == 0) for (;;) pause(); // 2 (fork() itself still says what its number is outside)
        until_state(2, 'S');
        whole("/proc/self/status");
        int r = strcmp(link_of("/proc/self"), "1") != 0 ? 1 : number("Pid:") != 1 || number("PPid:") != 0 ? 2 : 0;
        whole("/proc/2/status");
        if (r == 0 && (number("Pid:") != 2 || number("PPid:") != 1)) r = 4;
        if (r == 0 && (in_dir("/proc", "2") != 1 || in_dir("/proc", "3") != 0)) r = 5;
        write(p[1], &r, sizeof r);
        for (;;) pause();
    }
    int r = 9;
    read(p[0], &r, sizeof r);
    whole("/proc/%d/status", c);
    char want[60];
    snprintf(want, sizeof want, "%d\t1", c);
    if (r == 0 && (number("Pid:") != c || strcmp(after(text, "NSpid:"), want) != 0)) r = 6;
    finish(c);
    return r == 0 ? 0 : 10 + r;
}
static void g_spaces(void) {
    int r = apart(spaces);
    check(r == 0, "the links in ns/, what they say, and setns() (%d)", r);
    r = apart(maps_of_ids);
    check(r == 0, "uid_map, gid_map, setgroups by an ordinary user (%d)", r);
    r = apart(map_of_a_child);
    check(r == 0, "written by the parent (%d)", r);
    r = apart(clocks_ahead);
    check(r == 0, "timens_offsets (%d)", r);
    r = apart(numbers_inside);
    check(r == 0, "in a pid namespace of its own (%d)", r);
}

// ---- the machine --------------------------------------------------------------------------------------

struct Cpu { long long v[10]; };
static struct Cpu cpu_line(const char *name) {
    struct Cpu c = {{0}};
    const char *s = after(text, name);
    char *e = NULL;
    for (int i = 0; i < 10; ++i, s = e) c.v[i] = strtoll(s, &e, 10);
    return c;
}
static void g_machine(void) {
    const long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    char path[100];
    double up = -1, idle = -1, b0 = now_on(CLOCK_BOOTTIME) / 1e9;
    whole("/proc/uptime");
    sscanf(text, "%lf %lf", &up, &idle);
    const double b1 = now_on(CLOCK_BOOTTIME) / 1e9;
    check(up >= b0 - 0.011 && up <= b1 + 0.011 && idle > 0 && idle <= up * cpus + 1, "/proc/uptime %.2f %.2f, the clock %.2f, %ld CPUs", up, idle, b0, cpus);
    whole("/proc/stat");
    struct Cpu all = cpu_line("cpu "), sum = {{0}};
    int rows = 0;
    for (long i = 0; i < cpus; ++i) {
        snprintf(path, sizeof path, "cpu%ld ", i);
        rows += *after(text, path) != 0;
        const struct Cpu c = cpu_line(path);
        for (int k = 0; k < 10; ++k) sum.v[k] += c.v[k];
    }
    snprintf(path, sizeof path, "cpu%ld ", cpus);
    int same = rows == cpus && *after(text, path) == 0;
    for (int k = 0; k < 10; ++k) same = same && llabs(sum.v[k] - all.v[k]) <= cpus;
    long long total = 0;
    for (int k = 0; k < 8; ++k) total += all.v[k];
    check(same && llabs(total - (long long)(up * 100 * cpus)) <= 100 * cpus, "/proc/stat: %d CPUs, their sums, and all their time: %lld of %.0f ticks", rows, total, up * 100 * cpus);
    const long long btime = number("btime"), ctxt = number("ctxt"), forks = number("processes"), running = number("procs_running");
    const char *s = strstr(text, "intr ");
    char *e = NULL;
    long long intr = s ? strtoll(s + 5, &e, 10) : -1, rest = 0;
    while (e && *e == ' ') rest += strtoll(e, &e, 10);
    check(llabs(btime + (long long)up - time(NULL)) <= 2 && running >= 1 && intr > 0 && intr == rest, "started at %lld; %lld running; %lld interrupts, one by one %lld", btime, running, intr, rest);
    for (int i = 0; i < 10; ++i) finish(sleeper());
    whole("/proc/stat");
    check(number("processes") - forks >= 10 && number("processes") - forks < 40 && number("ctxt") - ctxt >= 20, "ten children later: %lld processes and %lld switches more", number("processes") - forks, number("ctxt") - ctxt);
    whole("/proc/loadavg");
    double l1 = -1, l2 = -1, l3 = -1;
    int run = 0, there = 0, last = 0;
    const int n = sscanf(text, "%lf %lf %lf %d/%d %d", &l1, &l2, &l3, &run, &there, &last);
    const pid_t c = sleeper();
    struct sysinfo si;
    sysinfo(&si);
    check(n == 6 && l1 >= 0 && l1 < 64 && run >= 1 && there >= 3 && last > 0 && last < c && c - last < 10 && si.loads[0] / 65536.0 - l1 < 1 && l1 - si.loads[0] / 65536.0 < 1, "/proc/loadavg: %.60s", text);
    finish(c);
    whole("/proc/cpuinfo");
    int processors = 0;
    for (const char *p = text; (p = strstr(p, "processor\t")) != NULL; ++p) ++processors;
    check(processors == cpus && strstr(text, "CPU implementer\t: 0x") != NULL && strstr(after(text, "Features"), "fp asimd") != NULL, "/proc/cpuinfo: %d; %s", processors, after(text, "Features"));
    whole("/proc/interrupts");
    check(strstr(text, "CPU0") != NULL && strstr(text, "arch_timer") != NULL, "/proc/interrupts: %.200s", text);
    whole("/proc/version");
    struct utsname u;
    uname(&u);
    char want[200];
    snprintf(want, sizeof want, "Linux version %s ", u.release);
    check(strncmp(text, want, strlen(want)) == 0, "%s", text);
}
static void g_store(void) {
    struct sysinfo si;
    sysinfo(&si);
    whole("/proc/meminfo");
    const long long total = number("MemTotal:"), left = number("MemFree:"), can = number("MemAvailable:"), cached = number("Cached:");
    check(total == (long long)(si.totalram * si.mem_unit / 1024) && left > 0 && left <= can && can <= total && llabs(left - (long long)(si.freeram * si.mem_unit / 1024)) < 2048, "/proc/meminfo: %lld, %lld free, %lld to be had; sysinfo() %llu, %llu", total, left, can,
          (unsigned long long)(si.totalram * si.mem_unit / 1024), (unsigned long long)(si.freeram * si.mem_unit / 1024));
    char *big = mmap(NULL, 16 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    whole("/proc/meminfo");
    const long long f0 = number("MemFree:");
    memset(big, 1, 16 << 20);
    whole("/proc/meminfo");
    const long long f1 = number("MemFree:");
    munmap(big, 16 << 20);
    check(f0 - f1 > 16000 && f0 - f1 < 18000, "sixteen megabytes taken: %lld less free", f0 - f1);
    (void)cached;
    whole("/proc/vmstat");
    check(number("nr_free_pages") > 0 && number("pgfault") > 1000 && number("pgpgin") > 0, "/proc/vmstat: %lld pages free, %lld put in place, %lld kB read", number("nr_free_pages"), number("pgfault"), number("pgpgin"));
    whole("/proc/diskstats");
    int hi = 0, lo = 0;
    char name[40] = "";
    long long v[11] = {0};
    const int n = sscanf(text, "%d %d %39s %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld", &hi, &lo, name, &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6], &v[7], &v[8], &v[9], &v[10]);
    static char block[65536];
    const int fd = open("/proctell.dat", O_RDWR | O_CREAT | O_TRUNC, 0600);
    memset(block, 'p', sizeof block);
    const long wrote = write(fd, block, sizeof block);
    fsync(fd);
    whole("/proc/diskstats");
    long long w[11] = {0};
    sscanf(text, "%d %d %39s %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld %lld", &hi, &lo, name, &w[0], &w[1], &w[2], &w[3], &w[4], &w[5], &w[6], &w[7], &w[8], &w[9], &w[10]);
    check(n == 14 && v[0] > 0 && v[2] >= v[0] * 2 && wrote == 65536 && w[6] - v[6] >= 128 && w[4] > v[4], "/proc/diskstats: %s %lld reads of %lld sectors; 64 KiB written: %lld sectors more", name, v[0], v[2], w[6] - v[6]);
    whole("/proc/self/io");
    check(number("write_bytes:") >= 65536, "and of this process: %lld", number("write_bytes:"));
    struct stat st;
    fstat(fd, &st);
    close(fd);
    unlink("/proctell.dat");
    whole("/proc/partitions");
    char on[40] = "";
    long long blocks = 0;
    for (const char *p = text; p && *p; p = strchr(p, '\n'), p = p ? p + 1 : p) {
        char it[40];
        long long b;
        if (sscanf(p, "%d %d %lld %39s", &hi, &lo, &b, it) == 4 && makedev((unsigned)hi, (unsigned)lo) == st.st_dev) snprintf(on, sizeof on, "/dev/%s / ", it), blocks = b;
    }
    whole("/proc/mounts");
    struct statfs fs;
    statfs("/", &fs);
    check(*on && strstr(text, on) == text && blocks * 1024 >= (long long)(fs.f_blocks * (unsigned long)fs.f_bsize), "/proc/partitions, mounts, stat() and statfs() mean one disk: \"%s\", %lld kB", on, blocks);
    check(st.st_blksize >= 512, "stat(): pieces of %ld bytes", (long)st.st_blksize);
}
static int settings(void) {
    static const struct { const char *path; long long least, most; } kNumbers[] = {
        {"kernel/pid_max", 100, 4194304}, {"kernel/threads-max", 10, 4194304}, {"kernel/cap_last_cap", 37, 37}, {"kernel/ngroups_max", 32, 65536},
        {"kernel/random/entropy_avail", 1, 4096}, {"kernel/random/poolsize", 256, 4096}, {"vm/overcommit_memory", 0, 2}, {"vm/max_map_count", 100, 1000000},
        {"vm/swappiness", 0, 100}, {"fs/file-max", 100, 1ll << 62}, {"fs/pipe-max-size", 4096, 1 << 30}, {"net/core/somaxconn", 1, 65536}};
    int bad = 0;
    for (unsigned i = 0; i < sizeof kNumbers / sizeof *kNumbers; ++i) {
        const long n = whole("/proc/sys/%s", kNumbers[i].path);
        const long long v = n > 0 ? strtoll(text, NULL, 10) : -1;
        if (n <= 0 || text[n - 1] != '\n' || v < kNumbers[i].least || v > kNumbers[i].most) { printf("    /proc/sys/%s: %ld \"%s\"\n", kNumbers[i].path, n, text); ++bad; }
    }
    return bad;
}
static void g_settings(void) {
    struct utsname u;
    uname(&u);
    whole("/proc/sys/kernel/osrelease");
    text[strcspn(text, "\n")] = 0;
    check(strcmp(text, u.release) == 0, "osrelease %s", text);
    int bad = settings();
    check(bad == 0, "the numbers in /proc/sys: %d are not there or out of reason", bad);
    const long w = put("/proc/sys/kernel/hostname", "a-new-name\n");
    uname(&u);
    char back[80];
    snprintf(back, sizeof back, "%s", u.nodename);
    check(w == 0 && strcmp(back, "a-new-name") == 0, "a new name for the machine (%ld): %s", w, back);
    sethostname("index", 5);
    whole("/proc/sys/kernel/hostname");
    check(strcmp(text, "index\n") == 0, "and back: %s", text);
    char longer[70];
    memset(longer, 'n', sizeof longer);
    check(sethostname(longer, 65) == -1 && errno == EINVAL && sethostname(longer, 64) == 0 && uname(&u) == 0 && strlen(u.nodename) == 64, "at most 64 letters: %zu", strlen(u.nodename));
    sethostname("index", 5);
    check(open("/proc/sys/kernel/osrelease", O_WRONLY) < 0 && errno == EACCES, "what nobody can set: %d", errno);
    char a[64], b[64];
    whole("/proc/sys/kernel/random/boot_id");
    snprintf(a, sizeof a, "%s", text);
    whole("/proc/sys/kernel/random/boot_id");
    snprintf(b, sizeof b, "%s", text);
    check(strlen(a) == 37 && strcmp(a, b) == 0, "boot_id stays: %s", a);
    whole("/proc/filesystems");
    check(strstr(text, "nodev\ttmpfs\n") != NULL && strstr(text, "nodev\tproc\n") != NULL && strstr(text, "\text2\n") != NULL, "/proc/filesystems");
    struct statfs fs;
    check(whole("/sys/devices/system/cpu/online") > 0 && statfs("/sys", &fs) == 0 && fs.f_type == 0x62656572, "/sys: CPUs %s", text);
}
static int read_messages(void) {
    if (!as_user()) return 1;
    if (syscall(SYS_syslog, 10, NULL, 0) <= 0) return 2;
    if (syscall(SYS_syslog, 3, other, 4096) < 0) return 3; // (nothing may have been said since they were cleared)
    if (syscall(SYS_syslog, 5, NULL, 0) != -1 || errno != EPERM) return 4;
    struct { uint32_t version; int pid; } h = {0x20080522, 0};
    struct { uint32_t e, p, i; } d[2] = {{9, 9, 9}, {9, 9, 9}};
    if (syscall(SYS_capget, &h, d) != 0 || d[0].e || d[0].p || d[1].e) return 5;
    h.pid = 1;
    if (syscall(SYS_capget, &h, d) != 0 || d[0].e != 0xffffffffu || d[1].p != 0x3f) return 6;
    h.pid = 99999999;
    if (syscall(SYS_capget, &h, d) != -1 || errno != ESRCH) return 7;
    h.version = 7;
    if (syscall(SYS_capget, &h, d) != -1 || errno != EINVAL || h.version != 0x20080522) return 8;
    if (prctl(PR_CAPBSET_READ, 37) != 1 || prctl(PR_CAPBSET_READ, 38) != -1 || errno != EINVAL) return 9;
    if (prctl(PR_CAPBSET_DROP, 5) != -1 || errno != EPERM) return 10;
    return 0;
}
static void g_kernel(void) {
    const long size = syscall(SYS_syslog, 10, NULL, 0), n = syscall(SYS_syslog, 3, other, (int)sizeof other - 1);
    if (n >= 0) other[n] = 0;
    check(size >= 4096 && n > 1000 && n <= size && strstr(other, "\n") != NULL, "the kernel's messages: %ld of %ld bytes", n, size);
    const long part = syscall(SYS_syslog, 3, text, 50);
    check(part == 50, "the last fifty: %ld", part);
    const long cleared = syscall(SYS_syslog, 5, NULL, 0), then = syscall(SYS_syslog, 3, other, (int)sizeof other - 1);
    check(cleared == 0 && then >= 0 && then < 1000, "cleared (dmesg -C): %ld are left", then);
    check(syscall(SYS_syslog, 77, NULL, 0) == -1 && errno == EINVAL, "no such request: %d", errno);
    const int r = apart(read_messages);
    check(r == 0, "for an ordinary user; capget(), prctl(PR_CAPBSET_READ) (%d)", r);
}

// ---- mounts and sockets --------------------------------------------------------------------------------

static int mounts_change(void) {
    whole("/proc/self/mountinfo");
    int id = 0, parent = 0, n = 0;
    for (const char *p = text; p && *p; p = strchr(p, '\n'), p = p ? p + 1 : p, ++n) {
        char root[100], at[100], fs[100];
        int hi, lo;
        if (sscanf(p, "%d %d %d:%d %99s %99s", &id, &parent, &hi, &lo, root, at) != 6) return 1;
        const char *dash = strstr(p, " - ");
        if (!dash || dash > strchr(p, '\n') || sscanf(dash, " - %99s", fs) != 1) return 2;
    }
    if (n < 3) return 3;
    mkdir("/tmp/a place", 0755);
    if (mount("none", "/tmp/a place", "tmpfs", 0, NULL) != 0) return 4;
    whole("/proc/mounts");
    if (strstr(text, " /tmp/a\\040place tmpfs rw") == NULL) { printf("%s", text); return 5; }
    whole("/proc/self/mountinfo");
    if (strstr(text, " / /tmp/a\\040place rw") == NULL) { printf("%s", text); return 6; }
    struct stat st;
    stat("/tmp/a place", &st);
    char want[60];
    snprintf(want, sizeof want, " %u:%u / /tmp/a\\040place ", major(st.st_dev), minor(st.st_dev));
    if (strstr(text, want) == NULL) { printf("%s: %s", want, text); return 7; }
    if (umount("/tmp/a place") != 0) return 8;
    rmdir("/tmp/a place");
    whole("/proc/mounts");
    return strstr(text, "place") == NULL ? 0 : 9;
}
static unsigned long long number_of(int fd) { struct stat st; return fstat(fd, &st) == 0 ? (unsigned long long)st.st_ino : 0; }
// The line of `text` that has socket `fd` in it.
static const char *row_of(int fd, int column) {
    static char ring[4][300];
    static int turn;
    char *to = ring[turn++ & 3];
    to[0] = 0;
    const unsigned long long want = number_of(fd);
    for (const char *p = text; p && *p; p = strchr(p, '\n'), p = p ? p + 1 : p) {
        size_t n = strcspn(p, "\n");
        if (n > 299) n = 299;
        char line[300], *save = NULL;
        memcpy(line, p, n);
        line[n] = 0;
        char *w = strtok_r(line, " ", &save);
        for (int i = 1; w && i < column; ++i) w = strtok_r(NULL, " ", &save);
        if (!w || strtoull(w, NULL, 10) != want) continue;
        memcpy(to, p, n);
        to[n] = 0;
        break;
    }
    return to;
}
static void g_sockets(void) {
    int r = apart(mounts_change);
    check(r == 0, "/proc/mounts and mountinfo (%d)", r);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)}, b;
    socklen_t len = sizeof a;
    const int l = socket(AF_INET, SOCK_STREAM, 0);
    bind(l, (struct sockaddr *)&a, sizeof a);
    listen(l, 3);
    getsockname(l, (struct sockaddr *)&a, &len);
    char want[100];
    snprintf(want, sizeof want, ": 0100007F:%04X 00000000:0000 0A ", ntohs(a.sin_port));
    whole("/proc/net/tcp");
    check(strstr(row_of(l, 10), want) != NULL, "a listener in /proc/net/tcp: %s", row_of(l, 10));
    const int c = socket(AF_INET, SOCK_STREAM, 0);
    const int cr = connect(c, (struct sockaddr *)&a, sizeof a), s = accept(l, NULL, NULL);
    write(c, "12345", 5);
    len = sizeof b;
    getsockname(c, (struct sockaddr *)&b, &len);
    char rx[20] = "";
    for (int i = 0; i < 100; ++i) {
        whole("/proc/net/tcp");
        sscanf(row_of(s, 10), "%*s %*s %*s %*s %*[^:]:%19s", rx);
        if (strtoul(rx, NULL, 16) == 5) break;
        rest_ms(5);
    }
    snprintf(want, sizeof want, ": 0100007F:%04X 0100007F:%04X 01 ", ntohs(b.sin_port), ntohs(a.sin_port));
    char back[100];
    snprintf(back, sizeof back, ": 0100007F:%04X 0100007F:%04X 01 00000000:00000005 ", ntohs(a.sin_port), ntohs(b.sin_port));
    check(cr == 0 && strstr(row_of(c, 10), want) != NULL && strstr(row_of(s, 10), back) != NULL, "a connection, from both ends:\n    %s\n    %s", row_of(c, 10), row_of(s, 10));
    const int u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in d = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    bind(u, (struct sockaddr *)&d, sizeof d);
    len = sizeof d;
    getsockname(u, (struct sockaddr *)&d, &len);
    whole("/proc/net/dev");
    long long in0 = 0, packets0 = 0, in1 = 0, packets1 = 0;
    sscanf(after(text, "    lo:"), "%lld %lld", &in0, &packets0);
    static char block[1000];
    sendto(u, block, 1000, 0, (struct sockaddr *)&d, sizeof d);
    whole("/proc/net/dev");
    sscanf(after(text, "    lo:"), "%lld %lld", &in1, &packets1);
    check(in1 - in0 >= 1000 && in1 - in0 < 1200 && packets1 - packets0 == 1, "/proc/net/dev: lo carried %lld bytes in %lld packets more", in1 - in0, packets1 - packets0);
    snprintf(want, sizeof want, ": 0100007F:%04X 00000000:0000 07 ", ntohs(d.sin_port));
    whole("/proc/net/udp");
    check(strstr(row_of(u, 10), want) != NULL, "a UDP socket: %s", row_of(u, 10));
    const int x = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un n = {.sun_family = AF_UNIX, .sun_path = "/tmp/proctell.sock"};
    unlink(n.sun_path);
    bind(x, (struct sockaddr *)&n, sizeof n);
    listen(x, 1);
    whole("/proc/net/unix");
    check(strstr(row_of(x, 7), "00010000 0001 01") != NULL && strstr(row_of(x, 7), " /tmp/proctell.sock") != NULL, "a unix socket: %s", row_of(x, 7));
    unlink(n.sun_path);
    snprintf(want, sizeof want, "socket:[%llu]", number_of(c));
    check(strcmp(link_of("/proc/self/fd/%d", c), want) == 0, "and its descriptor says the same number: %s, %s", link_of("/proc/self/fd/%d", c), want);
    whole("/proc/net/route");
    check(strncmp(text, "Iface\tDestination\tGateway \tFlags", 32) == 0, "/proc/net/route: %.40s", text);
    whole("/proc/net/sockstat");
    check(strncmp(text, "sockets: used ", 14) == 0 && strstr(text, "TCP: inuse ") != NULL, "/proc/net/sockstat: %s", after(text, "TCP:"));
    const int six = socket(AF_INET6, SOCK_STREAM, 0);
    struct sockaddr_in6 a6 = {.sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT};
    const int br = bind(six, (struct sockaddr *)&a6, sizeof a6), lr = listen(six, 1);
    whole("/proc/net/tcp6");
    check(br != 0 || lr != 0 || strstr(row_of(six, 10), ": 00000000000000000000000001000000:") != NULL, "an IPv6 listener: %s", row_of(six, 10));
    close(six);
    close(x);
    close(u);
    close(s);
    close(c);
    close(l);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--show") == 0) return show_me(argc, argv);
    const struct { const char *name; void (*f)(void); } groups[] = {
        {"names", g_names}, {"reading", g_reading}, {"words", g_words}, {"state", g_state}, {"memory", g_memory}, {"files", g_files}, {"rights", g_rights},
        {"spaces", g_spaces}, {"machine", g_machine}, {"store", g_store}, {"settings", g_settings}, {"kernel", g_kernel}, {"sockets", g_sockets}};
    for (unsigned i = 0; i < sizeof groups / sizeof *groups; ++i) {
        if (argc > 1 && strstr(groups[i].name, argv[1]) == NULL) continue;
        printf("%s\n", groups[i].name);
        fflush(stdout);
        // Each by itself: what one maps, names or loses is not the next one's.
        int p[2];
        pipe(p);
        const pid_t c = fork();
        if (c == 0) {
            cases = wrong = 0;
            groups[i].f();
            const int r[2] = {cases, wrong};
            write(p[1], r, sizeof r);
            _exit(0);
        }
        close(p[1]);
        int r[2] = {0, 0};
        const long got = read(p[0], r, sizeof r);
        close(p[0]);
        const int st = reaped(c);
        cases += r[0];
        wrong += r[1];
        if (got != sizeof r || st != 0) check(0, "%s did not come to its end: status %x", groups[i].name, st);
    }
    printf("PROCTELL %s cases=%d wrong=%d\n", wrong ? "FAIL" : "PASS", cases, wrong);
    return wrong != 0;
}
