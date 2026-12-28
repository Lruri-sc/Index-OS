/* Descriptors: as many as Linux lets a process have, and what their numbers do.
 *
 * A process used to have 64 descriptors at most. Now there are as many as RLIMIT_NOFILE says, 1024 to begin with, 4096 without
 * more rights, 1048576 for root. Here: thousands of them, the lowest number first, limits that are lowered while more are open,
 * what a child and a program that is run have of them, threads that open and close in one table, a call that sleeps while its
 * number is closed or leads elsewhere, a number that is set aside for an open() that waits, pairs that do not get in, dup() and
 * its kin, close_range(), unshare(), a machine with no more files.
 * Linux 6.12: fs/file.c, fs/open.c, fs/fcntl.c, fs/file_table.c.
 * Success marker: FDTABLE PASS. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int cases, wrong;
#define OK(is, ...) do { cases++; if (!(is)) { wrong++; printf("    wrong: " __VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
/* A call that has to fail, and how. */
#define NO(call, error) do { errno = 0; const long r_ = (call); const int e_ = errno; OK(r_ == -1 && e_ == (error), "%s: %ld (%s), not %s", #call, r_, strerror(e_), #error); } while (0)
#define IS(call, value) do { errno = 0; const long r_ = (call); const int e_ = errno; OK(r_ == (long)(value), "%s: %ld (%s), not %ld", #call, r_, strerror(e_), (long)(value)); } while (0)

static struct { atomic_int go, there, wrong; atomic_long n[4]; char first[200]; } *S;
static void bad(const char *form, ...) {
    va_list l;
    va_start(l, form);
    if (atomic_fetch_add(&S->wrong, 1) == 0) vsnprintf(S->first, sizeof S->first, form, l);
    va_end(l);
}
static long ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000 + t.tv_nsec / 1000000; }
static void nap(long us) { struct timespec t = {us / 1000000, us % 1000000 * 1000}; nanosleep(&t, 0); }
static int until(atomic_int *what, int n) {
    for (const long end = ms() + 30000; atomic_load(what) < n && ms() < end;) nap(1000);
    return atomic_load(what) >= n;
}
static void begin(void) { memset(S, 0, sizeof *S); }
static pid_t child(void) {
    fflush(stdout);
    const pid_t p = fork();
    if (p == 0) alarm(100);
    return p;
}
static int ended(pid_t p) { int status = -1; return waitpid(p, &status, 0) == p ? status : -1; }
static int gettid_(void) { return (int)syscall(SYS_gettid); }
/* Waits until this thread of ours sleeps. */
static int sleeps(int tid) {
    char path[64], text[256];
    sprintf(path, "/proc/self/task/%d/stat", tid);
    for (const long end = ms() + 20000; ms() < end; sched_yield()) {
        const int fd = open(path, O_RDONLY);
        const long n = fd >= 0 ? read(fd, text, sizeof text - 1) : -1;
        if (fd >= 0) close(fd);
        text[n > 0 ? n : 0] = 0;
        const char *const p = strrchr(text, ')');
        if (p != 0 && p[2] == 'S') return 1;
    }
    return 0;
}
static long number_in(const char *path, const char *name) {
    static char text[8192];
    const int fd = open(path, O_RDONLY);
    const long n = fd >= 0 ? read(fd, text, sizeof text - 1) : -1;
    if (fd >= 0) close(fd);
    text[n > 0 ? n : 0] = 0;
    const char *const p = strstr(text, name);
    return p != 0 ? strtol(p + strlen(name), 0, 10) : -1;
}
/* What is open, by /proc/self/fd (the listing's own is left out). seen: a byte for each number below `most`. */
static int listing(unsigned char *seen, int most) {
    DIR *const d = opendir("/proc/self/fd");
    if (d == 0) return -1;
    int n = 0, last = -1;
    if (seen != 0) memset(seen, 0, (size_t)most);
    for (struct dirent *e; (e = readdir(d)) != 0;) {
        if (e->d_name[0] == '.') continue;
        const int fd = atoi(e->d_name);
        if (fd <= last) bad("the listing goes from %d to %d", last, fd);
        last = fd;
        if (fd == dirfd(d)) continue;
        n++;
        if (seen != 0 && fd < most) seen[fd]++;
    }
    closedir(d);
    return n;
}
static int lowest(void) { const int fd = open("/dev/null", O_RDWR); if (fd >= 0) close(fd); return fd; }
static int limit(rlim_t cur, rlim_t max) { const struct rlimit l = {cur, max}; return setrlimit(RLIMIT_NOFILE, &l); }

/* ---- the limits a program begins with ---- */
static void limits(void) {
    struct rlimit l = {0, 0};
    IS(getrlimit(RLIMIT_NOFILE, &l), 0);
    OK(l.rlim_cur == 1024 && l.rlim_max == 4096, "RLIMIT_NOFILE is %ld and %ld", (long)l.rlim_cur, (long)l.rlim_max);
    OK(number_in("/proc/sys/fs/nr_open", "") == 1048576, "nr_open is %ld", number_in("/proc/sys/fs/nr_open", ""));
    const long memory = number_in("/proc/meminfo", "MemTotal:"), most = number_in("/proc/sys/fs/file-max", "");
    OK(most >= 8192 && (most == 8192 || (most > memory / 12 && most < memory / 9)), "file-max is %ld, with %ld KiB of memory", most, memory);
    OK(sysconf(_SC_OPEN_MAX) == (long)l.rlim_cur, "sysconf: %ld", sysconf(_SC_OPEN_MAX));
}

/* ---- as many as there may be ---- */
static unsigned char seen[4200];
static void many(void) {
    IS(limit(4096, 4096), 0);
    const int first = lowest();
    int n = first, fd;
    const long from = ms();
    while ((fd = open("/dev/null", O_RDWR)) == n) n++;
    const int error = errno;
    OK(fd == -1 && n == 4096 && error == EMFILE, "after %d it is %d (%s)", n, fd, strerror(error));
    printf("    %d descriptors in %ld ms\n", n - first, ms() - from);
    NO(dup(0), EMFILE);
    NO(fcntl(0, F_DUPFD, 0), EMFILE);
    NO(fcntl(0, F_DUPFD, 4095), EMFILE);
    NO(fcntl(0, F_DUPFD, 4096), EINVAL);
    NO(fcntl(0, F_DUPFD_CLOEXEC, -1), EINVAL);
    NO(dup2(0, 4096), EBADF);
    NO(socket(AF_UNIX, SOCK_STREAM, 0), EMFILE);
    NO(socket(AF_INET, SOCK_STREAM, 0), EMFILE);
    NO(eventfd(0, 0), EMFILE);
    NO(epoll_create1(0), EMFILE);
    NO(memfd_create("x", 0), EMFILE);
    int two[2] = {-7, -7};
    NO(pipe(two), EMFILE);
    NO(socketpair(AF_UNIX, SOCK_STREAM, 0, two), EMFILE);
    OK(two[0] == -7 && two[1] == -7, "numbers that are none: %d %d", two[0], two[1]);
    /* The number comes first: no file is made for nothing, and nobody hears that there is none. */
    NO(open("/tmp/fdtable/new", O_CREAT | O_RDWR, 0600), EMFILE);
    NO(open("/tmp/fdtable/none", O_RDONLY), EMFILE);
    struct stat st;
    NO(stat("/tmp/fdtable/new", &st), ENOENT);
    if (stat("/proc/self/fd", &st) == 0) OK(st.st_size == 4096, "the size of /proc/self/fd is %ld", (long)st.st_size);
    /* The lowest is the next, in whatever order they went. */
    IS(close(3000), 0);
    IS(close(100), 0);
    IS(close(2000), 0);
    IS(open("/dev/null", O_RDWR), 100);
    IS(dup(0), 2000);
    begin();
    const int open_now = listing(seen, 4200);
    int missing = 0;
    for (int i = 0; i < 4096; i++) missing += seen[i] != (i != 3000);
    OK(open_now == 4095 && missing == 0 && S->wrong == 0, "/proc/self/fd has %d, %d are wrong; %s", open_now, missing, S->first);
    OK(number_in("/proc/self/status", "FDSize:") == 4096, "FDSize is %ld", number_in("/proc/self/status", "FDSize:"));
    /* poll() and select() with thousands. */
    static struct pollfd p[4096];
    for (int i = 0; i < 4096; i++) p[i] = (struct pollfd){i, POLLOUT, 0};
    IS(poll(p, 4096, 0), 4096);
    OK(p[3000].revents == POLLNVAL && p[4095].revents == POLLOUT && p[2000].revents != 0, "poll: %x %x %x", p[3000].revents, p[4095].revents, p[2000].revents);
    static unsigned long set[4096 / 64];
    memset(set, 0, sizeof set);
    for (int i = 3500; i < 4096; i++) set[i / 64] |= 1ul << (i % 64);
    struct timespec none = {0, 0};
    IS(syscall(SYS_pselect6, 4096, 0, set, 0, &none, 0), 596);
    OK(set[4095 / 64] == ~0ul, "the last ones of select: %lx", set[4095 / 64]);
    set[3000 / 64] |= 1ul << (3000 % 64);
    NO(syscall(SYS_pselect6, 4096, 0, set, 0, &none, 0), EBADF);
    /* A limit that is lowered closes nothing. */
    IS(limit(50, 4096), 0);
    NO(open("/dev/null", O_RDONLY), EMFILE);
    NO(dup2(0, 60), EBADF);
    NO(fcntl(0, F_DUPFD, 50), EINVAL);
    NO(poll(p, 51, 0), EINVAL);
    IS(write(4095, "x", 1), 1);
    IS(fcntl(4095, F_GETFD), 0);
    IS(close(20), 0);
    IS(open("/dev/null", O_RDWR), 20);
    IS(limit(4096, 4096), 0);
    IS(syscall(SYS_close_range, first, ~0u, 0), 0);
    OK(listing(0, 0) == first, "%d are left, there were %d", listing(0, 0), first);
    IS(lowest(), first);
}

/* ---- up to the end of the numbers ---- */
static void far(void) {
    pid_t p = child();
    if (p == 0) { /* (the hard limit does not come back) */
        wrong = cases = 0;
        NO(limit(1048577, 1048577), EPERM);
        IS(limit(1048576, 1048576), 0);
        IS(dup2(1, 1048575), 1048575);
        NO(dup2(1, 1048576), EBADF);
        IS(fcntl(1, F_DUPFD, 700000), 700000);
        IS(fcntl(1, F_DUPFD, 700000), 700001);
        NO(fcntl(1, F_DUPFD, 1048575), EMFILE);
        IS(lseek(1048575, 0, SEEK_CUR) == -1 && errno == EBADF, 0);
        const long room = number_in("/proc/self/status", "FDSize:");
        OK(room == 1048576, "FDSize is %ld", room);
        begin();
        OK(listing(0, 0) == lowest() + 3 && S->wrong == 0, "%d are open; %s", listing(0, 0), S->first);
        const pid_t q = fork();
        if (q == 0) _exit(fcntl(1048575, F_GETFD) == 0 && fcntl(700001, F_GETFD) == 0 && lowest() >= 0 ? 0 : 1);
        IS(ended(q), 0);
        IS(close(1048575), 0);
        NO(close(1048575), EBADF);
        fflush(stdout);
        _exit(wrong > 100 ? 100 : wrong);
    }
    IS(ended(p), 0);
    p = child();
    if (p == 0) {
        if (setgid(1000) != 0 || setuid(1000) != 0) _exit(50);
        wrong = cases = 0;
        NO(limit(1024, 4097), EPERM);
        IS(limit(4096, 4096), 0);
        IS(limit(10, 20), 0);
        NO(limit(10, 21), EPERM);
        NO(limit(21, 20), EINVAL);
        fflush(stdout);
        _exit(wrong);
    }
    IS(ended(p), 0);
}

/* ---- what a child has of them, and a program that is run ---- */
static int is_program(int argc, char **argv) { /* fdtable has <first> <n>: every second one is there, and nothing else */
    if (strcmp(argv[1], "closes") == 0) { /* closes everything, for itself */
        for (int fd = 3; fd < 300; fd++) close(fd);
        return 0;
    }
    if (argc < 4) return 9;
    const int first = atoi(argv[2]), n = atoi(argv[3]);
    int no = 0;
    for (int i = 0; i < n; i++) no += (lseek(first + i, 0, SEEK_CUR) == i) != (i % 2 == 0);
    if (no != 0) printf("    wrong: a program that is run has %d wrong ones\n", no);
    const int all = listing(0, 0);
    if (all != first + n / 2) printf("    wrong: a program that is run has %d\n", all);
    return no != 0 || all != first + n / 2;
}
static void children(void) {
    enum { N = 2000 };
    const int first = lowest();
    IS(limit(4096, 4096), 0);
    int made = 0;
    for (int i = 0; i < N; i++) {
        const int fd = open("/tmp/fdtable/own", O_RDWR | (i % 2 != 0 ? O_CLOEXEC : 0));
        made += fd == first + i && lseek(fd, i, SEEK_SET) == i;
    }
    IS(made, N);
    begin();
    const pid_t p = child();
    if (p == 0) {
        for (int i = 0; i < N; i++) {
            if (lseek(first + i, 0, SEEK_CUR) != i) bad("number %d is at %ld in the child", first + i, (long)lseek(first + i, 0, SEEK_CUR));
            if (fcntl(first + i, F_GETFD) != i % 2) bad("number %d: FD_CLOEXEC", first + i);
        }
        lseek(first + 7, 1007, SEEK_SET); /* (the open file is the same one) */
        close(first + 8);
        fcntl(first + 9, F_SETFD, 0);
        const int next = open("/dev/null", O_RDONLY);
        if (next != first + 8) bad("the child gets %d", next);
        _exit(0);
    }
    IS(ended(p), 0);
    OK(S->wrong == 0, "%d wrong, first: %s", S->wrong, S->first);
    IS(lseek(first + 7, 0, SEEK_CUR), 1007);
    lseek(first + 7, 7, SEEK_SET);
    IS(lseek(first + 8, 0, SEEK_CUR), 8);
    IS(fcntl(first + 9, F_GETFD), FD_CLOEXEC);
    const pid_t q = child();
    if (q == 0) {
        char a[12], b[12];
        sprintf(a, "%d", first), sprintf(b, "%d", N);
        execl("/proc/self/exe", "fdtable", "has", a, b, (char *)0);
        _exit(99);
    }
    IS(ended(q), 0);
    IS(syscall(SYS_close_range, first, first + N - 1, 0), 0);
    IS(lowest(), first);
}

/* ---- threads that open and close in one table ---- */
enum { kThreads = 6, kRounds = 1200 };
static ino_t inodes[kThreads];
static void *opens(void *arg) {
    const int me = (int)(long)arg;
    char path[40];
    unsigned seed = 77u + (unsigned)me;
    sprintf(path, "/tmp/fdtable/%d", me);
    int has[8], n = 0;
    struct stat st;
    until(&S->go, 1);
    for (int i = 0; i < kRounds; i++) {
        seed = seed * 1103515245u + 12345u;
        const unsigned dice = seed >> 16;
        if (n < 8 && dice % 3 != 0) {
            const int fd = dice % 5 != 0 || n == 0 ? open(path, O_RDWR) : fcntl(has[0], F_DUPFD, (int)(dice % 200));
            if (fd < 0) { bad("thread %d: %s", me, strerror(errno)); break; }
            has[n++] = fd;
        } else if (n != 0) {
            const int k = (int)(dice % (unsigned)n);
            if (dice % 7 == 0 && n > 1 && dup2(has[(k + 1) % n], has[k]) != has[k]) bad("dup2: %s", strerror(errno));
            if (fstat(has[k], &st) != 0 || st.st_ino != inodes[me]) bad("thread %d: number %d leads to %ld, not %ld", me, has[k], (long)st.st_ino, (long)inodes[me]);
            if (close(has[k]) != 0) bad("close(%d): %s", has[k], strerror(errno));
            has[k] = has[--n];
        }
    }
    while (n > 0) close(has[--n]);
    atomic_fetch_add(&S->there, 1);
    return 0;
}
static void threads(void) {
    pthread_t t[kThreads];
    char path[40];
    struct stat st;
    const int first = lowest();
    for (int i = 0; i < kThreads; i++) {
        sprintf(path, "/tmp/fdtable/%d", i);
        const int fd = open(path, O_CREAT | O_RDWR, 0600);
        fstat(fd, &st);
        inodes[i] = st.st_ino;
        close(fd);
    }
    begin();
    for (int i = 0; i < kThreads; i++) pthread_create(&t[i], 0, opens, (void *)(long)i);
    atomic_store(&S->go, 1);
    int looks = 0;
    for (; atomic_load(&S->there) < kThreads && looks < 100000; looks++) (void)listing(0, 0); /* (somebody who looks at them) */
    for (int i = 0; i < kThreads; i++) pthread_join(t[i], 0);
    OK(S->wrong == 0, "threads: %d wrong, first: %s", S->wrong, S->first);
    OK(looks > 0, "nobody has looked");
    IS(lowest(), first);
    for (int i = 0; i < kThreads; i++) sprintf(path, "/tmp/fdtable/%d", i), unlink(path);
}

/* ---- a call keeps its file ---- */
static void heard(int sig) { (void)sig; atomic_fetch_add(&S->n[3], 1); }
static struct { atomic_int tid; int fd, error; long r; char got[8]; } reader;
static void *reads(void *arg) {
    (void)arg;
    memset(reader.got, 7, sizeof reader.got);
    atomic_store(&reader.tid, gettid_());
    reader.r = read(reader.fd, reader.got, sizeof reader.got);
    reader.error = errno;
    return 0;
}
static int start(pthread_t *t, void *(*what)(void *)) {
    atomic_store(&reader.tid, 0);
    if (pthread_create(t, 0, what, 0) != 0) return 0;
    while (atomic_load(&reader.tid) == 0) sched_yield();
    return sleeps(atomic_load(&reader.tid));
}
static void kept(void) {
    pthread_t t;
    int p[2];
    begin();
    const struct sigaction again = {.sa_handler = heard, .sa_flags = SA_RESTART};
    sigaction(SIGUSR1, &again, 0);
    signal(SIGPIPE, SIG_IGN);
    /* Closed, and the number leads elsewhere, while somebody sleeps in read(): he gets what comes through the pipe. */
    IS(pipe(p), 0);
    reader.fd = p[0];
    OK(start(&t, reads), "read() does not sleep");
    IS(close(p[0]), 0);
    IS(open("/dev/zero", O_RDONLY), p[0]);
    NO(fcntl(p[0], F_GETPIPE_SZ), EBADF);
    IS(write(p[1], "pipe", 4), 4);
    pthread_join(t, 0);
    OK(reader.r == 4 && memcmp(reader.got, "pipe", 4) == 0, "read: %ld (%s) %02x", reader.r, strerror(reader.error), (unsigned char)reader.got[0]);
    /* That was the last who had it. */
    NO(write(p[1], "x", 1), EPIPE);
    close(p[0]), close(p[1]);
    /* The same, and a signal comes: the call is begun again, with the number. */
    IS(pipe(p), 0);
    reader.fd = p[0];
    OK(start(&t, reads), "read() does not sleep");
    IS(dup2(open("/dev/zero", O_RDONLY), p[0]), p[0]);
    IS(syscall(SYS_tgkill, getpid(), atomic_load(&reader.tid), SIGUSR1), 0);
    pthread_join(t, 0);
    OK(reader.r == 8 && reader.got[0] == 0 && reader.got[7] == 0 && S->n[3] == 1, "read, begun again: %ld (%s) %02x, %ld signals", reader.r, strerror(reader.error), (unsigned char)reader.got[0], (long)S->n[3]);
    NO(write(p[1], "x", 1), EPIPE);
    close(p[0]), close(p[1]), close(p[1] + 1);
    signal(SIGPIPE, SIG_DFL);
}

/* ---- a number that is set aside ---- */
static void *opens_fifo(void *arg) {
    (void)arg;
    atomic_store(&reader.tid, gettid_());
    reader.fd = open("/tmp/fdtable/fifo", O_RDONLY);
    reader.error = errno;
    return 0;
}
static void aside(void) {
    pthread_t t;
    begin();
    IS(mkfifo("/tmp/fdtable/fifo", 0600), 0);
    const int n = lowest();
    OK(start(&t, opens_fifo), "open() of a FIFO does not wait");
    NO(fcntl(n, F_GETFD), EBADF);
    NO(close(n), EBADF);
    NO(syscall(SYS_dup3, 0, n, 0), EBUSY); /* (musl's dup2() would try until it goes through) */
    IS(open("/dev/null", O_RDONLY), n + 1);
    static unsigned char there[4200];
    (void)listing(there, 4200);
    OK(there[n] == 0 && there[n + 1] == 1, "the listing has %d %d", there[n], there[n + 1]);
    const int w = open("/tmp/fdtable/fifo", O_WRONLY);
    pthread_join(t, 0);
    OK(reader.fd == n && w == n + 2, "open: %d (%s), and the other end %d", reader.fd, strerror(reader.error), w);
    IS(write(w, "y", 1), 1);
    char c = 0;
    IS(read(n, &c, 1), 1);
    close(n), close(n + 1), close(w);
    /* An open() that is given up gives the number back. */
    const struct sigaction once = {.sa_handler = heard};
    sigaction(SIGUSR1, &once, 0);
    OK(start(&t, opens_fifo), "open() of a FIFO does not wait");
    IS(syscall(SYS_tgkill, getpid(), atomic_load(&reader.tid), SIGUSR1), 0);
    pthread_join(t, 0);
    OK(reader.fd == -1 && reader.error == EINTR, "open, interrupted: %d (%s)", reader.fd, strerror(reader.error));
    IS(lowest(), n);
    IS(unlink("/tmp/fdtable/fifo"), 0);
}

/* ---- pairs, dup() and its kin, what is only a name ---- */
static void pairs(void) {
    const int n = lowest();
    char *const page = mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    const long live = number_in("/proc/sys/fs/file-nr", "");
    NO(syscall(SYS_pipe2, page, 0), EFAULT);
    NO(syscall(SYS_pipe2, 8, 0), EFAULT);
    NO(syscall(SYS_socketpair, AF_UNIX, SOCK_STREAM, 0, page), EFAULT);
    IS(lowest(), n);
    IS(limit((rlim_t)n + 1, 4096), 0); /* (there is one, and two are needed) */
    int two[2] = {-7, -7};
    NO(pipe(two), EMFILE);
    NO(socketpair(AF_UNIX, SOCK_DGRAM, 0, two), EMFILE);
    IS(lowest(), n);
    IS(limit(4096, 4096), 0);
    OK(two[0] == -7 && two[1] == -7, "numbers that are none: %d %d", two[0], two[1]);
    OK(number_in("/proc/sys/fs/file-nr", "") == live, "%ld files are open, there were %ld", number_in("/proc/sys/fs/file-nr", ""), live);
    munmap(page, 4096);
}
static void duplicates(void) {
    const int n = lowest();
    IS(open("/dev/null", O_RDWR | O_CLOEXEC), n);
    IS(dup2(n, n), n);
    IS(fcntl(n, F_GETFD), FD_CLOEXEC);
    NO(fcntl(n + 5, F_GETFD), EBADF); /* (what dup2(x, x) has to ask; the library that the tests are linked with does not) */
    NO(syscall(SYS_dup3, n, n, 0), EINVAL);
    NO(syscall(SYS_dup3, n + 5, n + 5, 0), EINVAL);
    NO(syscall(SYS_dup3, n, n + 1, 1), EINVAL);
    NO(syscall(SYS_dup3, n + 5, n + 1, 0), EBADF);
    NO(syscall(SYS_dup3, n, -1, 0), EBADF);
    IS(dup(n), n + 1);
    IS(fcntl(n + 1, F_GETFD), 0);
    IS(syscall(SYS_dup3, n, n + 1, O_CLOEXEC), n + 1);
    IS(fcntl(n + 1, F_GETFD), FD_CLOEXEC);
    IS(dup2(n, n + 1), n + 1);
    IS(fcntl(n + 1, F_GETFD), 0);
    IS(fcntl(n, F_DUPFD_CLOEXEC, n + 1), n + 2);
    IS(fcntl(n + 2, F_GETFD), FD_CLOEXEC);
    IS(ioctl(n + 2, FIONCLEX), 0);
    IS(fcntl(n + 2, F_GETFD), 0);
    IS(fcntl(n + 2, F_SETFL, O_APPEND | O_NONBLOCK), 0); /* (the open file's, by whatever name) */
    IS(fcntl(n, F_GETFL) & (O_APPEND | O_NONBLOCK | O_ACCMODE), O_APPEND | O_NONBLOCK | O_RDWR);
    IS(syscall(SYS_close_range, n, n + 2, 0), 0);
    /* The position: no such thing, or none that moves. */
    int p[2];
    IS(open("/dev/null", O_RDWR), n);
    IS(lseek(n, 5, SEEK_SET), 0);
    NO(lseek(n, 0, 5), EINVAL);
    close(n);
    IS(pipe(p), 0);
    NO(lseek(p[0], 0, SEEK_CUR), ESPIPE);
    NO(lseek(p[0], 0, 5), EINVAL);
    close(p[0]), close(p[1]);
    NO(lseek(n, 0, SEEK_CUR), EBADF);
    /* O_PATH: a name, and no file. */
    char c;
    struct stat st;
    struct flock l = {.l_type = F_RDLCK};
    IS(open("/tmp/fdtable/own", O_PATH | O_RDWR), n);
    IS(fstat(n, &st), 0);
    OK((fcntl(n, F_GETFL) & (O_PATH | O_ACCMODE)) == O_PATH, "F_GETFL of a name: %x", fcntl(n, F_GETFL));
    NO(read(n, &c, 1), EBADF);
    NO(write(n, "x", 1), EBADF);
    NO(lseek(n, 0, SEEK_SET), EBADF);
    NO(ftruncate(n, 0), EBADF);
    NO(fsync(n), EBADF);
    NO(ioctl(n, FIONREAD, &c), EBADF);
    NO(fcntl(n, F_SETFL, O_APPEND), EBADF);
    NO(fcntl(n, F_GETLK, &l), EBADF);
    NO(flock(n, LOCK_SH), EBADF);
    IS(fcntl(n, F_SETFD, FD_CLOEXEC), 0);
    IS(fcntl(n, F_DUPFD, 0), n + 1);
    close(n), close(n + 1);
}

/* ---- close_range(), and tables that are parted ---- */
static struct { atomic_int step, done; int fd, no; } other;
static void *parts(void *arg) {
    const int first = (int)(long)arg;
    other.no = syscall(SYS_close_range, first, first + 4, 2 /* CLOSE_RANGE_UNSHARE */) == 0 && fcntl(first, F_GETFD) == -1 && fcntl(first + 5, F_GETFD) == 0 ? 0 : 1;
    other.fd = open("/dev/zero", O_RDONLY);
    atomic_store(&other.step, 1);
    until(&other.done, 1);
    return 0;
}
static void *leaves(void *arg) {
    const int first = (int)(long)arg;
    other.no = unshare(CLONE_FILES);
    other.fd = open("/dev/zero", O_RDONLY);
    atomic_store(&other.step, 1);
    until(&other.done, 1);
    if (fcntl(first, F_GETFD) != 0) other.no = 5; /* (it has been closed, for the others) */
    return 0;
}
static char stack[65536] __attribute__((aligned(16)));
static int shares(void *arg) { /* a process of its own, with our table */
    const int first = (int)(long)arg;
    if (close(first + 1) != 0) return 1;
    if (open("/dev/zero", O_RDONLY) != first + 1) return 2;
    execl("/proc/self/exe", "fdtable", "closes", (char *)0);
    return 3;
}
static void ranges(void) {
    enum { N = 100 };
    pthread_t t;
    begin();
    for (int i = 0; i < 20; i++) dup2(1, N + i);
    NO(syscall(SYS_close_range, N + 9, N, 0), EINVAL);
    NO(syscall(SYS_close_range, N, N + 9, 8), EINVAL);
    IS(syscall(SYS_close_range, 0x7fffffff, ~0u, 0), 0);
    IS(syscall(SYS_close_range, N + 5, N + 9, 0), 0);
    IS(syscall(SYS_close_range, N + 10, N + 12, 4 /* CLOSE_RANGE_CLOEXEC */), 0);
    int right = 0;
    for (int i = 0; i < 20; i++) right += fcntl(N + i, F_GETFD) == (i >= 5 && i < 10 ? -1 : i >= 10 && i < 13 ? FD_CLOEXEC : 0);
    IS(right, 20);
    for (int i = 5; i < 10; i++) dup2(1, N + i);
    /* A thread that parts from the others first. */
    memset(&other, 0, sizeof other);
    pthread_create(&t, 0, parts, (void *)(long)N);
    until(&other.step, 1);
    IS(fcntl(N, F_GETFD), 0);
    NO(fcntl(other.fd, F_GETFD), EBADF);
    atomic_store(&other.done, 1);
    pthread_join(t, 0);
    IS(other.no, 0);
    memset(&other, 0, sizeof other);
    pthread_create(&t, 0, leaves, (void *)(long)N);
    until(&other.step, 1);
    NO(fcntl(other.fd, F_GETFD), EBADF);
    IS(close(N), 0);
    atomic_store(&other.done, 1);
    pthread_join(t, 0);
    IS(other.no, 0);
    IS(syscall(SYS_close_range, N, N + 19, 0), 0);
    /* A process that has our table, until it runs a program. */
    const int n = lowest();
    IS(dup(0), n);
    IS(dup(0), n + 1);
    const pid_t p = clone(shares, stack + sizeof stack, CLONE_FILES | SIGCHLD, (void *)(long)n);
    IS(ended(p), 0);
    char c = 7;
    OK(read(n + 1, &c, 1) == 1 && c == 0, "what the other one has opened: %d", c);
    IS(fcntl(n, F_GETFD), 0);
    close(n), close(n + 1);
}

/* ---- what comes in a message when there is no room for it ---- */
static void passed(void) {
    int s[2], got[4] = {-1, -1, -1, -1};
    const int n = lowest();
    IS(socketpair(AF_UNIX, SOCK_STREAM, 0, s), 0);
    char byte = 'm', control[CMSG_SPACE(4 * sizeof(int))] __attribute__((aligned(8)));
    struct iovec v = {&byte, 1};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control};
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    *c = (struct cmsghdr){.cmsg_len = CMSG_LEN(4 * sizeof(int)), .cmsg_level = SOL_SOCKET, .cmsg_type = SCM_RIGHTS};
    for (int i = 0; i < 4; i++) ((int *)CMSG_DATA(c))[i] = i % 2;
    IS(sendmsg(s[0], &m, 0), 1);
    IS(limit((rlim_t)n + 4, 4096), 0);
    m.msg_controllen = sizeof control;
    memset(control, 0, sizeof control);
    IS(recvmsg(s[1], &m, MSG_CMSG_CLOEXEC), 1);
    c = CMSG_FIRSTHDR(&m);
    const int k = c != 0 ? (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int)) : 0;
    if (c != 0) memcpy(got, CMSG_DATA(c), (size_t)(k > 4 ? 4 : k) * sizeof(int));
    OK(k == 2 && got[0] == n + 2 && got[1] == n + 3 && (m.msg_flags & MSG_CTRUNC) != 0, "%d came, %d and %d, flags %x", k, got[0], got[1], m.msg_flags);
    IS(fcntl(n + 3, F_GETFD), FD_CLOEXEC);
    IS(limit(4096, 4096), 0);
    IS(syscall(SYS_close_range, n, n + 10, 0), 0);
}

/* ---- the whole machine's ---- */
static void all_of_them(void) {
    const long most = number_in("/proc/sys/fs/file-max", ""), live = number_in("/proc/sys/fs/file-nr", "");
    const int first = lowest();
    for (int i = 0; i < 30; i++) (void)open("/dev/null", O_RDONLY);
    for (int i = 0; i < 30; i++) (void)dup(first + i); /* (another name for the same one does not count) */
    OK(number_in("/proc/sys/fs/file-nr", "") == live + 30, "%ld files are open, not %ld", number_in("/proc/sys/fs/file-nr", ""), live + 30);
    IS(syscall(SYS_close_range, first, first + 59, 0), 0);
    if (most > 45 * 4000) { printf("    (too many for the processes there can be: %ld)\n", most); return; }
    begin();
    int there = 0;
    const int need = (int)((most - live) / 4000) + 2;
    const long from = ms();
    for (int i = 0; i < need; i++) {
        const pid_t p = child();
        if (p > 0) there++;
        if (p != 0) continue;
        if (limit(4096, 4096) != 0 || setgid(1000) != 0 || setuid(1000) != 0) bad("setuid");
        int fd, n = 0;
        while ((fd = open("/dev/null", O_RDONLY)) >= 0) n++;
        const int error = errno;
        atomic_fetch_add(&S->n[0], n);
        if (error == ENFILE) atomic_fetch_add(&S->n[1], 1);
        else if (error != EMFILE) bad("open: %s", strerror(error));
        int two[2];
        if (error == ENFILE && (pipe(two) != -1 || errno != ENFILE)) bad("pipe: %s", strerror(errno));
        if (error == ENFILE && (socket(AF_UNIX, SOCK_STREAM, 0) != -1 || errno != ENFILE)) bad("socket: %s", strerror(errno));
        if (error == ENFILE && dup(0) < 0) bad("dup: %s", strerror(errno));
        atomic_fetch_add(&S->there, 1);
        until(&S->go, 1);
        _exit(0);
    }
    until(&S->there, there);
    const int own = open("/dev/null", O_RDONLY); /* (root has one all the same) */
    OK(own >= 0, "root: %s", strerror(errno));
    const long made = S->n[0], none = S->n[1];
    atomic_store(&S->go, 1);
    for (int i = 0; i < there; i++) (void)ended(-1);
    while (waitpid(-1, 0, 0) > 0) {}
    close(own);
    OK(S->wrong == 0, "%d wrong, first: %s", S->wrong, S->first);
    OK(none > 0 && made >= most - live - 200 && made <= most - live + 200, "%d processes have opened %ld, %ld of them heard ENFILE; there can be %ld, there were %ld", there, made, none, most, live);
    printf("    %ld files in %ld ms\n", made, ms() - from);
    OK(number_in("/proc/sys/fs/file-nr", "") == live, "%ld files are open, there were %ld", number_in("/proc/sys/fs/file-nr", ""), live);
}

int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    S = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (argc > 1) return is_program(argc, argv);
    alarm(250);
    setpgid(0, 0);
    mkdir("/tmp/fdtable", 0755);
    close(open("/tmp/fdtable/own", O_CREAT | O_RDWR, 0644));
    static const struct { const char *name; void (*what)(void); } kParts[] = {
        {"limits", limits}, {"many", many}, {"far", far}, {"children", children}, {"threads", threads}, {"kept", kept}, {"aside", aside},
        {"pairs", pairs}, {"duplicates", duplicates}, {"ranges", ranges}, {"passed", passed}, {"all", all_of_them},
    };
    for (unsigned i = 0; i < sizeof kParts / sizeof *kParts; i++) {
        const long from = ms();
        const int was = wrong;
        kParts[i].what();
        printf("  %-10s %s (%ld ms)\n", kParts[i].name, wrong == was ? "ok" : "WRONG", ms() - from);
    }
    unlink("/tmp/fdtable/own");
    OK(rmdir("/tmp/fdtable") == 0, "rmdir: %s", strerror(errno));
    printf("FDTABLE %s cases=%d wrong=%d\n", wrong ? "FAIL" : "PASS", cases, wrong);
    return wrong != 0;
}
