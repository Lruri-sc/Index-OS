/* Many of everything: what the kernel makes for programs is made when it is asked for.
 *
 * The kernel used to have 16 pipes, 16 of each kind of event descriptor, 8 terminals, 256 file locks, 64 timers, 64 signals that
 * wait and 32 of each kind of System V's things, for all programs together. Here thousands of each are there at the same time,
 * held by up to 40 processes, and every one has to keep its own contents. Then what Linux says of the limits there are:
 * F_SETPIPE_SZ and the pages a user may have in pipes, RLIMIT_SIGPENDING for signals and timers, IPC_INFO. Also what changed
 * with it: two timers with the same signal are both heard, F_SETLKW notices a circle (EDEADLK), a directory can be locked.
 * At the end everything has been given back.
 * Linux 6.12: fs/pipe.c, fs/locks.c, kernel/signal.c, kernel/time/posix-timers.c, ipc/.
 * Success marker: PLENTY PASS. */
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
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/resource.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static int cases, wrong;
#define OK(is, ...) do { cases++; if (!(is)) { wrong++; printf("    wrong: " __VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static struct { atomic_int made, wrong, go, a, b, c; char first[240]; } *S;
static void bad(const char *form, ...) {
    va_list l;
    va_start(l, form);
    if (atomic_fetch_add(&S->wrong, 1) == 0) vsnprintf(S->first, sizeof S->first, form, l);
    va_end(l);
}
#define SURE(is, ...) do { if (!(is)) bad(__VA_ARGS__); } while (0)
static long ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000 + t.tv_nsec / 1000000; }
static void nap(long us) { struct timespec t = {us / 1000000, us % 1000000 * 1000}; nanosleep(&t, 0); }
static void until(atomic_int *what, int n) {
    for (const long end = ms() + 30000; atomic_load(what) < n && ms() < end;) nap(2000);
    if (atomic_load(what) < n) bad("%d of %d came", atomic_load(what), n);
}
static void begin(void) { memset(S, 0, sizeof *S); }
static pid_t child(void) {
    fflush(stdout);
    const pid_t p = fork();
    if (p == 0) alarm(60);
    return p;
}
/* n processes: each makes its things, and when all have made theirs `meanwhile` (the parent) and `check` (each) look at them. */
static void crowd(const char *what, int n, void (*make)(int), void (*check)(int), void (*meanwhile)(void)) {
    begin();
    int there = 0;
    for (int i = 0; i < n; i++) {
        const pid_t p = child();
        if (p < 0) bad("fork: %s", strerror(errno));
        if (p > 0) there++;
        if (p != 0) continue;
        make(i);
        atomic_fetch_add(&S->made, 1);
        until(&S->go, 1);
        check(i);
        _exit(0);
    }
    until(&S->made, there);
    if (meanwhile) meanwhile();
    atomic_store(&S->go, 1);
    for (int status; there > 0; there--)
        if (wait(&status) > 0 && status != 0) bad("one ended with %x", status);
    OK(S->wrong == 0, "%s: %d wrong, first: %s", what, S->wrong, S->first);
}
static void ordinary(int uid) { if (setgid(uid) != 0 || setuid(uid) != 0) bad("setuid: %s", strerror(errno)); }

/* ---- pipes ---- */
enum { kPipes = 28 };
static int fds[64][2];
static void fill(char *to, int n, unsigned seed) { for (int i = 0; i < n; i++) to[i] = (char)(seed = seed * 1103515245 + 12345, seed >> 16); }
static void make_pipes(int i) {
    ordinary(1000);
    for (int k = 0; k < kPipes; k++) {
        if (pipe(fds[k]) != 0) { bad("pipe %d of process %d: %s", k, i, strerror(errno)); fds[k][0] = -1; continue; }
        char text[40];
        const int n = sprintf(text, "pipe %d of %d", k, i);
        SURE(write(fds[k][1], text, n) == n, "write to pipe %d of %d: %s", k, i, strerror(errno));
        const int size = fcntl(fds[k][0], F_GETPIPE_SZ);
        SURE(size == 65536 || size == 8192, "pipe %d of %d has room for %d", k, i, size);
        atomic_fetch_add(size == 65536 ? &S->a : &S->b, 1);
    }
}
static void check_pipes(int i) {
    for (int k = 0; k < kPipes; k++) {
        if (fds[k][0] < 0) continue;
        char text[40], got[41] = "";
        sprintf(text, "pipe %d of %d", k, i);
        const long n = read(fds[k][0], got, 40);
        SURE(n == (long)strlen(text) && strncmp(text, got, n) == 0, "pipe %d of %d says %ld \"%s\"", k, i, n, got);
    }
}
static void count_pipes(void) {
    /* 1024 of them have 16 pages each: with that an ordinary user has what the user may have, and the others get two. */
    SURE(S->a == 1024 && S->b == 40 * kPipes - 1024, "%d pipes of 64 KiB and %d of 8 KiB", S->a, S->b);
}
static void make_full(int i) {
    static char block[65536];
    for (int k = 0; k < 20; k++) {
        if (pipe2(fds[k], O_NONBLOCK) != 0) { bad("pipe %d of %d: %s", k, i, strerror(errno)); fds[k][0] = -1; continue; }
        fill(block, sizeof block, i * 100 + k);
        SURE(write(fds[k][1], block, sizeof block) == sizeof block, "filling pipe %d of %d", k, i);
        SURE(write(fds[k][1], block, 1) == -1 && errno == EAGAIN, "pipe %d of %d takes more than it has room for", k, i);
    }
}
static void check_full(int i) {
    static char block[65536], got[65536];
    for (int k = 0; k < 20; k++) {
        if (fds[k][0] < 0) continue;
        fill(block, sizeof block, i * 100 + k);
        long n = 0, r;
        while (n < 65536 && (r = read(fds[k][0], got + n, 1 + (n * 7 + k) % 9000)) > 0) n += r;
        SURE(n == 65536 && memcmp(got, block, sizeof got) == 0, "the contents of full pipe %d of %d (%ld bytes)", k, i, n);
    }
}
static int size_wr;
static void *writer(void *unused) {
    static char block[10000];
    (void)unused;
    return (void *)write(size_wr, block, sizeof block);
}
static void sizes(void) {
    int p[2];
    static char block[300000];
    OK(pipe(p) == 0 && fcntl(p[1], F_GETPIPE_SZ) == 65536, "a pipe has room for %d", fcntl(p[1], F_GETPIPE_SZ));
    static const struct { unsigned ask; int is; } kSizes[] = {{0, 4096}, {1, 4096}, {4096, 4096}, {4097, 8192}, {100000, 131072}, {1 << 20, 1 << 20}, {(1u << 31) + 1, -EINVAL}, {65536, 65536}};
    for (unsigned i = 0; i < sizeof kSizes / sizeof *kSizes; i++) {
        const int r = fcntl(p[1], F_SETPIPE_SZ, kSizes[i].ask), e = errno;
        OK((r < 0 ? -e : r) == kSizes[i].is, "F_SETPIPE_SZ %u: %d (%s)", kSizes[i].ask, r, r < 0 ? strerror(e) : "");
    }
    fcntl(p[1], F_SETFL, O_NONBLOCK);
    fcntl(p[1], F_SETPIPE_SZ, 131072);
    long n = write(p[1], block, sizeof block);
    OK(n == 131072, "a pipe of 128 KiB takes %ld", n);
    OK(fcntl(p[1], F_SETPIPE_SZ, 65536) == -1 && errno == EBUSY, "smaller than what is in it: %s", strerror(errno));
    /* A blocked writer goes on when there is more room, and a poll says so. */
    fcntl(p[1], F_SETFL, 0);
    size_wr = p[1];
    pthread_t t;
    pthread_create(&t, 0, writer, 0);
    nap(100000);
    struct pollfd out = {p[1], POLLOUT, 0};
    OK(poll(&out, 1, 0) == 0, "a full pipe can be written");
    OK(fcntl(p[1], F_SETPIPE_SZ, 1 << 18) == 1 << 18, "more room: %s", strerror(errno));
    void *wrote;
    pthread_join(t, &wrote);
    OK(wrote == (void *)10000, "the writer that waited wrote %ld", (long)wrote);
    OK(poll(&out, 1, 0) == 1 && out.revents == POLLOUT, "there is room, and poll says %x", out.revents);
    close(p[0]), close(p[1]);
    /* An ordinary user: up to pipe-max-size, and not beyond. */
    begin();
    if (child() == 0) {
        ordinary(1001);
        SURE(pipe(p) == 0, "pipe");
        SURE(fcntl(p[0], F_SETPIPE_SZ, 1 << 20) == 1 << 20, "1 MiB for a user: %s", strerror(errno));
        SURE(fcntl(p[0], F_SETPIPE_SZ, (1 << 20) + 1) == -1 && errno == EPERM, "more than 1 MiB for a user: %s", strerror(errno));
        SURE(fcntl(1, F_GETPIPE_SZ) == -1 && errno == EBADF, "F_GETPIPE_SZ of a terminal: %s", strerror(errno));
        _exit(0);
    }
    wait(0);
    OK(S->wrong == 0, "sizes for a user: %s", S->first);
    OK(pipe(p) == 0 && fcntl(p[0], F_SETPIPE_SZ, 1 << 21) == 1 << 21, "2 MiB for root: %s", strerror(errno));
    close(p[0]), close(p[1]);
}

/* ---- FIFOs ---- */
static void make_fifos(int i) {
    for (int k = 0; k < 50; k++) {
        char name[60];
        sprintf(name, "/tmp/plenty/f%d.%d", i, k);
        if (mkfifo(name, 0600) != 0 || (fds[k][0] = open(name, O_RDWR)) < 0) { bad("%s: %s", name, strerror(errno)); fds[k][0] = -1; continue; }
        SURE(write(fds[k][0], name, strlen(name)) == (long)strlen(name), "%s: write", name);
    }
}
static void check_fifos(int i) {
    for (int k = 0; k < 50; k++) {
        if (fds[k][0] < 0) continue;
        char name[60], got[60] = "";
        sprintf(name, "/tmp/plenty/f%d.%d", i, k);
        SURE(read(fds[k][0], got, sizeof got) == (long)strlen(name) && strcmp(name, got) == 0, "%s says \"%s\"", name, got);
        unlink(name);
    }
}

/* ---- descriptors for events ---- */
static void make_events(int i) {
    for (int k = 0; k < 45; k++) SURE((fds[k][0] = eventfd(i * 1000 + k + 1, EFD_NONBLOCK)) >= 0, "eventfd %d of %d: %s", k, i, strerror(errno));
}
static void check_events(int i) {
    for (int k = 0; k < 45; k++) {
        eventfd_t v = 0;
        SURE(fds[k][0] < 0 || (eventfd_read(fds[k][0], &v) == 0 && v == (eventfd_t)(i * 1000 + k + 1)), "eventfd %d of %d says %llu", k, i, (unsigned long long)v);
    }
}
static void make_timers(int i) {
    for (int k = 0; k < 45; k++) {
        if ((fds[k][0] = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK)) < 0) { bad("timerfd %d of %d: %s", k, i, strerror(errno)); continue; }
        const struct itimerspec at = {{0, 0}, {0, (20 + (i * 45 + k) % 60) * 1000000L}};
        SURE(timerfd_settime(fds[k][0], 0, &at, 0) == 0, "timerfd_settime");
    }
}
static void check_timers(int i) {
    nap(100000);
    for (int k = 0; k < 45; k++) {
        uint64_t n = 0;
        struct pollfd in = {fds[k][0], POLLIN, 0};
        SURE(fds[k][0] < 0 || (poll(&in, 1, 5000) == 1 && read(fds[k][0], &n, 8) == 8 && n == 1), "timerfd %d of %d went off %llu times", k, i, (unsigned long long)n);
        SURE(fds[k][0] < 0 || (read(fds[k][0], &n, 8) == -1 && errno == EAGAIN), "timerfd %d of %d goes on", k, i);
    }
}
static void make_signalfds(int i) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN + i % 20);
    sigprocmask(SIG_BLOCK, &set, 0);
    for (int k = 0; k < 45; k++) SURE((fds[k][0] = signalfd(-1, &set, SFD_NONBLOCK)) >= 0, "signalfd %d of %d: %s", k, i, strerror(errno));
}
static void check_signalfds(int i) {
    for (int k = 0; k < 45; k++) sigqueue(getpid(), SIGRTMIN + i % 20, (union sigval){.sival_int = k});
    for (int k = 0; k < 45; k++) { /* each of them takes one, in order */
        struct signalfd_siginfo s = {0};
        SURE(fds[k][0] < 0 || (read(fds[k][0], &s, sizeof s) == sizeof s && s.ssi_int == k), "signalfd %d of %d says %d", k, i, s.ssi_int);
    }
}

/* ---- terminals ---- */
static int terminals(void) {
    int n = 0;
    DIR *const d = opendir("/dev/pts");
    for (struct dirent *e; d && (e = readdir(d));) n += e->d_name[0] >= '0' && e->d_name[0] <= '9';
    if (d) closedir(d);
    return n;
}
static void make_ptys(int i) {
    for (int k = 0; k < 25; k++) {
        char name[40] = "";
        if ((fds[k][0] = posix_openpt(O_RDWR | O_NOCTTY)) < 0 || unlockpt(fds[k][0]) != 0 || ptsname_r(fds[k][0], name, sizeof name) != 0 || (fds[k][1] = open(name, O_RDWR | O_NOCTTY)) < 0) {
            bad("terminal %d of %d (%s): %s", k, i, name, strerror(errno));
            fds[k][0] = -1;
            continue;
        }
        struct termios t;
        SURE(tcgetattr(fds[k][1], &t) == 0, "%s: tcgetattr", name);
        t.c_lflag &= ~(ECHO | ICANON);
        tcsetattr(fds[k][1], TCSANOW, &t);
        struct stat st, back;
        SURE(stat(name, &st) == 0 && fstat(fds[k][1], &back) == 0 && st.st_rdev == back.st_rdev, "%s is another one", name);
        SURE(write(fds[k][0], name, strlen(name)) > 0, "%s: write", name);
        atomic_fetch_add(&S->a, 1);
    }
}
static void check_ptys(int i) {
    for (int k = 0; k < 25; k++) {
        if (fds[k][0] < 0) continue;
        char name[40] = "", got[40] = "";
        ptsname_r(fds[k][0], name, sizeof name);
        SURE(read(fds[k][1], got, sizeof got) == (long)strlen(name) && strcmp(name, got) == 0, "terminal %d of %d is %s and says \"%s\"", k, i, name, got);
    }
}
static int terminals_before;
static void count_ptys(void) {
    const int n = terminals();
    SURE(n == terminals_before + 125, "/dev/pts lists %d, and %d were there before", n, terminals_before);
}

/* ---- file locks ---- */
static int record(int fd, int cmd, int type, long from, long n) {
    struct flock l = {.l_type = (short)type, .l_whence = SEEK_SET, .l_start = from, .l_len = n};
    return fcntl(fd, cmd, &l);
}
static int lines(const char *path, const char *with) {
    static char text[1 << 20];
    const int fd = open(path, O_RDONLY);
    long n = 0, r;
    while (n < (long)sizeof text - 1 && (r = read(fd, text + n, sizeof text - 1 - n)) > 0) n += r;
    close(fd);
    text[n] = 0;
    int count = 0;
    for (char *at = text; (at = strstr(at, with)); at++) count++;
    return count;
}
static void locks(void) {
    enum { kLocks = 2000 };
    const int fd = open("/tmp/plenty/locks", O_RDWR | O_CREAT, 0600);
    int n = 0;
    for (int i = 0; i < kLocks; i++) n += record(fd, F_SETLK, i % 3 ? F_WRLCK : F_RDLCK, i * 2L, 1) == 0;
    OK(n == kLocks, "%d of %d locks: %s", n, kLocks, strerror(errno));
    char mine[40];
    sprintf(mine, "WRITE %d ", getpid());
    OK(lines("/proc/locks", mine) == kLocks - (kLocks + 2) / 3, "/proc/locks has %d", lines("/proc/locks", mine));
    begin();
    if (child() == 0) {
        for (int i = 0; i < kLocks; i++) {
            struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = i * 2, .l_len = 1};
            SURE(fcntl(fd, F_GETLK, &l) == 0 && l.l_type == (i % 3 ? F_WRLCK : F_RDLCK) && l.l_start == i * 2 && l.l_len == 1 && l.l_pid == getppid(), "lock %d: type %d, %ld+%ld of %d", i, l.l_type, (long)l.l_start, (long)l.l_len, l.l_pid);
            l = (struct flock){.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = i * 2 + 1, .l_len = 1};
            SURE(fcntl(fd, F_GETLK, &l) == 0 && l.l_type == F_UNLCK, "between the locks: %d", l.l_type);
        }
        _exit(0);
    }
    wait(0);
    OK(S->wrong == 0, "the locks: %d wrong, first: %s", S->wrong, S->first);
    OK(record(fd, F_SETLK, F_UNLCK, 0, 0) == 0 && lines("/proc/locks", mine) == 0, "all at once: %d are left", lines("/proc/locks", mine));
    /* Circles: of two, and of four. The one that would close it hears of it, the others go on. */
    for (int many = 2; many <= 4; many += 2) {
        begin();
        for (int i = 0; i < many; i++) {
            if (child() != 0) continue;
            const int own = open("/tmp/plenty/locks", O_RDWR);
            SURE(record(own, F_SETLK, F_WRLCK, i, 1) == 0, "one's own lock");
            atomic_fetch_add(&S->made, 1);
            until(&S->made, many);
            nap(30000 * i); /* one after the other */
            const int r = record(own, F_SETLKW, F_WRLCK, (i + 1) % many, 1), e = errno;
            if (r != 0 && e == EDEADLK) atomic_fetch_add(&S->a, 1);
            else SURE(r == 0, "F_SETLKW: %s", strerror(e));
            _exit(0);
        }
        for (int i = 0; i < many; i++) wait(0);
        OK(S->wrong == 0 && S->a == 1, "a circle of %d: %d hear of it (%s)", many, S->a, S->first);
    }
    close(fd);
    const int one = open("/tmp/plenty", O_RDONLY | O_DIRECTORY), two = open("/tmp/plenty", O_RDONLY | O_DIRECTORY);
    OK(flock(one, LOCK_EX | LOCK_NB) == 0 && flock(two, LOCK_SH | LOCK_NB) == -1 && errno == EWOULDBLOCK, "flock() of a directory: %s", strerror(errno));
    close(one);
    OK(flock(two, LOCK_EX | LOCK_NB) == 0, "... after the first is closed: %s", strerror(errno));
    close(two);
}

/* ---- timers, and signals that wait ---- */
static sigset_t block(int sig) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, sig);
    sigprocmask(SIG_BLOCK, &set, 0);
    return set;
}
static int take(const sigset_t *set, siginfo_t *info, long wait_ms) {
    const struct timespec t = {wait_ms / 1000, wait_ms % 1000 * 1000000};
    return (int)syscall(SYS_rt_sigtimedwait, set, info, &t, 8);
}
static void timers(void) {
    enum { kTimers = 300 };
    const sigset_t set = block(SIGRTMIN + 3);
    static timer_t t[kTimers];
    static int heard[kTimers];
    int made = 0;
    for (int i = 0; i < kTimers; i++) {
        struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGRTMIN + 3, .sigev_value.sival_int = i};
        if (timer_create(CLOCK_MONOTONIC, &ev, &t[i]) != 0) break;
        made++;
    }
    OK(made == kTimers, "%d of %d timers: %s", made, kTimers, strerror(errno));
    for (int i = 0; i < made; i++) timer_settime(t[i], 0, &(struct itimerspec){{0, 0}, {0, (10 + i % 40) * 1000000L}}, 0);
    siginfo_t info;
    int n = 0;
    while (n < made && take(&set, &info, 3000) > 0) n++, heard[info.si_value.sival_int]++, info.si_code == SI_TIMER || wrong++;
    int once = 0;
    for (int i = 0; i < made; i++) once += heard[i] == 1;
    OK(once == made, "%d of %d timers are heard once", once, made);
    OK(take(&set, &info, 0) == -1, "one is heard twice: %d", info.si_value.sival_int);
    for (int i = 0; i < made; i++) timer_delete(t[i]);
    /* Two with the same ordinary signal: each brings its own. */
    const sigset_t alarms = block(SIGUSR2);
    timer_t two[2];
    for (int i = 0; i < 2; i++) {
        struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR2, .sigev_value.sival_int = 10 + i};
        timer_create(CLOCK_MONOTONIC, &ev, &two[i]);
        timer_settime(two[i], 0, &(struct itimerspec){{0, 0}, {0, 5000000}}, 0);
    }
    nap(100000);
    siginfo_t a = {0}, b = {0};
    const int first = take(&alarms, &a, 1000), second = take(&alarms, &b, 300);
    OK(first == SIGUSR2 && second == SIGUSR2 && a.si_value.sival_int + b.si_value.sival_int == 21, "two timers, one signal: %d (%d), %d (%d)", first, a.si_value.sival_int, second, b.si_value.sival_int);
    timer_delete(two[0]), timer_delete(two[1]);
}
static void queued(void) {
    enum { kSignals = 1500 };
    begin();
    if (child() == 0) {
        const sigset_t set = block(SIGRTMIN + 4);
        struct rlimit r;
        getrlimit(RLIMIT_SIGPENDING, &r);
        SURE(r.rlim_cur >= 1000, "RLIMIT_SIGPENDING is %lu", (unsigned long)r.rlim_cur);
        int n = 0;
        while (n < kSignals && sigqueue(getpid(), SIGRTMIN + 4, (union sigval){.sival_int = n}) == 0) n++;
        SURE(n == kSignals, "%d of %d signals wait: %s", n, kSignals, strerror(errno));
        siginfo_t info;
        int in_order = 0;
        for (int i = 0; i < n; i++) in_order += take(&set, &info, 0) == SIGRTMIN + 4 && info.si_value.sival_int == i;
        SURE(in_order == n && take(&set, &info, 0) == -1, "%d of %d in order", in_order, n);
        _exit(0);
    }
    wait(0);
    OK(S->wrong == 0, "signals that wait: %s", S->first);
    begin();
    if (child() == 0) { /* what RLIMIT_SIGPENDING counts, for a user that has nothing else */
        const sigset_t set = block(SIGRTMIN + 4);
        ordinary(12345);
        setrlimit(RLIMIT_SIGPENDING, &(struct rlimit){10, 10});
        int n = 0;
        while (n < 20 && sigqueue(getpid(), SIGRTMIN + 4, (union sigval){.sival_int = n}) == 0) n++;
        SURE(n == 10 && errno == EAGAIN, "%d signals with a limit of 10: %s", n, strerror(errno));
        SURE(kill(getpid(), SIGRTMIN + 4) == 0, "kill() beyond the limit: %s", strerror(errno));
        timer_t t;
        struct sigevent ev = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR2};
        SURE(timer_create(CLOCK_MONOTONIC, &ev, &t) == -1 && errno == EAGAIN, "a timer beyond the limit: %s", strerror(errno));
        siginfo_t info;
        n = 0;
        while (n < 20 && take(&set, &info, 0) > 0) n++;
        SURE(n == 10 || n == 11, "%d are taken", n); /* (that of kill() has no entry: it is one with those that wait) */
        n = 0;
        while (n < 20 && timer_create(CLOCK_MONOTONIC, &ev, &t) == 0) n++;
        SURE(n == 10 && errno == EAGAIN, "%d timers with a limit of 10: %s", n, strerror(errno));
        _exit(0);
    }
    wait(0);
    OK(S->wrong == 0, "the limit: %s", S->first);
}

/* ---- System V ---- */
static int number(const char *path, int which) {
    char text[100] = "";
    const int fd = open(path, O_RDONLY);
    const long n = read(fd, text, sizeof text - 1);
    close(fd);
    char *at = text;
    if (n > 0) while (which-- > 0) strtol(at, &at, 10);
    return n > 0 ? (int)strtol(at, 0, 10) : -1;
}
static int sysv_set;
static void wait_sem(int i) {
    atomic_fetch_add(&S->made, 1);
    struct sembuf op = {(unsigned short)i, -1, 0};
    SURE(semop(sysv_set, &op, 1) == 0, "semop %d: %s", i, strerror(errno));
    SURE(atomic_fetch_add(&S->c, 1) == (39 - i), "%d came as number %d", i, S->c);
}
static void sysv(void) {
    enum { kThings = 400 };
    static int id[3][kThings];
    int n[3] = {0, 0, 0};
    for (int i = 0; i < kThings; i++) {
        n[0] += (id[0][i] = shmget(i % 2 ? IPC_PRIVATE : 0x5000 + i, 100 + i, IPC_CREAT | 0600)) >= 0;
        n[1] += (id[1][i] = semget(i % 2 ? IPC_PRIVATE : 0x5000 + i, 1 + i % 5, IPC_CREAT | 0600)) >= 0;
        n[2] += (id[2][i] = msgget(i % 2 ? IPC_PRIVATE : 0x5000 + i, IPC_CREAT | 0600)) >= 0;
        struct { long type; int i; } m = {i + 1, i};
        if (id[1][i] >= 0) semctl(id[1][i], 0, SETVAL, i);
        if (id[2][i] >= 0) msgsnd(id[2][i], &m, sizeof m.i, IPC_NOWAIT);
    }
    OK(n[0] == kThings && n[1] == kThings && n[2] == kThings, "%d segments, %d sets, %d queues of %d", n[0], n[1], n[2], kThings);
    int same = 0, keep = 0;
    for (int i = 0; i < kThings; i++) {
        if (i % 2 == 0) same += shmget(0x5000 + i, 0, 0) == id[0][i] && semget(0x5000 + i, 0, 0) == id[1][i] && msgget(0x5000 + i, 0) == id[2][i];
        struct { long type; int i; } m = {0, -1};
        struct shmid_ds st = {0};
        keep += semctl(id[1][i], 0, GETVAL) == i && msgrcv(id[2][i], &m, sizeof m.i, 0, IPC_NOWAIT) == sizeof m.i && m.i == i && m.type == i + 1 && shmctl(id[0][i], IPC_STAT, &st) == 0 && st.shm_segsz == 100u + i;
    }
    OK(same == kThings / 2, "%d of %d are found by their keys", same, kThings / 2);
    OK(keep == kThings, "%d of %d have their contents", keep, kThings);
    for (int i = 0; i < kThings; i++) shmctl(id[0][i], IPC_RMID, 0), semctl(id[1][i], 0, IPC_RMID), msgctl(id[2][i], IPC_RMID, 0);
    const int again = msgget(IPC_PRIVATE, 0600);
    int old = 0;
    for (int i = 0; i < kThings; i++) old += id[2][i] == again;
    OK(again >= 0 && old == 0, "a number is given again at once");
    msgctl(again, IPC_RMID, 0);
    OK(number("/proc/sys/kernel/shmmni", 0) == 4096 && number("/proc/sys/kernel/msgmni", 0) == 32000 && number("/proc/sys/kernel/sem", 3) == 32000, "the limits: %d %d %d",
       number("/proc/sys/kernel/shmmni", 0), number("/proc/sys/kernel/msgmni", 0), number("/proc/sys/kernel/sem", 3));
    struct seminfo info;
    OK(semctl(0, 0, IPC_INFO, &info) >= 0 && info.semmni == 32000 && info.semmsl == 32000 && info.semmns == 1024000000 && info.semopm == 500, "IPC_INFO: %d sets, %d in one", info.semmni, info.semmsl);
    /* As many queues as there can be, in a namespace of one's own. They go with it. */
    begin();
    if (child() == 0) {
        SURE(unshare(CLONE_NEWIPC) == 0, "unshare: %s", strerror(errno));
        int q = 0;
        while (q < 33000 && msgget(IPC_PRIVATE, 0600) >= 0) q++;
        SURE(q == 32000 && errno == ENOSPC, "%d queues: %s", q, strerror(errno));
        static unsigned short v[32000], got[32000];
        const int big = semget(IPC_PRIVATE, 32000, 0600);
        for (int i = 0; i < 32000; i++) v[i] = i;
        SURE(big >= 0 && semctl(big, 0, SETALL, v) == 0 && semctl(big, 0, GETALL, got) == 0 && memcmp(v, got, sizeof v) == 0, "32000 semaphores: %s", strerror(errno));
        SURE(semget(IPC_PRIVATE, 32001, 0600) == -1 && errno == EINVAL, "32001 semaphores: %s", strerror(errno));
        _exit(0);
    }
    wait(0);
    OK(S->wrong == 0, "a namespace full of them: %s", S->first);
    /* 40 wait at one set, each for its own semaphore; they are called from the last to the first. */
    begin();
    sysv_set = semget(IPC_PRIVATE, 40, 0600);
    int there = 0;
    for (int i = 0; i < 40; i++) {
        const pid_t p = child();
        if (p == 0) { wait_sem(i); _exit(0); }
        there += p > 0;
    }
    until(&S->made, there);
    for (int i = 0; i < 200 && semctl(sysv_set, 39, GETNCNT) + semctl(sysv_set, 0, GETNCNT) < 2; i++) nap(5000);
    nap(100000);
    for (int i = 39; i >= 0; i--) {
        struct sembuf op = {(unsigned short)i, 1, 0};
        semop(sysv_set, &op, 1);
        for (const long end = ms() + 3000; atomic_load(&S->c) < 40 - i && ms() < end;) sched_yield();
    }
    for (int i = 0; i < there; i++) wait(0);
    OK(there == 40 && S->wrong == 0, "40 wait: %s", S->first);
    semctl(sysv_set, 0, IPC_RMID);
}

/* ---- what is there afterwards ---- */
static long resource(const char *name) {
    static char text[4096];
    const int fd = open("/proc/index_resources", O_RDONLY);
    const long n = read(fd, text, sizeof text - 1);
    close(fd);
    text[n > 0 ? n : 0] = 0;
    const char *const at = strstr(text, name);
    return at ? atol(at + strlen(name) + 2) : -1;
}

int main(void) {
    setvbuf(stdout, 0, _IOLBF, 0);
    S = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    alarm(280);
    setpgid(0, 0);
    mkdir("/tmp/plenty", 0755);
    static const char *const kNames[] = {"pipes", "terminals", "timers", "file_locks", "sysv_objects", "open_files"};
    long before[6];
    for (int i = 0; i < 6; i++) before[i] = resource(kNames[i]);
    const long pages = resource("pages_used");
    static const struct { const char *name; void (*what)(void); } kAlone[] = {{"sizes", sizes}, {"locks", locks}, {"timers", timers}, {"queued", queued}, {"sysv", sysv}};
#define PART(name, call) do { const long from = ms(); const int was = wrong; call; printf("  %-10s %s (%ld ms)\n", name, wrong == was ? "ok" : "WRONG", ms() - from); } while (0)
    PART("pipes", crowd("1120 pipes", 40, make_pipes, check_pipes, count_pipes));
    PART("full", crowd("100 full pipes", 5, make_full, check_full, 0));
    PART("fifos", crowd("500 FIFOs", 10, make_fifos, check_fifos, 0));
    PART("eventfds", crowd("900 eventfds", 20, make_events, check_events, 0));
    PART("timerfds", crowd("900 timerfds", 20, make_timers, check_timers, 0));
    PART("signalfds", crowd("900 signalfds", 20, make_signalfds, check_signalfds, 0));
    terminals_before = terminals();
    PART("terminals", crowd("125 terminals", 5, make_ptys, check_ptys, count_ptys));
    OK(terminals() == terminals_before, "%d terminals are left, there were %d", terminals(), terminals_before);
    for (unsigned i = 0; i < sizeof kAlone / sizeof *kAlone; i++) PART(kAlone[i].name, kAlone[i].what());
    rmdir("/tmp/plenty/x"), unlink("/tmp/plenty/locks");
    OK(rmdir("/tmp/plenty") == 0, "rmdir: %s", strerror(errno));
    for (int i = 0; i < 6; i++) OK(before[i] >= 0 && resource(kNames[i]) == before[i], "%s: %ld are left, there were %ld", kNames[i], resource(kNames[i]), before[i]);
    const long more = resource("pages_used") - pages;
    OK(more < 2000, "%ld pages have not come back", more);
    printf("PLENTY %s cases=%d wrong=%d\n", wrong ? "FAIL" : "PASS", cases, wrong);
    return wrong != 0;
}
