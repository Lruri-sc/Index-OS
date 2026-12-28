/* Calls that used to be answered with "done", and nothing was: fcntl()'s F_SETOWN, F_SETSIG and O_ASYNC (a signal when there is
 * something for a file), F_ADD_SEALS, whatever command nobody knows; set_robust_list(), so that nobody waits for a lock whose
 * holder is dead; membarrier(); fadvise64() and readahead(). And some that were not there: statx(), kcmp(), preadv2(), pwritev2(), sendfile(); and
 * writev() into a file, which was one write for each piece, so that others' lines came in between.
 * reboot(), here only for a pid namespace: the machine's own end is tools/run_console_login.py's. What Linux 6.12
 * says and does: fs/fcntl.c, mm/memfd.c, mm/shmem.c, kernel/futex/core.c, kernel/sched/membarrier.c, mm/fadvise.c, fs/stat.c, fs/read_write.c,
 * kernel/kcmp.c, kernel/reboot.c, kernel/pid_namespace.c.
 * Marker: KEEPSWORD PASS */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <pty.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static struct { atomic_int cases, wrong; } *count;
#define IS(call, want) do { errno = 0; long r_ = (long)(call); const long w_ = (want); if (r_ == -1 && errno) r_ = -errno; \
    ++count->cases; if (r_ != w_) { ++count->wrong; printf("    wrong (line %d): %s: %ld, not %ld\n", __LINE__, #call, r_, w_); } } while (0)
#define OK(is, ...) do { ++count->cases; if (!(is)) { ++count->wrong; printf("    wrong (line %d): ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static long fc(int fd, int cmd, unsigned long arg) { return syscall(SYS_fcntl, fd, cmd, arg); }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6; }
enum { SetOwn = 8, GetOwn = 9, SetSig = 10, GetSig = 11, SetOwnEx = 15, GetOwnEx = 16, AddSeals = 1033, GetSeals = 1034 };
struct owner { int type, pid; };

/* The next signal, or 0 when there is none for so long. */
struct heard { int sig, code, fd; long band; };
static struct heard next_signal(int ms) {
    sigset_t all;
    sigfillset(&all);
    sigdelset(&all, SIGALRM);
    sigdelset(&all, SIGCHLD);
    siginfo_t i;
    const double end = now() + ms;
    for (;;) {
        const double left = end - now();
        const struct timespec t = {(time_t)(left > 0 ? left / 1000 : 0), (long)(left > 0 ? (long)(left * 1e6) % 1000000000 : 0)};
        const int s = (int)syscall(SYS_rt_sigtimedwait, &all, &i, &t, 8);
        if (s > 0) return (struct heard){s, i.si_code, i.si_fd, i.si_band};
        if (errno != EINTR || left <= 0) return (struct heard){0, 0, 0, 0};
    }
}
#define HEARS(want_sig, want_code, want_band, want_fd) do { const struct heard h_ = next_signal(1000); ++count->cases; \
    if (h_.sig != (want_sig) || h_.code != (want_code) || h_.band != (want_band) || h_.fd != (want_fd)) { ++count->wrong; \
        printf("    wrong (line %d): signal %d code %d band %#lx fd %d, not %d %d %#lx %d\n", __LINE__, h_.sig, h_.code, (unsigned long)h_.band, h_.fd, \
               want_sig, want_code, (unsigned long)(want_band), want_fd); } } while (0)
#define PLAIN() do { const struct heard h_ = next_signal(1000); OK(h_.sig == SIGIO && h_.code == 0x80, "signal %d code %d, not a plain SIGIO", h_.sig, h_.code); } while (0)
#define NOTHING() do { const struct heard h_ = next_signal(30); OK(h_.sig == 0, "signal %d code %d, and there should be none", h_.sig, h_.code); } while (0)
static void forget(void) { while (next_signal(0).sig != 0) {} }
static void block_all(void) {
    sigset_t s;
    sigfillset(&s);
    sigdelset(&s, SIGALRM);
    sigprocmask(SIG_SETMASK, &s, 0);
}
/* Tells this process with that signal; 0: SIGIO. */
static void listens(int fd, int sig) {
    IS(fc(fd, SetOwn, (unsigned long)getpid()), 0);
    IS(fc(fd, SetSig, (unsigned long)sig), 0);
    IS(fc(fd, F_SETFL, (unsigned long)(fc(fd, F_GETFL, 0) | O_ASYNC)), 0);
}

/* ---- commands ---- */
static void commands(void) {
    char name[] = "/tmp/kwXXXXXX";
    const int file = mkstemp(name), path = open(name, O_PATH), shm = open("/dev/shm/kw", O_RDWR | O_CREAT, 0600), ev = eventfd(0, 0);
    int p[2], s[2];
    OK(file >= 0 && path >= 0 && shm >= 0 && !pipe(p) && !socketpair(AF_UNIX, SOCK_STREAM, 0, s), "no files");
    static const int unknown[] = {12, 13, 14, 17, 18, 35, 39, 100, 1000, 1024, 1026, 1028, 1029, 1037, 2000, INT_MAX, -1, INT_MIN};
    for (unsigned i = 0; i < sizeof unknown / sizeof *unknown; ++i) {
        OK(fc(file, unknown[i], 0) == -1 && errno == EINVAL, "command %d of a file: errno %d", unknown[i], errno);
        errno = 0;
        OK(fc(p[0], unknown[i], 0) == -1 && errno == EINVAL, "command %d of a pipe: errno %d", unknown[i], errno);
        errno = 0;
        OK(fc(77, unknown[i], 0) == -1 && errno == EBADF, "command %d of nothing: errno %d", unknown[i], errno);
        errno = 0;
        OK(fc(path, unknown[i], 0) == -1 && errno == EBADF, "command %d of a name: errno %d", unknown[i], errno);
        errno = 0;
    }
    IS(fc(file, 1025 /*F_GETLEASE*/, 0), F_UNLCK);
    IS(fc(file, 1024 /*F_SETLEASE*/, F_RDLCK), -EINVAL);
    /* The same open file? */
    const int twin = dup(file), other = open(name, O_RDWR);
    IS(fc(file, 1027 /*F_DUPFD_QUERY*/, (unsigned long)twin), 1);
    IS(fc(file, 1027, (unsigned long)file), 1);
    IS(fc(file, 1027, (unsigned long)other), 0);
    IS(fc(path, 1027, (unsigned long)path), 1);
    /* The flags. O_ASYNC is there only if there can be a signal. */
    IS(fc(file, F_SETFL, O_ASYNC | O_APPEND), 0);
    IS(fc(file, F_GETFL, 0) & (O_ASYNC | O_APPEND | O_ACCMODE), O_APPEND | O_RDWR);
    IS(fc(shm, F_SETFL, O_ASYNC), 0);
    IS(fc(shm, F_GETFL, 0) & O_ASYNC, 0);
    IS(fc(ev, F_SETFL, O_ASYNC | O_NONBLOCK), 0);
    IS(fc(ev, F_GETFL, 0) & (O_ASYNC | O_NONBLOCK), O_NONBLOCK);
    IS(fc(p[0], F_SETFL, O_ASYNC | O_NONBLOCK), 0);
    IS(fc(p[0], F_GETFL, 0) & (O_ASYNC | O_NONBLOCK), O_ASYNC | O_NONBLOCK);
    IS(fc(p[1], F_GETFL, 0) & (O_ASYNC | O_NONBLOCK), 0);
    IS(fc(p[0], F_SETFL, 0), 0);
    IS(fc(p[0], F_GETFL, 0) & (O_ASYNC | O_NONBLOCK), 0);
    IS(fc(file, F_SETFL, O_DIRECT), 0);
    IS(fc(file, F_GETFL, 0) & O_DIRECT, O_DIRECT);
    IS(fc(file, F_SETFL, 0), 0);
    IS(fc(file, F_GETFL, 0) & O_DIRECT, 0);
    IS(fc(s[0], F_SETFL, O_DIRECT), -EINVAL);
    IS(fc(ev, F_SETFL, O_DIRECT), -EINVAL);
    int on = 1, off = 0;
    IS(ioctl(p[0], FIOASYNC, &on), 0);
    IS(fc(p[0], F_GETFL, 0) & O_ASYNC, O_ASYNC);
    IS(ioctl(p[0], FIOASYNC, &on), 0);
    IS(ioctl(p[0], FIOASYNC, &off), 0);
    IS(fc(p[0], F_GETFL, 0) & O_ASYNC, 0);
    IS(ioctl(p[0], FIOASYNC, (void *)8), -EFAULT);
    IS(ioctl(file, FIOASYNC, &off), 0);
    IS(ioctl(file, FIOASYNC, &on), -ENOTTY);
    IS(ioctl(ev, FIOASYNC, &on), -ENOTTY);
    /* That goes for open() as well. */
    const int direct = open(name, O_RDWR | O_DIRECT);
    IS(fc(direct, F_GETFL, 0) & O_DIRECT, O_DIRECT);
    IS(open("/dev/null", O_RDONLY | O_DIRECT), -EINVAL);
    IS(open("/proc/self/stat", O_RDONLY | O_DIRECT), -EINVAL);
    /* O_NOATIME is for the owner. */
    IS(fc(file, F_SETFL, O_NOATIME), 0);
    fchmod(file, 0666);
    const pid_t k = fork();
    if (k == 0) {
        OK(!setgid(1000) && !setuid(1000), "setuid");
        const int mine = open(name, O_RDWR);
        IS(fc(mine, F_SETFL, O_NOATIME), -EPERM);
        IS(open(name, O_RDONLY | O_NOATIME), -EPERM);
        IS(fc(mine, F_SETFL, O_NONBLOCK), 0);
        IS(fc(mine, F_GETFL, 0) & (O_NOATIME | O_NONBLOCK), O_NONBLOCK);
        _exit(0);
    }
    waitpid(k, 0, 0);
    unlink(name);
    unlink("/dev/shm/kw");
}

/* ---- whom to tell ---- */
static void *thread_number(void *to) {
    *(atomic_int *)to = (int)syscall(SYS_gettid);
    for (;;) pause();
}
static void owner(void) {
    int p[2], s[2];
    OK(!pipe(p) && !socketpair(AF_UNIX, SOCK_STREAM, 0, s), "no files");
    const int me = getpid();
    struct owner o = {7, 7};
    IS(fc(p[0], GetOwn, 0), 0);
    IS(fc(p[0], GetSig, 0), 0);
    IS(fc(p[0], GetOwnEx, (unsigned long)&o), 0);
    OK(o.type == 0 && o.pid == 0, "type %d, %d", o.type, o.pid);
    IS(fc(p[0], SetOwn, (unsigned long)me), 0);
    IS(fc(p[0], GetOwn, 0), me);
    IS(fc(p[0], GetOwnEx, (unsigned long)&o), 0);
    OK(o.type == 1 && o.pid == me, "type %d, %d", o.type, o.pid);
    IS(fc(p[1], GetOwn, 0), 0); /* the other end is another open file */
    const int twin = dup(p[0]);
    IS(fc(twin, GetOwn, 0), me);
    IS(fc(p[0], SetOwn, 0), 0);
    IS(fc(twin, GetOwn, 0), 0);
    setpgid(0, 0);
    IS(fc(p[0], SetOwn, (unsigned long)-me), 0);
    IS(fc(p[0], GetOwn, 0), -me);
    IS(fc(p[0], GetOwnEx, (unsigned long)&o), 0);
    OK(o.type == 2 && o.pid == me, "type %d, %d", o.type, o.pid);
    IS(fc(p[0], SetOwn, 2000000), -ESRCH);
    IS(fc(p[0], SetOwn, (unsigned long)-2000000), -ESRCH);
    IS(fc(p[0], SetOwn, (unsigned long)(unsigned)INT_MIN), -EINVAL);
    IS(fc(p[0], GetOwn, 0), -me);
    IS(fc(p[0], SetOwnEx, 0), -EFAULT);
    IS(fc(p[0], GetOwnEx, 0), -EFAULT);
    for (int t = -1; t < 5; ++t) {
        o = (struct owner){t, me};
        IS(fc(p[0], SetOwnEx, (unsigned long)&o), t < 0 || t > 2 ? -EINVAL : 0);
        IS(fc(p[0], GetOwn, 0), t == 2 ? -me : t < 0 ? -me : t > 2 ? -me : me);
    }
    o = (struct owner){1, 2000000};
    IS(fc(p[0], SetOwnEx, (unsigned long)&o), -ESRCH);
    /* A thread. As a process it is nobody. */
    atomic_int other = 0;
    pthread_t th;
    pthread_create(&th, 0, thread_number, &other);
    while (other == 0) usleep(1000);
    o = (struct owner){0, other};
    IS(fc(p[0], SetOwnEx, (unsigned long)&o), 0);
    IS(fc(p[0], GetOwn, 0), other);
    IS(fc(p[0], SetOwn, (unsigned long)other), 0);
    IS(fc(p[0], GetOwn, 0), 0);
    /* Which signal. */
    IS(fc(p[0], SetSig, (unsigned long)-1), -EINVAL);
    IS(fc(p[0], SetSig, 65), -EINVAL);
    IS(fc(p[0], SetSig, 64), 0);
    IS(fc(twin, GetSig, 0), 64);
    IS(fc(p[0], SetSig, 0), 0);
    IS(fc(p[0], GetSig, 0), 0);
    /* It ends: then that is nobody. And it goes along with the file. */
    const pid_t k = fork();
    if (k == 0) { pause(); _exit(0); }
    IS(fc(p[0], SetOwn, (unsigned long)k), 0);
    IS(fc(p[0], GetOwn, 0), k);
    kill(k, SIGKILL);
    waitpid(k, 0, 0);
    IS(fc(p[0], GetOwn, 0), 0);
    IS(fc(p[0], SetOwn, (unsigned long)me), 0);
    const pid_t c = fork();
    if (c == 0) {
        IS(fc(p[0], GetOwn, 0), me);
        IS(fc(p[0], SetOwn, (unsigned long)getpid()), 0);
        _exit(0);
    }
    waitpid(c, 0, 0);
    IS(fc(p[0], GetOwn, 0), 0);
    /* By the names that sockets have for it. */
    int n = me;
    IS(ioctl(s[0], FIOSETOWN, &n), 0);
    n = 0;
    IS(ioctl(s[0], SIOCGPGRP, &n), 0);
    IS(n, me);
    n = -me;
    IS(ioctl(s[0], SIOCSPGRP, &n), 0);
    n = 0;
    IS(ioctl(s[0], FIOGETOWN, &n), 0);
    IS(n, -me);
    n = 2000000;
    IS(ioctl(s[0], FIOSETOWN, &n), -ESRCH);
    IS(ioctl(s[0], FIOSETOWN, 8), -EFAULT);
    IS(ioctl(p[0], FIOGETOWN, &n), -ENOTTY);
}

/* ---- pipes ---- */
static void pipes(void) {
    int p[2];
    char b[70000] = {0};
    const int rt = SIGRTMIN + 5;
    OK(!pipe(p), "no pipe");
    block_all();
    /* Nobody is told before somebody has been named. */
    IS(fc(p[0], F_SETFL, O_ASYNC), 0);
    IS(write(p[1], b, 1), 1);
    NOTHING();
    IS(fc(p[0], SetOwn, (unsigned long)getpid()), 0);
    IS(write(p[1], b, 1), 1);
    PLAIN();
    NOTHING();
    /* A real-time signal comes as often as something has been written, and says which file it is. */
    IS(fc(p[0], SetSig, (unsigned long)rt), 0);
    for (int i = 0; i < 5; ++i) IS(write(p[1], b, 10), 10);
    for (int i = 0; i < 5; ++i) HEARS(rt, POLL_IN, 0x41, p[0]);
    NOTHING();
    /* SIGIO itself, asked for by its number, says so as well; one that has codes of its own says SI_SIGIO. */
    IS(fc(p[0], SetSig, SIGIO), 0);
    IS(write(p[1], b, 1), 1);
    HEARS(SIGIO, POLL_IN, 0x41, p[0]);
    IS(fc(p[0], SetSig, SIGUSR1), 0);
    IS(write(p[1], b, 1), 1);
    HEARS(SIGUSR1, POLL_IN, 0x41, p[0]);
    IS(fc(p[0], SetSig, SIGBUS), 0);
    IS(write(p[1], b, 1), 1);
    HEARS(SIGBUS, SI_SIGIO, 0x41, p[0]);
    /* To the one who writes when somebody has read, and only to him who asks for it. */
    listens(p[1], rt);
    IS(fc(p[0], F_SETFL, 0), 0);
    IS(read(p[0], b, 5), 5);
    HEARS(rt, POLL_OUT, 0x304, p[1]);
    IS(write(p[1], b, 5), 5);
    NOTHING();
    /* A full one: there is a place again. */
    IS(fc(p[1], F_SETFL, O_ASYNC | O_NONBLOCK), 0);
    while (write(p[1], b, 4096) > 0) {}
    while (write(p[1], b, 1) > 0) {}
    IS(write(p[1], b, 1), -EAGAIN);
    forget();
    IS(read(p[0], b, 8192), 8192);
    HEARS(rt, POLL_OUT, 0x304, p[1]);
    /* The other side goes. */
    close(p[0]);
    HEARS(rt, POLL_OUT, 0x304, p[1]);
    close(p[1]);
    OK(!pipe(p), "no pipe");
    listens(p[0], rt);
    const int more = dup(p[1]);
    close(p[1]);
    NOTHING();
    close(more);
    HEARS(rt, POLL_IN, 0x41, p[0]);
    IS(read(p[0], b, 1), 0);
    close(p[0]);
    NOTHING();
    /* Switched off, or closed: nothing any more. The file is told apart by the descriptor that has switched it on. */
    OK(!pipe(p), "no pipe");
    const int twin = dup(p[0]);
    listens(twin, rt);
    IS(write(p[1], b, 1), 1);
    HEARS(rt, POLL_IN, 0x41, twin);
    IS(fc(p[0], F_SETFL, O_ASYNC), 0); /* (it is on: nothing changes) */
    IS(write(p[1], b, 1), 1);
    HEARS(rt, POLL_IN, 0x41, twin);
    IS(fc(p[0], F_SETFL, 0), 0);
    IS(write(p[1], b, 1), 1);
    NOTHING();
    IS(fc(p[0], F_SETFL, O_ASYNC), 0);
    IS(write(p[1], b, 1), 1);
    HEARS(rt, POLL_IN, 0x41, p[0]);
    close(p[0]);
    IS(write(p[1], b, 1), 1); /* (the open file is there still) */
    HEARS(rt, POLL_IN, 0x41, p[0]);
    close(twin);
    IS(write(p[1], b, 1), -EPIPE);
    IS(next_signal(100).sig, SIGPIPE);
    NOTHING();
    close(p[1]);
    /* A FIFO that is open for both hears both. */
    mkfifo("/tmp/kwfifo", 0600);
    const int both = open("/tmp/kwfifo", O_RDWR | O_NONBLOCK);
    listens(both, rt);
    IS(write(both, b, 3), 3);
    HEARS(rt, POLL_IN, 0x41, both);
    IS(read(both, b, 3), 3);
    HEARS(rt, POLL_OUT, 0x304, both);
    const int third = open("/tmp/kwfifo", O_WRONLY);
    NOTHING();
    close(third);
    close(both);
    unlink("/tmp/kwfifo");
    /* There is no room for as many of them: then a plain one, for something has been missed. */
    OK(!pipe(p), "no pipe");
    listens(p[0], rt);
    forget();
    const struct rlimit few = {3, 3};
    struct rlimit was;
    getrlimit(RLIMIT_SIGPENDING, &was);
    setrlimit(RLIMIT_SIGPENDING, &few);
    for (int i = 0; i < 8; ++i) IS(write(p[1], b, 1), 1);
    int real = 0, plain = 0;
    for (struct heard h; (h = next_signal(30)).sig != 0;) real += h.sig == rt, plain += h.sig == SIGIO;
    OK(real >= 1 && real <= 4 && plain == 1, "%d real-time signals and %d plain ones", real, plain);
    /* Whoever may not send it a signal does not make somebody else do it. */
    setrlimit(RLIMIT_SIGPENDING, &was);
    const int parent = getpid();
    const pid_t k = fork();
    if (k == 0) {
        int q[2];
        OK(!setgid(1000) && !setuid(1000) && !pipe(q), "setuid");
        IS(fc(q[0], SetOwn, (unsigned long)parent), 0);
        IS(fc(q[0], F_SETFL, O_ASYNC), 0);
        IS(write(q[1], b, 1), 1);
        IS(fc(q[0], SetOwn, (unsigned long)getpid()), 0);
        IS(write(q[1], b, 1), 1);
        PLAIN();
        _exit(0);
    }
    waitpid(k, 0, 0);
    NOTHING();
}

/* A whole group, a single thread, and a program that nobody has told what SIGIO is. */
static atomic_int *seen;
static void on_io(int s) { (void)s; ++seen[0]; }
static void *waits_alone(void *to) {
    *(atomic_int *)to = (int)syscall(SYS_gettid);
    const struct heard h = next_signal(2000);
    return (void *)(long)h.sig;
}
static void many(void) {
    int p[2], go[2];
    char b = 0;
    OK(!pipe(p) && !pipe(go), "no pipe");
    seen = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pid_t k[4], group = 0;
    for (int i = 0; i < 4; ++i) {
        if ((k[i] = fork()) == 0) {
            signal(SIGIO, on_io);
            setpgid(0, group);
            (void)!write(go[1], "x", 1);
            for (;;) pause();
        }
        if (i == 0) group = k[0];
        setpgid(k[i], group);
        (void)!read(go[0], &b, 1);
    }
    IS(fc(p[0], SetOwn, (unsigned long)-group), 0);
    IS(fc(p[0], F_SETFL, O_ASYNC), 0);
    IS(write(p[1], &b, 1), 1);
    for (int i = 0; i < 1000 && seen[0] < 4; ++i) usleep(1000);
    IS(seen[0], 4);
    for (int i = 0; i < 4; ++i) kill(k[i], SIGKILL), waitpid(k[i], 0, 0);
    IS(fc(p[0], GetOwn, 0), 0);
    IS(write(p[1], &b, 1), 1); /* (nobody is there any more) */
    /* One thread. */
    block_all();
    atomic_int number = 0;
    pthread_t th;
    pthread_create(&th, 0, waits_alone, &number);
    while (number == 0) usleep(1000);
    struct owner o = {0, number};
    IS(fc(p[0], SetOwnEx, (unsigned long)&o), 0);
    IS(write(p[1], &b, 1), 1);
    sigset_t w;
    sigpending(&w);
    OK(!sigismember(&w, SIGIO), "it waits for another thread");
    void *got = 0;
    pthread_join(th, &got);
    IS((long)got, SIGIO);
    /* By itself SIGIO ends a program, also the one that has just written. */
    const pid_t e = fork();
    if (e == 0) {
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, 0);
        fc(p[0], SetOwn, (unsigned long)getpid());
        (void)!write(p[1], &b, 1);
        _exit(3);
    }
    int st = 0;
    waitpid(e, &st, 0);
    OK(WIFSIGNALED(st) && WTERMSIG(st) == SIGIO, "status %#x", st);
}

/* ---- sockets ---- */
static void sockets(void) {
    int s[2];
    static char b[300000];
    const int rt = SIGRTMIN + 6;
    block_all();
    OK(!socketpair(AF_UNIX, SOCK_STREAM, 0, s), "no pair");
    int on = 1, me = getpid(); /* (as nginx does it for its workers) */
    IS(ioctl(s[0], FIOASYNC, &on), 0);
    IS(fc(s[0], SetOwn, (unsigned long)me), 0);
    IS(fc(s[0], SetSig, (unsigned long)rt), 0);
    IS(write(s[1], b, 10), 10);
    HEARS(rt, POLL_IN, 0x41, s[0]);
    IS(write(s[1], b, 10), 10);
    HEARS(rt, POLL_IN, 0x41, s[0]);
    NOTHING();
    /* There is room again: who had to stop hears of it. */
    IS(fc(s[0], F_SETFL, O_ASYNC | O_NONBLOCK), 0);
    while (write(s[0], b, 4096) > 0) {}
    NOTHING();
    fcntl(s[1], F_SETFL, O_NONBLOCK);
    while (read(s[1], b, sizeof b) > 0) {}
    HEARS(rt, POLL_OUT, 0x304, s[0]);
    NOTHING();
    IS(shutdown(s[1], SHUT_WR), 0);
    HEARS(rt, POLL_IN, 0x41, s[0]);
    close(s[1]);
    HEARS(rt, POLL_HUP, 0x18, s[0]);
    close(s[0]);
    /* The Internet's. */
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof a;
    const int l = socket(AF_INET, SOCK_STREAM, 0);
    OK(!bind(l, (void *)&a, sizeof a) && !listen(l, 5) && !getsockname(l, (void *)&a, &len), "no listener");
    listens(l, rt);
    const int c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    listens(c, rt + 1);
    IS(connect(c, (void *)&a, sizeof a), -EINPROGRESS);
    HEARS(rt, POLL_IN, 0x41, l);
    HEARS(rt + 1, POLL_OUT, 0x304, c);
    NOTHING();
    const int d = accept(l, 0, 0);
    IS(fc(d, GetOwn, 0), 0); /* (that one begins without) */
    IS(fc(d, F_GETFL, 0) & O_ASYNC, 0);
    IS(write(d, b, 100), 100);
    HEARS(rt + 1, POLL_IN, 0x41, c);
    int zero = 1;
    setsockopt(d, IPPROTO_TCP, TCP_NODELAY, &zero, sizeof zero);
    while (write(c, b, 65536) > 0) {}
    forget();
    fcntl(d, F_SETFL, O_NONBLOCK);
    for (int i = 0; i < 200; ++i) { while (read(d, b, sizeof b) > 0) {} usleep(500); }
    HEARS(rt + 1, POLL_OUT, 0x304, c);
    forget();
    IS(shutdown(d, SHUT_WR), 0);
    HEARS(rt + 1, POLL_IN, 0x41, c);
    IS(write(c, b, 10), 10);
    usleep(20000);
    forget();
    close(d); /* (with something in it that nobody has read: that breaks the connection) */
    HEARS(rt + 1, POLL_ERR, 0x8, c);
    close(c);
    close(l);
    /* Datagrams. */
    const int u = socket(AF_INET, SOCK_DGRAM, 0), v = socket(AF_INET, SOCK_DGRAM, 0);
    a.sin_port = 0;
    len = sizeof a;
    OK(!bind(u, (void *)&a, sizeof a) && !getsockname(u, (void *)&a, &len), "no datagrams");
    listens(u, rt);
    for (int i = 0; i < 3; ++i) IS(sendto(v, b, 20, 0, (void *)&a, sizeof a), 20);
    for (int i = 0; i < 3; ++i) HEARS(rt, POLL_IN, 0x41, u);
    NOTHING();
}

/* ---- terminals, a directory that is watched ---- */
static void others(void) {
    int m, s;
    char b[100];
    const int rt = SIGRTMIN + 7;
    block_all();
    OK(!openpty(&m, &s, 0, 0, 0), "no terminal");
    /* Whoever switches it on is told, unless there is a foreground. */
    IS(fc(s, F_SETFL, O_ASYNC), 0);
    IS(fc(s, GetOwn, 0), getpid());
    IS(fc(s, SetSig, (unsigned long)rt), 0);
    IS(write(m, "half", 4), 4);
    IS(write(m, " a line\n", 8), 8);
    HEARS(rt, POLL_IN, 0x41, s);
    IS(read(s, b, sizeof b), 12);
    forget();
    IS(fc(s, F_SETFL, 0), 0);
    listens(m, rt);
    while (poll(&(struct pollfd){m, POLLIN, 0}, 1, 0) > 0) (void)!read(m, b, sizeof b);
    IS(write(s, "x", 1), 1);
    HEARS(rt, POLL_IN, 0x41, m);
    close(s);
    close(m);
    forget();
    const pid_t k = fork();
    if (k == 0) {
        /* The foreground of a session. */
        setsid();
        OK(!openpty(&m, &s, 0, 0, 0) && !ioctl(s, TIOCSCTTY, 0), "no terminal of its own");
        const pid_t f = fork();
        if (f == 0) {
            setpgid(0, 0);
            signal(SIGTTOU, SIG_IGN);
            tcsetpgrp(s, getpid());
            IS(fc(s, F_SETFL, O_ASYNC), 0);
            IS(fc(s, GetOwn, 0), -getpid());
            IS(write(m, "\n", 1), 1);
            PLAIN();
            _exit(0);
        }
        waitpid(f, 0, 0);
        _exit(0);
    }
    waitpid(k, 0, 0);
    mkdir("/tmp/kwdir", 0700);
    const int i = inotify_init1(IN_NONBLOCK);
    OK(inotify_add_watch(i, "/tmp/kwdir", IN_CREATE) >= 0, "no watch");
    listens(i, rt);
    close(open("/tmp/kwdir/new", O_CREAT | O_RDWR, 0600));
    HEARS(rt, POLL_IN, 0x41, i);
    NOTHING();
    unlink("/tmp/kwdir/new");
    NOTHING();
    rmdir("/tmp/kwdir");
}

/* ---- seals ---- */
static void seals(void) {
    enum { Seal = 1, Shrink = 2, Grow = 4, Write = 8, NewWrite = 16, Exec = 32 };
    char b[12000];
    memset(b, 'a', sizeof b);
    const int plain = memfd_create("plain", 0);
    IS(fc(plain, GetSeals, 0), Seal);
    IS(fc(plain, AddSeals, Shrink), -EPERM);
    IS(syscall(SYS_memfd_create, "x", 4), -EINVAL);
    IS(syscall(SYS_memfd_create, "x", 0x20), -EINVAL);
    IS(syscall(SYS_memfd_create, "x", 0x18), -EINVAL);
    IS(syscall(SYS_memfd_create, 0, 0x20), -EINVAL);
    IS(syscall(SYS_memfd_create, 0, 0), -EFAULT);
    int f = memfd_create("sealed", MFD_ALLOW_SEALING);
    IS(fc(f, GetSeals, 0), 0);
    IS(fc(f, AddSeals, 0x40), -EINVAL);
    IS(fc(f, AddSeals, 0), 0);
    IS(write(f, b, 5000), 5000);
    /* It becomes no shorter. */
    IS(fc(f, AddSeals, Shrink), 0);
    IS(fc(f, GetSeals, 0), Shrink);
    IS(ftruncate(f, 4999), -EPERM);
    IS(ftruncate(f, 5000), 0);
    IS(ftruncate(f, 6000), 0);
    char way[40];
    snprintf(way, sizeof way, "/proc/self/fd/%d", f);
    IS(open(way, O_RDWR | O_TRUNC), -EPERM);
    IS(truncate(way, 5999), -EPERM);
    struct stat st;
    fstat(f, &st);
    IS(st.st_size, 6000);
    /* And no longer. Of a write that goes over the end there is what lies in the pages before that. */
    IS(fc(f, AddSeals, Grow), 0);
    IS(fc(f, GetSeals, 0), Shrink | Grow);
    IS(ftruncate(f, 6001), -EPERM);
    IS(pwrite(f, b, 100, 5900), 100);
    IS(pwrite(f, b, 101, 5900), -EPERM);
    IS(pwrite(f, b, 12000, 100), 3996);
    IS(pwrite(f, b, 1, 6000), -EPERM);
    IS(pwrite(f, b, 0, 9000), 0);
    IS(fallocate(f, 0, 0, 6000), 0);
    IS(fallocate(f, 0, 0, 6001), -EPERM);
    IS(fallocate(f, FALLOC_FL_KEEP_SIZE, 0, 6001), -EPERM);
    IS(fallocate(f, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE, 0, 4096), 0);
    /* Nobody writes it any more: not while somebody could do that through his memory. */
    char *w = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
    char *r = mmap(0, 8192, PROT_READ, MAP_SHARED, f, 0);
    IS(fc(f, AddSeals, Write), -EBUSY);
    munmap(w, 8192);
    IS(fc(f, AddSeals, Write), -EBUSY); /* (the other one could become writable) */
    munmap(r, 8192);
    char *own = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE, f, 0);
    const int look = open(way, O_RDONLY);
    char *ro = mmap(0, 8192, PROT_READ, MAP_SHARED, look, 0);
    IS(fc(f, AddSeals, Write), 0);
    IS(fc(f, GetSeals, 0), Shrink | Grow | Write);
    IS(write(f, b, 1), -EPERM);
    IS(pwrite(f, b, 1, 0), -EPERM);
    IS(fallocate(f, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE, 0, 4096), -EPERM);
    IS((long)mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0), -EPERM);
    IS((long)mmap(0, 4096, PROT_WRITE, MAP_SHARED, f, 0), -EPERM);
    r = mmap(0, 4096, PROT_READ, MAP_SHARED, f, 4096);
    OK(r != MAP_FAILED && r[0] == 'a', "it cannot be mapped to be read");
    IS(mprotect(r, 4096, PROT_READ | PROT_WRITE), -EACCES);
    IS(mprotect(ro, 4096, PROT_READ | PROT_WRITE), -EACCES);
    own[0] = 'z';
    w = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, f, 4096);
    OK(w != MAP_FAILED, "no copy of one's own");
    w[0] = 'y';
    OK(pread(f, b, 1, 4096) == 1 && b[0] == 'a', "a private copy has changed the file");
    /* That is all. */
    IS(fc(look, AddSeals, Seal), -EPERM); /* (it is open for reading) */
    IS(fc(f, AddSeals, Seal), 0);
    IS(fc(f, AddSeals, Shrink), -EPERM);
    IS(fc(look, GetSeals, 0), Shrink | Grow | Write | Seal);
    close(f);
    /* Whoever has it mapped goes on writing, nobody else begins with it. */
    f = memfd_create("later", MFD_ALLOW_SEALING);
    ftruncate(f, 8192);
    w = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
    IS(fc(f, AddSeals, NewWrite), 0);
    w[5000] = 'q';
    OK(pread(f, b, 1, 5000) == 1 && b[0] == 'q', "the mapping writes nothing any more");
    IS(write(f, b, 1), -EPERM);
    IS((long)mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0), -EPERM);
    IS(ftruncate(f, 4096), 0);
    /* No program, and it does not become one. */
    f = (int)syscall(SYS_memfd_create, "data", 8 /*MFD_NOEXEC_SEAL*/);
    IS(fc(f, GetSeals, 0), Exec);
    fstat(f, &st);
    IS(st.st_mode & 07777, 0666);
    IS(fchmod(f, 0755), -EPERM);
    IS(fchmod(f, 0600), 0);
    IS(write(f, b, 10), 10);
    f = memfd_create("program", MFD_ALLOW_SEALING);
    IS(fc(f, AddSeals, Exec), 0); /* a program that stays as it is */
    IS(fc(f, GetSeals, 0), Shrink | Grow | Write | NewWrite | Exec);
    IS(fchmod(f, 0666), -EPERM);
    IS(fchmod(f, 0711), 0);
    /* Other files. */
    const int shm = open("/dev/shm/kwseal", O_RDWR | O_CREAT | O_TRUNC, 0600), disk = open("/kwseal", O_RDWR | O_CREAT, 0600);
    int p[2];
    OK(shm >= 0 && disk >= 0 && !pipe(p), "no files");
    IS(fc(shm, GetSeals, 0), Seal);
    IS(fc(shm, AddSeals, Grow), -EPERM);
    IS(fc(disk, GetSeals, 0), -EINVAL);
    IS(fc(disk, AddSeals, Grow), -EINVAL);
    unlink("/kwseal");
    IS(fc(p[0], GetSeals, 0), -EINVAL);
    IS(fc(p[0], AddSeals, 0), -EPERM);
    IS(fc(p[1], AddSeals, 0), -EINVAL);
    unlink("/dev/shm/kwseal");
}

/* ---- locks whose holder is dead ---- */
struct list { struct list *next; };
struct head { struct list list; long offset; struct list *pending; };
struct lock { struct list at; uint32_t word; uint32_t rest; };
enum { Many = 3000 };
static struct shared { struct head head; atomic_int ready, woken; pthread_mutex_t mutex; struct lock lock[Many + 1]; } *sh;
static long futex(uint32_t *word, int op, uint32_t v, const struct timespec *t) { return syscall(SYS_futex, word, op, v, t, 0, ~0u); }
static void ring_of(unsigned n, unsigned long owner_and) { /* `n` locks, all held by the caller */
    const uint32_t me = (uint32_t)syscall(SYS_gettid);
    memset(sh->lock, 0, sizeof sh->lock);
    for (unsigned i = 0; i < n; ++i) {
        sh->lock[i].word = me | (uint32_t)owner_and;
        sh->lock[i].at.next = i + 1 < n ? &sh->lock[i + 1].at : &sh->head.list;
    }
    sh->head = (struct head){{n ? &sh->lock[0].at : &sh->head.list}, offsetof(struct lock, word), 0};
}
/* Somebody else waits for the word to change. 1: he has been woken; 0: after a while still not. */
static pid_t waiter(uint32_t *word, uint32_t is) {
    const pid_t k = fork();
    if (k == 0) {
        const struct timespec t = {0, 300000000};
        const long r = futex(word, 0 /*FUTEX_WAIT*/, is, &t);
        _exit(r == 0 ? 1 : errno == EAGAIN ? 2 : 0);
    }
    return k;
}
static int woken(pid_t k) { int st = 0; waitpid(k, &st, 0); return WEXITSTATUS(st); }
static int state_of(pid_t k) {
    char way[40], b[200] = {0};
    snprintf(way, sizeof way, "/proc/%d/stat", k);
    const int f = open(way, O_RDONLY);
    (void)!read(f, b, sizeof b - 1);
    close(f);
    const char *c = strrchr(b, ')');
    return c ? c[2] : 0;
}
static void asleep(pid_t k) { for (int i = 0; i < 1000 && state_of(k) != 'S'; ++i) usleep(1000); }
static void robust(void) {
    sh = mmap(0, sizeof *sh, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    void *head = 0;
    size_t len = 0;
    IS(syscall(SYS_set_robust_list, &sh->head, 23), -EINVAL);
    IS(syscall(SYS_set_robust_list, &sh->head, 0), -EINVAL);
    IS(syscall(SYS_get_robust_list, 0, &head, &len), 0);
    OK(len == 24, "a length of %zu", len);
    IS(syscall(SYS_get_robust_list, 2000000, &head, &len), -ESRCH);
    IS(syscall(SYS_get_robust_list, 0, 8, &len), -EFAULT);
    IS(syscall(SYS_get_robust_list, 0, &head, 8), -EFAULT);
    pid_t k = fork();
    if (k == 0) { /* (a child has none) */
        IS(syscall(SYS_get_robust_list, 0, &head, &len), 0);
        OK(head == 0, "a child begins with %p", head);
        IS(syscall(SYS_set_robust_list, &sh->head, 24), 0);
        IS(syscall(SYS_get_robust_list, getpid(), &head, &len), 0);
        OK(head == &sh->head, "%p", head);
        sh->ready = 1;
        pause();
    }
    for (int i = 0; i < 1000 && !sh->ready; ++i) usleep(1000);
    IS(syscall(SYS_get_robust_list, k, &head, &len), 0);
    OK(head == &sh->head, "somebody else's: %p", head);
    pid_t u = fork();
    if (u == 0) {
        OK(!setgid(1000) && !setuid(1000), "setuid");
        IS(syscall(SYS_get_robust_list, k, &head, &len), -EPERM);
        _exit(0);
    }
    waitpid(u, 0, 0);
    kill(k, SIGKILL);
    waitpid(k, 0, 0);
    /* Everybody whose lock it was, and only his. */
    for (int how = 0; how < 4; ++how) { /* it ends by itself, is killed, is killed with threads, runs another program */
        sh->ready = 0;
        k = fork();
        if (k == 0) {
            const uint32_t waiters = 0x80000000u;
            ring_of(6, 0);
            sh->lock[1].word |= waiters;
            sh->lock[2].word = 1; /* somebody else's */
            sh->lock[3].word = 0; /* nobody's */
            sh->lock[4].word |= 0x40000000u; /* (the one before was dead, too) */
            syscall(SYS_set_robust_list, &sh->head, 24);
            sh->ready = 1;
            while (sh->ready != 2) usleep(500);
            if (how == 0) _exit(0);
            if (how == 3) { execl("/proc/self/exe", "keepsword", "sleep", (char *)0); _exit(9); }
            for (;;) pause();
        }
        while (sh->ready != 1) usleep(500);
        const uint32_t is = sh->lock[1].word;
        const pid_t a = waiter(&sh->lock[1].word, is), c = waiter(&sh->lock[1].word, is), d = waiter(&sh->lock[2].word, 1);
        asleep(a), asleep(c), asleep(d);
        sh->ready = 2;
        if (how == 1 || how == 2) kill(k, SIGKILL);
        if (how != 3) waitpid(k, 0, 0);
        const int one = woken(a) + woken(c);
        OK(one == 1, "how %d: %d of those who wait for it are woken", how, one);
        OK(woken(d) == 0, "how %d: he was woken for somebody else's lock", how);
        OK(sh->lock[0].word == 0x40000000u, "how %d: %#x", how, sh->lock[0].word);
        OK(sh->lock[1].word == 0xC0000000u, "how %d: %#x", how, sh->lock[1].word);
        OK(sh->lock[2].word == 1, "how %d: %#x", how, sh->lock[2].word);
        OK(sh->lock[3].word == 0, "how %d: %#x", how, sh->lock[3].word);
        OK(sh->lock[4].word == 0x40000000u, "how %d: %#x", how, sh->lock[4].word);
        OK(sh->lock[5].word == 0x40000000u, "how %d: %#x", how, sh->lock[5].word);
        if (how == 3) kill(k, SIGKILL), waitpid(k, 0, 0);
    }
    /* The one that it was just about to take or to give back; if that is in the list, too, once. A list without an end. */
    for (int what = 0; what < 6; ++what) {
        sh->ready = 0;
        k = fork();
        if (k == 0) {
            ring_of(what == 3 ? Many : 3, 0);
            const uint32_t me = (uint32_t)getpid();
            sh->lock[Many].word = what == 1 ? 0 : me;
            if (what <= 1) sh->head.pending = &sh->lock[Many].at;
            if (what == 2) sh->head.pending = &sh->lock[1].at;
            if (what == 4) sh->lock[0].at.next = (struct list *)0x10; /* nothing is there */
            if (what == 5) sh->lock[1].at.next = (struct list *)((char *)&sh->lock[2].at + 2);
            syscall(SYS_set_robust_list, &sh->head, 24);
            sh->ready = 1;
            while (sh->ready != 2) usleep(500);
            _exit(0);
        }
        while (sh->ready != 1) usleep(500);
        const pid_t w = waiter(&sh->lock[Many].word, sh->lock[Many].word);
        asleep(w);
        sh->ready = 2;
        waitpid(k, 0, 0);
        const int w1 = woken(w);
        unsigned dead = 0;
        for (unsigned i = 0; i < Many; ++i) dead += sh->lock[i].word == 0x40000000u;
        IS(dead, what == 3 ? 2048 : what == 4 ? 1 : what == 5 ? 2 : 3);
        if (what == 0) OK(sh->lock[Many].word == 0x40000000u && w1 == 0, "%#x, woken %d", sh->lock[Many].word, w1); /* (it had no waiters' mark) */
        if (what == 1) OK(sh->lock[Many].word == 0 && w1 == 1, "%#x, woken %d", sh->lock[Many].word, w1);
    }
    /* As a program sees it: a mutex between processes. */
    pthread_mutexattr_t at;
    pthread_mutexattr_init(&at);
    pthread_mutexattr_setpshared(&at, PTHREAD_PROCESS_SHARED);
    pthread_mutexattr_setrobust(&at, PTHREAD_MUTEX_ROBUST);
    pthread_mutex_init(&sh->mutex, &at);
    for (int how = 0; how < 2; ++how) {
        sh->ready = 0;
        k = fork();
        if (k == 0) {
            pthread_mutex_lock(&sh->mutex);
            sh->ready = 1;
            usleep(30000);
            if (how) kill(getpid(), SIGKILL);
            _exit(0);
        }
        while (!sh->ready) usleep(500);
        struct timespec t;
        clock_gettime(CLOCK_REALTIME, &t);
        t.tv_sec += 2;
        IS(pthread_mutex_timedlock(&sh->mutex, &t), EOWNERDEAD);
        IS(pthread_mutex_consistent(&sh->mutex), 0);
        IS(pthread_mutex_unlock(&sh->mutex), 0);
        waitpid(k, 0, 0);
    }
}

/* ---- membarrier() ---- */
static long membarrier(int cmd, unsigned flags) { return syscall(SYS_membarrier, cmd, flags, 0); }
static struct { _Alignas(128) atomic_uint x; _Alignas(128) atomic_uint y; _Alignas(128) atomic_uint go; _Alignas(128) atomic_uint fast; _Alignas(128) atomic_uint done; } o;
static atomic_int stop;
static void *quick(void *a) { /* who is quick: a store, a load, and nothing in between but the hope that the other one takes care */
    (void)a;
    unsigned round = 0;
    for (;;) {
        unsigned g;
        while ((g = atomic_load_explicit(&o.go, memory_order_acquire)) == round) if (stop) return 0;
        round = g;
        (void)atomic_load_explicit(&o.y, memory_order_relaxed);
        for (unsigned w = 0; w < round * 7u % 211; ++w) __asm__ volatile("nop");
        atomic_store_explicit(&o.x, round, memory_order_relaxed);
        __asm__ volatile("" ::: "memory");
        atomic_store_explicit(&o.fast, atomic_load_explicit(&o.y, memory_order_relaxed), memory_order_relaxed);
        atomic_store_explicit(&o.done, round, memory_order_release);
    }
}
static void barrier(void) {
    const long all = membarrier(0, 0);
    OK(all > 0 && (all & 0x7f) == 0x7f, "it can do %#lx", all);
    IS(membarrier(0, 1), -EINVAL);
    IS(membarrier(1 << 20, 0), -EINVAL);
    IS(membarrier(3, 0), -EINVAL);
    IS(membarrier(8, 0), -EPERM);  /* PRIVATE_EXPEDITED: nobody has said that he will */
    IS(membarrier(32, 0), -EPERM); /* ..._SYNC_CORE */
    IS(membarrier(1, 0), 0);
    IS(membarrier(2, 0), 0);
    IS(membarrier(16, 0), 0);
    IS(membarrier(8, 0), 0);
    IS(membarrier(32, 0), -EPERM);
    IS(membarrier(8, 2), -EINVAL);
    const pid_t k = fork();
    if (k == 0) { /* (with the memory, that) */
        IS(membarrier(8, 0), 0);
        _exit(0);
    }
    waitpid(k, 0, 0);
    IS(membarrier(64, 0), 0);
    IS(membarrier(32, 0), 0);
    IS(membarrier(4, 0), 0);
    if (sysconf(_SC_NPROCESSORS_ONLN) < 2) return;
    /* One of the two sees what the other one has written. */
    pthread_t t;
    pthread_create(&t, 0, quick, 0);
    unsigned neither = 0, rounds = 0, late = 0;
    const double end = now() + 3000;
    for (unsigned i = 1; now() < end; ++i, ++rounds) {
        atomic_store_explicit(&o.go, i, memory_order_release);
        for (unsigned w = 0; w < i % 97; ++w) __asm__ volatile("nop");
        atomic_store_explicit(&o.y, i, memory_order_relaxed);
        (void)membarrier(8, 0);
        const unsigned x = atomic_load_explicit(&o.x, memory_order_relaxed);
        for (unsigned n = 0; atomic_load_explicit(&o.done, memory_order_acquire) != i; ++n) if (n > 100000) sched_yield();
        const unsigned y = atomic_load_explicit(&o.fast, memory_order_relaxed);
        late += x == i;
        neither += x != i && y != i;
    }
    stop = 1;
    pthread_join(t, 0);
    OK(neither == 0, "%u of %u times neither has seen what the other one has written", neither, rounds);
    printf("    %u rounds, in %u of them the quick one was first\n", rounds, late);
}

/* ---- what is said about a file beforehand ---- */
static void advice(void) {
    char name[] = "/tmp/kwXXXXXX";
    const int f = mkstemp(name), out = open(name, O_WRONLY), dir = open("/tmp", O_RDONLY), path = open(name, O_PATH);
    int p[2], s[2];
    OK(!pipe(p) && !socketpair(AF_UNIX, SOCK_STREAM, 0, s), "no files");
    static char b[200000];
    memset(b, 'm', sizeof b);
    IS(write(f, b, sizeof b), sizeof b);
    for (int a = 0; a < 6; ++a) IS(syscall(SYS_fadvise64, f, 0, 0, a), 0);
    IS(syscall(SYS_fadvise64, f, 0, 0, 6), -EINVAL);
    IS(syscall(SYS_fadvise64, f, 0l, 0l, -1), -EINVAL);
    IS(syscall(SYS_fadvise64, f, 0l, -1l, 0), -EINVAL);
    IS(syscall(SYS_fadvise64, f, 1l << 40, 100, 3), 0);
    IS(syscall(SYS_fadvise64, f, 1000, 1l << 62, 3), 0);
    IS(syscall(SYS_fadvise64, 77, 0, 0, 0), -EBADF);
    IS(syscall(SYS_fadvise64, path, 0, 0, 0), -EBADF);
    IS(syscall(SYS_fadvise64, p[0], 0, 0, 0), -ESPIPE);
    IS(syscall(SYS_fadvise64, p[1], 0, 0, 9), -ESPIPE);
    IS(syscall(SYS_fadvise64, s[0], 0, 0, 3), 0);
    IS(syscall(SYS_fadvise64, dir, 0, 0, 3), 0);
    IS(syscall(SYS_readahead, f, 0, 100000), 0);
    IS(syscall(SYS_readahead, f, 1l << 40, 100000), 0);
    IS(syscall(SYS_readahead, out, 0, 100000), -EBADF);
    IS(syscall(SYS_readahead, 77, 0, 1), -EBADF);
    IS(syscall(SYS_readahead, p[0], 0, 1), -EINVAL);
    IS(syscall(SYS_readahead, s[0], 0, 1), -EINVAL);
    IS(syscall(SYS_readahead, dir, 0, 1), -EINVAL);
    memset(b, 0, sizeof b);
    IS(pread(f, b, sizeof b, 0), sizeof b);
    OK(b[0] == 'm' && b[sizeof b - 1] == 'm', "it has become something else");
    unlink(name);
}

/* ---- a vector is one write ---- */
static void whole(void) {
    static const char *const names[] = {"/tmp/kwlog", "/kwlog"};
    for (int w = 0; w < 2; ++w) {
        unlink(names[w]);
        pid_t k[4];
        for (int p = 0; p < 4; ++p) if ((k[p] = fork()) == 0) {
            const int f = open(names[w], O_WRONLY | O_CREAT | O_APPEND, 0600);
            char a[20], b[8];
            memset(a, 'a' + p, sizeof a);
            memset(b, 'a' + p, sizeof b);
            b[7] = '\n';
            for (int i = 0; i < 2000; ++i) { /* (as stdio does it: what it has kept, and what comes now) */
                const struct iovec v[3] = {{a, 20}, {0, 0}, {b, 8}};
                if (writev(f, v, 3) != 28) _exit(1);
                if (i % 50 == 0) usleep(100);
            }
            _exit(0);
        }
        for (int p = 0; p < 4; ++p) { int st; waitpid(k[p], &st, 0); OK(st == 0, "%s: writer %d ended with %#x", names[w], p, st); }
        FILE *f = fopen(names[w], "r");
        char line[1000];
        int lines = 0, torn = 0;
        while (f && fgets(line, sizeof line, f)) {
            int same = strlen(line) == 28;
            for (int i = 1; line[i] && line[i] != '\n'; ++i) same &= line[i] == line[0];
            ++lines, torn += !same;
        }
        if (f) fclose(f);
        OK(lines == 8000 && torn == 0, "%s: %d lines, %d of them torn", names[w], lines, torn);
        /* It ends where the memory ends, or at the limit. */
        const int g = open(names[w], O_RDWR | O_TRUNC);
        char *edge = mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        munmap(edge + 4096, 4096);
        memset(edge, 'e', 4096);
        const struct iovec v[3] = {{edge, 100}, {edge + 4000, 200}, {edge, 50}};
        IS(writev(g, v, 3), 196);
        IS(lseek(g, 0, SEEK_CUR), 196);
        IS(writev(g, (struct iovec[]){{edge + 4096, 10}, {edge, 10}}, 2), -EFAULT);
        IS(writev(g, (struct iovec[]){{0, 0}, {0, 0}}, 2), 0);
        IS(pwritev(g, v, 1, 1000), 100);
        IS(lseek(g, 0, SEEK_CUR), 196);
        IS(lseek(g, 0, SEEK_END), 1100);
        struct rlimit was, now_;
        getrlimit(RLIMIT_FSIZE, &was);
        now_ = was, now_.rlim_cur = 1150;
        signal(SIGXFSZ, SIG_IGN);
        setrlimit(RLIMIT_FSIZE, &now_);
        IS(writev(g, (struct iovec[]){{edge, 30}, {edge, 30}}, 2), 50);
        IS(writev(g, (struct iovec[]){{edge, 30}, {edge, 30}}, 2), -EFBIG);
        setrlimit(RLIMIT_FSIZE, &was);
        close(g);
        unlink(names[w]);
    }
}

/* ---- preadv2(), pwritev2() ---- */
static long rv2(int write, int fd, const struct iovec *v, int n, long at, int flags) { return syscall(write ? SYS_pwritev2 : SYS_preadv2, fd, v, n, at, 0l, flags); }
static void once(void) {
    enum { Quick = 1, Dsync = 2, Sync = 4, NoWait = 8, Append = 16, NoAppend = 32, Atomic = 64 };
    char a[] = "aaaaaaaaaa", b[] = "bbbbbbbbbb", r[40];
    const struct iovec v[2] = {{a, 10}, {b, 10}}, into[2] = {{r, 5}, {r + 5, 35}}, none[1] = {{a, 0}}, bad[1] = {{(void *)8, 4}};
    static const char *const names[] = {"/tmp/kwonce", "/kwonce"};
    for (int w = 0; w < 2; ++w) {
        unlink(names[w]);
        int f = open(names[w], O_RDWR | O_CREAT, 0600);
        IS(rv2(1, f, v, 2, -1, 0), 20);
        IS(lseek(f, 0, SEEK_CUR), 20);
        IS(rv2(1, f, v, 2, 100, 0), 20);
        IS(lseek(f, 0, SEEK_CUR), 20);
        IS(rv2(0, f, into, 2, 105, 0), 15);
        OK(!memcmp(r, "aaaaabbbbbbbbbb", 15), "something else: %.15s", r);
        IS(lseek(f, 0, SEEK_CUR), 20);
        IS(rv2(0, f, into, 2, -1, 0), 40);
        IS(lseek(f, 0, SEEK_CUR), 60);
        IS(rv2(1, f, v, 1, 0, Append), 10); /* behind the end, wherever the place is */
        IS(lseek(f, 0, SEEK_END), 130);
        IS(lseek(f, 7, SEEK_SET), 7);
        IS(rv2(1, f, v, 1, -1, Append), 10);
        IS(lseek(f, 0, SEEK_CUR), 140);
        IS(rv2(1, f, v, 1, 0, Dsync), 10);
        IS(rv2(1, f, v, 1, 0, Sync | Quick), 10);
        IS(rv2(0, f, into, 1, 0, Quick), 5);
        close(f);
        f = open(names[w], O_RDWR | O_APPEND);
        IS(rv2(1, f, v + 1, 1, 0, 0), 10); /* (O_APPEND: there, whatever is said) */
        IS(lseek(f, 0, SEEK_END), 150);
        IS(rv2(1, f, v + 1, 1, 0, NoAppend), 10);
        IS(lseek(f, 0, SEEK_END), 150);
        IS(pread(f, r, 12, 0), 12);
        OK(!memcmp(r, "bbbbbbbbbbbb", 10) && r[10] == 'b', "it is not at the beginning: %.12s", r);
        IS(rv2(1, f, v, 1, 0, Append | NoAppend), -EINVAL);
        IS(rv2(0, f, into, 1, 0, NoWait), -EOPNOTSUPP); /* (as ext2 and tmpfs say it) */
        IS(rv2(1, f, v, 1, 0, NoWait), -EOPNOTSUPP);
        IS(rv2(1, f, v, 1, 0, Atomic), -EOPNOTSUPP);
        IS(rv2(1, f, v, 1, 0, 0x80), -EOPNOTSUPP);
        IS(rv2(1, f, none, 1, 0, 0x80), 0);
        IS(rv2(1, f, bad, 1, 0, 0), -EFAULT);
        IS(rv2(1, f, (void *)8, 1, 0, 0x80), -EFAULT);
        IS(rv2(1, f, v, 1025, 0, 0), -EINVAL);
        IS(rv2(1, f, v, 1, -2, 0), -EINVAL);
        close(f);
        unlink(names[w]);
    }
    IS(rv2(0, 77, into, 1, 0, 0x80), -EBADF);
    IS(rv2(0, 77, into, 1, -2, 0), -EINVAL);
    int p[2], s[2];
    OK(!pipe(p) && !socketpair(AF_UNIX, SOCK_STREAM, 0, s), "no files");
    IS(rv2(1, p[1], v, 2, 0, 0), -ESPIPE);
    IS(rv2(1, p[1], v, 2, -1, 0), 20);
    IS(rv2(0, p[0], into, 2, -1, 0), 20);
    OK(!memcmp(r, "aaaaaaaaaabbbbbbbbbb", 20), "something else: %.20s", r);
    IS(rv2(1, p[0], v, 2, -1, 0), -EBADF);
    IS(rv2(1, s[1], v, 2, -1, 0), 20);
    IS(rv2(0, s[0], into, 2, -1, 0), 20);
    /* It sleeps like the other ones, and goes on where it was. */
    const pid_t k = fork();
    if (k == 0) {
        usleep(30000);
        char big[70000];
        IS(write(p[1], "later", 5), 5);
        for (int n = 0; n < 200000;) { const long q = read(s[0], big, sizeof big); if (q <= 0) _exit(1); n += (int)q; usleep(100); }
        _exit(0);
    }
    IS(rv2(0, p[0], into, 2, -1, 0), 5);
    char *big = calloc(1, 200000);
    IS(rv2(1, s[1], (struct iovec[]){{big, 150000}, {big, 50000}}, 2, -1, 0), 200000);
    int st;
    waitpid(k, &st, 0);
    OK(st == 0, "the other one ended with %#x", st);
    uint64_t one = 1, got = 0;
    const int e = eventfd(0, EFD_NONBLOCK), z = open("/dev/zero", O_RDWR);
    IS(rv2(1, e, (struct iovec[]){{&one, 8}}, 1, -1, 0), 8);
    IS(rv2(0, e, (struct iovec[]){{&got, 8}}, 1, -1, 0), 8);
    IS(got, 1);
    IS(rv2(0, e, (struct iovec[]){{&got, 8}}, 1, -1, 0), -EAGAIN);
    IS(rv2(0, z, into, 2, 55, 0), 40);
    IS(rv2(1, z, v, 2, -1, 0), 20);
}

/* ---- sendfile() ---- */
static unsigned char unit(long i) { return (unsigned char)(i * 7 + i / 251 + i / 65536 * 3); }
static long is_so(int fd, long from, long n) { /* reads n bytes; how many of them are as they should be from `from` on */
    static unsigned char b[65536];
    long good = 0;
    for (long done = 0; done < n;) {
        const long got = read(fd, b, n - done < (long)sizeof b ? n - done : (long)sizeof b);
        if (got <= 0) break;
        for (long i = 0; i < got; ++i) good += b[i] == unit(from + done + i);
        done += got;
    }
    return good;
}
/* Another process reads n bytes from there, a little slowly. */
static pid_t reader(int fd, int not_this, long from, long n) {
    const pid_t k = fork();
    if (k == 0) {
        close(not_this);
        usleep(20000);
        long good = 0;
        for (long done = 0; done < n; done += 40000) {
            const long some = n - done < 40000 ? n - done : 40000;
            good += is_so(fd, from + done, some);
            usleep(500);
        }
        _exit(good == n ? 0 : 1);
    }
    return k;
}
static int fine(pid_t k) { int st; return waitpid(k, &st, 0) == k && st == 0; }
static void nothing(int s) { (void)s; }
static void *closes(void *fd) { usleep(10000); close(*(int *)fd); return 0; }
static void moved(void) {
    enum { Size = 500000 };
    static const char *const names[] = {"/tmp/kwsend", "/kwsend"};
    static unsigned char all[Size];
    for (long i = 0; i < Size; ++i) all[i] = unit(i);
    for (int w = 0; w < 2; ++w) {
        unlink(names[w]);
        const int f = open(names[w], O_RDWR | O_CREAT, 0600);
        IS(write(f, all, Size), Size);
        int p[2], s[2];
        OK(!pipe(p) && !socketpair(AF_UNIX, SOCK_STREAM, 0, s), "no files");
        /* From a place that is given, or from its own. */
        off_t at = 1000;
        IS(sendfile(p[1], f, &at, 5000), 5000);
        IS(at, 6000);
        IS(lseek(f, 0, SEEK_CUR), Size);
        IS(is_so(p[0], 1000, 5000), 5000);
        lseek(f, 300, SEEK_SET);
        IS(sendfile(p[1], f, 0, 700), 700);
        IS(lseek(f, 0, SEEK_CUR), 1000);
        IS(is_so(p[0], 300, 700), 700);
        /* No more than there is. */
        at = Size - 10;
        IS(sendfile(p[1], f, &at, 1000), 10);
        IS(at, Size);
        IS(sendfile(p[1], f, &at, 1000), 0);
        IS(is_so(p[0], Size - 10, 10), 10);
        at = 5;
        IS(sendfile(p[1], f, &at, 0), 0);
        IS(at, 5);
        /* Into a pipe what there is room for as soon as there is any: who is to read it may be the same thread. */
        at = 0;
        alarm(10);
        IS(sendfile(p[1], f, &at, Size), 65536);
        alarm(120);
        IS(at, 65536);
        pid_t k = reader(p[0], p[1], 0, Size);
        long sent = 65536, times = 0, n;
        while (sent < Size && (n = sendfile(p[1], f, &at, Size + 100)) > 0) { sent += n; ++times; }
        IS(sent, Size);
        OK(times >= (Size - 65536) / 65536, "%s: %ld times", names[w], times);
        OK(fine(k), "%s: something else has come out of the pipe", names[w]);
        fcntl(p[1], F_SETPIPE_SZ, 262144);
        at = 0;
        IS(sendfile(p[1], f, &at, Size), 262144);
        IS(is_so(p[0], 0, 262144), 262144);
        fcntl(p[1], F_SETPIPE_SZ, 65536);
        /* All of it, however long it takes, into whatever else it may be. */
        k = reader(s[0], s[1], 0, Size);
        lseek(f, 0, SEEK_SET);
        IS(sendfile(s[1], f, 0, Size), Size);
        IS(lseek(f, 0, SEEK_CUR), Size);
        OK(fine(k), "%s: something else has come out of the socket", names[w]);
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        socklen_t len = sizeof a;
        const int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
        OK(!bind(l, (void *)&a, sizeof a) && !listen(l, 1) && !getsockname(l, (void *)&a, &len) && !connect(c, (void *)&a, len), "no connection");
        const int d = accept(l, 0, 0);
        k = reader(d, c, 100, Size - 100);
        at = 100;
        IS(sendfile(c, f, &at, Size), Size - 100);
        IS(at, Size);
        OK(fine(k), "%s: something else has come over the network", names[w]);
        close(l), close(c), close(d);
        const int copy = open("/tmp/kwcopy", O_RDWR | O_CREAT | O_TRUNC, 0600);
        at = 0;
        IS(sendfile(copy, f, &at, Size), Size);
        IS(lseek(copy, 0, SEEK_CUR), Size);
        lseek(copy, 0, SEEK_SET);
        IS(is_so(copy, 0, Size), Size);
        const int null = open("/dev/null", O_WRONLY), full = open("/dev/full", O_WRONLY);
        at = 0;
        IS(sendfile(null, f, &at, Size), Size);
        IS(sendfile(full, f, &at, 10), 0);
        at = 0;
        IS(sendfile(full, f, &at, 10), -ENOSPC);
        /* Who does not wait gets what went, and goes on from there. */
        fcntl(p[1], F_SETFL, O_NONBLOCK);
        at = 0;
        const long some = sendfile(p[1], f, &at, Size);
        OK(some == 65536 && at == some, "%ld went, and the place is %ld", some, (long)at);
        IS(sendfile(p[1], f, &at, Size), -EAGAIN);
        IS(at, some);
        IS(is_so(p[0], 0, some), some);
        fcntl(p[1], F_SETFL, 0);
        /* A signal ends it with what went, and the place says the same. */
        struct sigaction sa = {.sa_handler = nothing};
        sigaction(SIGUSR1, &sa, 0);
        const int me = getpid();
        if ((k = fork()) == 0) { usleep(30000); kill(me, SIGUSR1); _exit(0); }
        lseek(f, 0, SEEK_SET);
        const long part = sendfile(s[1], f, 0, Size);
        OK(part > 65536 && part < Size && lseek(f, 0, SEEK_CUR) == part, "%ld went, and the place is %ld", part, (long)lseek(f, 0, SEEK_CUR));
        waitpid(k, 0, 0);
        IS(is_so(s[0], 0, part), part);
        /* Or says so, when nothing went: and then the place has not moved, either. */
        IS(sendfile(p[1], f, &(off_t){0}, 65536), 65536);
        if ((k = fork()) == 0) { usleep(30000); kill(me, SIGUSR1); _exit(0); }
        at = 77;
        IS(sendfile(p[1], f, &at, 10), -EINTR);
        IS(at, 77);
        waitpid(k, 0, 0);
        IS(is_so(p[0], 0, 65536), 65536);
        /* Whoever closes the file meanwhile closes a number. */
        int again = dup(f);
        pthread_t t;
        k = reader(s[0], s[1], 0, Size);
        pthread_create(&t, 0, closes, &again);
        at = 0;
        IS(sendfile(s[1], again, &at, Size), Size);
        pthread_join(t, 0);
        OK(fine(k), "%s: something else came after it was closed", names[w]);
        /* What cannot be. */
        const int more = open("/tmp/kwcopy", O_WRONLY | O_APPEND), wo = open(names[w], O_WRONLY), dir = open("/tmp", O_RDONLY);
        at = 0;
        IS(sendfile(more, f, &at, 10), -EINVAL);
        IS(sendfile(p[1], wo, &at, 10), -EBADF);
        IS(sendfile(p[1], dir, &at, 10), -EINVAL);
        IS(sendfile(p[0], f, &at, 10), -EBADF);
        IS(sendfile(77, f, &at, 10), -EBADF);
        IS(sendfile(p[1], 77, &at, 10), -EBADF);
        IS(sendfile(s[1], p[0], &at, 10), -ESPIPE);
        IS(sendfile(s[1], p[0], 0, 10), -EINVAL);
        IS(sendfile(p[1], f, (off_t *)8, 10), -EFAULT);
        at = -5;
        IS(sendfile(p[1], f, &at, 10), -EINVAL);
        at = 0;
        signal(SIGPIPE, SIG_IGN);
        close(p[0]);
        IS(sendfile(p[1], f, &at, 10), -EPIPE);
        IS(at, 0);
        if ((k = fork()) == 0) { signal(SIGPIPE, SIG_DFL); sendfile(p[1], f, &at, 10); _exit(0); }
        int st;
        waitpid(k, &st, 0);
        OK(WIFSIGNALED(st) && WTERMSIG(st) == SIGPIPE, "status %#x", st);
        const int fds[] = {f, p[1], s[0], s[1], copy, null, full, more, wo, dir};
        for (unsigned i = 0; i < sizeof fds / sizeof *fds; ++i) close(fds[i]);
        unlink(names[w]);
    }
    unlink("/tmp/kwcopy");
}

/* ---- reboot() ---- */
enum { Again = 0x01234567, Halt = (int)0xCDEF0123, Off = 0x4321FEDC, AgainWith = (int)0xA1B2C3D4, KeysOn = (int)0x89ABCDEF };
static long reboot_(unsigned magic, unsigned more, unsigned what) { return syscall(SYS_reboot, magic, more, what, "x"); }
/* How the first process of a pid namespace ends when another one in there says that. (Only in there! Outside it would be so.) */
static int ends_with(unsigned what) {
    const pid_t k = fork();
    if (k == 0) {
        if (unshare(CLONE_NEWPID)) _exit(40);
        const pid_t one = fork();
        if (one == 0) {
            if (getpid() != 1) _exit(41);
            const pid_t other = fork();
            if (other == 0) {
                if (getppid() != 1) _exit(1);
                _exit(reboot_(0xfee1dead, 672274793, what) == -1 && errno == EINVAL ? 7 : 8);
            }
            int st;
            waitpid(other, &st, 0);
            _exit(WEXITSTATUS(st));
        }
        int st;
        waitpid(one, &st, 0);
        _exit(WIFSIGNALED(st) ? 100 + WTERMSIG(st) : WEXITSTATUS(st));
    }
    int st;
    waitpid(k, &st, 0);
    return WEXITSTATUS(st);
}
static void ends(void) {
    IS(ends_with(Again), 100 + SIGHUP);
    IS(ends_with(AgainWith), 100 + SIGHUP);
    IS(ends_with(Halt), 100 + SIGINT);
    IS(ends_with(Off), 100 + SIGINT);
    IS(ends_with(KeysOn), 7);
    IS(ends_with(4711), 7);
    IS(reboot_(0xfee1dead, 672274793, KeysOn), 0);
    IS(reboot_(0xfee1deae, 672274793, KeysOn), -EINVAL);
    IS(reboot_(0xfee1dead, 672274794, KeysOn), -EINVAL);
    IS(reboot_(0xfee1dead, 85072278, 4711), -EINVAL);
    const pid_t k = fork();
    if (k == 0) {
        OK(!setgid(1000) && !setuid(1000), "setuid");
        IS(reboot_(0xfee1dead, 672274793, KeysOn), -EPERM);
        IS(reboot_(1, 1, 4711), -EPERM);
        _exit(0);
    }
    waitpid(k, 0, 0);
}

/* ---- statx() ---- */
struct more {
    uint32_t mask, blksize;
    uint64_t attributes;
    uint32_t nlink, uid, gid;
    uint16_t mode, spare;
    uint64_t ino, size, blocks, attributes_mask;
    struct { int64_t s; uint32_t n; int32_t pad; } a, b, c, m;
    uint32_t rmajor, rminor, major, minor;
    uint64_t mount, rest[13];
};
_Static_assert(sizeof(struct more) == 256, "struct statx has 256 bytes");
static long statx_(int dir, const char *path, int flags, unsigned mask, void *to) { return syscall(SYS_statx, dir, path, flags, mask, to); }
static void agrees(int dir, const char *path, int flags) {
    struct more x;
    struct stat st;
    memset(&x, 0xee, sizeof x);
    const long r = statx_(dir, path, flags, 0x7ff, &x), q = fstatat(dir, path, &st, flags);
    OK(r == 0 && q == 0, "%s: %ld and %ld (%d)", path, r, q, errno);
    if (r != 0 || q != 0) return;
    OK((x.mask & 0x7ff) == 0x7ff && !(x.mask & 0x800), "%s: a mask of %#x", path, x.mask);
    OK(x.mode == st.st_mode && x.nlink == st.st_nlink && x.uid == st.st_uid && x.gid == st.st_gid && x.ino == st.st_ino && x.size == (uint64_t)st.st_size &&
       x.blocks == (uint64_t)st.st_blocks && x.blksize == (uint32_t)st.st_blksize, "%s: mode %o links %u ino %llu size %llu", path, x.mode, x.nlink, (unsigned long long)x.ino, (unsigned long long)x.size);
    OK(x.a.s == st.st_atim.tv_sec && x.a.n == st.st_atim.tv_nsec && x.m.s == st.st_mtim.tv_sec && x.m.n == st.st_mtim.tv_nsec && x.c.s == st.st_ctim.tv_sec &&
       x.c.n == st.st_ctim.tv_nsec && x.b.s == 0 && x.b.n == 0, "%s: other times", path);
    OK(x.major == major(st.st_dev) && x.minor == minor(st.st_dev) && x.rmajor == major(st.st_rdev) && x.rminor == minor(st.st_rdev), "%s: on %u:%u, is %u:%u", path, x.major, x.minor, x.rmajor, x.rminor);
    unsigned more = 0;
    for (unsigned i = 0; i < 13; ++i) more += x.rest[i] != 0;
    OK(more == 0 && x.spare == 0, "%s: something is where nothing should be", path);
}
static int mount_id(const char *where) { /* of what is mounted there last */
    char line[1000], at[300];
    int id = 0, is;
    FILE *f = fopen("/proc/self/mountinfo", "r");
    while (f && fgets(line, sizeof line, f)) if (sscanf(line, "%d %*d %*s %*s %299s", &is, at) == 2 && !strcmp(at, where)) id = is;
    if (f) fclose(f);
    return id;
}
static void about(void) {
    struct more x;
    int p[2], s[2];
    mkdir("/tmp/kwstat", 0750);
    const int f = open("/tmp/kwstat/file", O_RDWR | O_CREAT | O_TRUNC, 0640), d = open("/tmp/kwstat", O_RDONLY | O_DIRECTORY);
    OK(f >= 0 && d >= 0 && !pipe(p) && !socketpair(AF_UNIX, SOCK_STREAM, 0, s), "no files");
    (void)!write(f, "twelve bytes", 12);
    (void)!symlink("file", "/tmp/kwstat/link");
    agrees(AT_FDCWD, "/", 0);
    agrees(AT_FDCWD, "/bin", 0);
    agrees(AT_FDCWD, "/bin/sh", 0);
    agrees(AT_FDCWD, "/bin/sh", AT_SYMLINK_NOFOLLOW);
    agrees(AT_FDCWD, "/dev/null", 0);
    agrees(AT_FDCWD, "/proc/self/stat", 0);
    agrees(AT_FDCWD, "/proc/self/exe", 0);
    agrees(AT_FDCWD, "/tmp", 0);
    agrees(d, "file", 0);
    agrees(d, "link", 0);
    agrees(d, "link", AT_SYMLINK_NOFOLLOW);
    agrees(f, "", AT_EMPTY_PATH);
    agrees(d, "", AT_EMPTY_PATH);
    agrees(p[0], "", AT_EMPTY_PATH);
    agrees(s[0], "", AT_EMPTY_PATH);
    agrees(AT_FDCWD, "", AT_EMPTY_PATH);
    IS(statx_(f, 0, AT_EMPTY_PATH, 0x7ff, &x), 0);
    IS(x.size, 12);
    IS(statx_(f, "", AT_EMPTY_PATH, 0, &x), 0); /* (what everybody is told) */
    IS(x.mask & 0x7ff, 0x7ff);
    IS(statx_(f, "", 0, 0x7ff, &x), -ENOENT);
    IS(statx_(f, 0, 0, 0x7ff, &x), -EFAULT);
    IS(statx_(f, "", AT_EMPTY_PATH, 0x7ff, (void *)8), -EFAULT);
    IS(statx_(f, "", AT_EMPTY_PATH, 0x800007ff, &x), -EINVAL);
    IS(statx_(f, "", AT_EMPTY_PATH | 0x6000, 0x7ff, &x), -EINVAL);
    IS(statx_(f, "", AT_EMPTY_PATH | 0x2000, 0x7ff, &x), 0);
    IS(statx_(f, "", AT_EMPTY_PATH | 0x4000, 0x7ff, &x), 0);
    IS(statx_(f, "", AT_EMPTY_PATH | 0x8000, 0x7ff, &x), -EINVAL);
    IS(statx_(f, "", AT_EMPTY_PATH | 0x200, 0x7ff, &x), -EINVAL);
    IS(statx_(d, "nothing", 0, 0x7ff, &x), -ENOENT);
    IS(statx_(d, "file/x", 0, 0x7ff, &x), -ENOTDIR);
    IS(statx_(99, "file", 0, 0x7ff, &x), -EBADF);
    /* When it was made. A tmpfs knows it, and nothing that happens to the file changes that. */
    struct timespec before, after;
    clock_gettime(CLOCK_REALTIME, &before);
    const int young = open("/tmp/kwstat/young", O_RDWR | O_CREAT | O_EXCL, 0600);
    clock_gettime(CLOCK_REALTIME, &after);
    IS(statx_(young, "", AT_EMPTY_PATH, 0xfff, &x), 0);
    OK((x.mask & 0x800) != 0, "a mask of %#x", x.mask);
    const double born = (double)x.b.s + x.b.n * 1e-9;
    OK(born >= (double)before.tv_sec + (double)before.tv_nsec * 1e-9 - 0.02 && born <= (double)after.tv_sec + (double)after.tv_nsec * 1e-9 + 0.02, "it was made %.3f s after it was begun with",
       born - (double)before.tv_sec - (double)before.tv_nsec * 1e-9);
    usleep(20000);
    (void)!write(young, "x", 1);
    fchmod(young, 0644);
    const struct timespec old[2] = {{1000, 0}, {2000, 0}};
    futimens(young, old);
    rename("/tmp/kwstat/young", "/tmp/kwstat/older");
    IS(statx_(d, "older", 0, 0x800, &x), 0);
    OK((double)x.b.s + x.b.n * 1e-9 == born && x.m.s == 2000, "it has become younger");
    /* Where it is mounted. */
    IS(statx_(d, "file", 0, 0x17ff, &x), 0);
    OK((x.mask & 0x1000) && (int)x.mount == mount_id("/tmp"), "mount %llu, not %d", (unsigned long long)x.mount, mount_id("/tmp"));
    static const struct { const char *path; int root; } at[] = {{"/", 1}, {"/tmp", 1}, {"/proc", 1}, {"/bin", 0}, {"/tmp/kwstat", 0}, {"/proc/self", 0}, {"/bin/sh", 0}};
    for (unsigned i = 0; i < sizeof at / sizeof *at; ++i) {
        IS(statx_(AT_FDCWD, at[i].path, 0, 0x17ff, &x), 0);
        OK((x.attributes_mask & 0x2000) && !!(x.attributes & 0x2000) == at[i].root, "%s: attributes %#llx", at[i].path, (unsigned long long)x.attributes);
        if (at[i].root) OK((int)x.mount == mount_id(at[i].path), "%s: mount %llu, not %d", at[i].path, (unsigned long long)x.mount, mount_id(at[i].path));
    }
    unlink("/tmp/kwstat/file"), unlink("/tmp/kwstat/link"), unlink("/tmp/kwstat/older"), rmdir("/tmp/kwstat");
}

/* ---- kcmp() ---- */
static long kcmp(int a, int b, int what, unsigned long x, unsigned long y) { return syscall(SYS_kcmp, a, b, what, x, y); }
static void *sleeps(void *a) { *(atomic_int *)a = (int)syscall(SYS_gettid); for (;;) pause(); }
static void alike(void) {
    enum { File, Vm, Files, Fs, Hand };
    const int me = getpid(), f = open("/bin/sh", O_RDONLY), twin = dup(f), other = open("/bin/sh", O_RDONLY);
    IS(kcmp(me, me, File, (unsigned long)f, (unsigned long)twin), 0);
    const long one = kcmp(me, me, File, (unsigned long)f, (unsigned long)other), two = kcmp(me, me, File, (unsigned long)other, (unsigned long)f);
    OK((one == 1 && two == 2) || (one == 2 && two == 1), "%ld and %ld", one, two);
    IS(kcmp(me, me, File, (unsigned long)f, 77), -EBADF);
    IS(kcmp(me, me, File, 1ul << 40, (unsigned long)f), -EBADF);
    IS(kcmp(me, 2000000, File, 0, 0), -ESRCH);
    IS(kcmp(0, me, File, 0, 0), -ESRCH);
    IS(kcmp(me, me, 8, 0, 0), -EINVAL);
    IS(kcmp(me, me, -1, 0, 0), -EINVAL);
    const pid_t k = fork();
    if (k == 0) for (;;) pause();
    IS(kcmp(me, k, File, (unsigned long)f, (unsigned long)f), 0);
    OK(kcmp(me, k, File, (unsigned long)f, (unsigned long)other) > 0, "another file");
    for (int what = Vm; what <= Hand; ++what) {
        const long a = kcmp(me, k, what, 0, 0), b = kcmp(k, me, what, 0, 0);
        OK(a > 0 && b > 0 && a + b == 3, "what %d: %ld and %ld", what, a, b);
        IS(kcmp(k, k, what, 0, 0), 0);
    }
    atomic_int t = 0;
    pthread_t th;
    pthread_create(&th, 0, sleeps, &t);
    while (t == 0) usleep(1000);
    for (int what = Vm; what <= Hand; ++what) IS(kcmp(me, t, what, 0, 0), 0);
    const pid_t u = fork();
    if (u == 0) {
        OK(!setgid(1000) && !setuid(1000), "setuid");
        IS(kcmp(me, me, Vm, 0, 0), -EPERM);
        IS(kcmp(me, 2000000, Vm, 0, 0), -ESRCH);
        _exit(0);
    }
    waitpid(u, 0, 0);
    kill(k, SIGKILL);
    waitpid(k, 0, 0);
}

static const struct { const char *name; void (*f)(void); } groups[] = {
    {"commands", commands}, {"owner", owner}, {"pipes", pipes}, {"many", many}, {"sockets", sockets}, {"others", others},
    {"seals", seals}, {"robust", robust}, {"barrier", barrier}, {"advice", advice}, {"about", about}, {"alike", alike},
    {"whole", whole}, {"once", once}, {"ends", ends}, {"moved", moved}};
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "sleep")) { alarm(20); for (;;) pause(); }
    setvbuf(stdout, 0, _IOLBF, 0);
    count = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int n = 0, bad = 0;
    for (unsigned i = 0; i < sizeof groups / sizeof *groups; ++i) {
        if (argc > 1 && strcmp(argv[1], groups[i].name)) continue;
        const int before = count->wrong, first = count->cases;
        const double t = now();
        const pid_t k = fork();
        if (k == 0) {
            alarm(60);
            groups[i].f();
            _exit(0);
        }
        int st = 0;
        waitpid(k, &st, 0);
        OK(st == 0, "the group %s ended with %#x", groups[i].name, st);
        ++n;
        bad += count->wrong != before;
        printf("  %-9s %3d cases, wrong %d, %.0f ms\n", groups[i].name, count->cases - first, count->wrong - before, now() - t);
    }
    printf("KEEPSWORD %s cases=%d wrong=%d (groups %d wrong %d)\n", count->wrong ? "FAIL" : "PASS", count->cases, count->wrong, n, bad);
    return count->wrong != 0;
}
