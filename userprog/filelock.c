/* File locks keep other holders out.
 *
 *  - "flock": flock() locks belong to the open file description. Two opens of
 *    one file exclude each other (LOCK_NB: EWOULDBLOCK); shared locks share;
 *    a dup()ed or inherited descriptor IS the holder; closing the last
 *    descriptor of the description lets go; a blocking flock() waits;
 *  - "record": fcntl() byte-range locks belong to the process. Another process
 *    is refused an overlapping write lock (EAGAIN) and F_GETLK tells it who
 *    holds what; ranges that do not overlap do not conflict; read locks are
 *    shared; unlocking the middle of a range splits it; l_len 0 runs to the
 *    end of the file and beyond;
 *  - "release": a process's record locks on a file go when it closes ANY
 *    descriptor of that file, and when it exits; a child does not inherit
 *    them;
 *  - "waiting": F_SETLKW sleeps until the holder lets go; a handler interrupts
 *    it with EINTR;
 *  - "ofd": F_OFD_SETLK locks belong to the description: two descriptions in
 *    ONE process conflict, the lock survives the close of another descriptor
 *    of the file, and it conflicts with another process's record lock;
 *  - "apart": flock() locks and fcntl() locks do not see each other;
 *  - "directory": a directory can be locked like a file, and its number says which one it is, not the path;
 *  - "circle": F_SETLKW that would close a circle of processes that wait for each other is refused with EDEADLK, and
 *    a wait that is over does not count; OFD locks and flock() are not looked at;
 *  - "refused": a read lock needs a descriptor that can be read, a write lock one that can be written (EBADF);
 *    ranges beyond the end of all numbers are EOVERFLOW, before the beginning EINVAL;
 *  - "many": as many as there is memory for (there used to be 256 for all programs together), all listed in
 *    /proc/locks and in fdinfo.
 * Index granted every lock to everybody (flock and F_SETLK returned 0 without
 * looking, F_GETLK always said "unlocked").
 * Linux fs/locks.c (flock_lock_inode, posix_lock_inode, locks_remove_posix).
 * Success marker: FILELOCK PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static const char *g_path = "/tmp/filelock.dat";
static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}
static void nap_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) { }
}
static int fresh(void) {
    unlink(g_path);
    const int fd = open(g_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) { char z[256]; memset(z, 'z', sizeof z); if (write(fd, z, sizeof z) != (long)sizeof z) return -1; }
    return fd;
}
/* Run `fn` in a child and return its exit code (-1: it did not exit normally). */
static int in_child(int (*fn)(void)) {
    const pid_t c = fork();
    if (c == 0) _exit(fn());
    int st = 0;
    waitpid(c, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
static int try_flock(int fd, int op) { return flock(fd, op | LOCK_NB) == 0 ? 0 : errno; }
/* F_SETLK / F_OFD_SETLK: 0 or errno. */
static int setlk(int fd, int cmd, short type, long start, long len) {
    struct flock fl;
    memset(&fl, 0, sizeof fl);
    fl.l_type = type; fl.l_whence = SEEK_SET; fl.l_start = start; fl.l_len = len;
    return fcntl(fd, cmd, &fl) == 0 ? 0 : errno;
}

/* ---- 1. flock ----------------------------------------------------------------------------- */
static int case_flock(void) {
    const int a = fresh();
    const int b = open(g_path, O_RDWR);
    if (a < 0 || b < 0) return 2;
    int r1 = try_flock(a, LOCK_EX), r2 = try_flock(b, LOCK_EX);
    printf("    exclusive through two opens: %d then %d (EWOULDBLOCK is %d)\n", r1, r2, EWOULDBLOCK);
    CHECK(r1 == 0 && r2 == EWOULDBLOCK, "exclusive twice: %d then %d", r1, r2);
    CHECK(try_flock(b, LOCK_SH) == EWOULDBLOCK, "a shared lock against an exclusive one was granted");
    const int d = dup(a);
    CHECK(try_flock(d, LOCK_EX) == 0, "the holder's dup() was refused its own lock");
    CHECK(flock(a, LOCK_UN) == 0 && try_flock(b, LOCK_SH) == 0, "after LOCK_UN the other open gets a shared lock");
    CHECK(try_flock(a, LOCK_SH) == 0, "two shared locks");
    CHECK(try_flock(a, LOCK_EX) == EWOULDBLOCK, "an upgrade to exclusive while another holds shared was granted");
    flock(b, LOCK_UN);
    CHECK(try_flock(a, LOCK_EX) == 0, "the upgrade once the other shared lock is gone");
    /* the last descriptor of the holding description goes: the lock goes */
    close(d);
    CHECK(try_flock(b, LOCK_EX) == EWOULDBLOCK, "closing a dup() released the lock although the description is still open");
    close(a);
    CHECK(try_flock(b, LOCK_EX) == 0, "closing the last descriptor of the holder did not release the lock");
    /* a child inherits the description: it IS the holder; and a stranger waits for it */
    const pid_t holder = fork();
    if (holder == 0) { nap_ms(300); _exit(0); } /* its exit closes its copy; the parent's copy still holds */
    const int c2 = open(g_path, O_RDWR);
    const long t0 = now_ms();
    const pid_t waiter = fork();
    if (waiter == 0) {
        const int r = flock(c2, LOCK_EX); /* blocks until the parent unlocks at ~400 ms */
        _exit(r == 0 && now_ms() - t0 >= 350 ? 0 : 1);
    }
    nap_ms(400);
    flock(b, LOCK_UN);
    int st = 0;
    waitpid(waiter, &st, 0);
    printf("    a blocking flock() got the lock %ld ms after it asked (the holder let go at 400)\n", now_ms() - t0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the blocking flock(): status %#x", st);
    waitpid(holder, &st, 0);
    close(b); close(c2);
    return g_wrong;
}

/* ---- 2. fcntl record locks ---------------------------------------------------------------- */
static int g_fd;
static int rec_child(void) {
    int bad = 0;
    const int fd = open(g_path, O_RDWR);
    /* the parent write-locks [0,10) and read-locks [100,110) and holds [200,300) minus [240,260) */
    if (setlk(fd, F_SETLK, F_WRLCK, 5, 10) != EAGAIN && errno != EACCES) bad |= 1;      /* overlaps the write lock */
    struct flock q;
    memset(&q, 0, sizeof q);
    q.l_type = F_WRLCK; q.l_whence = SEEK_SET; q.l_start = 0; q.l_len = 1;
    if (fcntl(fd, F_GETLK, &q) != 0 || q.l_type != F_WRLCK || q.l_start != 0 || q.l_len != 10 || q.l_pid != getppid()) bad |= 2;
    if (setlk(fd, F_SETLK, F_WRLCK, 10, 10) != 0) bad |= 4;                             /* just past it */
    if (setlk(fd, F_SETLK, F_RDLCK, 100, 10) != 0) bad |= 8;                            /* read + read */
    if (setlk(fd, F_SETLK, F_WRLCK, 105, 1) == 0) bad |= 16;                            /* write vs the parent's read */
    if (setlk(fd, F_SETLK, F_WRLCK, 240, 20) != 0) bad |= 32;                           /* the hole the parent cut */
    if (setlk(fd, F_SETLK, F_WRLCK, 230, 20) == 0) bad |= 64;                           /* reaches into what is left */
    if (setlk(fd, F_SETLK, F_WRLCK, 100000, 0) == 0) bad |= 128;                        /* the parent holds 5000..infinity */
    return bad;
}
static int case_record(void) {
    g_fd = fresh();
    if (g_fd < 0) return 2;
    CHECK(setlk(g_fd, F_SETLK, F_WRLCK, 0, 10) == 0, "the first write lock: errno %d", errno);
    CHECK(setlk(g_fd, F_SETLK, F_RDLCK, 100, 10) == 0, "a read lock: errno %d", errno);
    CHECK(setlk(g_fd, F_SETLK, F_WRLCK, 200, 100) == 0 && setlk(g_fd, F_SETLK, F_UNLCK, 240, 20) == 0, "lock 200..300, unlock 240..260");
    CHECK(setlk(g_fd, F_SETLK, F_WRLCK, 5000, 0) == 0, "a lock from 5000 to the end of the file and beyond");
    CHECK(setlk(g_fd, F_SETLK, F_WRLCK, 0, 10) == 0, "locking what this process already holds");
    struct flock q;
    memset(&q, 0, sizeof q);
    q.l_type = F_WRLCK; q.l_whence = SEEK_SET; q.l_start = 0; q.l_len = 0;
    CHECK(fcntl(g_fd, F_GETLK, &q) == 0 && q.l_type == F_UNLCK, "F_GETLK by the holder itself reports a conflict (type %d)", q.l_type);
    const int bad = in_child(rec_child);
    printf("    another process against these locks: wrong answers %#x\n", bad);
    CHECK(bad == 0, "another process: bit 1 overlapping write lock granted, 2 F_GETLK does not name the holder, 4 adjacent range refused, "
                    "8 shared read refused, 16 write over a read lock granted, 32 the unlocked hole refused, 64 the rest of the range granted, "
                    "128 beyond-the-end granted -- %#x", bad);
    close(g_fd);
    return g_wrong;
}

/* ---- 3. what releases record locks -------------------------------------------------------- */
static int probe_child(void) { const int fd = open(g_path, O_RDWR); return setlk(fd, F_SETLK, F_WRLCK, 0, 10) == 0 ? 0 : 1; }
static int holder_then_exit(void) { const int fd = open(g_path, O_RDWR); return setlk(fd, F_SETLK, F_WRLCK, 0, 10) == 0 ? 0 : 1; }
static int inherit_child(void) {
    /* the parent's lock is not this process's: it cannot even unlock it */
    setlk(g_fd, F_SETLK, F_UNLCK, 0, 10);
    struct flock q;
    memset(&q, 0, sizeof q);
    q.l_type = F_WRLCK; q.l_whence = SEEK_SET; q.l_start = 0; q.l_len = 10;
    return fcntl(g_fd, F_GETLK, &q) == 0 && q.l_type == F_WRLCK && q.l_pid == getppid() ? 0 : 1;
}
static int case_release(void) {
    g_fd = fresh();
    if (g_fd < 0) return 2;
    CHECK(setlk(g_fd, F_SETLK, F_WRLCK, 0, 10) == 0, "lock: errno %d", errno);
    CHECK(in_child(probe_child) == 1, "another process got the lock while it was held");
    CHECK(in_child(inherit_child) == 0, "a forked child inherited (or could undo) the parent's record lock");
    CHECK(in_child(probe_child) == 1, "the child's attempt to unlock took the parent's lock away");
    /* ANY descriptor of the file, closed by the holder, drops its locks on the file */
    const int other = open(g_path, O_RDONLY);
    close(other);
    const int after_close = in_child(probe_child);
    printf("    after the holder closed ANOTHER descriptor of the file, another process %s the lock\n", after_close == 0 ? "gets" : "is still refused");
    CHECK(after_close == 0, "closing another descriptor of the file did not release the record lock");
    /* a holder that exits */
    CHECK(in_child(holder_then_exit) == 0, "a child could not take the lock");
    CHECK(setlk(g_fd, F_SETLK, F_WRLCK, 0, 10) == 0, "the lock of a process that has exited is still there: errno %d", errno);
    close(g_fd);
    return g_wrong;
}

/* ---- 4. waiting --------------------------------------------------------------------------- */
static volatile sig_atomic_t g_alarms;
static void on_alarm(int s) { (void)s; ++g_alarms; }
static int case_waiting(void) {
    g_fd = fresh();
    if (g_fd < 0) return 2;
    CHECK(setlk(g_fd, F_SETLK, F_WRLCK, 0, 10) == 0, "lock: errno %d", errno);
    const long t0 = now_ms();
    const pid_t waiter = fork();
    if (waiter == 0) {
        const int fd = open(g_path, O_RDWR);
        const int r = setlk(fd, F_SETLKW, F_WRLCK, 0, 10);
        _exit(r == 0 && now_ms() - t0 >= 250 ? 0 : 1);
    }
    nap_ms(300);
    CHECK(setlk(g_fd, F_SETLK, F_UNLCK, 0, 10) == 0, "unlock");
    int st = 0;
    waitpid(waiter, &st, 0);
    printf("    F_SETLKW got the lock %ld ms after it asked (the holder let go at 300)\n", now_ms() - t0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "F_SETLKW: status %#x", st);
    /* interrupted by a handler */
    CHECK(setlk(g_fd, F_SETLK, F_WRLCK, 0, 10) == 0, "lock again: errno %d", errno);
    const pid_t intr = fork();
    if (intr == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_alarm; /* no SA_RESTART */
        sigaction(SIGALRM, &sa, NULL);
        struct itimerval it = {{0, 0}, {0, 200000}};
        setitimer(ITIMER_REAL, &it, NULL);
        const int fd = open(g_path, O_RDWR);
        const long s0 = now_ms();
        const int r = setlk(fd, F_SETLKW, F_WRLCK, 0, 10);
        const long d = now_ms() - s0;
        _exit(r == EINTR && g_alarms == 1 && d >= 150 && d < 1500 ? 0 : (r == 0 ? 2 : 1));
    }
    waitpid(intr, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "F_SETLKW under a handler: status %#x (2: it was granted the lock, 1: no EINTR at ~200 ms)", st);
    close(g_fd);
    return g_wrong;
}

/* ---- 5. open-file-description locks ------------------------------------------------------- */
#ifndef F_OFD_SETLK
#define F_OFD_GETLK 36
#define F_OFD_SETLK 37
#define F_OFD_SETLKW 38
#endif
static int ofd_child(void) { const int fd = open(g_path, O_RDWR); return setlk(fd, F_SETLK, F_WRLCK, 0, 10) == 0 ? 0 : 1; }
static int case_ofd(void) {
    const int a = fresh();
    const int b = open(g_path, O_RDWR);
    if (a < 0 || b < 0) return 2;
    const int r1 = setlk(a, F_OFD_SETLK, F_WRLCK, 0, 10), r2 = setlk(b, F_OFD_SETLK, F_WRLCK, 0, 10);
    printf("    F_OFD_SETLK through two descriptions of one process: %d then %d (EAGAIN is %d)\n", r1, r2, EAGAIN);
    CHECK(r1 == 0 && r2 == EAGAIN, "two descriptions in one process: %d then %d", r1, r2);
    CHECK(in_child(ofd_child) == 1, "another process's record lock was granted over an OFD lock");
    const int c = open(g_path, O_RDONLY);
    close(c); /* closing some other descriptor of the file does NOT drop an OFD lock */
    CHECK(setlk(b, F_OFD_SETLK, F_WRLCK, 0, 10) == EAGAIN, "an OFD lock went when another descriptor of the file was closed");
    close(a);
    CHECK(setlk(b, F_OFD_SETLK, F_WRLCK, 0, 10) == 0, "an OFD lock outlived its description: errno %d", errno);
    close(b);
    return g_wrong;
}

/* ---- 6. flock and fcntl locks are separate things ------------------------------------------ */
static int case_apart(void) {
    const int a = fresh();
    const int b = open(g_path, O_RDWR);
    if (a < 0 || b < 0) return 2;
    CHECK(try_flock(a, LOCK_EX) == 0, "flock");
    CHECK(setlk(b, F_OFD_SETLK, F_WRLCK, 0, 0) == 0, "an fcntl lock over a flock()ed file: errno %d", errno);
    CHECK(try_flock(b, LOCK_EX) == EWOULDBLOCK, "the flock() itself still excludes");
    close(a); close(b);
    return g_wrong;
}

/* ---- 7. directories ------------------------------------------------------------------------ */
static int case_directory(void) {
    mkdir("/tmp/filelock.d", 0755);
    const int a = open("/tmp/filelock.d", O_RDONLY | O_DIRECTORY), b = open("/tmp/filelock.d", O_RDONLY | O_DIRECTORY);
    if (a < 0 || b < 0) return 2;
    int r1 = try_flock(a, LOCK_EX), r2 = try_flock(b, LOCK_EX);
    printf("    flock() of a directory through two opens: %d then %d\n", r1, r2);
    CHECK(r1 == 0 && r2 == EWOULDBLOCK, "a directory: %d then %d", r1, r2);
    CHECK(rename("/tmp/filelock.d", "/tmp/filelock.e") == 0 && mkdir("/tmp/filelock.d", 0755) == 0, "rename and mkdir");
    const int renamed = open("/tmp/filelock.e", O_RDONLY | O_DIRECTORY), fresh_one = open("/tmp/filelock.d", O_RDONLY | O_DIRECTORY);
    CHECK(try_flock(renamed, LOCK_SH) == EWOULDBLOCK, "the directory has another name now, and its lock is gone");
    CHECK(try_flock(fresh_one, LOCK_EX) == 0, "a new directory of the old name is locked");
    close(a);
    CHECK(try_flock(b, LOCK_EX) == 0, "closing the directory did not let go");
    /* One of the file systems without a disk */
    const int t = open("/dev/shm", O_RDONLY | O_DIRECTORY), u = open("/dev/shm", O_RDONLY | O_DIRECTORY);
    if (t >= 0 && u >= 0) CHECK(try_flock(t, LOCK_EX) == 0 && try_flock(u, LOCK_SH) == EWOULDBLOCK, "/dev/shm");
    /* A record lock for reading is possible, too (a directory can only be opened for reading). */
    CHECK(setlk(b, F_OFD_SETLK, F_RDLCK, 0, 0) == 0, "a read lock on a directory: errno %d", errno);
    CHECK(setlk(b, F_SETLK, F_WRLCK, 0, 0) == EBADF, "a write lock on a directory");
    close(b), close(t), close(u), close(renamed), close(fresh_one);
    rmdir("/tmp/filelock.d"), rmdir("/tmp/filelock.e");
    return g_wrong;
}

/* ---- 8. circles ---------------------------------------------------------------------------- */
/* State S in /proc/<pid>/stat: it sleeps. */
static void asleep(pid_t p) {
    char name[40], text[300];
    snprintf(name, sizeof name, "/proc/%d/stat", p);
    for (const long end = now_ms() + 5000; now_ms() < end; nap_ms(1)) {
        const int fd = open(name, O_RDONLY);
        const long n = read(fd, text, sizeof text - 1);
        close(fd);
        text[n > 0 ? n : 0] = 0;
        const char *const at = strrchr(text, ')');
        if (at != NULL && at[2] == 'S') return;
    }
    CHECK(0, "process %d does not sleep", p);
}
/* `n` processes: each has byte i, and waits for byte i + 1; this one is the last. What does it hear?
 * `open_ended`: the one before it waits for nobody, and lets go a moment later. */
static int circle_of(int n, int open_ended) {
    g_fd = fresh();
    pid_t c[12];
    int go[2], there[2], end[2];
    if (pipe(go) != 0 || pipe(there) != 0 || pipe(end) != 0) return -1;
    for (int i = 1; i < n; ++i) {
        if ((c[i] = fork()) != 0) continue;
        char x;
        close(go[1]), close(end[1]);
        const int fd = open(g_path, O_RDWR);
        if (setlk(fd, F_SETLK, F_WRLCK, i, 1) != 0) _exit(9);
        if (write(there[1], "x", 1) != 1 || read(go[0], &x, 1) != 0) _exit(8); /* until the writer is gone */
        if (i + 1 < n || !open_ended) _exit(setlk(fd, F_SETLKW, F_WRLCK, i + 1 == n ? 0 : i + 1, 1));
        if (setlk(fd, F_SETLKW, F_WRLCK, 100, 1) != 0 || read(end[0], &x, 1) != 0) _exit(7);
        nap_ms(50);
        _exit(0);
    }
    char x;
    for (int i = 1; i < n; ++i) if (read(there[0], &x, 1) != 1) return -1;
    CHECK(setlk(g_fd, F_SETLK, F_WRLCK, 0, 1) == 0, "byte 0: errno %d", errno);
    close(go[1]);
    for (int i = 1; i < n - open_ended; ++i) asleep(c[i]);
    close(end[1]);
    const long t0 = now_ms();
    const int r = setlk(g_fd, F_SETLKW, F_WRLCK, 1, 1);
    const long took = now_ms() - t0;
    CHECK(took < 5000, "it took %ld ms", took);
    close(g_fd); /* lets go of byte 0 (and of what it got): the others go on, one after the other */
    for (int i = 1; i < n; ++i) {
        int st = 0;
        waitpid(c[i], &st, 0);
        CHECK(st == 0, "process %d of the circle: %#x", i, st);
    }
    close(go[0]), close(there[0]), close(there[1]), close(end[0]);
    return r;
}
static int case_circle(void) {
    for (int n = 2; n <= 9; ++n) {
        const int r = circle_of(n, 0);
        CHECK(r == EDEADLK, "a circle of %d: errno %d, not EDEADLK (%d)", n, r, EDEADLK);
    }
    printf("    circles of 2 to 9 processes are noticed\n");
    CHECK(circle_of(2, 1) == 0 && circle_of(4, 1) == 0, "a line that is no circle");
    /* One's own locks are no circle; nor is a wait for a lock that belongs to an open file. */
    const int a = fresh(), b = open(g_path, O_RDWR);
    CHECK(setlk(a, F_SETLK, F_WRLCK, 0, 10) == 0 && setlk(a, F_SETLKW, F_WRLCK, 5, 10) == 0, "one's own: errno %d", errno);
    close(b); /* (all its record locks go) */
    const int c = open(g_path, O_RDWR);
    CHECK(setlk(a, F_OFD_SETLK, F_WRLCK, 0, 10) == 0, "an OFD lock: errno %d", errno);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sigaction(SIGALRM, &sa, NULL);
    struct itimerval it = {{0, 0}, {0, 100000}};
    setitimer(ITIMER_REAL, &it, NULL);
    const int r = setlk(c, F_OFD_SETLKW, F_WRLCK, 0, 10);
    CHECK(r == EINTR, "waiting for one's own other open file: errno %d", r);
    close(a), close(c);
    alarm(60);
    signal(SIGALRM, SIG_DFL);
    return g_wrong;
}

/* ---- 9. what is refused -------------------------------------------------------------------- */
static int setlk_at(int fd, int cmd, short type, short whence, long start, long len) {
    struct flock fl;
    memset(&fl, 0, sizeof fl);
    fl.l_type = type; fl.l_whence = whence; fl.l_start = start; fl.l_len = len;
    return fcntl(fd, cmd, &fl) == 0 ? 0 : errno;
}
static int case_refused(void) {
    close(fresh());
    const int r = open(g_path, O_RDONLY), w = open(g_path, O_WRONLY);
    if (r < 0 || w < 0) return 2;
    CHECK(setlk(r, F_SETLK, F_WRLCK, 0, 1) == EBADF && setlk(r, F_SETLK, F_RDLCK, 0, 1) == 0, "through a descriptor for reading");
    CHECK(setlk(w, F_SETLK, F_RDLCK, 5, 1) == EBADF && setlk(w, F_SETLK, F_WRLCK, 5, 1) == 0, "through a descriptor for writing");
    CHECK(setlk(w, F_OFD_SETLK, F_RDLCK, 9, 1) == EBADF && setlk(r, F_OFD_SETLK, F_WRLCK, 9, 1) == EBADF, "OFD locks");
    CHECK(setlk(r, F_SETLK, F_UNLCK, 0, 0) == 0 && setlk(w, F_SETLK, F_UNLCK, 0, 0) == 0, "to unlock is always possible");
    const long most = 0x7fffffffffffffff;
    CHECK(setlk(w, F_SETLK, F_WRLCK, most, 1) == 0, "the last byte there can be: errno %d", errno);
    CHECK(setlk(w, F_SETLK, F_WRLCK, most, 2) == EOVERFLOW, "one more");
    CHECK(setlk_at(w, F_SETLK, F_WRLCK, SEEK_END, most, 0) == EOVERFLOW, "from beyond it");
    CHECK(setlk(w, F_SETLK, F_WRLCK, -1, 1) == EINVAL, "from before the beginning");
    CHECK(setlk(w, F_SETLK, F_WRLCK, 10, -10) == 0 && setlk(w, F_SETLK, F_WRLCK, 10, -11) == EINVAL, "backwards");
    CHECK(setlk_at(w, F_SETLK, F_WRLCK, 7, 0, 1) == EINVAL && setlk(w, F_SETLK, 7, 0, 1) == EINVAL, "from nowhere; of no type");
    close(r), close(w);
    return g_wrong;
}

/* ---- 10. many ------------------------------------------------------------------------------ */
static long count_in(const char *path, const char *word) {
    const int fd = open(path, O_RDONLY);
    static char text[65536 + 64];
    long n = 0, have = 0, r;
    const size_t w = strlen(word);
    while ((r = read(fd, text + have, 65536)) > 0) {
        have += r;
        text[have] = 0;
        char *at = text, *next;
        while ((next = strstr(at, word)) != NULL) ++n, at = next + w;
        const long rest = text + have - at < (long)w - 1 ? text + have - at : (long)w - 1;
        memmove(text, text + have - rest, rest);
        have = rest;
    }
    close(fd);
    return n;
}
static int many_child(void) {
    const int fd = open(g_path, O_RDWR);
    int bad = 0;
    for (long i = 0; i < 1500; ++i) {
        struct flock q;
        memset(&q, 0, sizeof q);
        q.l_type = F_WRLCK; q.l_whence = SEEK_SET; q.l_start = i * 3; q.l_len = 1;
        if (fcntl(fd, F_GETLK, &q) != 0 || q.l_type != (i % 2 ? F_WRLCK : F_RDLCK) || q.l_start != i * 3 || q.l_len != 2 || q.l_pid != getppid()) ++bad;
    }
    return bad != 0;
}
static int case_many(void) {
    g_fd = fresh();
    if (g_fd < 0) return 2;
    int n = 0;
    while (n < 1500 && setlk(g_fd, F_SETLK, n % 2 ? F_WRLCK : F_RDLCK, n * 3L, 2) == 0) ++n;
    char mine[40], info[40];
    snprintf(mine, sizeof mine, "WRITE %d ", getpid());
    snprintf(info, sizeof info, "/proc/self/fdinfo/%d", g_fd);
    printf("    %d locks of one process on one file, %ld of them to write in /proc/locks\n", n, count_in("/proc/locks", mine));
    CHECK(n == 1500, "%d locks, then errno %d", n, errno);
    CHECK(count_in("/proc/locks", mine) == 750 && count_in(info, mine) == 750, "/proc/locks has %ld of 750, fdinfo %ld", count_in("/proc/locks", mine), count_in(info, mine));
    CHECK(in_child(many_child) == 0, "another process sees others");
    CHECK(setlk(g_fd, F_SETLK, F_WRLCK, 0, 0) == 0 && count_in("/proc/locks", mine) == 1, "all of them as one: %ld", count_in("/proc/locks", mine));
    CHECK(setlk(g_fd, F_SETLK, F_UNLCK, 0, 0) == 0 && count_in("/proc/locks", mine) == 0, "none: %ld", count_in("/proc/locks", mine));
    close(g_fd);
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
    static const struct tcase cases[] = {
        {"flock", case_flock},
        {"record", case_record},
        {"release", case_release},
        {"waiting", case_waiting},
        {"ofd", case_ofd},
        {"apart", case_apart},
        {"directory", case_directory},
        {"circle", case_circle},
        {"refused", case_refused},
        {"many", case_many},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    unlink(g_path);
    printf("FILELOCK %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
