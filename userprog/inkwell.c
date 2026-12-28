/* What is written to the disk: later, and all together; who wants to know that it is there waits for it, asleep.
 *
 * Every block that a program wrote used to go to the disk at once, with the CPU turning on the spot until the disk had it: 300 us for
 * 4 KiB on Apple's hypervisor, a thousand for a small file. fsync() had nothing to do. Now what is written stays in memory for a few
 * seconds; what belongs together goes there together; fsync(), fdatasync(), sync(), syncfs(), msync(MS_SYNC), sync_file_range() and
 * O_SYNC come back when the disk has it, and others run meanwhile. Here: when it goes there, and when not (/proc/diskstats,
 * /proc/meminfo); what is never written because it is gone before; who is said to have written it; a disk that is full, emptied and
 * filled at once; memory that the cache has and gives back; and a few rules about times that nobody kept.
 * That nothing is lost when the power goes is what tools/run_journal_crash.py asks.
 * Linux 6.12: mm/page-writeback.c, fs/sync.c, fs/jbd2, fs/ext2, fs/namei.c.
 * Every group runs in a process of its own.   inkwell [group]
 * Success marker: INKWELL PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define KB 1024L
#define MB (1024L * KB)
#define DIR_ "/inkwell"

static struct {
    atomic_int cases, wrong, told, go, there, heard, bad;
    char first[200];
} *S;
static void result(int is, int line, const char *form, ...) {
    atomic_fetch_add(&S->cases, 1);
    if (is) return;
    atomic_fetch_add(&S->wrong, 1);
    if (atomic_fetch_add(&S->told, 1) >= 8) return; /* (of one group) */
    char what[400];
    va_list l;
    va_start(l, form);
    vsnprintf(what, sizeof what, form, l);
    va_end(l);
    printf("    wrong (line %d): %s\n", line, what);
    fflush(stdout);
}
#define OK(is, ...) result(!!(is), __LINE__, __VA_ARGS__)
/* A call that has to fail, and how; one that has to answer this. */
#define NO(call, error) do { errno = 0; const long r_ = (long)(call); const int e_ = errno; result(r_ == -1 && e_ == (error), __LINE__, "%s: %ld (%s), not %s", #call, r_, strerror(e_), #error); } while (0)
#define IS(call, value) do { errno = 0; const long r_ = (long)(call); const int e_ = errno; const long v_ = (long)(value); result(r_ == v_, __LINE__, "%s: %ld (%s), not %ld", #call, r_, strerror(e_), v_); } while (0)
/* What the rest of the group needs. */
#define NEED(is) do { const int i_ = !!(is); const int e_ = errno; result(i_, __LINE__, "%s: %s", #is, strerror(e_)); if (!i_) return; } while (0)
static long us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000 + t.tv_nsec / 1000; }
static void nap(long n) { struct timespec t = {n / 1000000, n % 1000000 * 1000}; nanosleep(&t, 0); }
static pid_t child(void) { fflush(stdout); const pid_t p = fork(); if (p == 0) alarm(100); return p; }
static int ended(pid_t p) { int status = -1; return waitpid(p, &status, 0) == p ? status : -1; }

static const char *said(const char *path, const char *name) { /* what stands behind the name in a file of /proc */
    static char b[16384];
    const int f = open(path, O_RDONLY | O_CLOEXEC);
    long n = 0, r;
    while (f >= 0 && n < (long)sizeof b - 1 && (r = read(f, b + n, sizeof b - 1 - (size_t)n)) > 0) n += r;
    if (f >= 0) close(f);
    b[n] = 0;
    char *const p = strstr(b, name);
    if (!p) return "";
    p[strcspn(p, "\n")] = 0;
    return p + strlen(name) + strspn(p + strlen(name), " \t");
}
static long dirty(void) { return (atol(said("/proc/meminfo", "Dirty:")) + atol(said("/proc/meminfo", "Writeback:"))) * KB; }
static long buffers(void) { return atol(said("/proc/meminfo", "Buffers:")) * KB; }
struct disk { long reads, in, writes, out; }; /* requests and bytes */
static struct disk disk(void) {
    struct disk d = {0, 0, 0, 0};
    long merged, ms, sectors_in = 0, sectors_out = 0;
    sscanf(said("/proc/diskstats", " vda "), "%ld %ld %ld %ld %ld %ld %ld", &d.reads, &merged, &sectors_in, &ms, &d.writes, &merged, &sectors_out);
    d.in = sectors_in * 512;
    d.out = sectors_out * 512;
    return d;
}
static long given(void) { return disk().out; } /* bytes that the disk has got */
static int put(const char *path, const char *what) {
    const int f = open(path, O_WRONLY);
    const long n = f >= 0 ? write(f, what, strlen(what)) : -1;
    const int e = errno;
    if (f >= 0) close(f);
    errno = e;
    return n == (long)strlen(what) ? 0 : -1;
}

static char g_piece[64 * KB];
static void pattern(unsigned salt) {
    uint64_t x = 0x9e3779b97f4a7c15ull * (salt + 1);
    for (unsigned i = 0; i < sizeof g_piece / 8; i++) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        memcpy(g_piece + i * 8, &x, 8);
    }
}
/* A file with so many bytes, still open; -1: not all of them went into it (and what has). */
static long g_went;
static int written(const char *name, long bytes, int flags) {
    const int f = open(name, O_RDWR | O_CREAT | O_TRUNC | flags, 0644);
    g_went = 0;
    if (f < 0) return -1;
    while (g_went < bytes) {
        const long n = write(f, g_piece, bytes - g_went < (long)sizeof g_piece ? (size_t)(bytes - g_went) : sizeof g_piece);
        if (n <= 0) { const int e = errno; close(f); errno = e; return -1; }
        g_went += n;
    }
    return f;
}
static int holds(const char *name, long bytes) { /* the pattern, and nothing else */
    static char b[64 * KB];
    const int f = open(name, O_RDONLY);
    long at = 0, n;
    while (f >= 0 && (n = read(f, b, sizeof b)) > 0) {
        for (long i = 0; i < n; i++) if (b[i] != g_piece[(at + i) % (long)sizeof g_piece]) { close(f); return 0; }
        at += n;
    }
    if (f >= 0) close(f);
    return at == bytes;
}
static void quiet(void) { sync(); } /* nothing is on its way, from here on */

/* ---- it goes to the disk later, by itself ---- */
static void later(void) {
    pattern(1);
    quiet();
    const long before = given(), was = dirty();
    const long from = us();
    const int f = written(DIR_ "/later", MB, 0);
    NEED(f >= 0);
    const long d = dirty() - was, w = given() - before, took = us() - from;
    close(f);
    if (took < 2000000) { /* (else this computer has so much else to do that it could have gone there by itself) */
        OK(d >= MB, "1 MiB is written, and %ld KiB wait in memory", d / KB);
        OK(w < 256 * KB, "and %ld KiB are on the disk already", w / KB);
    }
    IS(holds(DIR_ "/later", MB), 1);
    long t = us();
    while (given() - before < MB && us() - t < 60000000) nap(50000);
    t = us() - from;
    OK(given() - before >= MB, "it is not on the disk after %ld ms", t / 1000);
    OK(t > 2000000, "it is on the disk after %ld ms already", t / 1000);
    printf("    on the disk by itself after %ld ms\n", t / 1000);
    unlink(DIR_ "/later");
}

/* ---- whoever asks for it hears that it is there when it is ---- */
static int by_fsync(int f) { return fsync(f); }
static int by_fdatasync(int f) { return fdatasync(f); }
static int by_sync(int f) { (void)f; sync(); return 0; }
static int by_syncfs(int f) { return syncfs(f); }
static int by_range(int f) { return sync_file_range(f, 0, 0, SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER); }
static int by_another(int f) { (void)f; const int g = open(DIR_ "/asked", O_RDONLY); const int r = fsync(g); close(g); return r; }
static void asked(void) {
    static const struct { const char *name; int (*what)(int); } kHow[] = {
        {"fsync", by_fsync}, {"fdatasync", by_fdatasync}, {"sync", by_sync}, {"syncfs", by_syncfs}, {"sync_file_range", by_range}, {"fsync through another one, for reading", by_another},
    };
    for (unsigned i = 0; i < sizeof kHow / sizeof *kHow; i++) {
        pattern(10 + i);
        quiet();
        const long before = given();
        const int f = written(DIR_ "/asked", 300 * KB, 0);
        NEED(f >= 0);
        const int r = kHow[i].what(f);
        const long w = given() - before;
        OK(r == 0, "%s: %s", kHow[i].name, strerror(errno));
        OK(w >= 300 * KB, "%s is back, and the disk has got %ld KiB of 300", kHow[i].name, w / KB);
        /* And once more: nothing is left to do. */
        const long again = given();
        kHow[i].what(f);
        OK(given() - again < 64 * KB, "%s once more: %ld KiB", kHow[i].name, (given() - again) / KB);
        close(f);
    }
    /* Each write() of these waits by itself. */
    static const struct { const char *name; int flags; } kOpen[] = {{"O_SYNC", O_SYNC}, {"O_DSYNC", O_DSYNC}};
    for (int i = 0; i < 2; i++) {
        quiet();
        const long before = given();
        const int f = open(DIR_ "/asked", O_WRONLY | O_CREAT | O_TRUNC | kOpen[i].flags, 0644);
        NEED(f >= 0);
        IS(fcntl(f, F_GETFL) & O_SYNC, kOpen[i].flags);
        for (int k = 1; k <= 5; k++) {
            IS(write(f, g_piece, 20 * KB), 20 * KB);
            const long w = given() - before;
            OK(w >= k * 20 * KB, "%s: after %d times 20 KiB the disk has got %ld KiB", kOpen[i].name, k, w / KB);
        }
        struct iovec v[2] = {{g_piece, 5 * KB}, {g_piece + 5 * KB, 5 * KB}};
        IS(writev(f, v, 2), 10 * KB);
        IS(pwrite(f, g_piece, 10 * KB, 200 * KB), 10 * KB);
        const long w = given() - before;
        OK(w >= 120 * KB, "%s: writev() and pwrite(), %ld KiB", kOpen[i].name, w / KB);
        close(f);
    }
    /* What is written through a mapping. */
    quiet();
    const long before = given();
    const int f = open(DIR_ "/asked", O_RDWR);
    NEED(f >= 0 && ftruncate(f, 256 * KB) == 0);
    char *const m = mmap(0, 256 * KB, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0);
    NEED(m != MAP_FAILED);
    memcpy(m, g_piece, 64 * KB);
    IS(msync(m, 256 * KB, MS_SYNC), 0);
    const long w = given() - before;
    OK(w >= 64 * KB, "msync(MS_SYNC): %ld KiB of 64", w / KB);
    memcpy(m + 64 * KB, g_piece, 64 * KB);
    IS(fsync(f), 0);
    OK(given() - before >= 128 * KB, "a mapping, and fsync(): %ld KiB of 128", (given() - before) / KB);
    munmap(m, 256 * KB);
    close(f);
    unlink(DIR_ "/asked");
}

/* ---- on what there is nothing to wait for, and what makes no sense ---- */
static void senseless(void) {
    int p[2], s[2];
    NEED(pipe(p) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, s) == 0);
    NO(fsync(p[0]), EINVAL);
    NO(fsync(p[1]), EINVAL);
    NO(fdatasync(s[0]), EINVAL);
    NO(sync_file_range(p[1], 0, 0, SYNC_FILE_RANGE_WRITE), ESPIPE);
    NO(fsync(-1), EBADF);
    NO(syncfs(1000), EBADF);
    int f = open("/dev/null", O_RDWR);
    NO(fsync(f), EINVAL);
    close(f);
    f = open("/proc/self/status", O_RDONLY);
    NO(fsync(f), EINVAL);
    close(f);
    f = open(DIR_, O_PATH);
    NO(fsync(f), EBADF);
    close(f);
    f = open("/tmp/inkwell", O_RDWR | O_CREAT, 0600); /* (a tmpfs: there is nothing behind it) */
    IS(fsync(f), 0);
    IS(fdatasync(f), 0);
    close(f);
    unlink("/tmp/inkwell");
    f = open(DIR_, O_RDONLY | O_DIRECTORY);
    IS(fsync(f), 0);
    close(f);
    f = open(DIR_ "/senseless", O_RDWR | O_CREAT, 0600);
    NO(sync_file_range(f, 0, 0, 8), EINVAL);
    NO(sync_file_range(f, -1, 0, SYNC_FILE_RANGE_WRITE), EINVAL);
    NO(sync_file_range(f, 0, -1, SYNC_FILE_RANGE_WRITE), EINVAL);
    NO(sync_file_range(f, INT64_MAX, 1, SYNC_FILE_RANGE_WRITE), EINVAL);
    IS(sync_file_range(f, 0, 0, 0), 0);
    IS(sync_file_range(f, 0, 100, SYNC_FILE_RANGE_WRITE), 0);
    close(f);
    unlink(DIR_ "/senseless");
    /* The numbers that can be read, and what cannot be told. */
    IS(atol(said("/proc/sys/vm/dirty_background_ratio", "")), 10);
    IS(atol(said("/proc/sys/vm/dirty_ratio", "")), 20);
    IS(atol(said("/proc/sys/vm/dirty_writeback_centisecs", "")), 500);
    NO(put("/proc/sys/vm/drop_caches", "0\n"), EINVAL);
    NO(put("/proc/sys/vm/drop_caches", "x\n"), EINVAL);
    NO(open("/proc/sys/vm/drop_caches", O_RDONLY) >= 0 && geteuid() != 0 ? 0 : (errno = EINVAL, -1), EINVAL);
}

/* ---- what is gone before it has gone to the disk never goes there; and whose it was ---- */
struct mine { long write, cancelled; };
static struct mine mine(void) {
    struct mine m = {atol(said("/proc/self/io", "\nwrite_bytes:")), 0};
    m.cancelled = atol(said("/proc/self/io", "cancelled_write_bytes:"));
    return m;
}
static void never(void) {
    pattern(3);
    quiet();
    struct rusage a, b;
    getrusage(RUSAGE_SELF, &a);
    const struct mine m0 = mine();
    const long before = given(), from = us();
    int f = written(DIR_ "/never", 2 * MB, 0);
    NEED(f >= 0);
    const struct mine m1 = mine();
    getrusage(RUSAGE_SELF, &b);
    OK(m1.write - m0.write >= 2 * MB && m1.write - m0.write < 2 * MB + 256 * KB, "write_bytes has grown by %ld KiB for 2048", (m1.write - m0.write) / KB);
    OK((b.ru_oublock - a.ru_oublock) * 512 == m1.write - m0.write, "ru_oublock by %ld KiB", (b.ru_oublock - a.ru_oublock) / 2);
    close(f);
    IS(unlink(DIR_ "/never"), 0);
    const struct mine m2 = mine();
    OK(m2.cancelled - m1.cancelled >= 2 * MB, "%ld KiB of 2048 are said to have been taken back", (m2.cancelled - m1.cancelled) / KB);
    sync();
    const long w = given() - before, took = us() - from;
    if (took < 3000000) OK(w < 512 * KB, "a file of 2 MiB that is gone again: %ld KiB of it went to the disk", w / KB);
    /* Many small ones, made and removed: a few blocks in all. */
    const struct disk d0 = disk();
    const long t = us();
    for (int i = 0; i < 300; i++) {
        char name[64];
        snprintf(name, sizeof name, DIR_ "/n%d", i);
        f = written(name, 100, 0);
        if (f < 0) { OK(0, "%s: %s", name, strerror(errno)); break; }
        close(f);
        unlink(name);
    }
    sync();
    const struct disk d1 = disk();
    if (us() - t < 3000000) OK(d1.writes - d0.writes < 150, "300 small files that are gone again: %ld requests, %ld KiB", d1.writes - d0.writes, (d1.out - d0.out) / KB);
    /* What is written ten times goes there once. */
    const long g = given(), u = us();
    f = open(DIR_ "/over", O_RDWR | O_CREAT, 0600);
    for (int i = 0; i < 10; i++) IS(pwrite(f, g_piece, sizeof g_piece, 0), sizeof g_piece);
    IS(fsync(f), 0);
    if (us() - u < 3000000) OK(given() - g < 3 * (long)sizeof g_piece, "64 KiB written ten times: %ld KiB", (given() - g) / KB);
    close(f);
    unlink(DIR_ "/over");
}

/* ---- others run while somebody waits, and nothing but the disk ends that ---- */
static void on_alarm(int s) { (void)s; atomic_fetch_add(&S->heard, 1); }
static void meanwhile(void) {
    pattern(4);
    atomic_store(&S->go, 0);
    atomic_store(&S->there, 0);
    const pid_t p = child();
    NEED(p >= 0);
    if (p == 0) { /* writes a little, and waits for the disk, again and again */
        const int f = open(DIR_ "/meanwhile", O_RDWR | O_CREAT, 0600);
        while (!atomic_load(&S->go)) {
            if (pwrite(f, g_piece, 16 * KB, 0) != 16 * KB || fsync(f) != 0) _exit(1);
            atomic_fetch_add(&S->there, 1);
        }
        struct rusage r;
        getrusage(RUSAGE_SELF, &r);
        _exit(r.ru_nvcsw < S->there / 2 ? 2 : 0); /* (it has slept nearly every time) */
    }
    char path[64];
    snprintf(path, sizeof path, "/proc/%d/stat", p);
    int seen = 0, looks = 0, wchan = 0;
    char where[64];
    snprintf(where, sizeof where, "/proc/%d/wchan", p);
    for (const long end = us() + 30000000; (atomic_load(&S->there) < 200 || seen < 5) && us() < end; looks++) {
        const char *const s = said(path, ") ");
        seen += *s == 'D';
        wchan += strstr(said(where, ""), "jbd2_log_wait_commit") != 0;
        if (*said(path, ") ") == 'R') sched_yield();
    }
    atomic_store(&S->go, 1);
    const int status = ended(p);
    OK(status == 0, "it ends with %#x after %d times", (unsigned)status, S->there);
    OK(seen >= 5, "seen waiting for the disk (D) %d times of %d", seen, looks);
    OK(wchan >= 1, "and where, %d times", wchan);
    unlink(DIR_ "/meanwhile");
    /* A signal comes, and is taken when the call is over: there is no EINTR here. */
    atomic_store(&S->heard, 0);
    struct sigaction a = {.sa_handler = on_alarm};
    sigaction(SIGALRM, &a, 0);
    const struct itimerval each = {{0, 1000}, {0, 1000}}, none = {{0, 0}, {0, 0}};
    const int f = open(DIR_ "/meanwhile", O_RDWR | O_CREAT, 0600), o = open(DIR_ "/meanwhile", O_RDWR | O_SYNC);
    NEED(f >= 0 && o >= 0);
    setitimer(ITIMER_REAL, &each, 0);
    int cut = 0, times = 0;
    for (const long end = us() + 20000000; (times < 300 || atomic_load(&S->heard) < 20) && us() < end; times++) {
        if (pwrite(f, g_piece, 4 * KB, 0) != 4 * KB || fsync(f) != 0) cut++;
        if (pwrite(o, g_piece, 4 * KB, 8 * KB) != 4 * KB) cut++;
    }
    setitimer(ITIMER_REAL, &none, 0);
    signal(SIGALRM, SIG_DFL);
    alarm(200);
    OK(cut == 0, "%d of %d calls were cut short by a signal", cut, 2 * times);
    OK(atomic_load(&S->heard) >= 20, "only %d signals", atomic_load(&S->heard));
    close(f);
    close(o);
    unlink(DIR_ "/meanwhile");
    /* One that is ended while it waits is gone, and the disk goes on. */
    int well = 0;
    for (int i = 0; i < 20; i++) {
        atomic_store(&S->there, 0);
        const pid_t q = child();
        if (q == 0) for (;;) {
            const int g = open(DIR_ "/ended", O_RDWR | O_CREAT, 0600);
            pwrite(g, g_piece, sizeof g_piece, 0);
            atomic_store(&S->there, 1);
            fsync(g);
            close(g);
        }
        while (!atomic_load(&S->there)) sched_yield();
        nap(i * 100);
        kill(q, SIGKILL);
        well += ended(q) == SIGKILL;
    }
    OK(well == 20, "%d of 20 were ended", well);
    IS(unlink(DIR_ "/ended"), 0);
}

/* ---- a disk that is full, emptied, and filled again at once ---- */
static long room(void) { struct statfs s; return statfs(DIR_, &s) == 0 ? (long)s.f_bavail * s.f_bsize : -1; }
static void full(void) {
    pattern(5);
    quiet();
    const long there = room();
    if (there > 200 * MB) { printf("    (this disk is too large to be filled)\n"); return; }
    long most = 0;
    for (int i = 0; i < 4; i++) {
        const int f = written(DIR_ "/full", there + MB, 0);
        const int e = errno;
        if (f >= 0) close(f);
        OK(f < 0 && e == ENOSPC, "%ld KiB go into %ld: %s", g_went / KB, there / KB, strerror(e));
        if (i == 0) most = g_went;
        OK(g_went >= most - 64 * KB && g_went > there - there / 50, "time %d: %ld KiB of %ld went into it", i, g_went / KB, there / KB);
        OK(room() < 64 * KB, "time %d: %ld KiB are left", i, room() / KB);
        if (i == 2) IS(truncate(DIR_ "/full", 0), 0);
        else IS(unlink(DIR_ "/full"), 0);
        OK(room() >= there - 64 * KB, "time %d: %ld KiB of %ld are free again", i, room() / KB, there / KB);
    }
    /* The same a little at a time, and a small file needs what a large one has just given back. */
    for (int i = 0; i < 3; i++) {
        const int f = written(DIR_ "/full", there + MB, 0);
        if (f >= 0) close(f);
        IS(truncate(DIR_ "/full", g_went / 2), 0);
        const int g = written(DIR_ "/small", g_went / 4, 0);
        OK(g >= 0, "time %d: %ld KiB do not go where %ld have just been: %s", i, g_went / KB, there / 2 / KB, strerror(errno));
        if (g >= 0) close(g);
        unlink(DIR_ "/full");
        unlink(DIR_ "/small");
    }
    sync();
    OK(room() == there, "%ld KiB are free, and %ld were", room() / KB, there / KB);
}

/* ---- what the cache has is given back; what the disk has not got is not lost with it ---- */
static void memory(void) {
    pattern(6);
    quiet();
    const long some = room() > 8 * MB ? 6 * MB : room() / 2;
    int f = written(DIR_ "/memory", some, 0);
    NEED(f >= 0);
    IS(put("/proc/sys/vm/drop_caches", "3\n"), 0);
    OK(dirty() >= some / 2, "%ld KiB wait for the disk", dirty() / KB);
    IS(holds(DIR_ "/memory", some), 1);
    IS(fsync(f), 0);
    close(f);
    sync(); /* (the blocks that say where the contents are stay until they are in their place, and what shares a page with them does) */
    const long with = buffers();
    OK(with >= some, "%ld KiB in the cache", with / KB);
    IS(put("/proc/sys/vm/drop_caches", "1\n"), 0);
    const long without = buffers();
    OK(without <= 4 * MB && without < with, "%ld KiB in the cache before, %ld after", with / KB, without / KB);
    struct disk a = disk();
    IS(holds(DIR_ "/memory", some), 1);
    struct disk b = disk();
    OK(b.in - a.in >= some, "read again: %ld KiB of %ld came from the disk", (b.in - a.in) / KB, some / KB);
    IS(holds(DIR_ "/memory", some), 1);
    a = disk();
    OK(a.in - b.in < 64 * KB, "and once more: %ld KiB", (a.in - b.in) / KB);
    /* A program wants all that there is: it gets what the cache has. */
    const long left = atol(said("/proc/meminfo", "MemAvailable:")) * KB, bare = atol(said("/proc/meminfo", "MemFree:")) * KB;
    OK(left >= bare, "available %ld KiB, free %ld", left / KB, bare / KB);
    const pid_t p = child();
    if (p == 0) {
        const long want = left - 24 * MB;
        char *const m = mmap(0, want, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) _exit(1);
        for (long i = 0; i < want; i += 4 * KB) m[i] = 1;
        /* And files can still be used. */
        const int g = written(DIR_ "/tight", MB, 0);
        if (g < 0) _exit(2);
        if (fsync(g) != 0) _exit(3);
        close(g);
        if (!holds(DIR_ "/tight", MB) || !holds(DIR_ "/memory", some)) _exit(4);
        if (unlink(DIR_ "/tight") != 0 || mkdir(DIR_ "/d", 0700) != 0 || rename(DIR_ "/memory", DIR_ "/d/memory") != 0 || rename(DIR_ "/d/memory", DIR_ "/memory") != 0 || rmdir(DIR_ "/d") != 0) _exit(5);
        _exit(0);
    }
    const int status = ended(p);
    OK(status == 0, "with nearly no memory left: %#x", (unsigned)status);
    IS(holds(DIR_ "/memory", some), 1);
    unlink(DIR_ "/memory");
    /* What is read one after the other comes in large pieces. */
    f = written(DIR_ "/ahead", 2 * MB, 0);
    NEED(f >= 0);
    fsync(f);
    close(f);
    put("/proc/sys/vm/drop_caches", "1\n");
    a = disk();
    f = open(DIR_ "/ahead", O_RDONLY);
    static char c[4096];
    long n = 0;
    while (read(f, c, sizeof c) == sizeof c) n++;
    close(f);
    b = disk();
    IS(n, 512);
    OK(b.reads - a.reads < 64, "2 MiB in pieces of 4 KiB: %ld requests to the disk", b.reads - a.reads);
    /* So does what lies around a page that a program comes to in its memory. */
    put("/proc/sys/vm/drop_caches", "1\n");
    f = open(DIR_ "/ahead", O_RDONLY);
    const char *const m = mmap(0, 2 * MB, PROT_READ, MAP_PRIVATE, f, 0);
    close(f);
    NEED(m != MAP_FAILED);
    a = disk();
    int right = 0;
    for (long k = 0; k < 512; k++) { const long at = k * 211 % 512 * 4 * KB; right += memcmp(m + at, g_piece + at % (64 * KB), 4 * KB) == 0; }
    b = disk();
    IS(right, 512);
    OK(b.reads - a.reads < 100, "its 512 pages here and there: %ld requests to the disk", b.reads - a.reads);
    munmap((void *)m, 2 * MB);
    unlink(DIR_ "/ahead");
    /* What has been written and is gone again keeps no memory from anybody. */
    quiet();
    const long all = atol(said("/proc/meminfo", "MemAvailable:")) * KB;
    f = written(DIR_ "/gone", some, 0);
    NEED(f >= 0);
    close(f);
    unlink(DIR_ "/gone");
    const long now = atol(said("/proc/meminfo", "MemAvailable:")) * KB;
    OK(now > all - some / 4, "%ld KiB were available, and %ld are after a file of %ld KiB has come and gone", all / KB, now / KB, some / KB);
}

/* ---- the times of files and directories on the disk ---- */
static struct timespec of(const char *path, char which) {
    struct stat s = {0};
    if (lstat(path, &s) != 0) OK(0, "%s: %s", path, strerror(errno));
    return which == 'a' ? s.st_atim : which == 'm' ? s.st_mtim : s.st_ctim;
}
static int later_than(struct timespec a, struct timespec b) { return a.tv_sec > b.tv_sec || (a.tv_sec == b.tv_sec && a.tv_nsec > b.tv_nsec); }
/* What has to change the times of what, and what not; the times of an ext2 are whole seconds, so everything is set back before. */
static void back(const char *path) {
    const struct timespec t[2] = {{1000, 0}, {1000, 0}};
    utimensat(AT_FDCWD, path, t, AT_SYMLINK_NOFOLLOW);
}
static void times(void) {
    const struct timespec old = {2000, 0};
    int f = written(DIR_ "/t", 100, 0);
    NEED(f >= 0 && mkdir(DIR_ "/td", 0755) == 0 && link(DIR_ "/t", DIR_ "/t2") == 0);
#define MOVES(what, call) do { back(what); IS(call, 0); OK(later_than(of(what, 'm'), old), "%s: the time of %s stays", #call, what); } while (0)
#define STAYS(what, call) do { back(what); IS((call) < 0, 0); OK(!later_than(of(what, 'm'), old), "%s: the time of %s changes", #call, what); } while (0)
    MOVES(DIR_ "/td", close(open(DIR_ "/td/x", O_CREAT | O_WRONLY, 0600)));
    MOVES(DIR_ "/td", link(DIR_ "/td/x", DIR_ "/td/y"));
    MOVES(DIR_ "/td", rename(DIR_ "/td/x", DIR_ "/td/z"));
    MOVES(DIR_ "/td", rename(DIR_ "/td/z", DIR_ "/z"));
    MOVES(DIR_ "/td", rename(DIR_ "/z", DIR_ "/td/y2"));
    MOVES(DIR_ "/td", unlink(DIR_ "/td/y2"));
    MOVES(DIR_ "/td", mkdir(DIR_ "/td/e", 0700));
    MOVES(DIR_ "/td", rmdir(DIR_ "/td/e"));
    MOVES(DIR_ "/td", symlink("nowhere", DIR_ "/td/s"));
    MOVES(DIR_ "/td", mkfifo(DIR_ "/td/p", 0600));
    STAYS(DIR_ "/td", chmod(DIR_ "/td", 0700));
    f = f < 0 ? f : (close(f), open(DIR_ "/td/y", O_RDWR));
    STAYS(DIR_ "/td", (int)write(f, "x", 1));
    /* write() is nobody's reading. */
    back(DIR_ "/td/y");
    IS(write(f, "x", 1), 1);
    OK(!later_than(of(DIR_ "/td/y", 'a'), old), "write() changes when it was read last");
    OK(later_than(of(DIR_ "/td/y", 'm'), old), "write() does not change when it was changed last");
    back(DIR_ "/td/y");
    IS(write(f, "", 0), 0);
    OK(!later_than(of(DIR_ "/td/y", 'm'), old), "write() of nothing changes the time");
    close(f);
    /* The inode of what has another name changes with its names: ctime. That one cannot be set back; so a second has to pass. */
    struct timespec c = of(DIR_ "/t2", 'c');
    for (const long end = us() + 5000000; time(0) <= c.tv_sec && us() < end;) nap(20000);
    IS(unlink(DIR_ "/t"), 0);
    OK(later_than(of(DIR_ "/t2", 'c'), c), "unlink() of one of two names: ctime stays");
    c = of(DIR_ "/t2", 'c');
    for (const long end = us() + 5000000; time(0) <= c.tv_sec && us() < end;) nap(20000);
    IS(rename(DIR_ "/t2", DIR_ "/t3"), 0);
    OK(later_than(of(DIR_ "/t3", 'c'), c), "rename(): ctime stays");
    unlink(DIR_ "/t3");
    unlink(DIR_ "/td/y");
    unlink(DIR_ "/td/s");
    unlink(DIR_ "/td/p");
    IS(rmdir(DIR_ "/td"), 0);
}

/* ---- many at once: each has what it has been told, and nobody loses anything ---- */
static void crowd(void) {
    enum { WHO = 6, TIMES = 40 };
    pid_t p[WHO];
    atomic_store(&S->there, 0);
    const struct disk d0 = disk();
    for (int i = 0; i < WHO; i++) {
        p[i] = child();
        if (p[i] == 0) {
            char name[64], to[64];
            snprintf(name, sizeof name, DIR_ "/c%d", i);
            snprintf(to, sizeof to, DIR_ "/C%d", i);
            for (int k = 0; k < TIMES; k++) {
                pattern((unsigned)(i * 1000 + k));
                const long n = 1000 + (i * 7919 + k * 104729) % 30000;
                const int f = written(name, n, 0);
                if (f < 0 || (k % 3 == 0 && fsync(f) != 0)) _exit(1);
                close(f);
                if (rename(name, to) != 0 || !holds(to, n)) _exit(2);
                if (k % 5 == 4 && unlink(to) != 0) _exit(3);
                atomic_fetch_add(&S->there, 1);
            }
            unlink(to);
            _exit(0);
        }
    }
    for (int i = 0; i < WHO; i++) { const int s = ended(p[i]); OK(s == 0, "number %d ends with %#x", i, (unsigned)s); }
    IS(S->there, WHO * TIMES);
    const struct disk d1 = disk();
    printf("    %d files, one in three waited for: %ld requests to write %ld KiB\n", WHO * TIMES, d1.writes - d0.writes, (d1.out - d0.out) / KB);
}

static const struct { const char *name; void (*what)(void); } kGroups[] = {
    {"later", later}, {"asked", asked}, {"senseless", senseless}, {"never", never}, {"meanwhile", meanwhile}, {"full", full}, {"memory", memory}, {"times", times}, {"crowd", crowd},
};
int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    S = mmap(0, (sizeof *S + 4095) / 4096 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mkdir(DIR_, 0755) != 0) { printf("INKWELL FAIL mkdir(" DIR_ "): %s\n", strerror(errno)); return 1; }
    int groups = 0, wrong = 0;
    for (unsigned i = 0; i < sizeof kGroups / sizeof *kGroups; i++) {
        if (argc > 1 && strcmp(argv[1], kGroups[i].name)) continue;
        const long from = us();
        const int before = S->wrong;
        atomic_store(&S->told, 0);
        fflush(stdout);
        const pid_t p = fork();
        if (p == 0) { setpgid(0, 0); alarm(200); kGroups[i].what(); fflush(stdout); _exit(0); }
        setpgid(p, p);
        const int status = ended(p);
        kill(-p, SIGKILL);
        const int is = status == 0 && S->wrong == before;
        printf("  %-10s %s (%ld ms)", kGroups[i].name, is ? "ok" : "WRONG", (us() - from) / 1000);
        if (status != 0) printf(" ended with %x", (unsigned)status);
        printf("\n");
        groups++;
        wrong += !is;
    }
    if (rmdir(DIR_) != 0) { printf("    " DIR_ " is not empty\n"); wrong++; }
    printf("INKWELL %s cases=%d wrong=%d (groups %d wrong %d)\n", wrong ? "FAIL" : "PASS", S->cases, S->wrong, groups, wrong);
    return wrong != 0;
}
