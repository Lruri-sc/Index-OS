/* Mappings: as many as Linux lets an address space have, and what one of them keeps and is called.
 *
 * An address space used to have 512 mappings at most, in a table that was searched from its beginning. Now there are 65530, or
 * what /proc/sys/vm/max_map_count says. Here: tens of thousands of them, made, split, joined and given back; the limit, what is
 * refused at it and what is not; children and threads that work in such a space; one file behind thousands of them; what a fault
 * and a call cost among so many; the open file that a mapping keeps until its last piece is gone; its name in /proc/<pid>/maps
 * after the file has been renamed or deleted, and to a reader with another root; System V segments there; memory that grows
 * downwards; the largest size there has been.
 * Linux 6.12: mm/mmap.c, mm/vma.c, mm/mremap.c, mm/mprotect.c, fs/proc/task_mmu.c.
 * Every group runs in a process of its own.   manymaps [group]
 * Success marker: MANYMAPS PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

typedef unsigned char byte;
#define PG 4096L
#define RW (PROT_READ | PROT_WRITE)
#define ANON (MAP_PRIVATE | MAP_ANONYMOUS)
#define NOREPLACE 0x100000
#define MOST "/proc/sys/vm/max_map_count"

static struct { atomic_int cases, wrong, told, go, there, bad; char first[200]; } *S;
static void result(int is, int line, const char *form, ...) {
    atomic_fetch_add(&S->cases, 1);
    if (is) return;
    atomic_fetch_add(&S->wrong, 1);
    if (atomic_fetch_add(&S->told, 1) >= 8) return; /* (of one group) */
    va_list l;
    va_start(l, form);
    printf("    wrong (line %d): ", line);
    vprintf(form, l);
    printf("\n");
    va_end(l);
    fflush(stdout);
}
#define OK(is, ...) result(!!(is), __LINE__, __VA_ARGS__)
/* A call that has to fail, and how; one that has to answer this. */
#define NO(call, error) do { errno = 0; const long r_ = (long)(call); const int e_ = errno; result(r_ == -1 && e_ == (error), __LINE__, "%s: %ld (%s), not %s", #call, r_, strerror(e_), #error); } while (0)
#define IS(call, value) do { errno = 0; const long r_ = (long)(call); const int e_ = errno; const long v_ = (long)(value); result(r_ == v_, __LINE__, "%s: %ld (%s), not %ld", #call, r_, strerror(e_), v_); } while (0)
/* What the rest of the group needs. */
#define NEED(is) do { const int i_ = !!(is); const int e_ = errno; result(i_, __LINE__, "%s: %s", #is, strerror(e_)); if (!i_) return; } while (0)
static void bad(const char *form, ...) { /* (in a thread or a child: told once) */
    va_list l;
    va_start(l, form);
    if (atomic_fetch_add(&S->bad, 1) == 0) vsnprintf(S->first, sizeof S->first, form, l);
    va_end(l);
}
static long us(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000 + t.tv_nsec / 1000; }
static void nap(long n) { struct timespec t = {n / 1000000, n % 1000000 * 1000}; nanosleep(&t, 0); }
static int until(atomic_int *what, int n) {
    for (const long end = us() + 30000000; atomic_load(what) < n && us() < end;) nap(1000);
    return atomic_load(what) >= n;
}
static void begin(void) { atomic_store(&S->go, 0); atomic_store(&S->there, 0); atomic_store(&S->bad, 0); S->first[0] = 0; }
static pid_t child(void) { fflush(stdout); const pid_t p = fork(); if (p == 0) alarm(100); return p; }
static int ended(pid_t p) { int status = -1; return waitpid(p, &status, 0) == p ? status : -1; }

static byte *map(const void *at, long len, int prot, int flags) { return mmap((void *)at, (size_t)len, prot, flags, -1, 0); }
/* `len` bytes of addresses where nothing is. (Whatever else is mapped from now on may come to lie there.) */
static byte *room(long len) {
    byte *const m = map(0, len, PROT_NONE, ANON | MAP_NORESERVE);
    if (m == MAP_FAILED) return 0;
    munmap(m, (size_t)len);
    return m;
}
/* The number behind `name` in a file of /proc; -1: there is none. */
static long number_in(const char *path, const char *name) {
    static char b[16384];
    const int f = open(path, O_RDONLY | O_CLOEXEC);
    if (f < 0) return -1;
    long n = 0, r;
    while (n < (long)sizeof b - 1 && (r = read(f, b + n, sizeof b - 1 - (size_t)n)) > 0) n += r;
    close(f);
    b[n] = 0;
    const char *const p = strstr(b, name);
    return p ? atol(p + strlen(name)) : -1;
}
#define STATUS(name) number_in("/proc/self/status", name)
/* Can the kernel read this for us? (No signal comes that way.) */
static int readable(const void *p) {
    static int two[2], made;
    if (made != getpid()) { made = pipe(two) == 0 ? getpid() : 0; if (made == 0) return -1; }
    char c;
    if (write(two[1], p, 1) != 1) return errno == EFAULT ? 0 : -1;
    return read(two[0], &c, 1) == 1 ? 1 : -1;
}
/* 0, or the signal that a store to this byte ends in. */
static sigjmp_buf back;
static void on_touch(int s) { siglongjmp(back, s); }
static int touch(volatile byte *p) {
    struct sigaction s = {.sa_handler = on_touch}, a, b;
    sigaction(SIGSEGV, &s, &a);
    sigaction(SIGBUS, &s, &b);
    const int got = sigsetjmp(back, 1);
    if (got == 0) *p = *p;
    sigaction(SIGSEGV, &a, 0);
    sigaction(SIGBUS, &b, 0);
    return got;
}

/* ---- /proc/<pid>/maps ---- */
struct line { unsigned long lo, hi, off, ino; unsigned major, minor; char perm[5], name[512]; };
static int hex(const char **p, unsigned long *n) {
    const char *const from = *p;
    for (*n = 0;; ++*p) {
        const int c = **p, d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
        if (d < 0) return *p != from;
        *n = *n << 4 | (unsigned)d;
    }
}
static int parse(const char *s, struct line *l) {
    unsigned long major, minor;
    if (!hex(&s, &l->lo) || *s++ != '-' || !hex(&s, &l->hi) || *s++ != ' ') return 0;
    memcpy(l->perm, s, 4);
    l->perm[4] = 0;
    s += 4;
    if (*s++ != ' ' || !hex(&s, &l->off) || *s++ != ' ' || !hex(&s, &major) || *s++ != ':' || !hex(&s, &minor) || *s++ != ' ') return 0;
    l->major = (unsigned)major;
    l->minor = (unsigned)minor;
    for (l->ino = 0; *s >= '0' && *s <= '9'; s++) l->ino = l->ino * 10 + (unsigned)(*s - '0');
    if (*s != ' ') return 0;
    while (*s == ' ') s++;
    snprintf(l->name, sizeof l->name, "%s", s);
    return 1;
}
/* Every line is handed to `each`; how many there are, or -1 when the text is not as it should be. */
static long lines_of(const char *path, size_t at_a_time, void (*each)(const struct line *, void *), void *x) {
    static char b[2 * 65536 + 1];
    static struct line l;
    const int f = open(path, O_RDONLY | O_CLOEXEC);
    if (f < 0) return -1;
    long n = 0, have = 0, got;
    unsigned long last = 0;
    while (n >= 0 && (got = read(f, b + have, at_a_time)) > 0) {
        have += got;
        char *s = b, *e;
        for (; n >= 0 && (e = memchr(s, '\n', (size_t)(b + have - s))) != 0; s = e + 1) {
            *e = 0;
            if (!parse(s, &l) || l.lo >= l.hi || l.lo < last) { n = -1; break; }
            last = l.hi;
            n++;
            if (each != 0) each(&l, x);
        }
        have -= s - b;
        memmove(b, s, (size_t)have);
        if (have > 65536) n = -1;
    }
    close(f);
    return have == 0 ? n : -1;
}
static long lines(void) { return lines_of("/proc/self/maps", 65536, 0, 0); }
struct look { unsigned long at; struct line l; };
static void has(const struct line *l, void *x) { struct look *const k = x; if (l->lo <= k->at && k->at < l->hi) k->l = *l; }
static const struct line *line_in(const char *path, const void *p) {
    static struct look k;
    memset(&k, 0, sizeof k);
    k.at = (unsigned long)p;
    return lines_of(path, 65536, has, &k) > 0 && k.l.hi != 0 ? &k.l : 0;
}
static const struct line *line_at(const void *p) { return line_in("/proc/self/maps", p); }
/* This address is in a mapping with this name and these rights. */
#define CALLED(p, text, rights) do { const struct line *const l_ = line_at(p); result(l_ != 0 && !strcmp(l_->name, text) && !strcmp(l_->perm, rights), __LINE__, "%s: \"%s\" %s, not \"%s\" %s", #p, l_ ? l_->name : "nothing", l_ ? l_->perm : "", text, rights); } while (0)

/* ---- tens of thousands ---- */
struct run { const byte *a; long n, step, len, i, wrong; const char *perm[2]; };
static void in_turn(const struct line *l, void *x) { /* `n` pieces of `len` pages, `step` apart, their rights in turn */
    struct run *const r = x;
    if (l->hi <= (unsigned long)r->a || r->i >= r->n) return;
    const unsigned long lo = (unsigned long)r->a + (unsigned long)(r->i * r->step * PG);
    if (l->lo != lo || l->hi != lo + (unsigned long)(r->len * PG) || strcmp(l->perm, r->perm[r->i & 1])) r->wrong++;
    r->i++;
}
static long wrong_turns(const byte *a, long n, long step, long len, const char *even, const char *odd) {
    struct run r = {a, n, step, len, 0, 0, {even, odd}};
    return lines_of("/proc/self/maps", 65536, in_turn, &r) < 0 ? -1 : r.wrong + n - r.i;
}
static void many(void) {
    enum { N = 30000 };
    const long lines0 = lines(), size0 = STATUS("VmSize:"), data0 = STATUS("VmData:"), rss0 = STATUS("VmRSS:"), free0 = number_in("/proc/meminfo", "MemFree:");
    byte *const a = map(0, 2L * N * PG, PROT_NONE, ANON | MAP_NORESERVE);
    NEED(a != MAP_FAILED);
    long t = us(), n = 0, sum = 0;
    while (n < N && mprotect(a + 2 * n * PG, PG, RW) == 0) n++;
    OK(n == N, "only %ld of %d pieces: %s", n, N, strerror(errno));
    if (n < N) return;
    const long made = us() - t;
    t = us();
    for (long i = 0; i < N; i++) *(long *)(a + 2 * i * PG) = i * 7 + 1;
    const long stored = us() - t;
    t = us();
    IS(lines(), lines0 + 2 * N);
    const long read_ = us() - t;
    IS(wrong_turns(a, 2 * N, 1, 1, "rw-p", "---p"), 0);
    IS(STATUS("VmSize:"), size0 + 2L * N * 4);
    IS(STATUS("VmData:"), data0 + N * 4L);
    const long rss = STATUS("VmRSS:") - rss0;
    OK(rss >= N * 4L && rss < N * 4L + 512, "%ld KiB more are present, not %ld", rss, N * 4L);
    for (long i = 0; i < N; i += 97) {
        IS(readable(a + (2 * i + 1) * PG), 0);
        IS(readable(a + 2 * i * PG), 1);
    }
    IS(munmap(a, 2L * N * PG), 0);
    /* and before anybody has stored to them they are one again */
    byte *const b = map(0, 2L * N * PG, PROT_READ, ANON | MAP_NORESERVE);
    NEED(b != MAP_FAILED);
    for (n = 0; n < N && mprotect(b + 2 * n * PG, PG, PROT_NONE) == 0; n++) {}
    IS(lines(), lines0 + 2 * N);
    IS(mprotect(b, 2L * N * PG, RW), 0);
    IS(lines(), lines0 + 1);
    for (long i = 0; i < 2 * N; i++) *(int *)(b + i * PG) = (int)(i * 3 + 1);
    /* holes, and something new in them */
    t = us();
    for (n = 0; n < 2 * N && munmap(b + n * PG, PG) == 0;) n += 3;
    const long holes = us() - t;
    OK(n >= 2 * N, "munmap() %ld: %s", n, strerror(errno));
    IS(lines(), lines0 + 2 * N / 3);
    IS(wrong_turns(b + PG, 2 * N / 3, 3, 2, "rw-p", "rw-p"), 0);
    for (n = 0; n < 2 * N && map(b + n * PG, PG, RW, ANON | MAP_NORESERVE | NOREPLACE) == b + n * PG;) n += 3;
    OK(n >= 2 * N, "mmap() %ld: %s", n, strerror(errno));
    IS(lines(), lines0 + 1);
    for (long i = 0; i < 2 * N; i++) sum += *(int *)(b + i * PG) != (i % 3 == 0 ? 0 : (int)(i * 3 + 1));
    IS(sum, 0);
    t = us();
    IS(munmap(b, 2L * N * PG), 0);
    const long gone = us() - t;
    IS(lines(), lines0);
    IS(STATUS("VmSize:"), size0);
    IS(STATUS("VmData:"), data0);
    const long lost = free0 - number_in("/proc/meminfo", "MemFree:");
    OK(lost < 4096, "%ld KiB have not come back", lost);
    printf("    %d pieces: made %ld ms, stored to %ld ms, listed %ld ms, holes %ld ms, all gone %ld ms\n", 2 * N, made / 1000, stored / 1000, read_ / 1000, holes / 1000, gone / 1000);
}

/* ---- the limit ---- */
static long most(void) { return number_in(MOST, ""); }
static int set_most(const char *text) {
    const int f = open(MOST, O_WRONLY | O_CLOEXEC);
    if (f < 0) return -1;
    const long n = write(f, text, strlen(text));
    const int e = errno;
    close(f);
    errno = e;
    return n == (long)strlen(text) ? 0 : -1;
}
static int set_to(long n) { char b[24]; sprintf(b, "%ld\n", n); return set_most(b); }
/* As many single pages as there may be, from `a` on, every second page. */
static long fill(byte *a, long most_of) {
    long n = 0;
    while (n < most_of && map(a + 2 * n * PG, PG, PROT_READ, ANON | NOREPLACE) == a + 2 * n * PG) n++;
    return n;
}
static void full(void) { /* what there is without anybody having set anything */
    IS(most(), 65530);
    const long lines0 = lines();
    byte *const a = room(2 * 65600 * PG);
    NEED(a != 0);
    long t = us();
    const long n = fill(a, 65600);
    const int e = errno;
    const long made = us() - t;
    OK(n == 65531 - lines0 && e == ENOMEM, "%ld mappings and %ld before them, then %s", n, lines0, strerror(e));
    t = us();
    IS(lines(), 65531);
    const long listed = us() - t;
    t = us();
    const pid_t p = child();
    if (p == 0) _exit(lines() == 65531 && readable(a) == 1 && readable(a + 2 * (n - 1) * PG) == 1 && munmap(a, 2 * 65600 * PG) == 0 && lines() == lines0 ? 0 : 1);
    IS(ended(p), 0);
    const long forked = us() - t;
    IS(munmap(a + 200 * PG, PG), 0);
    IS(map(a + 200 * PG, PG, PROT_READ, ANON | NOREPLACE), a + 200 * PG);
    NO(map(a + 2 * n * PG, PG, PROT_READ, ANON | NOREPLACE), ENOMEM);
    t = us();
    IS(munmap(a, 2 * 65600 * PG), 0);
    IS(lines(), lines0);
    printf("    %ld: made %ld ms, listed %ld ms, a child %ld ms, gone %ld ms\n", n, made / 1000, listed / 1000, forked / 1000, (us() - t) / 1000);
}
static int deep(volatile byte *from, long bytes) { volatile byte b[4000]; b[0] = 1; b[3999] = 2; return from - b < bytes ? deep(from, bytes) + b[0] : b[3999]; }
static void limit(void) {
    const long was = most();
    byte *const a = room(4000 * PG);
    byte *const t = a + 3000 * PG, *const u = a + 3010 * PG, *const far = a + 3100 * PG;
    NEED(a != 0 && was > 0);
    const long b = syscall(SYS_brk, 0);
    IS(syscall(SYS_brk, b + PG), b + PG); /* there is a heap */
    NEED(map(t, 3 * PG, RW, ANON | NOREPLACE) == t && map(u, 6 * PG, RW, ANON | NOREPLACE) == u && mprotect(u + 3 * PG, 3 * PG, PROT_READ) == 0);
    for (int i = 0; i < 3; i++) t[i * PG] = (byte)(i + 1);
    const int id = shmget(IPC_PRIVATE, PG, 0600 | IPC_CREAT);
    NEED(id >= 0);
    const long L = lines() + 40;
    IS(set_to(L), 0);
    IS(most(), L);
    const long n = fill(a, 100);
    const int e = errno;
    IS(n, 41);
    IS(e, ENOMEM);
    IS(lines(), L + 1);
    /* what needs one more */
    NO(map(0, PG, PROT_READ, ANON), ENOMEM);
    NO(munmap(t + PG, PG), ENOMEM);
    NO(mprotect(t + PG, PG, PROT_READ), ENOMEM);
    NO(madvise(t + PG, PG, MADV_DONTFORK), EAGAIN);
    NO(mlock(t + PG, PG), ENOMEM);
    NO(mremap(t, 3 * PG, 3 * PG, MREMAP_MAYMOVE | MREMAP_FIXED, far), ENOMEM);
    NO(shmat(id, 0, 0), ENOMEM);
    IS(syscall(SYS_brk, b + 2 * PG), b + PG);
    for (int i = 0; i < 3; i++) { IS(touch(t + i * PG), 0); IS(t[i * PG], i + 1); }
    IS(readable(far), 0);
    IS(lines(), L + 1);
    /* what does not */
    IS(mprotect(t, 3 * PG, PROT_READ), 0);
    IS(mprotect(t, 3 * PG, RW), 0);
    IS(mprotect(u + 2 * PG, PG, PROT_READ), 0); /* (it goes to its neighbour) */
    IS(munmap(u, PG), 0);
    IS(mremap(t, 3 * PG, 4 * PG, 0), t);
    IS(mremap(t, 4 * PG, 3 * PG, 0), t);
    IS(madvise(t + PG, PG, MADV_DONTNEED), 0);
    IS(t[PG], 0);
    t[PG] = 2;
    IS(lines(), L + 1);
    { /* a child, and a stack that grows */
        const pid_t p = child();
        if (p == 0) { byte here; _exit(lines() == L + 1 && deep(&here, 3L << 20) > 0 && lines() == L + 1 ? 0 : 1); }
        IS(ended(p), 0);
    }
    /* one less: a new one again, but none is split; two less: that, too */
    IS(munmap(a, PG), 0);
    NO(munmap(t + PG, PG), ENOMEM);
    IS(map(a, PG, PROT_READ, ANON | NOREPLACE), a);
    IS(munmap(a, PG), 0);
    IS(munmap(a + 2 * PG, PG), 0);
    IS(lines(), L - 1);
    IS(munmap(t + PG, PG), 0);
    IS(lines(), L);
    IS(t[0] * 10 + t[2 * PG], 13);
    IS(readable(t + PG), 0);
    /* fewer than there are: nothing is taken away */
    IS(set_to(5), 0);
    NO(map(0, PG, PROT_READ, ANON), ENOMEM);
    IS(lines(), L);
    IS(t[0] * 10 + t[2 * PG], 13);
    { const pid_t p = child(); if (p == 0) _exit(lines() == L ? 0 : 1); IS(ended(p), 0); }
    IS(munmap(a, 200 * PG), 0);
    IS(lines(), L - 39);
    IS(set_to(was), 0);
    IS(most(), was);
    const byte *const m = map(0, PG, PROT_READ, ANON);
    OK(m != MAP_FAILED, "mmap(): %s", strerror(errno));
    NO(set_most("-1\n"), EINVAL);
    NO(set_most("many\n"), EINVAL);
    NO(set_most("99999999999\n"), EINVAL);
    IS(most(), was);
    { const pid_t p = child(); if (p == 0) _exit(setgid(1000) || setuid(1000) || most() != was || open(MOST, O_WRONLY) >= 0 || errno != EACCES); IS(ended(p), 0); }
    shmctl(id, IPC_RMID, 0);
}

/* ---- children and threads ---- */
static void children(void) {
    enum { N = 6000 };
    byte *const a = map(0, 2L * N * PG, PROT_NONE, ANON | MAP_NORESERVE);
    NEED(a != MAP_FAILED);
    long n = 0;
    for (; n < N && mprotect(a + 2 * n * PG, PG, RW) == 0; n++) *(long *)(a + 2 * n * PG) = n + 1;
    NEED(n == N);
    IS(madvise(a + 2 * 100 * PG, PG, MADV_DONTFORK), 0);
    IS(madvise(a + 2 * 200 * PG, PG, MADV_WIPEONFORK), 0);
    const long mine = lines(), t = us();
    begin();
    pid_t p[4];
    for (int k = 0; k < 4; k++) {
        p[k] = child();
        if (p[k] != 0) continue;
        if (lines() != mine - 1) bad("child %d: %ld mappings, not %ld", k, lines(), mine - 1);
        for (long i = 0; i < N; i++) {
            if (i == 100) { if (readable(a + 2 * i * PG) != 0) bad("child %d has what it should not have", k); continue; }
            long *const at = (long *)(a + 2 * i * PG);
            if (*at != (i == 200 ? 0 : i + 1)) bad("child %d: page %ld is %ld", k, i, *at);
            *at = -k * 100000L - i;
        }
        for (long i = k; i < N; i += 4) if (munmap(a + 2 * i * PG, PG) != 0) bad("child %d: munmap(): %s", k, strerror(errno));
        const pid_t q = child(); /* and one of its own */
        if (q == 0) {
            for (long i = 0; i < N; i += 3) if (i != 100 && i % 4 != k && i != 200 && *(long *)(a + 2 * i * PG) != -k * 100000L - i) bad("grandchild %d: page %ld", k, i);
            _exit(0);
        }
        if (ended(q) != 0) bad("grandchild %d", k);
        for (long i = 0; i < N; i++) if (i != 100 && i % 4 != k && *(long *)(a + 2 * i * PG) != -k * 100000L - i) bad("child %d: page %ld afterwards", k, i);
        _exit(0);
    }
    for (int k = 0; k < 4; k++) IS(ended(p[k]), 0);
    OK(S->bad == 0, "%d wrong, first: %s", S->bad, S->first);
    long wrong = 0;
    for (long i = 0; i < N; i++) wrong += *(long *)(a + 2 * i * PG) != i + 1;
    IS(wrong, 0);
    IS(lines(), mine);
    printf("    four children and their children with %ld mappings: %ld ms\n", mine, (us() - t) / 1000);
}
static byte *yard; /* of the threads: each has its own part of it */
static void *works(void *x) {
    enum { SIZE = 512 };
    const long k = (long)x;
    static int all[4][SIZE]; /* what is in each page: -1 nothing, -2 no rights, or a number */
    int *const is = all[k];
    unsigned seed = (unsigned)k * 7919 + 1;
#define ANY(n) ((long)((seed = seed * 1103515245u + 12345u) >> 8) % (n))
    for (int i = 0; i < SIZE; i++) is[i] = -1;
    if (!until(&S->go, 1)) return 0;
    byte *const a = yard + k * (SIZE + 1) * PG;
    for (int round = 0; round < 6000 && S->bad == 0; round++) {
        const long at = ANY(SIZE), n = 1 + ANY(SIZE - at < 24 ? SIZE - at : 24);
        switch (ANY(4)) {
        case 0:
            if (map(a + at * PG, n * PG, RW, ANON | MAP_FIXED) != a + at * PG) bad("mmap(): %s", strerror(errno));
            for (long i = at; i < at + n; i++) is[i] = 0;
            break;
        case 1:
            if (munmap(a + at * PG, (size_t)(n * PG)) != 0) bad("munmap(): %s", strerror(errno));
            for (long i = at; i < at + n; i++) is[i] = -1;
            break;
        case 2: { /* of what is there without a gap */
            long end = at;
            while (end < at + n && is[end] >= 0) end++;
            if (end == at) break;
            if (mprotect(a + at * PG, (size_t)((end - at) * PG), PROT_READ) != 0 || mprotect(a + at * PG, (size_t)((end - at) * PG), RW) != 0) bad("mprotect(): %s", strerror(errno));
            break;
        }
        default:
            for (long i = at; i < at + n; i++) {
                if (is[i] < 0) continue;
                int *const p = (int *)(a + i * PG);
                if (*p != is[i]) bad("thread %ld, round %d: page %ld is %d, not %d", k, round, i, *p, is[i]);
                *p = is[i] = round + 1;
            }
        }
    }
    for (long i = 0; i < SIZE; i++) {
        const int there = readable(a + i * PG);
        if (there != (is[i] >= 0) || (there && *(int *)(a + i * PG) != is[i])) bad("thread %ld: page %ld at the end", k, i);
    }
    return 0;
}
static void threads(void) {
    const long lines0 = lines();
    begin();
    (void)readable(&lines0);
    pthread_t t[4];
    for (long k = 0; k < 4; k++) IS(pthread_create(&t[k], 0, works, (void *)k), 0); /* (their stacks are there now) */
    byte *const a = room(40000 * PG);
    IS(fill(a, 15000), 15000);
    yard = a + 31000 * PG;
    atomic_store(&S->go, 1);
    for (int k = 0; k < 4; k++) pthread_join(t[k], 0);
    OK(S->bad == 0, "%d wrong, first: %s", S->bad, S->first);
    IS(munmap(a, 40000 * PG), 0);
    const long left = lines() - lines0;
    OK(left >= 0 && left <= 12, "%ld mappings more than before", left); /* (the threads' stacks, if they are kept) */
}
static void joined(void) { /* page after page in any order: one in the end */
    enum { N = 8192 };
    const long lines0 = lines();
    byte *const a = room((N + 2) * PG) + PG;
    static short order[N];
    unsigned seed = 77;
    for (int i = 0; i < N; i++) order[i] = (short)i;
    for (int i = N - 1; i > 0; i--) { const long j = ANY(i + 1); const short o = order[i]; order[i] = order[j]; order[j] = o; }
    long n = 0, peak = 0, wrong = 0;
    for (; n < N && map(a + order[n] * PG, PG, RW, ANON | NOREPLACE) == a + order[n] * PG; n++) if (n == N / 2) peak = lines();
    IS(n, N);
    OK(peak > lines0 + 1000, "%ld mappings half way", peak);
    IS(lines(), lines0 + 1);
    for (int i = 0; i < N; i++) *(int *)(a + i * PG) = i + 1;
    for (int i = 0; i < N; i++) wrong += *(int *)(a + i * PG) != i + 1;
    IS(wrong, 0);
    /* and taken apart the same way */
    for (n = 0; n < N && munmap(a + order[n] * PG, PG) == 0; n++) {}
    IS(n, N);
    IS(lines(), lines0);
}

/* ---- one file behind thousands of them ---- */
static void a_file(void) {
    enum { N = 4000 };
    const char *const path = "/tmp/manymaps.file";
    const int f = open(path, O_CREAT | O_TRUNC | O_RDWR, 0644);
    NEED(f >= 0 && ftruncate(f, N * PG) == 0);
    byte *const a = room(2 * N * PG);
    NEED(a != 0);
    long n = 0;
    for (; n < N; n++) { /* the pages the other way round, so that no two of them are one */
        byte *const at = a + 2 * n * PG;
        if (mmap(at, PG, RW, MAP_SHARED | NOREPLACE, f, (N - 1 - n) * PG) != at) break;
        *(long *)at = n + 1;
    }
    OK(n == N, "only %ld: %s", n, strerror(errno));
    if (n < N) return;
    begin();
    const pid_t p = child(); /* it has them too, and changes the odd ones */
    if (p == 0) {
        for (long i = 1; i < N; i += 2) *(long *)(a + 2 * i * PG) = -i;
        atomic_store(&S->there, 1);
        until(&S->go, 1);
        for (long i = 0; i < N; i += 131) {
            const long page = N - 1 - i;
            if (touch(a + 2 * i * PG) != (page < N / 2 ? 0 : SIGBUS)) bad("page %ld in the child", page);
        }
        _exit(0);
    }
    IS(until(&S->there, 1), 1);
    long wrong = 0, got = 0;
    for (long i = 0; i < N; i++) {
        if (pread(f, &got, sizeof got, (N - 1 - i) * PG) != sizeof got || got != (i % 2 ? -i : i + 1)) wrong++;
        if (*(long *)(a + 2 * i * PG) != got) wrong++;
    }
    IS(wrong, 0);
    IS(msync(a, PG, MS_SYNC), 0);
    IS(ftruncate(f, N / 2 * PG), 0);
    atomic_store(&S->go, 1);
    IS(ended(p), 0);
    OK(S->bad == 0, "%d wrong, first: %s", S->bad, S->first);
    for (long i = 0; i < N; i += 131) IS(touch(a + 2 * i * PG), N - 1 - i < N / 2 ? 0 : SIGBUS);
    IS(ftruncate(f, N * PG), 0);
    for (long i = 0; i < N / 2; i += 131) IS(*(long *)(a + 2 * i * PG), 0);
    IS(munmap(a, 2 * N * PG), 0);
    close(f);
    unlink(path);
}

/* ---- what it costs among so many ---- */
static long round_trip(byte *spare) { /* a mapping made, stored to, its rights changed, and gone: the quickest of many, in ns */
    long best = 1L << 60;
    for (int i = 0; i < 300; i++) {
        struct timespec x, y;
        clock_gettime(CLOCK_MONOTONIC, &x);
        byte *const m = map(spare, 4 * PG, RW, ANON | MAP_FIXED);
        m[PG] = 1;
        const int r = mprotect(m + PG, PG, PROT_READ) + munmap(m, 4 * PG);
        clock_gettime(CLOCK_MONOTONIC, &y);
        const long ns = (y.tv_sec - x.tv_sec) * 1000000000 + y.tv_nsec - x.tv_nsec;
        if (m != spare || r != 0) return -1;
        if (ns < best) best = ns;
    }
    return best;
}
static void costs(void) {
    byte *const a = room(130000 * PG);
    NEED(a != 0);
    byte *const spare = a + 60001 * PG;
    const long few = round_trip(spare);
    OK(few > 0, "a round trip");
    const long n = fill(a, 30000) + fill(a + 60010 * PG, 30000);
    IS(n, 60000);
    const long many_ = round_trip(spare);
    OK(many_ > 0 && many_ < 10 * few, "%ld ns, and %ld ns among %ld mappings", few, many_, n);
    printf("    mmap, a store, mprotect, munmap: %ld ns, among %ld mappings %ld ns\n", few, n, many_);
}

/* ---- the open file that a mapping keeps ---- */
static long heard(int ear, unsigned *what) { /* how many events have come, and which */
    char b[4096] __attribute__((aligned(8)));
    long n = 0, got;
    *what = 0;
    while ((got = read(ear, b, sizeof b)) > 0)
        for (char *p = b; p < b + got; p += sizeof(struct inotify_event) + ((struct inotify_event *)(void *)p)->len) { *what |= ((struct inotify_event *)(void *)p)->mask; n++; }
    return n;
}
static int locked(const char *path) { /* does anybody have it? */
    const int g = open(path, O_RDWR | O_CLOEXEC);
    const int r = flock(g, LOCK_EX | LOCK_NB);
    const int e = errno;
    close(g);
    return r == 0 ? 0 : e == EWOULDBLOCK ? 1 : -1;
}
static void holds(void) {
    const char *const path = "/tmp/manymaps.held", *const mount_ = "/tmp/manymaps.mount";
    unsigned what;
    int f = open(path, O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0644);
    NEED(f >= 0 && ftruncate(f, 4 * PG) == 0);
    close(f);
    const long files = number_in("/proc/sys/fs/file-nr", "");
    /* its lock, until the last piece is gone */
    f = open(path, O_RDWR | O_CLOEXEC);
    IS(flock(f, LOCK_EX), 0);
    byte *m = mmap(0, 4 * PG, RW, MAP_SHARED, f, 0);
    NEED(m != MAP_FAILED);
    IS(locked(path), 1);
    IS(close(f), 0);
    IS(locked(path), 1);
    IS(munmap(m + PG, 2 * PG), 0);
    IS(munmap(m, PG), 0);
    IS(locked(path), 1);
    m[3 * PG] = 9;
    IS(munmap(m + 3 * PG, PG), 0);
    IS(locked(path), 0);
    /* a lock of the open file itself; a child has the mapping, too; what replaces it */
    f = open(path, O_RDWR | O_CLOEXEC);
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    IS(fcntl(f, F_OFD_SETLK, &l), 0);
    m = mmap(0, PG, PROT_READ, MAP_PRIVATE, f, 0);
    close(f);
    begin();
    const pid_t p = child();
    if (p == 0) { atomic_store(&S->there, 1); until(&S->go, 1); _exit(m[0]); }
    IS(until(&S->there, 1), 1);
    IS(map(m, PG, PROT_READ, ANON | MAP_FIXED), m);
    f = open(path, O_RDWR | O_CLOEXEC);
    NO(fcntl(f, F_OFD_SETLK, &l), EAGAIN);
    atomic_store(&S->go, 1);
    IS(ended(p), 0);
    IS(fcntl(f, F_OFD_SETLK, &l), 0);
    munmap(m, PG);
    close(f);
    /* the end of the open file is told when the mapping goes, not when the descriptor does */
    const int ear = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    NEED(ear >= 0 && inotify_add_watch(ear, path, IN_CLOSE | IN_OPEN) >= 0);
    f = open(path, O_RDWR | O_CLOEXEC);
    IS(heard(ear, &what), 1);
    IS(what, IN_OPEN);
    m = mmap(0, 2 * PG, PROT_READ, MAP_SHARED, f, 0);
    IS(close(f), 0);
    IS(heard(ear, &what), 0);
    byte *const m2 = mremap(m, 0, PG, MREMAP_MAYMOVE); /* (the same once more) */
    OK(m2 != MAP_FAILED, "mremap(): %s", strerror(errno));
    IS(munmap(m, 2 * PG), 0);
    IS(heard(ear, &what), 0);
    IS(munmap(m2, PG), 0);
    IS(heard(ear, &what), 1);
    IS(what, IN_CLOSE_WRITE);
    close(ear);
    /* they are open files like others */
    byte *some[50];
    for (int i = 0; i < 50; i++) { f = open(path, O_RDONLY | O_CLOEXEC); some[i] = mmap(0, PG, PROT_READ, MAP_SHARED, f, 0); close(f); }
    IS(number_in("/proc/sys/fs/file-nr", ""), files + 50);
    for (int i = 0; i < 50; i++) munmap(some[i], PG);
    IS(number_in("/proc/sys/fs/file-nr", ""), files);
    /* what is mounted stays while something of it is mapped */
    mkdir(mount_, 0755);
    NEED(mount("none", mount_, "tmpfs", 0, 0) == 0);
    f = open("/tmp/manymaps.mount/x", O_CREAT | O_RDWR | O_CLOEXEC, 0644);
    IS(ftruncate(f, PG), 0);
    m = mmap(0, PG, RW, MAP_SHARED, f, 0);
    close(f);
    IS(unlink("/tmp/manymaps.mount/x"), 0);
    NO(umount(mount_), EBUSY);
    m[5] = 5;
    IS(m[5], 5);
    IS(munmap(m, PG), 0);
    IS(umount(mount_), 0);
    rmdir(mount_);
    unlink(path);
}

/* ---- what they are called ---- */
static void names(void) {
    struct stat st;
    const int f = open("/tmp/mm.one", O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0644);
    NEED(f >= 0 && ftruncate(f, 4 * PG) == 0 && fstat(f, &st) == 0);
    byte *const m = mmap(0, 2 * PG, PROT_READ, MAP_PRIVATE, f, PG), *const w = mmap(0, PG, RW, MAP_SHARED, f, 0);
    NEED(m != MAP_FAILED && w != MAP_FAILED);
    CALLED(m, "/tmp/mm.one", "r--p");
    CALLED(w, "/tmp/mm.one", "rw-s");
    const struct line *l = line_at(m + PG);
    OK(l && l->off == (unsigned long)PG && l->ino == st.st_ino && l->major == major(st.st_dev) && l->minor == minor(st.st_dev), "%lx %u:%u %lu", l ? l->off : 0, l ? l->major : 0, l ? l->minor : 0, l ? l->ino : 0);
    IS(rename("/tmp/mm.one", "/tmp/mm.two"), 0);
    CALLED(m, "/tmp/mm.two", "r--p");
    IS(mkdir("/tmp/mm.dir", 0755), 0);
    IS(rename("/tmp/mm.two", "/tmp/mm.dir/a\nb c"), 0);
    CALLED(m, "/tmp/mm.dir/a\\012b c", "r--p");
    IS(rename("/tmp/mm.dir", "/tmp/mm.new"), 0);
    CALLED(m, "/tmp/mm.new/a\\012b c", "r--p");
    close(f);
    CALLED(m, "/tmp/mm.new/a\\012b c", "r--p");
    { /* to a reader with another root */
        char path[40];
        sprintf(path, "/proc/%d/maps", getpid());
        const int proc = open(path, O_RDONLY | O_CLOEXEC);
        const pid_t p = child();
        if (p == 0) {
            static char b[65536];
            if (chroot("/tmp/mm.new") != 0) _exit(2);
            const long n = read(proc, b, sizeof b - 1);
            _exit(n > 0 && strstr(b, " /a\\012b c\n") != 0 && strstr(b, "mm.new") == 0 ? 0 : 1);
        }
        IS(ended(p), 0);
        close(proc);
    }
    IS(mprotect(m + PG, PG, RW), 0);
    CALLED(m + PG, "/tmp/mm.new/a\\012b c", "rw-p");
    l = line_at(m + PG);
    OK(l && l->off == (unsigned long)(2 * PG), "at %lx", l ? l->off : 0);
    munmap(m, 2 * PG);
    munmap(w, PG);
    unlink("/tmp/mm.new/a\nb c");
    rmdir("/tmp/mm.new");
    { /* gone, and another one in its place */
        const int g = open("/tmp/mm.gone", O_CREAT | O_TRUNC | O_RDWR | O_CLOEXEC, 0644);
        NEED(g >= 0 && ftruncate(g, PG) == 0 && link("/tmp/mm.gone", "/tmp/mm.other") == 0);
        byte *const o = mmap(0, PG, PROT_READ, MAP_SHARED, g, 0);
        close(g);
        CALLED(o, "/tmp/mm.gone", "r--s");
        IS(unlink("/tmp/mm.gone"), 0); /* (it still has a name, but that was not the one) */
        CALLED(o, "/tmp/mm.gone (deleted)", "r--s");
        close(open("/tmp/mm.gone", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0644));
        CALLED(o, "/tmp/mm.gone (deleted)", "r--s");
        unlink("/tmp/mm.gone");
        unlink("/tmp/mm.other");
        CALLED(o, "/tmp/mm.gone (deleted)", "r--s");
        munmap(o, PG);
    }
    /* what has no name of its own */
    byte *const s = map(0, PG, RW, MAP_SHARED | MAP_ANONYMOUS), *const n = map(0, PG, RW, ANON);
    CALLED(s, "/dev/zero (deleted)", "rw-s");
    l = line_at(s);
    OK(l && l->ino != 0 && l->off == 0, "an inode %lu, at %lx", l ? l->ino : 0, l ? l->off : 0);
    CALLED(n, "", "rw-p");
    l = line_at(n);
    OK(l && l->ino == 0 && l->off == 0 && l->major == 0 && l->minor == 0, "nothing: %lu at %lx", l ? l->ino : 0, l ? l->off : 0);
    byte here = 0;
    CALLED(&here, "[stack]", "rw-p");
    const long b = syscall(SYS_brk, 0);
    IS(syscall(SYS_brk, b + PG), b + PG);
    CALLED((byte *)b, "[heap]", "rw-p");
    /* System V */
    const int id = shmget(0x1234abcd, 3 * PG, IPC_CREAT | IPC_EXCL | 0600);
    byte *const v = shmat(id, 0, 0), *const r = shmat(id, 0, SHM_RDONLY);
    NEED(id >= 0 && v != (void *)-1 && r != (void *)-1);
    CALLED(v, "/SYSV1234abcd (deleted)", "rw-s");
    CALLED(r, "/SYSV1234abcd (deleted)", "r--s");
    l = line_at(v);
    OK(l && l->ino == (unsigned long)id && l->hi - l->lo == (unsigned long)(3 * PG), "inode %lu, not %d", l ? l->ino : 0, id);
    IS(shmctl(id, IPC_RMID, 0), 0);
    CALLED(v, "/SYSV1234abcd (deleted)", "rw-s");
    shmdt(v);
    shmdt(r);
    /* the same text however it is read */
    static char one[65536], two[65536];
    long x = 0, y = 0, got;
    int p = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    while ((got = read(p, one + x, 1)) > 0) x += got;
    close(p);
    p = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    while ((got = read(p, two + y, 777)) > 0) y += got;
    IS(x, y);
    IS(memcmp(one, two, (size_t)x), 0);
    IS(pread(p, two, 100, x - 100), 100);
    IS(memcmp(one + x - 100, two, 100), 0);
    close(p);
}

/* ---- memory that grows downwards ---- */
static void grows(void) {
    enum { DOWN = ANON | MAP_GROWSDOWN | NOREPLACE };
    byte *const a = room(8192 * PG);
    NEED(a != 0);
    byte *const g = a + 8000 * PG;
    const long stack0 = STATUS("VmStk:"), lines0 = lines();
    IS(map(g, 2 * PG, RW, DOWN), g);
    IS(STATUS("VmStk:"), stack0 + 8);
    g[0] = 1;
    IS(touch(g - 1), 0);
    g[-1] = 2;
    const struct line *l = line_at(g);
    OK(l && l->lo == (unsigned long)(g - PG) && l->hi == (unsigned long)(g + 2 * PG), "from %lx to %lx", l ? l->lo : 0, l ? l->hi : 0);
    IS(touch(g - 100 * PG), 0); /* at once */
    IS(readable(g - 120 * PG), 1); /* for a system call as well */
    IS(g[-50 * PG], 0);
    IS(g[0] * 10 + g[-1], 12);
    IS(lines(), lines0 + 1);
    IS(STATUS("VmStk:"), stack0 + 122 * 4);
    /* not further than a stack may */
    struct rlimit r, small = {1 << 20, RLIM_INFINITY};
    IS(getrlimit(RLIMIT_STACK, &r), 0);
    IS(setrlimit(RLIMIT_STACK, &small), 0);
    IS(touch(g - 255 * PG), SIGSEGV);
    IS(readable(g - 255 * PG), 0);
    IS(touch(g - 254 * PG), 0);
    IS(setrlimit(RLIMIT_STACK, &r), 0);
    IS(touch(g - 255 * PG), 0);
    /* it stays away from what lies below, unless that is only kept free */
    IS(map(g - 1000 * PG, PG, RW, ANON | NOREPLACE), g - 1000 * PG);
    IS(touch(g - 744 * PG), SIGSEGV);
    IS(touch(g - 743 * PG), 0);
    IS(mprotect(g - 1000 * PG, PG, PROT_NONE), 0);
    IS(touch(g - 999 * PG), 0);
    IS(touch(g - 1000 * PG), SIGSEGV);
    IS(munmap(g - 1000 * PG, PG), 0);
    /* nothing is put where it wants to go, unless that is asked for */
    byte *const near = map(g - 1010 * PG, PG, RW, ANON);
    OK(near != MAP_FAILED && (near + PG <= g - (999 + 256) * PG || near >= g), "put %ld pages below", (long)(g - 999 * PG - near) / PG);
    munmap(near, PG);
    /* a child's grows by itself */
    const pid_t p = child();
    if (p == 0) _exit(touch(g - 1200 * PG) == 0 && line_at(g)->lo == (unsigned long)(g - 1200 * PG) ? 0 : 1);
    IS(ended(p), 0);
    l = line_at(g);
    OK(l && l->lo == (unsigned long)(g - 999 * PG), "from %lx", l ? l->lo : 0);
    /* rights from its beginning on */
    NO(mprotect(g, PG, PROT_READ | PROT_GROWSDOWN | PROT_GROWSUP), EINVAL);
    IS(mprotect(g - PG, PG, PROT_READ | PROT_GROWSDOWN), 0);
    IS(touch(g - 999 * PG), SIGSEGV);
    IS(touch(g - PG), SIGSEGV);
    IS(touch(g), 0);
    IS(munmap(a, 8192 * PG), 0);
    byte *const n = map(0, PG, RW, ANON);
    NO(mprotect(n, PG, PROT_READ | PROT_GROWSDOWN), EINVAL);
    NO(mmap(0, PG, RW, MAP_SHARED | MAP_ANONYMOUS | MAP_GROWSDOWN, -1, 0), EINVAL);
    const int f = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    NO(mmap(0, PG, PROT_READ, MAP_PRIVATE | MAP_GROWSDOWN, f, 0), EINVAL);
    close(f);
}
static void sizes(void) { /* the largest there has been */
    const long size = STATUS("VmSize:"), peak = STATUS("VmPeak:");
    OK(size > 0 && peak >= size, "%ld and %ld", size, peak);
    byte *const m = map(0, 300 << 20, PROT_NONE, ANON | MAP_NORESERVE);
    NEED(m != MAP_FAILED);
    IS(STATUS("VmSize:"), size + 300 * 1024);
    IS(STATUS("VmPeak:"), size + 300 * 1024);
    munmap(m, 300 << 20);
    IS(STATUS("VmSize:"), size);
    IS(STATUS("VmPeak:"), size + 300 * 1024);
    const pid_t p = child(); /* begins with its own */
    if (p == 0) _exit(STATUS("VmPeak:") >= size + 1024 || STATUS("VmPeak:") < STATUS("VmSize:"));
    IS(ended(p), 0);
}

static const struct { const char *name; void (*what)(void); } kGroups[] = {
    {"many", many}, {"full", full}, {"limit", limit}, {"children", children}, {"threads", threads}, {"joined", joined},
    {"file", a_file}, {"costs", costs}, {"holds", holds}, {"names", names}, {"grows", grows}, {"sizes", sizes},
};
int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    S = mmap(0, PG, RW, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    setpgid(0, 0);
    const long was = most();
    int groups = 0, wrong = 0;
    for (unsigned i = 0; i < sizeof kGroups / sizeof *kGroups; i++) {
        if (argc > 1 && strcmp(argv[1], kGroups[i].name)) continue;
        const long from = us();
        const int before = S->wrong;
        atomic_store(&S->told, 0);
        fflush(stdout);
        const pid_t p = fork();
        if (p == 0) { alarm(200); kGroups[i].what(); fflush(stdout); _exit(0); }
        const int status = ended(p);
        if (was > 0 && most() != was) { set_to(was); printf("    the limit had to be put back\n"); }
        const int is = status == 0 && S->wrong == before;
        printf("  %-10s %s (%ld ms)", kGroups[i].name, is ? "ok" : "WRONG", (us() - from) / 1000);
        if (status != 0) printf(" ended with %x", (unsigned)status);
        printf("\n");
        groups++;
        wrong += !is;
    }
    printf("MANYMAPS %s cases=%d wrong=%d (groups %d wrong %d)\n", wrong ? "FAIL" : "PASS", S->cases, S->wrong, groups, wrong);
    return wrong != 0;
}
