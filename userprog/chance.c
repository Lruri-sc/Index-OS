/* Random numbers. Nobody can tell them from the clock, which every program can read; no two programs, threads or CPUs get
 * the same; they are even; what is asked for in a strange way gets the answers of Linux 6.12 (drivers/char/random.c); who asks for
 * very many keeps nobody else from the CPU; and a program lies somewhere else each time (fs/binfmt_elf.c, arch_mmap_rnd()).
 * Marker: CHANCE PASS */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/personality.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int cases, wrong, groups, bad_groups;
#define IS(call, want) do { errno = 0; long r_ = (long)(call); const long w_ = (want); if (r_ == -1 && errno) r_ = -errno; \
    ++cases; if (r_ != w_) { ++wrong; printf("    wrong (line %d): %s: %ld, not %ld\n", __LINE__, #call, r_, w_); } } while (0)
#define OK(is, ...) do { ++cases; if (!(is)) { ++wrong; printf("    wrong (line %d): ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static long get(void *to, size_t n, unsigned flags) { return syscall(SYS_getrandom, to, n, flags); }
static uint64_t count(void) { uint64_t c; __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(c)); return c; }
static uint64_t second(void) { uint64_t f; __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(f)); return f; }
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6; }
static char *edge(size_t n) { /* `n` bytes that can be used, and nothing behind them */
    char *m = mmap(0, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(m + 8192, 8192);
    memset(m, 'e', 8192);
    return m + 8192 - n;
}

/* ---- what is asked for ---- */
static void asked(void) {
    char b[4096], none[4096] = {0};
    for (unsigned f = 0; f < 6; ++f) { memset(b, 0, sizeof b); IS(get(b, 16, f), 16); OK(memcmp(b, none, 16) && !memcmp(b + 16, none, 64), "flags %u: other bytes than those asked for", f); }
    IS(get(b, 16, 6), -EINVAL);
    IS(get(b, 16, 7), -EINVAL);
    IS(get(b, 16, 8), -EINVAL);
    IS(get(b, 16, 0x80000000u), -EINVAL);
    IS(get(0, 0, 0), 0);
    IS(get(0, 0, 8), -EINVAL);
    IS(get(0, 16, 0), -EFAULT);
    IS(get((void *)0xffffff8000000000ul, 16, 0), -EFAULT);
    IS(get(b, 1ul << 50, 8), -EINVAL);
    for (size_t n = 1; n < 700; n += 1 + n / 7) {
        memset(b, 0, sizeof b);
        IS(get(b, n, 0), n);
        size_t more = 0;
        for (size_t i = n; i < sizeof b; ++i) more += b[i] != 0;
        OK(more == 0, "%zu bytes: %zu behind them are something else now", n, more);
    }
    /* A buffer that ends too early. */
    IS(get(edge(10), 20, 0), 10);
    IS(get(edge(33), 100, 0), 33);
    IS(get(edge(100), 5000, 0), 100);
    IS(get(edge(4096), 65536, 0), 4096);
    IS(get(edge(0), 1, 0), -EFAULT);
    char *closed = mmap(0, 8192, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    IS(get(closed, 16, 0), -EFAULT);
    mprotect(closed, 4096, PROT_READ | PROT_WRITE);
    IS(get(closed + 4090, 16, 0), 6);
}

/* ---- the devices ---- */
static void devices(void) {
    static const char *const names[] = {"/dev/urandom", "/dev/random"};
    for (int i = 0; i < 2; ++i) {
        const int fd = open(names[i], O_RDWR);
        char b[600], c[600];
        OK(fd >= 0, "%s cannot be opened", names[i]);
        IS(read(fd, b, 600), 600);
        IS(read(fd, c, 600), 600);
        OK(memcmp(b, c, 600), "the same twice");
        IS(read(fd, b, 0), 0);
        IS(read(fd, edge(4096), 65536), 4096);
        IS(read(fd, edge(0), 8), -EFAULT);
        IS(pread(fd, b, 16, 5), 16);
        IS(pwrite(fd, b, 16, 5), 16);
        struct iovec v[3] = {{b, 7}, {c, 0}, {c, 300}};
        IS(readv(fd, v, 3), 307);
        IS(writev(fd, v, 3), 307);
        IS(write(fd, b, 600), 600);
        IS(write(fd, edge(100), 200), 100);
        IS(write(fd, edge(0), 8), -EFAULT);
        IS(lseek(fd, 100, SEEK_SET), 0);
        IS(pread(fd, b, 16, -1), -EINVAL);
        IS(preadv(fd, v, 3, 7), 307);
        IS(pwritev(fd, v, 3, 7), 307);
        struct iovec torn[2] = {{b, 100}, {edge(30), 60}};
        IS(readv(fd, torn, 2), 130);
        IS(writev(fd, torn, 2), 130);
        int n = -1;
        IS(ioctl(fd, 0x80045200 /*RNDGETENTCNT*/, &n), 0);
        OK(n == 256, "%d bits", n);
        struct { int bits, size; char what[32]; } more = {64, 32, "something"};
        IS(ioctl(fd, 0x40085203 /*RNDADDENTROPY*/, &more), 0);
        more.bits = -1;
        IS(ioctl(fd, 0x40085203, &more), -EINVAL);
        n = 5;
        IS(ioctl(fd, 0x40045201 /*RNDADDTOENTCNT*/, &n), 0);
        n = -5;
        IS(ioctl(fd, 0x40045201, &n), -EINVAL);
        IS(ioctl(fd, 0x40045201, 0), -EFAULT);
        IS(ioctl(fd, 0x5207 /*RNDRESEEDCRNG*/, 0), 0);
        IS(ioctl(fd, 0x5204 /*RNDZAPENTCNT*/, 0), 0);
        IS(ioctl(fd, 0x52ff, 0), -EINVAL);
        const pid_t p = fork();
        if (p == 0) {
            if (setgid(1000) || setuid(1000)) _exit(9);
            more.bits = 1;
            int r = ioctl(fd, 0x40085203, &more) == -1 && errno == EPERM ? 0 : 1;
            r |= ioctl(fd, 0x5207, 0) == -1 && errno == EPERM ? 0 : 2;
            r |= ioctl(fd, 0x80045200, &n) == 0 && n == 256 ? 0 : 4;
            r |= write(fd, b, 16) == 16 && read(fd, b, 16) == 16 ? 0 : 8;
            _exit(r);
        }
        int st = -1;
        waitpid(p, &st, 0);
        OK(st == 0, "an ordinary user: %#x", st);
        close(fd);
    }
    char said[80] = "", again[80] = "";
    static const struct { const char *name; int is; } files[] = {{"entropy_avail", 256}, {"poolsize", 256}, {"urandom_min_reseed_secs", 60}, {"write_wakeup_threshold", 256}};
    for (int i = 0; i < 4; ++i) {
        char path[80];
        snprintf(path, sizeof path, "/proc/sys/kernel/random/%s", files[i].name);
        const int fd = open(path, O_RDONLY);
        memset(said, 0, sizeof said);
        (void)!read(fd, said, sizeof said - 1);
        OK(atoi(said) == files[i].is, "%s says %s", files[i].name, said);
        close(fd);
    }
    const char *const ids[] = {"/proc/sys/kernel/random/uuid", "/proc/sys/kernel/random/boot_id"};
    for (int i = 0; i < 2; ++i) {
        for (int k = 0; k < 2; ++k) { const int fd = open(ids[i], O_RDONLY); (void)!read(fd, k ? again : said, 60); close(fd); }
        OK(said[14] == '4' && strlen(said) == 37 && (memcmp(said, again, 37) == 0) == (i == 1), "%s: %s, then %s", ids[i], said, again);
    }
}

/* ---- the other devices without a beginning or an end ---- */
static void others(void) {
    enum { MB = 1 << 20 };
    static char b[70000], none[70000];
    const int zero = open("/dev/zero", O_RDWR), full = open("/dev/full", O_RDWR), null = open("/dev/null", O_RDWR), nr = open("/dev/null", O_RDONLY), nw = open("/dev/null", O_WRONLY);
    const int give[] = {zero, full};
    for (int i = 0; i < 2; ++i) {
        const int fd = give[i];
        memset(b, 1, sizeof b);
        IS(read(fd, b, 69999), 69999);
        OK(!memcmp(b, none, 69999) && b[69999] == 1, "not zeros, or not as many");
        memset(b, 1, sizeof b);
        IS(pread(fd, b + 1, 5000, 1l << 40), 5000);
        OK(b[0] == 1 && !memcmp(b + 1, none, 5000) && b[5001] == 1, "not zeros, or not as many");
        IS(pread(fd, b, 16, -1), -EINVAL);
        struct iovec v[3] = {{b, 7}, {b + 100, 0}, {b + 200, 66000}};
        memset(b, 1, sizeof b);
        IS(readv(fd, v, 3), 66007);
        OK(!memcmp(b, none, 7) && b[7] == 1 && b[199] == 1 && !memcmp(b + 200, none, 66000) && b[66200] == 1, "not zeros, or not there");
        IS(preadv(fd, v, 3, 9), 66007);
        IS(read(fd, edge(4096), 65536), 4096);
        IS(read(fd, edge(100), 200), 100);
        IS(read(fd, edge(0), 8), -EFAULT);
        IS(read(fd, 0, 0), 0);
        struct iovec torn[2] = {{b, 100}, {edge(30), 60}};
        IS(readv(fd, torn, 2), 130);
        IS(lseek(fd, 100, SEEK_SET), 0);
    }
    struct iovec v[2] = {{b, 7}, {b, 300}};
    IS(write(zero, (void *)1, 100), 100);
    IS(pwrite(zero, b, 100, 5), 100);
    IS(writev(zero, v, 2), 307);
    IS(pwritev(null, v, 2, 3), 307);
    IS(write(null, (void *)1, 1ul << 40), -EFAULT);
    IS(write(null, b, 100), 100);
    IS(read(null, b, 100), 0);
    IS(pread(null, b, 100, 7), 0);
    IS(readv(null, v, 2), 0);
    IS(write(full, b, 1), -ENOSPC);
    IS(pwrite(full, b, 1, 9), -ENOSPC);
    IS(writev(full, v, 2), -ENOSPC);
    IS(read(nw, b, 1), -EBADF);
    IS(write(nr, b, 1), -EBADF);
    IS(pread(nw, b, 1, 0), -EBADF);
    IS(writev(nr, v, 2), -EBADF);
    /* One long read of zeros keeps nobody else from the CPU, either. */
    const size_t n = 512ul * MB;
    char *m = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    double *worst = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    pid_t p[16];
    const long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    for (long i = 0; i < cpus && i < 16; ++i) if ((p[i] = fork()) == 0) {
        for (;;) { const double t = now(); usleep(2000); const double late = now() - t - 2; if (late > worst[i]) worst[i] = late; }
    }
    usleep(50000);
    for (long i = 0; i < cpus; ++i) worst[i] = 0;
    const double t = now();
    IS(read(zero, m, n), n);
    const double took = now() - t;
    double late = 0;
    for (long i = 0; i < cpus; ++i) if (worst[i] > late) late = worst[i];
    OK(late < took / 3 + 30, "/dev/zero: it took %.0f ms, and somebody else was served %.0f ms late", took, late);
    printf("    512 MiB of zeros in %.0f ms; others at most %.1f ms late\n", took, late);
    for (long i = 0; i < cpus && i < 16; ++i) kill(p[i], SIGKILL), waitpid(p[i], 0, 0);
    munmap(m, n);
    close(zero), close(full), close(null), close(nr), close(nw);
}

/* ---- can it be told from the clock? ---- */
static int told(const uint8_t *is, int n, uint64_t from, uint64_t to, uint64_t mask) {
    for (uint64_t c = from; c <= to; ++c) {
        uint64_t s = c ^ mask;
        int i = 0;
        for (; i < n; ++i) { s = s * 6364136223846793005u + 1442695040888963407u; if (is[i] != (uint8_t)(s >> 33)) break; }
        if (i == n) return 1;
    }
    return 0;
}
static void clocks(void) {
    int known = 0, of = 0;
    for (int i = 0; i < 200; ++i) {
        uint8_t b[8];
        const uint64_t a = count();
        if (get(b, 8, 0) != 8) break;
        const uint64_t e = count();
        if (e - a > 200000) continue; /* (another program was in between) */
        ++of;
        known += told(b, 8, a, e, 0) || told(b, 8, a, e, 0x9e3779b97f4a7c15u);
    }
    OK(of > 20 && known == 0, "getrandom(): %d of %d answers can be worked out from the time", known, of);
    const int fd = open("/dev/urandom", O_RDONLY);
    known = of = 0;
    for (int i = 0; i < 200; ++i) {
        uint8_t b[8];
        const uint64_t a = count();
        if (read(fd, b, 8) != 8) break;
        const uint64_t e = count();
        if (e - a > 200000) continue;
        ++of;
        known += told(b, 8, a, e, 0) || told(b, 8, a, e, 0x9e3779b97f4a7c15u);
    }
    OK(of > 20 && known == 0, "/dev/urandom: %d of %d answers can be worked out from the time", known, of);
    uint64_t guard;
    memcpy(&guard, (void *)getauxval(AT_RANDOM), sizeof guard);
    OK(count() - guard > 600 * second(), "what the C library guards its stack with is the time at which the program began");
}

/* ---- even ---- */
static void even(void) {
    enum { N = 1 << 20 };
    uint8_t *b = malloc(N);
    for (int way = 0; way < 2; ++way) {
        long at = 0;
        if (way == 0) at = get(b, N, 0);
        else for (long r; at < N && (r = get(b + at, N - at < 13 ? (size_t)(N - at) : 13, 0)) > 0;) at += r;
        OK(at == N, "%ld bytes", at);
        long of[256] = {0}, ones = 0, runs = 0, pairs = 0;
        for (int i = 0; i < N; ++i) { ++of[b[i]]; ones += __builtin_popcount(b[i]); runs += __builtin_popcount(b[i] ^ (uint8_t)(b[i] >> 1 | (i + 1 < N ? b[i + 1] : 0) << 7)); pairs += i && b[i] == b[i - 1]; }
        double chi = 0;
        for (int i = 0; i < 256; ++i) chi += (of[i] - N / 256.0) * (of[i] - N / 256.0) / (N / 256.0);
        /* (Each of these is wrong once in about 10^9 times.) */
        OK(chi > 135 && chi < 410, "bytes: chi-square %.1f of 255", chi);
        OK(labs(ones - 4L * N) < 6 * 1449, "%ld of %d bits are ones", ones, 8 * N);
        OK(labs(runs - 4L * N) < 6 * 1449, "%ld of %d bits are followed by another", runs, 8 * N);
        OK(labs(pairs - N / 256) < 6 * 64, "%ld times the same byte twice, of %d", pairs, N);
    }
    free(b);
}

/* ---- apart ---- */
enum { WHO = 8, EACH = 1500 };
static uint64_t (*all)[2];
static int by_bytes(const void *a, const void *b) { return memcmp(a, b, 16); }
static int twice(int n) {
    qsort(all, (size_t)n, 16, by_bytes);
    int t = 0;
    for (int i = 1; i < n; ++i) t += !memcmp(all[i], all[i - 1], 16);
    return t;
}
static volatile int *go;
static void take(int who) { while (!*go) sched_yield(); for (int i = 0; i < EACH; ++i) if (get(all[who * EACH + i], 16, 0) != 16) return; }
static void *thread(void *a) { take((int)(long)a); return 0; }
static void apart(void) {
    all = mmap(0, WHO * EACH * 16, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    go = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    for (int i = 0; i < WHO; ++i) if (fork() == 0) { alarm(60); take(i); _exit(0); }
    *go = 1;
    int st, bad = 0;
    while (wait(&st) > 0) bad |= st;
    OK(bad == 0 && twice(WHO * EACH) == 0, "processes: %d answers have come twice (status %d)", twice(WHO * EACH), bad);
    *go = 0;
    memset(all, 0, WHO * EACH * 16);
    pthread_t t[WHO];
    for (long i = 0; i < WHO; ++i) pthread_create(&t[i], 0, thread, (void *)i);
    *go = 1;
    for (int i = 0; i < WHO; ++i) pthread_join(t[i], 0);
    OK(twice(WHO * EACH) == 0, "threads: %d answers have come twice", twice(WHO * EACH));
}

/* ---- where a program lies ---- */
struct Where { uint64_t guard[2], stack, heap, map, code; };
static int here(int fd) { /* (what the program says that was started for that) */
    struct Where w;
    memcpy(w.guard, (void *)getauxval(AT_RANDOM), 16);
    w.stack = (uint64_t)&w;
    w.heap = (uint64_t)syscall(SYS_brk, 0);
    w.map = (uint64_t)mmap(0, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    w.code = getauxval(AT_PHDR);
    return write(fd, &w, sizeof w) == sizeof w ? 0 : 1;
}
static const char *self;
static int places(struct Where *w, int n, int fixed) {
    int p[2], got = 0;
    if (pipe(p)) return 0;
    for (int i = 0; i < n; ++i) {
        const pid_t k = fork();
        if (k == 0) {
            char num[12];
            snprintf(num, sizeof num, "%d", p[1]);
            if (fixed) personality(ADDR_NO_RANDOMIZE);
            execl(self, self, "where", num, (char *)0);
            _exit(127);
        }
        int st;
        waitpid(k, &st, 0);
        if (st == 0) got += read(p[0], &w[i], sizeof *w) == sizeof *w;
    }
    close(p[0]), close(p[1]);
    return got;
}
#define SPREAD(field) ({ uint64_t lo_ = ~0ul, hi_ = 0; for (int i_ = 0; i_ < N; ++i_) { if (w[i_].field < lo_) lo_ = w[i_].field; if (w[i_].field > hi_) hi_ = w[i_].field; } hi_ - lo_; })
static void set_randomizes(const char *v) { const int fd = open("/proc/sys/kernel/randomize_va_space", O_WRONLY); (void)!write(fd, v, 1); close(fd); }
static int randomizes(void) { char b[8] = ""; const int fd = open("/proc/sys/kernel/randomize_va_space", O_RDONLY); (void)!read(fd, b, 7); close(fd); return b[0] ? atoi(b) : -1; }
static void lies(void) {
    enum { N = 24, MB = 1 << 20 };
    struct Where w[N];
    IS(places(w, N, 0), N);
    int same = 0;
    for (int i = 0; i < N; ++i) for (int k = 0; k < i; ++k) same += !memcmp(w[i].guard, w[k].guard, 16) || w[i].map == w[k].map || w[i].stack == w[k].stack || w[i].heap == w[k].heap;
    /* (Two of 24 in one of 2^18 places three times over: 3 in 1000.) */
    OK(same <= 1, "%d times two of them had something in the same place", same);
    /* (All within a quarter of the room, by chance: once in 10^12 times.) */
    OK(SPREAD(stack) > 256ul * MB, "the stacks of %d programs lie within %lu MiB", N, SPREAD(stack) / MB);
    OK(SPREAD(map) > 256ul * MB, "the mappings of %d programs lie within %lu MiB", N, SPREAD(map) / MB);
    OK(SPREAD(heap) > 256ul * MB, "the heaps of %d programs lie within %lu MiB", N, SPREAD(heap) / MB);
    IS(places(w, 6, 1), 6);
    for (int i = 1; i < 6; ++i) OK(w[i].stack == w[0].stack && w[i].map == w[0].map && w[i].heap == w[0].heap && memcmp(w[i].guard, w[0].guard, 16), "ADDR_NO_RANDOMIZE: it lies somewhere else, or its guard is the same");
    IS(randomizes(), 2);
    set_randomizes("0");
    IS(randomizes(), 0);
    IS(places(w, 6, 0), 6);
    for (int i = 1; i < 6; ++i) OK(w[i].stack == w[0].stack && w[i].map == w[0].map && w[i].heap == w[0].heap, "randomize_va_space 0: it lies somewhere else");
    set_randomizes("1");
    IS(places(w, 6, 0), 6);
    int moved = 0;
    for (int i = 1; i < 6; ++i) { moved += w[i].stack != w[0].stack && w[i].map != w[0].map; OK(w[i].heap - w[i].code == w[0].heap - w[0].code, "randomize_va_space 1: the heap is not where the program ends"); }
    OK(moved >= 4, "randomize_va_space 1: %d of 5 lie somewhere else", moved);
    set_randomizes("3");
    IS(randomizes(), 1);
    set_randomizes("2");
    IS(randomizes(), 2);
}

/* ---- very many ---- */
static volatile sig_atomic_t rang;
static void ring(int s) { (void)s; ++rang; }
static void many(void) {
    enum { MB = 1 << 20 };
    const size_t n = 96ul * MB;
    char *b = mmap(0, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    double *worst = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    /* Somebody who sleeps for 2 ms again and again, on the same CPUs, one for each. */
    const long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    pid_t p[16];
    for (long i = 0; i < cpus && i < 16; ++i) if ((p[i] = fork()) == 0) {
        for (;;) { const double t = now(); usleep(2000); const double late = now() - t - 2; if (late > worst[i]) worst[i] = late; }
    }
    usleep(100000);
    for (long i = 0; i < cpus; ++i) worst[i] = 0;
    const double t = now();
    IS(get(b, n, 0), n);
    const double took = now() - t;
    double late = 0;
    for (long i = 0; i < cpus; ++i) if (worst[i] > late) late = worst[i];
    /* (As long as a call holds a CPU nobody else is served there: with the whole of it in one go that is the time that it takes.) */
    OK(late < took / 3 + 30, "it took %.0f ms, and somebody else was served %.0f ms late", took, late);
    printf("    96 MiB in %.0f ms; others at most %.1f ms late\n", took, late);
    for (long i = 0; i < cpus && i < 16; ++i) kill(p[i], SIGKILL), waitpid(p[i], 0, 0);
    int zero = 0;
    for (size_t i = 0; i < n; i += 4096) zero += !*(uint64_t *)(b + i);
    OK(zero == 0, "%d pages have nothing in them", zero);
    /* A signal ends it, and says how much there is by then. */
    struct sigaction s = {.sa_handler = ring, .sa_flags = SA_RESTART};
    sigaction(SIGALRM, &s, 0);
    int cut = 0;
    for (int i = 0; i < 8; ++i) {
        memset(b, 0, n);
        rang = 0;
        ualarm((useconds_t)(took * 1000 / 4), 0);
        const long r = get(b, n, 0);
        ualarm(0, 0);
        OK(r >= 256 && r <= (long)n, "%ld", r);
        if (r < (long)n) {
            ++cut;
            size_t more = 0;
            for (size_t k = (size_t)r; k < n && k < (size_t)r + 65536; ++k) more += b[k] != 0;
            OK(more == 0, "it says %ld, and %zu bytes behind that are something else, too", r, more);
        }
    }
    OK(cut >= 5, "a signal has ended it %d of 8 times", cut);
    const pid_t k = fork();
    if (k == 0) { for (;;) (void)get(b, n, 0); }
    usleep(20000);
    const double at = now();
    kill(k, SIGKILL);
    waitpid(k, 0, 0);
    OK(now() - at < took / 2 + 60, "whoever is killed in the middle of it goes only after %.0f ms", now() - at);
    munmap(b, n);
}

static const struct { const char *name; void (*f)(void); } all_groups[] = {{"asked", asked}, {"devices", devices}, {"others", others}, {"clocks", clocks}, {"even", even}, {"apart", apart}, {"lies", lies}, {"many", many}};
int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "where")) return here(atoi(argv[2]));
    self = "/proc/self/exe";
    setvbuf(stdout, 0, _IOLBF, 0);
    for (unsigned i = 0; i < sizeof all_groups / sizeof *all_groups; ++i) {
        if (argc > 1 && strcmp(argv[1], all_groups[i].name)) continue;
        const int before = wrong, first = cases;
        const double t = now();
        alarm(200);
        all_groups[i].f();
        ++groups;
        bad_groups += wrong != before;
        printf("  %-8s %3d cases, wrong %d, %.0f ms\n", all_groups[i].name, cases - first, wrong - before, now() - t);
    }
    printf("CHANCE %s cases=%d wrong=%d (groups %d wrong %d)\n", wrong ? "FAIL" : "PASS", cases, wrong, groups, bad_groups);
    return wrong != 0;
}
