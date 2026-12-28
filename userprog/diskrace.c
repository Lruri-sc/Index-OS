/* The disk while several processes use it at the same time.
 *   reads    a file is read from the disk while others ask statfs() and fstatfs():
 *            both the bytes and the numbers are right
 *   writes   blocks of it are written meanwhile: they arrive, and nothing else changes
 *   names    files are made, renamed and removed meanwhile (the harness runs e2fsck
 *            on the disk afterwards)
 *   links    an absolute link leads a process in a chroot to its own file, and one
 *            outside to the one there
 *   mapped   a shared mapping of a file in memory is written back while others make
 *            the file longer
 *   diskrace [part of a name] [seconds of a case]
 * On one CPU none of it can go wrong. Success marker: DISKRACE PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { BLK = 1024, MB = 1024 * 1024, ASKERS = 3 };
/* The kernel keeps 8192 blocks of the disk in memory, block n in place n % 8192. The file
 * is longer than that: what is read at its two ends takes the place of one another. */
enum { FILE_MB = 10, ENDS = 1 * MB, FAR = 8 * MB };
static const char big[] = "/diskrace.dat";
static int seconds = 3;
static int cases, wrong;
static struct shared {
    volatile int stop;
    volatile unsigned asked, bad_numbers, others, bad_others;
} *sh;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static void check(const char *what, int ok, const char *why, unsigned a, unsigned b) {
    cases++;
    if (!ok) wrong++;
    printf("%-5s %s (%s %u of %u)\n", ok ? "ok" : "WRONG", what, why, a, b);
    fflush(stdout);
}
static void fill(uint32_t *w, uint32_t block, uint32_t gen) {
    for (uint32_t i = 0; i < BLK / 4; i++) w[i] = block * 2654435761u + i * 40503u + gen * 97u;
}
static int right(const uint32_t *w, uint32_t block, uint32_t gen) {
    for (uint32_t i = 0; i < BLK / 4; i++)
        if (w[i] != block * 2654435761u + i * 40503u + gen * 97u) return 0;
    return 1;
}
static uint32_t gens[ENDS / BLK]; /* what the blocks at the beginning hold */

/* Blocks [from, from + ENDS) of the file: how many are wrong? */
static unsigned look(int fd, uint32_t from) {
    static uint32_t buf[16 * BLK / 4];
    unsigned bad = 0;
    for (uint32_t at = 0; at < ENDS; at += sizeof buf) {
        if (pread(fd, buf, sizeof buf, from + at) != (ssize_t)sizeof buf) { bad += 16; continue; }
        for (uint32_t k = 0; k < 16; k++) {
            const uint32_t b = (from + at) / BLK + k;
            bad += !right(buf + k * (BLK / 4), b, b < ENDS / BLK ? gens[b] : 0);
        }
    }
    return bad;
}

static struct statfs want;
/* Asks until told to stop. Nobody takes or gives a block of the disk meanwhile, unless `loose`. */
static void ask(int k, int loose) {
    const int fd = open(big, O_RDONLY);
    unsigned n = 0, bad = 0;
    while (!sh->stop) {
        struct statfs s;
        memset(&s, 0x55, sizeof s);
        const int r = (n + k) % 2 ? statfs("/bin", &s) : fstatfs(fd, &s);
        n++;
        bad += r != 0 || s.f_blocks != want.f_blocks || s.f_files != want.f_files || s.f_bsize != want.f_bsize ||
               (!loose && (s.f_bfree != want.f_bfree || s.f_ffree != want.f_ffree)) || s.f_bfree > want.f_blocks;
    }
    __atomic_fetch_add(&sh->asked, n, __ATOMIC_SEQ_CST);
    __atomic_fetch_add(&sh->bad_numbers, bad, __ATOMIC_SEQ_CST);
    _exit(0);
}
static pid_t kids[8];
static int nkids;
static void begin(void) { memset(sh, 0, sizeof *sh); nkids = 0; }
static int child(void) {
    fflush(stdout);
    const pid_t p = fork();
    if (p < 0) { perror("fork"); exit(2); }
    if (p) kids[nkids++] = p;
    return p == 0;
}
static void end(void) {
    sh->stop = 1;
    for (int i = 0; i < nkids; i++) {
        int st = 0;
        waitpid(kids[i], &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st)) { printf("    process %d ended with %#x\n", i, st); wrong++; }
    }
}
static void askers(int loose) {
    statfs("/bin", &want);
    for (int k = 0; k < ASKERS; k++)
        if (child()) ask(k, loose);
}

static void reads(int fd) {
    begin();
    askers(0);
    unsigned bad = 0, n = 0;
    for (const double t = now() + seconds; now() < t;) {
        bad += look(fd, 0) + look(fd, FAR);
        n += 2 * (ENDS / BLK);
    }
    end();
    check("reads: what was read from the disk", !bad, "wrong blocks", bad, n);
    check("reads: what statfs() said meanwhile", !sh->bad_numbers, "wrong answers", sh->bad_numbers, sh->asked);
}

static void writes(int fd) {
    begin();
    askers(0);
    static uint32_t buf[BLK / 4];
    unsigned n = 0, refused = 0;
    uint32_t seed = 12345;
    for (const double t = now() + seconds; now() < t; n++) {
        const uint32_t b = (seed = seed * 1103515245 + 12345) / 65536 % (ENDS / BLK);
        fill(buf, b, gens[b] + 1);
        if (pwrite(fd, buf, BLK, (off_t)b * BLK) == BLK) gens[b]++;
        else refused++;
    }
    end();
    check("writes: written", !refused, "refused", refused, n);
    const unsigned far = look(fd, FAR), bad = look(fd, 0); /* (in this order: from the disk) */
    check("writes: what is on the disk then", !bad && !far, "wrong blocks", bad + far, 2 * ENDS / BLK);
    check("writes: what statfs() said meanwhile", !sh->bad_numbers, "wrong answers", sh->bad_numbers, sh->asked);
}

static void names(int fd) {
    begin();
    askers(1);
    if (child()) { /* somebody who reads, so that not all of it is in memory */
        unsigned bad = 0, n = 0;
        while (!sh->stop) { bad += look(fd, 0) + look(fd, FAR); n += 2 * (ENDS / BLK); }
        sh->others = n;
        sh->bad_others = bad;
        _exit(0);
    }
    unsigned n = 0, bad = 0;
    static uint32_t out[5 * BLK / 4], in[5 * BLK / 4];
    mkdir("/diskrace.d", 0755);
    for (const double t = now() + seconds; now() < t; n++) {
        char a[64], b[64];
        snprintf(a, sizeof a, "/diskrace.d/a%u", n % 7);
        snprintf(b, sizeof b, "/diskrace.d/b%u", n % 5);
        for (int k = 0; k < 5; k++) fill(out + k * (BLK / 4), k, n);
        const int f = open(a, O_RDWR | O_CREAT | O_TRUNC, 0644);
        int ok = f >= 0 && write(f, out, sizeof out) == (ssize_t)sizeof out;
        if (f >= 0) close(f);
        ok = ok && rename(a, b) == 0;
        const int g = open(b, O_RDONLY);
        ok = ok && g >= 0 && read(g, in, sizeof in) == (ssize_t)sizeof in && !memcmp(in, out, sizeof in);
        if (g >= 0) close(g);
        if (n % 3 == 0) ok = ok && unlink(b) == 0;
        bad += !ok;
    }
    for (int k = 0; k < 7; k++) {
        char a[64];
        snprintf(a, sizeof a, "/diskrace.d/%c%u", k < 5 ? 'b' : 'a', k);
        unlink(a);
    }
    const int empty = rmdir("/diskrace.d") == 0;
    end();
    check("names: files made, renamed and removed", !bad && empty, "failed", bad, n);
    check("names: what was read from the disk meanwhile", !sh->bad_others, "wrong blocks", sh->bad_others, sh->others);
    check("names: what statfs() said meanwhile", !sh->bad_numbers, "wrong answers", sh->bad_numbers, sh->asked);
}

static void put(const char *path, const char *text) {
    const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, text, strlen(text)) != (ssize_t)strlen(text)) perror(path);
    close(fd);
}
static void follow(const char *path, const char *text) {
    unsigned n = 0, bad = 0;
    while (!sh->stop) {
        char got[16] = "";
        const int fd = open(path, O_RDONLY);
        if (fd < 0 || read(fd, got, sizeof got - 1) < 0 || strcmp(got, text)) bad++;
        if (fd >= 0) close(fd);
        n++;
    }
    __atomic_fetch_add(&sh->others, n, __ATOMIC_SEQ_CST);
    __atomic_fetch_add(&sh->bad_others, bad, __ATOMIC_SEQ_CST);
    _exit(0);
}
static void links(void) {
    begin();
    /* (The link is in the middle of the path: a last one is followed by another part of the kernel.) */
    mkdir("/drjail", 0755);
    mkdir("/drjail/drdir", 0755);
    mkdir("/drdir", 0755);
    put("/drjail/drdir/word", "inside");
    put("/drdir/word", "outside");
    symlink("/drdir", "/drjail/drlink");
    symlink("/drdir", "/drlink");
    for (int k = 0; k < 2; k++) {
        if (child()) {
            if (chroot("/drjail") || chdir("/")) _exit(3);
            follow("/drlink/word", "inside");
        }
        if (child()) follow("/drlink/word", "outside");
    }
    sleep(seconds);
    end();
    check("links: absolute ones in a chroot and outside of it", !sh->bad_others, "led elsewhere", sh->bad_others, sh->others);
    unlink("/drjail/drlink");
    unlink("/drjail/drdir/word");
    rmdir("/drjail/drdir");
    rmdir("/drjail");
    unlink("/drlink");
    unlink("/drdir/word");
    rmdir("/drdir");
}

static void mapped(void) {
    begin();
    const char *path = "/tmp/diskrace.map";
    unlink(path);
    const int fd = open(path, O_RDWR | O_CREAT, 0644);
    char page[4096] = "";
    if (fd < 0 || write(fd, page, sizeof page) != (ssize_t)sizeof page) { perror(path); wrong++; return; }
    volatile uint32_t *map = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) { perror("mmap"); wrong++; return; }
    for (int k = 0; k < 2; k++)
        if (child()) { /* makes it longer until it has 512 KiB, and short again */
            const int f = open(path, O_WRONLY | O_APPEND);
            static char more[3000];
            unsigned n = 0, bad = 0;
            memset(more, 'x', sizeof more);
            for (; !sh->stop; n++) {
                struct stat st;
                bad += write(f, more, sizeof more) != (ssize_t)sizeof more;
                if (!fstat(f, &st) && st.st_size > 512 * 1024) bad += ftruncate(f, 4096) != 0;
            }
            __atomic_fetch_add(&sh->others, n, __ATOMIC_SEQ_CST);
            __atomic_fetch_add(&sh->bad_others, bad, __ATOMIC_SEQ_CST);
            _exit(0);
        }
    if (child()) { /* somebody else's files in the same memory */
        static uint32_t out[4 * BLK / 4], in[4 * BLK / 4];
        unsigned n = 0, bad = 0;
        for (; !sh->stop; n++) {
            char a[64];
            snprintf(a, sizeof a, "/tmp/diskrace.%u", n % 9);
            for (int k = 0; k < 4; k++) fill(out + k * (BLK / 4), k, n);
            const int f = open(a, O_RDWR | O_CREAT | O_TRUNC, 0644);
            int ok = f >= 0 && write(f, out, sizeof out) == (ssize_t)sizeof out;
            for (int k = 0; ok && k < 4; k++) ok = pread(f, in, sizeof in, 0) == (ssize_t)sizeof in && !memcmp(in, out, sizeof in);
            if (f >= 0) close(f);
            if (n % 4 == 0) unlink(a);
            bad += !ok;
        }
        for (int k = 0; k < 9; k++) {
            char a[64];
            snprintf(a, sizeof a, "/tmp/diskrace.%d", k);
            unlink(a);
        }
        sh->asked = n;
        sh->bad_numbers = bad;
        _exit(0);
    }
    unsigned n = 0, bad = 0;
    for (const double t = now() + seconds; now() < t; n++) {
        uint32_t got = 0;
        *map = n + 1;
        if (msync((void *)map, 4096, MS_SYNC) || pread(fd, &got, 4, 0) != 4 || got != n + 1) bad++;
    }
    end();
    munmap((void *)map, 4096);
    close(fd);
    unlink(path);
    check("mapped: written back while the file grew", !bad, "lost", bad, n);
    check("mapped: the file made longer meanwhile", !sh->bad_others, "failed", sh->bad_others, sh->others);
    check("mapped: files of somebody else", !sh->bad_numbers, "wrong", sh->bad_numbers, sh->asked);
}

int main(int argc, char **argv) {
    const char *only = argc > 1 ? argv[1] : "";
    if (argc > 2) seconds = atoi(argv[2]);
    setvbuf(stdout, 0, _IOLBF, 0);
    sh = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) { perror("mmap"); return 2; }
    int fd = -1;
    if (strstr("reads writes names", only)) {
        unlink(big);
        fd = open(big, O_RDWR | O_CREAT, 0644);
        static uint32_t buf[64 * BLK / 4];
        for (uint32_t b = 0; b < FILE_MB * MB / BLK; b += 64) {
            for (uint32_t k = 0; k < 64; k++) fill(buf + k * (BLK / 4), b + k, 0);
            if (write(fd, buf, sizeof buf) != (ssize_t)sizeof buf) { perror(big); return 2; }
        }
        const unsigned far = look(fd, FAR), near = look(fd, 0);
        check("alone: the file as it was written", !far && !near, "wrong blocks", far + near, 2 * ENDS / BLK);
    }
    if (strstr("reads", only)) reads(fd);
    if (strstr("writes", only)) writes(fd);
    if (strstr("names", only)) names(fd);
    if (fd >= 0) { close(fd); unlink(big); }
    if (strstr("links", only)) links();
    if (strstr("mapped", only)) mapped();
    printf("DISKRACE %s cases=%d wrong=%d\n", wrong ? "FAIL" : "PASS", cases, wrong);
    return wrong != 0;
}
