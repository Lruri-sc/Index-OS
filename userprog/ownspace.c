// ownspace: a process has its addresses to itself, all of them, on whichever core it runs ([AIM]).
//
// What a core remembers about an address space (its TLB) is kept when it goes on to another
// task. So whatever is unmapped, protected, moved or copied has to be forgotten by every core
// there and then, and a new process may not find anything of an ended one's. QEMU's emulated
// cores forget at every switch whatever they are told; a real core shows the mistakes.
//
//   ownspace [part of a name]     the cases whose name has it
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE 4096ul
#define X 0x20000000ul // where the cases below put their pages

static int cases, wrong;
static const char *only;
static void said(const char *name, int bad, const char *why) {
    ++cases;
    if (bad) ++wrong;
    printf("  %-52s %s%s%s\n", name, bad ? "WRONG" : "ok", bad && why[0] ? ": " : "", bad ? why : "");
    fflush(stdout);
}

// ---- a look at an address that may have nothing
static __thread sigjmp_buf back;
static __thread volatile int looking, code;
static void on_segv(int sig, siginfo_t *si, void *ctx) {
    (void)ctx;
    if (!looking) {
        signal(sig, SIG_DFL);
        raise(sig);
        return;
    }
    code = si->si_code;
    siglongjmp(back, 1);
}
static int peek(uintptr_t at, uint32_t *what) { // 0, or the reason it cannot be read
    looking = 1;
    if (sigsetjmp(back, 0) == 0) {
        *what = *(volatile uint32_t *)at;
        code = 0;
    }
    looking = 0;
    return code;
}
static int poke(uintptr_t at, uint32_t what) {
    looking = 1;
    if (sigsetjmp(back, 0) == 0) {
        *(volatile uint32_t *)at = what;
        code = 0;
    }
    looking = 0;
    return code;
}
static void *map(uintptr_t at, size_t len) {
    return mmap((void *)at, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
}
static void *shared(size_t len) {
    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); exit(2); }
    return p;
}

// ---- 1: the addresses from 1 GiB to 2 GiB are the process's as well
static char why[200];
static int hold(uintptr_t at, size_t len) { // maps it, fills it, reads it again; 1 = something is wrong
    void *p = map(at, len);
    if (p == MAP_FAILED) { snprintf(why, sizeof why, "mmap at %#lx: %s", at, strerror(errno)); return 1; }
    for (uintptr_t a = at; a < at + len; a += PAGE) {
        uint32_t was = 1;
        const int r = peek(a, &was);
        if (r != 0 || was != 0) { snprintf(why, sizeof why, "%#lx fresh: signal code %d, holds %#x", a, r, was); return 1; }
        if (poke(a, (uint32_t)(a >> 12) ^ 0x5a5a0000u) != 0) { snprintf(why, sizeof why, "%#lx cannot be written", a); return 1; }
    }
    for (int i = 0; i < 50; ++i) getppid(); // the kernel is about, and leaves them alone
    sched_yield();
    for (uintptr_t a = at; a < at + len; a += PAGE)
        if (*(volatile uint32_t *)a != ((uint32_t)(a >> 12) ^ 0x5a5a0000u)) { snprintf(why, sizeof why, "%#lx has changed", a); return 1; }
    return 0;
}
static int gone(uintptr_t at, size_t len) {
    if (munmap((void *)at, len) != 0) { snprintf(why, sizeof why, "munmap at %#lx: %s", at, strerror(errno)); return 1; }
    for (uintptr_t a = at; a < at + len; a += PAGE) {
        uint32_t v;
        const int r = peek(a, &v);
        if (r != SEGV_MAPERR) { snprintf(why, sizeof why, "%#lx after munmap: signal code %d", a, r); return 1; }
    }
    return 0;
}
static void low_part(void) {
    static const struct { const char *name; uintptr_t at; size_t pages; } kinds[] = {
        {"1 GiB: its first pages", 0x40000000ul, 3},
        {"1 GiB: where the kernel's image lies in memory", 0x40080000ul, 300},
        {"1 GiB: its last page", 0x7ffff000ul, 1},
        {"1 GiB: across its beginning", 0x3fffe000ul, 4},
        {"1 GiB: across its end", 0x7fffe000ul, 4},
    };
    for (unsigned i = 0; i < sizeof kinds / sizeof kinds[0]; ++i) {
        why[0] = 0;
        const int bad = hold(kinds[i].at, kinds[i].pages * PAGE) || gone(kinds[i].at, kinds[i].pages * PAGE);
        said(kinds[i].name, bad, why);
    }
    why[0] = 0;
    char *p = map(0x50000000ul, 2 * PAGE);
    int bad = p == MAP_FAILED;
    if (bad) snprintf(why, sizeof why, "mmap: %s", strerror(errno));
    if (!bad) {
        strcpy(p, "parent");
        const pid_t c = fork();
        if (c == 0) {
            if (strcmp(p, "parent") != 0) _exit(1);
            strcpy(p, "child");
            sched_yield();
            _exit(strcmp(p, "child") != 0 ? 2 : 0);
        }
        int st = 0;
        waitpid(c, &st, 0);
        bad = st != 0 || strcmp(p, "parent") != 0;
        if (bad) snprintf(why, sizeof why, "child's status %#x, the parent's page says \"%.10s\"", st, p);
    }
    said("1 GiB: a fork copies it when it is written", bad, why);

    why[0] = 0;
    bad = p == MAP_FAILED;
    if (bad) snprintf(why, sizeof why, "nothing mapped");
    if (!bad) {
        const int f = open("/bin/busybox", O_RDONLY);
        const ssize_t n = read(f, p, 2 * PAGE);
        close(f);
        int fds[2];
        char here[16] = {0};
        bad = n != (ssize_t)(2 * PAGE) || memcmp(p, "\177ELF", 4) != 0 || pipe(fds) != 0 || write(fds[1], p, 16) != 16 ||
              read(fds[0], here, 16) != 16 || memcmp(here, p, 16) != 0;
        if (bad) snprintf(why, sizeof why, "read() gave %zd", n);
        close(fds[0]);
        close(fds[1]);
    }
    said("1 GiB: system calls read and write there", bad, why);

    why[0] = 0;
    char *q = mmap((void *)0x60000000ul, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    bad = q != (char *)0x60000000ul;
    if (bad) snprintf(why, sizeof why, "asked for 0x60000000, got %p", (void *)q);
    said("1 GiB: a wish for a place there is granted", bad, why);
    why[0] = 0;
    if (q != MAP_FAILED) {
        strcpy(q, "moved");
        char *m = mremap(q, 4 * PAGE, 8 * PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, (void *)0x70000000ul);
        uint32_t v;
        bad = m != (char *)0x70000000ul || strcmp(m, "moved") != 0 || (q != m && peek((uintptr_t)q, &v) != SEGV_MAPERR);
        if (bad) snprintf(why, sizeof why, "mremap() gave %p: %s", (void *)m, m == MAP_FAILED ? strerror(errno) : "wrong contents");
        if (m != MAP_FAILED) munmap(m, 8 * PAGE);
    }
    said("1 GiB: mremap() moves something there", bad, why);
    if (p != MAP_FAILED) munmap(p, 2 * PAGE);
}

// ---- 2: many processes, the same addresses, other contents
static void same_addresses(void) {
    enum { kMen = 12, kPages = 16, kRounds = 300 };
    atomic_int *bad = shared(PAGE);
    pid_t men[kMen];
    for (uint32_t id = 0; id < kMen; ++id) {
        men[id] = fork();
        if (men[id] != 0) continue;
        alarm(200);
        if (map(X, kPages * PAGE) == MAP_FAILED) _exit(1);
        uint32_t now[kPages] = {0};
        for (uint32_t r = 1; r <= kRounds; ++r) {
            for (uint32_t i = 0; i < kPages; ++i) {
                const uint32_t is = *(volatile uint32_t *)(X + i * PAGE);
                if (is != now[i]) {
                    if (atomic_fetch_add(&bad[0], 1) == 0) { atomic_store(&bad[1], (int)is); atomic_store(&bad[2], (int)now[i]); atomic_store(&bad[3], (int)r); }
                }
                now[i] = id << 24 | r << 8 | i;
                *(volatile uint32_t *)(X + i * PAGE) = now[i];
            }
            const uint32_t i = r % kPages;
            if (r % 7 == 0) { // one page goes, and a fresh one comes
                munmap((void *)(X + i * PAGE), PAGE);
                map(X + i * PAGE, PAGE);
                now[i] = 0;
            } else if (r % 7 == 3) { // one that may not be written for a moment
                mprotect((void *)(X + i * PAGE), PAGE, PROT_READ);
                if (poke(X + i * PAGE, 1) != SEGV_ACCERR) atomic_fetch_add(&bad[4], 1);
                mprotect((void *)(X + i * PAGE), PAGE, PROT_READ | PROT_WRITE);
            }
            sched_yield();
        }
        _exit(0);
    }
    int st, ended = 0;
    for (int i = 0; i < kMen; ++i)
        if (waitpid(men[i], &st, 0) == men[i] && st == 0) ++ended;
    snprintf(why, sizeof why, "%d of %d ended well; %d times not what was written (first: %#x for %#x in round %d); %d writes to a read-only page went through",
             ended, kMen, bad[0], (unsigned)bad[1], (unsigned)bad[2], bad[3], bad[4]);
    said("the same addresses in 12 processes", ended != kMen || bad[0] != 0 || bad[4] != 0, why);
    munmap(bad, PAGE);
}

// ---- 3: a new process finds nothing of an ended one's
static void one_after_another(void) {
    enum { kLines = 3, kEach = 150 };
    atomic_int *bad = shared(PAGE);
    pid_t lines[kLines];
    for (int l = 0; l < kLines; ++l) {
        lines[l] = fork();
        if (lines[l] != 0) continue;
        alarm(200);
        for (int i = 0; i < kEach; ++i) {
            const pid_t c = fork();
            if (c == 0) {
                uint32_t v = 0;
                for (int k = 0; k < 4; ++k)
                    if (peek(X + k * PAGE, &v) != SEGV_MAPERR) { atomic_fetch_add(&bad[0], 1); atomic_store(&bad[1], (int)v); }
                if (map(X, 4 * PAGE) == MAP_FAILED) _exit(1);
                for (int k = 0; k < 4; ++k) {
                    if (peek(X + k * PAGE, &v) != 0 || v != 0) { atomic_fetch_add(&bad[2], 1); atomic_store(&bad[1], (int)v); }
                    *(volatile uint32_t *)(X + k * PAGE) = 0xabc00000u | (uint32_t)getpid();
                }
                _exit(0);
            }
            int st = 1;
            if (c < 0 || waitpid(c, &st, 0) != c || st != 0) atomic_fetch_add(&bad[3], 1);
        }
        _exit(0);
    }
    for (int l = 0; l < kLines; ++l) waitpid(lines[l], NULL, 0);
    snprintf(why, sizeof why, "of %d: %d times a page where nothing is mapped, %d times a fresh page with something in it (%#x), %d did not end well",
             kLines * kEach, bad[0], bad[2], (unsigned)bad[1], bad[3]);
    said("450 processes, one after another in three lines", bad[0] != 0 || bad[2] != 0 || bad[3] != 0, why);
    munmap(bad, PAGE);
}

// ---- 4: after a fork the parent's threads do not write into the child's page
static atomic_int stop;
static void *count_up(void *arg) {
    volatile uint32_t *at = arg;
    while (!atomic_load(&stop)) {
        for (int i = 0; i < 200; ++i) ++*at;
        sched_yield();
    }
    return NULL;
}
static void fork_under_writers(void) {
    enum { kWriters = 3, kForks = 40 };
    volatile uint32_t *page = map(X, PAGE);
    pthread_t t[kWriters];
    atomic_store(&stop, 0);
    for (int i = 0; i < kWriters; ++i) pthread_create(&t[i], NULL, count_up, (void *)&page[i * 16]);
    int moved = 0, ended = 0;
    for (int f = 0; f < kForks; ++f) {
        const pid_t c = fork();
        if (c == 0) {
            uint32_t first[kWriters];
            for (int i = 0; i < kWriters; ++i) first[i] = page[i * 16];
            for (int k = 0; k < 12; ++k) {
                sched_yield();
                for (int i = 0; i < kWriters; ++i)
                    if (page[i * 16] != first[i]) _exit(3);
            }
            page[0] = 0xffffffffu; // the parent must not see this one either
            _exit(0);
        }
        int st = 1;
        waitpid(c, &st, 0);
        if (WIFEXITED(st) && WEXITSTATUS(st) == 3) ++moved;
        if (WIFEXITED(st)) ++ended;
        if (page[0] == 0xffffffffu) ++moved;
    }
    atomic_store(&stop, 1);
    for (int i = 0; i < kWriters; ++i) pthread_join(t[i], NULL);
    snprintf(why, sizeof why, "%d of %d children saw the parent's threads write (or the other way round), %d ended", moved, kForks, ended);
    said("fork() while three threads write", moved != 0 || ended != kForks, why);
    munmap((void *)page, PAGE);
}

// ---- 5: what one thread does to a mapping holds for all of them at once
// The first thread makes a page, the others write to it on their cores all the while. It
// changes the mapping and says so; from then on every look has to show the change.
enum What { away, readonly, replaced, moved_off, back_again };
static struct { atomic_int phase, done, bad, seen; enum What what; } step;
static void *user(void *arg) {
    const uint32_t me = (uint32_t)(uintptr_t)arg;
    for (int r = 0;; ++r) {
        int p;
        while ((p = atomic_load(&step.phase)) < 2 * r + 1) sched_yield();
        if (p >= 1 << 20) return NULL;
        uint32_t v;
        while (atomic_load(&step.phase) == 2 * r + 1) { // in use: the core knows the translation
            for (int i = 0; i < 100; ++i) poke(X + 64 * me, (uint32_t)r); // (it may go from under us at any moment)
            sched_yield();
        }
        int bad = 0;
        switch (step.what) {
        case away:
        case moved_off: bad = peek(X, &v) != SEGV_MAPERR; break;
        case readonly: bad = poke(X + 64 * me, 0xdeadu) != SEGV_ACCERR || peek(X, &v) != 0; break;
        case replaced: bad = peek(X, &v) != 0 || v != 0x1000u + (uint32_t)r; break;
        case back_again: bad = poke(X + 64 * me, (uint32_t)r) != 0; break;
        }
        if (bad) { atomic_fetch_add(&step.bad, 1); atomic_store(&step.seen, r); }
        atomic_fetch_add(&step.done, 1);
    }
}
static void for_all_threads(const char *name, enum What what) {
    enum { kUsers = 3, kRounds = 120 };
    pthread_t t[kUsers];
    memset(&step, 0, sizeof step);
    step.what = what;
    map(X, PAGE);
    for (uintptr_t i = 0; i < kUsers; ++i) pthread_create(&t[i], NULL, user, (void *)(i + 1));
    for (int r = 0; r < kRounds; ++r) {
        atomic_store(&step.done, 0);
        atomic_store(&step.phase, 2 * r + 1);
        for (int i = 0; i < 3; ++i) sched_yield();
        switch (what) {
        case away: munmap((void *)X, PAGE); break;
        case readonly: mprotect((void *)X, PAGE, PROT_READ); break;
        case replaced: map(X, PAGE); *(volatile uint32_t *)X = 0x1000u + (uint32_t)r; break;
        case moved_off: mremap((void *)X, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, (void *)(X + 0x100000)); break;
        case back_again: mprotect((void *)X, PAGE, PROT_READ); mprotect((void *)X, PAGE, PROT_READ | PROT_WRITE); break;
        }
        atomic_store(&step.phase, 2 * r + 2);
        while (atomic_load(&step.done) < kUsers) sched_yield();
        if (what == away || what == moved_off) map(X, PAGE);
        if (what == readonly) mprotect((void *)X, PAGE, PROT_READ | PROT_WRITE);
    }
    atomic_store(&step.phase, 1 << 20);
    for (int i = 0; i < kUsers; ++i) pthread_join(t[i], NULL);
    snprintf(why, sizeof why, "%d of %d looks showed the old state (last in round %d)", step.bad, kUsers * kRounds, step.seen);
    said(name, step.bad != 0, why);
    munmap((void *)X, PAGE);
    munmap((void *)(X + 0x100000), PAGE);
}

int main(int argc, char **argv) {
    only = argc > 1 ? argv[1] : "";
    alarm(280);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_segv;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigaction(SIGSEGV, &sa, NULL);
    if (strstr("1 GiB", only)) low_part();
    if (strstr("same addresses", only)) same_addresses();
    if (strstr("one after another", only)) one_after_another();
    if (strstr("fork", only)) fork_under_writers();
    static const struct { const char *name; enum What what; } kinds[] = {
        {"threads: munmap() by one", away},
        {"threads: mprotect(PROT_READ) by one", readonly},
        {"threads: another page put in its place by one", replaced},
        {"threads: mremap() by one", moved_off},
        {"threads: read-only and back by one", back_again},
    };
    for (unsigned i = 0; i < sizeof kinds / sizeof kinds[0]; ++i)
        if (strstr(kinds[i].name, only)) for_all_threads(kinds[i].name, kinds[i].what);
    printf("OWNSPACE %s cases=%d wrong=%d\n", wrong == 0 ? "PASS" : "FAIL", cases, wrong);
    return wrong != 0;
}
