/* Memory calls that several threads or processes make at the same time.
 *   places   threads of one process map memory: each gets a place of its own
 *   moves    processes move a mapping with mremap(): what arrives is what the
 *            process itself had written
 *   grow     threads grow large blocks with realloc() (mmap and mremap below)
 *   segments threads attach SysV segments
 *   maprace [part of a name]
 * Success marker: MAPRACE PASS. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
enum { T = 4, N = 24, PG = 4096 };
static pthread_barrier_t bar;
static atomic_int shared, lost, failed;

static int threads(void *(*fn)(void *)) {
    pthread_t t[T];
    shared = lost = failed = 0;
    pthread_barrier_init(&bar, 0, T);
    for (long i = 1; i < T; i++)
        if (pthread_create(&t[i], 0, fn, (void *)i)) { printf("    no thread: %s\n", strerror(errno)); exit(2); }
    fn(0);
    for (int i = 1; i < T; i++) pthread_join(t[i], 0);
    printf("    same address twice %d, contents lost %d, refused %d\n", shared, lost, failed);
    return shared || lost || failed;
}

/* ---- places: raw calls, no allocator in between ---- */
static uint32_t *got[T][N];
static void *place(void *a) {
    const int me = (int)(long)a;
    for (int r = 0; r < 200; r++) {
        pthread_barrier_wait(&bar);
        for (int i = 0; i < N; i++) {
            void *p = (void *)syscall(SYS_mmap, 0, (size_t)PG, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0L);
            got[me][i] = p == MAP_FAILED ? 0 : p;
            if (!got[me][i]) { failed++; continue; }
            *got[me][i] = (uint32_t)(me * 1000 + i + 1);
        }
        pthread_barrier_wait(&bar);
        for (int i = 0; i < N; i++)
            if (got[me][i] && *got[me][i] != (uint32_t)(me * 1000 + i + 1)) lost++;
        if (!me)
            for (int x = 0; x < T * N; x++)
                for (int y = x + 1; y < T * N; y++)
                    if (got[x / N][x % N] && got[x / N][x % N] == got[y / N][y % N]) shared++;
        pthread_barrier_wait(&bar);
        for (int i = 0; i < N; i++)
            if (got[me][i]) syscall(SYS_munmap, got[me][i], (size_t)PG);
        pthread_barrier_wait(&bar);
    }
    return 0;
}
static int places(void) { return threads(place); }

/* ---- moves: one process each ---- */
static int mover(int me) {
    enum { L = 32 * PG };
    int wrong = 0;
    for (int r = 0; r < 60; r++) {
        /* something above it, so that it cannot grow where it is */
        uint32_t *a = mmap(0, 2 * L, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (a == MAP_FAILED || mprotect((char *)a + L, L, PROT_NONE)) return 100;
        for (int i = 0; i < L / 4; i++) a[i] = (uint32_t)(me << 24 | r << 16 | i);
        uint32_t *b = mremap(a, L, 2 * L, MREMAP_MAYMOVE);
        if (b == MAP_FAILED) return 101;
        for (int i = 0; i < L / 4; i++)
            if (b[i] != (uint32_t)(me << 24 | r << 16 | i)) { wrong++; break; }
        munmap(b, 2 * L);
        if (b != a) munmap(a, 2 * L);
    }
    return wrong;
}
static int moves(void) {
    int bad = 0;
    for (int i = 1; i <= T; i++)
        if (!fork()) _exit(mover(i));
    for (int i = 0; i < T; i++) {
        int s;
        if (wait(&s) < 0) return 1;
        s = WIFEXITED(s) ? WEXITSTATUS(s) : 200;
        printf("    %d of 60 moves arrived wrong\n", s);
        bad |= s != 0;
    }
    return bad;
}

/* ---- grow: what a program does ---- */
static void *grower(void *a) {
    const int me = (int)(long)a;
    for (int r = 0; r < 60; r++) {
        size_t n = 150000 + (size_t)me * 4096;
        unsigned char *p = malloc(n);
        if (!p) { failed++; continue; }
        memset(p, me * 50 + r % 50 + 1, n);
        for (int k = 0; k < 3; k++) {
            unsigned char *q = realloc(p, n * 2);
            if (!q) { failed++; break; }
            p = q;
            for (size_t i = 0; i < n; i += 511)
                if (p[i] != me * 50 + r % 50 + 1) { lost++; break; }
            memset(p + n, me * 50 + r % 50 + 1, n);
            n *= 2;
        }
        free(p);
    }
    return 0;
}
static int grow(void) { return threads(grower); }

/* ---- segments ---- */
static void *attacher(void *a) {
    const int me = (int)(long)a;
    for (int r = 0; r < 60; r++) {
        uint32_t *p[4];
        pthread_barrier_wait(&bar);
        for (int i = 0; i < 4; i++) {
            int id = shmget(IPC_PRIVATE, 2 * PG, IPC_CREAT | 0600);
            p[i] = id < 0 ? (void *)-1 : shmat(id, 0, 0);
            if (id >= 0) shmctl(id, IPC_RMID, 0);
            if (p[i] == (void *)-1) { failed++; continue; }
            p[i][0] = p[i][PG / 4] = (uint32_t)(me * 1000 + i);
        }
        pthread_barrier_wait(&bar);
        for (int i = 0; i < 4; i++)
            if (p[i] != (void *)-1 && (p[i][0] != (uint32_t)(me * 1000 + i) || p[i][PG / 4] != p[i][0])) lost++;
        pthread_barrier_wait(&bar);
        for (int i = 0; i < 4; i++)
            if (p[i] != (void *)-1) shmdt(p[i]);
    }
    return 0;
}
static int segments(void) { return threads(attacher); }

int main(int argc, char **argv) {
    static const struct { const char *name; int (*fn)(void); } part[] = {
        {"places", places}, {"moves", moves}, {"grow", grow}, {"segments", segments}};
    int bad = 0, n = 0;
    setvbuf(stdout, 0, _IOLBF, 0);
    alarm(200);
    for (unsigned i = 0; i < sizeof part / sizeof *part; i++) {
        if (argc > 1 && !strstr(part[i].name, argv[1])) continue;
        fflush(stdout);
        const int r = part[i].fn();
        printf("  %-10s %s\n", part[i].name, r ? "WRONG" : "ok");
        n++;
        bad += r != 0;
    }
    printf("MAPRACE %s cases=%d failures=%d\n", bad ? "FAIL" : "PASS", n, bad);
    return bad != 0;
}
