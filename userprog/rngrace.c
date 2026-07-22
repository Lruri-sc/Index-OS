// virtio-rng concurrency regression (random_vector.cpp g_rv_lock). Four threads
// hammer getrandom() at once. The shared virtio-rng queue is now serialised; the
// unlocked version let two concurrent requests collide on the same descriptor
// slot / shared buffer and cross-consume each other's used entry, so distinct
// calls could return the SAME bytes (entropy reuse) or the driver could corrupt
// its ring. We collect every 24-byte block, hash them, and flag any duplicate
// (astronomically unlikely from a real RNG -> a dup means the race reused a slot).
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/syscall.h>

#define THREADS 4
#define PER     500
#define BLK     24
#define TOTAL   (THREADS * PER)

static unsigned char blocks[TOTAL][BLK];
static volatile int errors = 0;

static void *worker(void *arg) {
    long base = (long)arg * PER;
    for (int i = 0; i < PER; ++i) {
        long r = syscall(SYS_getrandom, blocks[base + i], BLK, 0);
        if (r != BLK) __atomic_fetch_add(&errors, 1, __ATOMIC_RELAXED);
    }
    return 0;
}

static int cmp_u64(const void *a, const void *b) {
    unsigned long long x = *(const unsigned long long *)a, y = *(const unsigned long long *)b;
    return (x > y) - (x < y);
}

int main(void) {
    pthread_t t[THREADS];
    for (long i = 0; i < THREADS; ++i)
        if (pthread_create(&t[i], 0, worker, (void *)i) != 0) { printf("RNGRACE THREAD-FAIL\n"); return 1; }
    for (int i = 0; i < THREADS; ++i) pthread_join(t[i], 0);

    // Hash each block (FNV-1a) and look for exact duplicates.
    static unsigned long long h[TOTAL];
    for (int i = 0; i < TOTAL; ++i) {
        unsigned long long x = 1469598103934665603ULL;
        for (int j = 0; j < BLK; ++j) { x ^= blocks[i][j]; x *= 1099511628211ULL; }
        h[i] = x;
    }
    qsort(h, TOTAL, sizeof h[0], cmp_u64);
    int dups = 0;
    for (int i = 1; i < TOTAL; ++i) if (h[i] == h[i - 1]) dups++;

    if (errors == 0 && dups == 0)
        printf("RNGRACE PASS n=%d\n", TOTAL);
    else
        printf("RNGRACE FAIL errors=%d dups=%d n=%d\n", errors, dups, TOTAL);
    return (errors == 0 && dups == 0) ? 0 : 1;
}
