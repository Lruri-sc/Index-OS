// A1 regression: anonymous MAP_SHARED segments must be reclaimed when their last
// mapping goes away (child exit / munmap), while fork keeps them alive for both
// sharers (no use-after-free) and SysV segments persist until IPC_RMID.
// Pool is 32 segments; a leak shows up as mmap/shmget failing after ~32 rounds.
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/ipc.h>
#include <sys/shm.h>

#define PS 4096

// (1) 100 rounds: each child maps an anon MAP_SHARED page and exits. If exit
// doesn't free the segment, the 32-slot pool exhausts and mmap starts failing.
static int test_leak(void) {
    for (int i = 0; i < 100; ++i) {
        pid_t c = fork();
        if (c < 0) { printf("SHMLEAK-EXIT FAIL fork i=%d\n", i); return 0; }
        if (c == 0) {
            void *p = mmap(0, PS, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) _exit(1);
            *(volatile int *)p = i;
            _exit(0);
        }
        int st = 0; waitpid(c, &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { printf("SHMLEAK-EXIT FAIL round i=%d (pool exhausted -> leak)\n", i); return 0; }
    }
    printf("SHMLEAK-EXIT PASS (100 anon rounds, no leak)\n");
    return 1;
}

// (2) fork must not free the segment out from under the child, and writes are
// shared both ways. Parent writes A, child reads A + writes B, parent reads B.
static int test_forkshare(void) {
    volatile int *p = mmap(0, PS, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { printf("SHMLEAK-FORK FAIL mmap\n"); return 0; }
    p[0] = 0x1111;
    pid_t c = fork();
    if (c < 0) { printf("SHMLEAK-FORK FAIL fork\n"); munmap((void *)p, PS); return 0; }
    if (c == 0) {
        if (p[0] != 0x1111) _exit(2); // must see parent's pre-fork write
        p[1] = 0x2222;
        _exit(0);
    }
    int st = 0; waitpid(c, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { printf("SHMLEAK-FORK FAIL child st=0x%x\n", st); munmap((void *)p, PS); return 0; }
    if (p[1] != 0x2222) { printf("SHMLEAK-FORK FAIL child write not visible (got 0x%x)\n", p[1]); munmap((void *)p, PS); return 0; }
    // UAF probe: if fork failed to add a reference, the child's exit already freed
    // this segment. Allocating a fresh anon segment now (first-fit) reuses the
    // just-freed pool page; stomping it would corrupt `p`. Post-fix `p` is still
    // referenced (nattach kept the child's ref), so the new segment gets a
    // DIFFERENT page and p[1] survives.
    volatile int *q = mmap(0, PS, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (q != MAP_FAILED) { q[0] = 0x9999; q[1] = 0x9999; }
    int got = p[1];
    munmap((void *)p, PS);
    if (q != MAP_FAILED) munmap((void *)q, PS);
    if (got != 0x2222) { printf("SHMLEAK-FORK FAIL use-after-free: p[1]=0x%x (freed page reused)\n", got); return 0; }
    printf("SHMLEAK-FORK PASS (shared both ways, no UAF after child exit)\n");
    return 1;
}

// (3) 100 rounds of mmap+munmap in one process: munmap must free the segment.
static int test_munmap(void) {
    for (int i = 0; i < 100; ++i) {
        void *p = mmap(0, PS, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) { printf("SHMLEAK-MUNMAP FAIL round i=%d (munmap didn't free)\n", i); return 0; }
        *(volatile int *)p = i;
        munmap(p, PS);
    }
    printf("SHMLEAK-MUNMAP PASS (100 mmap+munmap, no leak)\n");
    return 1;
}

// (4) A SysV segment must PERSIST after its creator exits (no auto-free): child
// creates key K, writes, exits without IPC_RMID; parent must still read the data.
static int test_sysv_persist(void) {
    key_t k = 0x5eed;
    pid_t c = fork();
    if (c < 0) { printf("SHMLEAK-SYSV FAIL fork\n"); return 0; }
    if (c == 0) {
        int id = shmget(k, PS, IPC_CREAT | 0600);
        if (id < 0) _exit(1);
        void *p = shmat(id, 0, 0);
        if (p == (void *)-1) _exit(2);
        *(volatile int *)p = 0x33; // note: no IPC_RMID -> must survive our exit
        _exit(0);
    }
    int st = 0; waitpid(c, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { printf("SHMLEAK-SYSV FAIL child st=0x%x\n", st); return 0; }
    int id = shmget(k, PS, 0);
    if (id < 0) { printf("SHMLEAK-SYSV FAIL segment vanished after creator exit (auto-freed!)\n"); return 0; }
    volatile int *p = shmat(id, 0, 0);
    if (p == (void *)-1) { printf("SHMLEAK-SYSV FAIL shmat\n"); return 0; }
    int got = p[0];
    shmdt((void *)p);
    shmctl(id, IPC_RMID, 0);
    if (got != 0x33) { printf("SHMLEAK-SYSV FAIL data not persisted (got 0x%x)\n", got); return 0; }
    printf("SHMLEAK-SYSV PASS (persists past creator exit until IPC_RMID)\n");
    return 1;
}

int main(void) {
    int ok = 1;
    ok &= test_leak();
    ok &= test_forkshare();
    ok &= test_munmap();
    ok &= test_sysv_persist();
    printf("SHMLEAK %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
