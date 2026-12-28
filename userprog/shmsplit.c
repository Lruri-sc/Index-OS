// Shared-VMA split integrity (item ③). Two phases:
//
// LEAK: mprotect splitting a MAP_SHARED|MAP_ANONYMOUS mapping used to re-add
// the pieces with file_off=0 (the segment base PA lost), so the later munmap's
// per-VMA detach matched no segment and the anon segment leaked its pool pages
// forever -- ~682 split+unmap rounds exhausted the 8 MiB shm pool.
//
// UAF: munmap'ing a middle page split one Shared VMA into head+tail but nattach
// still counted ONE reference; unmapping the head then dropped nattach to zero
// and freed the segment back to the pool WHILE the tail still mapped its pages.
// A fresh MAP_SHARED mapping reused those pool pages, and writing it stomped
// the tail's memory: reading the tail returned the new mapping's bytes.
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#define PG 4096
#define ROUNDS 700 // > 8 MiB pool / 3 pages per round

int main(void) {
    // ---- LEAK phase ----
    for (int r = 0; r < ROUNDS; ++r) {
        unsigned char *m = mmap(0, 3 * PG, PROT_READ | PROT_WRITE,
                                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED) {
            printf("SHMSPLIT FAIL leak: pool exhausted at round %d (split pieces never detach)\n", r);
            return 1;
        }
        m[0] = 1; m[PG] = 2; m[2 * PG] = 3;          // fault all three pages in
        mprotect(m + PG, PG, PROT_READ);             // split: head / mid(RO) / tail
        munmap(m, 3 * PG);                           // must detach ALL pieces
    }

    // ---- UAF phase ----
    unsigned char *a = mmap(0, 3 * PG, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (a == MAP_FAILED) { printf("SHMSPLIT FAIL uaf-mmap\n"); return 1; }
    a[0] = 'H';
    a[2 * PG] = 'T';                                 // tail marker, page mapped in
    munmap(a + PG, PG);                              // middle hole -> head + tail
    munmap(a, PG);                                   // drop head: tail must keep the segment alive
    unsigned char *b = mmap(0, 4 * PG, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (b == MAP_FAILED) { printf("SHMSPLIT FAIL uaf-mmap2\n"); return 1; }
    memset(b, 0xAA, 4 * PG);                         // reused pool pages get stomped
    const unsigned char t = a[2 * PG];               // tail read: still 'T'?
    munmap(b, 4 * PG);
    munmap(a + 2 * PG, PG);
    if (t != 'T') {
        printf("SHMSPLIT FAIL uaf: tail read 0x%02x after head unmap (segment freed under a live mapping)\n", t);
        return 1;
    }
    printf("SHMSPLIT PASS (%d split rounds, no pool leak; tail survived head unmap)\n", ROUNDS);
    return 0;
}
