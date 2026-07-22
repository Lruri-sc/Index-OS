// ext2 truncate correctness: freeing double/triple-indirect blocks. On a 1 KiB-
// block ext2 fs (per=256) single-indirect ends at logical block 268; a 1 MiB file
// (1024 blocks) reaches into double-indirect (i_block[13]). The old range-free
// stopped at single-indirect, so truncating such a file (a) LEAKED every
// double-indirect block and (b) left i_block[13] pointing at them, so a later
// re-grow RESURRECTED the pre-truncate data. Two checks: no free-block leak after
// truncate-to-0, and a hole re-grown over the double-indirect region reads zeros.
// Files live on the ext2 root ("/"), NOT /tmp (which is tmpfs).
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/vfs.h>

#define ONE_MIB_CHUNKS 256   /* 256 * 4096 = 1 MiB */

static unsigned long long bfree(void) {
    struct statfs s;
    if (statfs("/", &s) != 0) return 0;
    return (unsigned long long)s.f_bfree;
}

static int write_mib(int fd) {
    char buf[4096];
    memset(buf, 0xAA, sizeof buf);
    for (int i = 0; i < ONE_MIB_CHUNKS; ++i)
        if (write(fd, buf, sizeof buf) != (long)sizeof buf) return -1;
    return 0;
}

int main(void) {
    // ---- leak test: create 1 MiB, truncate to 0, free blocks must return ----
    unsigned long long b0 = bfree();
    int fd = open("/ftbig", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("FTRUNC FAIL open\n"); return 1; }
    if (write_mib(fd) != 0) { printf("FTRUNC FAIL write\n"); return 1; }
    fsync(fd);
    if (ftruncate(fd, 0) != 0) { printf("FTRUNC FAIL ftruncate0\n"); return 1; }
    fsync(fd);
    close(fd);
    unsigned long long b1 = bfree();
    long long leaked = (long long)b0 - (long long)b1;
    if (leaked > 16) {
        printf("FTRUNC FAIL leak: %lld blocks leaked (b0=%llu b1=%llu)\n", leaked, b0, b1);
        return 1;
    }

    // ---- resurrection test: hole re-grown over double-indirect reads zeros ----
    int f2 = open("/ftbig2", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (f2 < 0) { printf("FTRUNC FAIL open2\n"); return 1; }
    if (write_mib(f2) != 0) { printf("FTRUNC FAIL write2\n"); return 1; }
    fsync(f2);
    if (ftruncate(f2, 100 * 1024) != 0) { printf("FTRUNC FAIL ftruncate100\n"); return 1; } // 100 blocks
    fsync(f2);
    if (pwrite(f2, "Z", 1, 350 * 1024) != 1) { printf("FTRUNC FAIL pwrite\n"); return 1; } // grows into double-indirect
    fsync(f2);
    char rb[4096];
    if (pread(f2, rb, sizeof rb, 300 * 1024) != (long)sizeof rb) { printf("FTRUNC FAIL pread\n"); return 1; } // a hole
    for (int i = 0; i < (int)sizeof rb; ++i) {
        if (rb[i] != 0) {
            printf("FTRUNC FAIL resurrection: byte %d = 0x%02x (want 0 -- stale pre-truncate data)\n",
                   i, (unsigned char)rb[i]);
            return 1;
        }
    }
    close(f2);
    unlink("/ftbig");
    unlink("/ftbig2");
    printf("FTRUNC PASS (truncate frees double-indirect: no block leak, hole re-grow reads zeros)\n");
    return 0;
}
