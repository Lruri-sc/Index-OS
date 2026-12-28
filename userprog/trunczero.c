// POSIX truncate semantics: shrink a file, then extend it again -- the region
// that was cut MUST read back as zeros, never the old bytes.
//
// ext2 (file on "/"): truncate kept the block holding the new last byte (the
// shrink target is mid-block) but never cleared its tail, so bytes past the new
// size survived and the re-extend handed them right back. It also flushed the
// block bitmap BEFORE the inode, so a crash in between left an on-disk inode
// pointing at blocks the bitmap called free -> the next allocation cross-linked
// them. (The ordering is not observable from userland; this test covers the
// data-visible half, and the harness's fault/统计 gate covers the rest.)
//
// tmpfs (file in /tmp): ensure_cap returned early whenever the existing capacity
// already covered the request, so the bytes a previous truncate-down left inside
// that capacity reappeared on the re-extend.
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define FULL 4096
#define CUT  100   /* deliberately NOT a block multiple (ext2 blocks are 1 KiB) */

static int check(const char *path) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) { printf("TRUNCZERO FAIL open %s\n", path); return -1; }
    char buf[FULL];
    memset(buf, 0xAA, sizeof buf);
    if (write(fd, buf, sizeof buf) != (long)sizeof buf) {
        printf("TRUNCZERO FAIL write %s\n", path); close(fd); return -1;
    }
    fsync(fd);
    if (ftruncate(fd, CUT) != 0)  { printf("TRUNCZERO FAIL shrink %s\n", path); close(fd); return -1; }
    fsync(fd);
    if (ftruncate(fd, FULL) != 0) { printf("TRUNCZERO FAIL grow %s\n", path); close(fd); return -1; }
    fsync(fd);
    memset(buf, 0x55, sizeof buf); // poison, so a short read cannot fake a pass
    if (pread(fd, buf, sizeof buf, 0) != (long)sizeof buf) {
        printf("TRUNCZERO FAIL read %s\n", path); close(fd); return -1;
    }
    close(fd);
    for (int i = 0; i < CUT; ++i) {
        if ((unsigned char)buf[i] != 0xAA) {
            printf("TRUNCZERO FAIL %s: kept byte %d = %02x want AA\n",
                   path, i, (unsigned char)buf[i]);
            return -1;
        }
    }
    for (int i = CUT; i < FULL; ++i) {
        if (buf[i] != 0) {
            printf("TRUNCZERO FAIL %s: STALE byte %d = %02x want 00\n",
                   path, i, (unsigned char)buf[i]);
            return -1;
        }
    }
    unlink(path);
    return 0;
}

int main(void) {
    if (check("/tzext2") != 0) return 1;   // ext2 root
    if (check("/tmp/tztmpfs") != 0) return 1; // tmpfs
    printf("TRUNCZERO PASS\n");
    return 0;
}
