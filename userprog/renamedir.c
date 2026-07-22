// ext2 rename of DIRECTORIES: (1) replacing an empty dir must free its inode+block
// (the old code decremented links 2->1 and never freed -> leak); (2) moving a dir
// to a different parent must rewrite its ".." to the new parent (else `cd ..`
// lands in the OLD parent). Files/same-parent renames are untouched. Runs on the
// ext2 root ("/"), NOT /tmp (tmpfs has its own rename).
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/vfs.h>

static int wfile(const char *p, const char *s) {
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    int n = strlen(s), w = write(fd, s, n); close(fd);
    return w == n ? 0 : -1;
}

int main(void) {
    // ---- (1) rename dir over an empty dir must not leak inode/block ----
    struct statfs a, b;
    statfs("/", &a);
    for (int i = 0; i < 40; ++i) {
        if (mkdir("/rd_a", 0755) != 0) { printf("RENAMEDIR FAIL mkdir a i=%d\n", i); return 1; }
        if (mkdir("/rd_b", 0755) != 0) { printf("RENAMEDIR FAIL mkdir b i=%d\n", i); return 1; }
        if (rename("/rd_a", "/rd_b") != 0) { printf("RENAMEDIR FAIL rename over empty i=%d\n", i); return 1; }
        if (rmdir("/rd_b") != 0) { printf("RENAMEDIR FAIL rmdir b i=%d\n", i); return 1; }
    }
    statfs("/", &b);
    long dblk = (long)a.f_bfree - (long)b.f_bfree;
    long dino = (long)a.f_files - (long)a.f_ffree - ((long)b.f_files - (long)b.f_ffree);
    // dino = (used_before - used_after); a negative value means inodes leaked.
    if (dblk > 8 || dino < -8) {
        printf("RENAMEDIR FAIL leak: blocks lost=%ld inodes drift=%ld (rename-over-empty-dir leaked)\n", dblk, dino);
        return 1;
    }

    // ---- (2) move a dir to a different parent: ".." must follow ----
    mkdir("/rd_p1", 0755);
    mkdir("/rd_p2", 0755);
    mkdir("/rd_p1/d", 0755);
    if (wfile("/rd_p1/d/f", "F") != 0) { printf("RENAMEDIR FAIL setup f\n"); return 1; }
    if (rename("/rd_p1/d", "/rd_p2/d") != 0) { printf("RENAMEDIR FAIL cross-parent rename\n"); return 1; }
    // The moved dir + its file must be reachable at the new location...
    struct stat st;
    if (stat("/rd_p2/d/f", &st) != 0) { printf("RENAMEDIR FAIL /rd_p2/d/f missing after move\n"); return 1; }
    if (stat("/rd_p1/d", &st) == 0) { printf("RENAMEDIR FAIL /rd_p1/d still present\n"); return 1; }
    // ...and its ".." must resolve to the NEW parent: a file created via
    // /rd_p2/d/../marker must appear in /rd_p2 (pre-fix ".." still points to p1).
    if (wfile("/rd_p2/d/../rd_marker", "M") != 0) { printf("RENAMEDIR FAIL write via ..\n"); return 1; }
    if (stat("/rd_p2/rd_marker", &st) != 0) { printf("RENAMEDIR FAIL .. does not point to new parent (marker not in /rd_p2)\n"); return 1; }
    if (stat("/rd_p1/rd_marker", &st) == 0) { printf("RENAMEDIR FAIL .. still points to OLD parent (marker landed in /rd_p1)\n"); return 1; }

    // cleanup
    unlink("/rd_p2/rd_marker"); unlink("/rd_p2/d/f"); rmdir("/rd_p2/d"); rmdir("/rd_p1"); rmdir("/rd_p2");
    printf("RENAMEDIR PASS (rename-over-empty-dir frees inode+block; cross-parent move follows \"..\")\n");
    return 0;
}
