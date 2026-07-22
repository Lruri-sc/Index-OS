// C-medium regression: file-backed MAP_SHARED (writable) must (a) let all mappers
// of the same file see each other's writes -- across fork AND independent opens --
// via the shared page cache, and (b) write dirty pages back to the file (msync /
// last-unmap) so a plain read() observes them.
// Needs a writable ext2 file: /fmshare.dat is baked into the rootfs (tmpfs won't
// do -- the page cache keys on the ext2 inode).
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>

#define PATH "/fmshare.dat"
#define PS 4096

int main(void) {
    int fd = open(PATH, O_RDWR);
    if (fd < 0) { printf("FMSHARE SKIP (no %s, ext2 not writable?)\n", PATH); return 0; }

    volatile char *m = mmap(0, PS, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m == MAP_FAILED) { printf("FMSHARE FAIL mmap\n"); close(fd); return 1; }

    // (a) fork coherence: parent writes, child must see it and write back, parent
    // must see the child's write on the SAME shared page.
    strcpy((char *)m, "PARENT-1");
    pid_t c = fork();
    if (c < 0) { printf("FMSHARE FAIL fork\n"); return 1; }
    if (c == 0) {
        if (strcmp((char *)m, "PARENT-1") != 0) _exit(11); // must see parent's write
        strcpy((char *)m + 64, "CHILD-1");
        _exit(0);
    }
    int st = 0; waitpid(c, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { printf("FMSHARE FAIL child st=0x%x (fork coherence)\n", st); return 1; }
    if (strcmp((char *)m + 64, "CHILD-1") != 0) { printf("FMSHARE FAIL parent didn't see child's write ('%s')\n", (char *)m + 64); return 1; }

    // (b) writeback: msync, then a plain read() of the file must observe the data.
    msync((void *)m, PS, MS_SYNC);
    int rfd = open(PATH, O_RDONLY);
    char buf[128] = {0};
    pread(rfd, buf, sizeof buf, 0);
    close(rfd);
    if (strcmp(buf, "PARENT-1") != 0 || strcmp(buf + 64, "CHILD-1") != 0) {
        printf("FMSHARE FAIL writeback: file has '%s'/'%s'\n", buf, buf + 64);
        return 1;
    }

    // (c) independent-open coherence: a fresh open+mmap of the same file must map
    // the SAME cache page and see the live content (not a private copy).
    pid_t c2 = fork();
    if (c2 == 0) {
        int fd2 = open(PATH, O_RDWR);
        if (fd2 < 0) _exit(21);
        volatile char *m2 = mmap(0, PS, PROT_READ | PROT_WRITE, MAP_SHARED, fd2, 0);
        if (m2 == MAP_FAILED) _exit(22);
        if (strcmp((char *)m2, "PARENT-1") != 0) _exit(23); // independent open sees live data
        strcpy((char *)m2 + 128, "OPEN2");                  // write via the independent mapping
        munmap((void *)m2, PS); close(fd2);
        _exit(0);
    }
    waitpid(c2, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { printf("FMSHARE FAIL independent-open child st=0x%x code=%d\n", st, WIFEXITED(st)?WEXITSTATUS(st):-1); return 1; }
    if (strcmp((char *)m + 128, "OPEN2") != 0) { printf("FMSHARE FAIL didn't see independent open's write ('%s')\n", (char *)m + 128); return 1; }

    munmap((void *)m, PS);
    close(fd);
    printf("FMSHARE PASS (fork + independent-open coherence + writeback)\n");
    return 0;
}
