// POSIX directory search-bit (x) enforcement for non-root. To reach a file you
// need execute/search permission on every ancestor directory -- independent of
// the file's own permissions. Root (crowley, euid 0) bypasses all checks, so this
// only bites a genuinely non-root process (after setresuid). The test isolates the
// DIRECTORY x bit from the file's own perms: the target file is world-readable
// (0644), and only its parent directory's search bit is removed.
#define _GNU_SOURCE
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/wait.h>

static void make_file(const char *path, mode_t dirmode) {
    // parent already created by caller; write a world-readable file inside.
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd >= 0) { write(fd, "hi", 2); close(fd); }
    (void)dirmode;
}

int main(void) {
    // Setup as root (crowley). /tmp is tmpfs and world-traversable.
    chmod("/tmp", 01777);                 // make sure /tmp itself is searchable
    mkdir("/tmp/dxopen", 0755);           // searchable dir
    make_file("/tmp/dxopen/f", 0755);
    mkdir("/tmp/dxno", 0755);             // will drop its search bit below
    make_file("/tmp/dxno/f", 0755);
    chmod("/tmp/dxno", 0600);             // owner=root, so uid 1000 (other) gets NO x

    pid_t c = fork();
    if (c < 0) { printf("DIRX FAIL fork\n"); return 1; }
    if (c == 0) {
        if (setresuid(1000, 1000, 1000) != 0) { printf("DIRX FAIL setresuid\n"); _exit(10); }
        // 1) File readable (0644) but parent dir lacks search -> must be EACCES.
        int a = open("/tmp/dxno/f", O_RDONLY);
        if (a >= 0) { printf("DIRX FAIL: opened file under a no-search dir\n"); close(a); _exit(11); }
        if (errno != EACCES) { printf("DIRX FAIL: errno=%d (want EACCES) on no-x dir\n", errno); _exit(12); }
        // 2) Same file layout but parent IS searchable (0755) -> must succeed.
        int b = open("/tmp/dxopen/f", O_RDONLY);
        if (b < 0) { printf("DIRX FAIL: EACCES on a searchable dir errno=%d\n", errno); _exit(13); }
        close(b);
        _exit(0);
    }
    int st = 0; waitpid(c, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
        printf("DIRX PASS (non-root ancestor search-bit enforced: no-x dir EACCES, 0755 dir ok)\n");
        return 0;
    }
    printf("DIRX FAIL st=0x%x code=%d\n", st, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    return 1;
}
