/* An open file is the FILE, not its name.
 *
 * A descriptor names an open file description, and that holds the file itself
 * (the inode) -- not the path it was opened by. So:
 *  - unlink() removes a NAME. The file lives on for as long as something has
 *    it open: reads, writes, fstat and ftruncate through the descriptor go on
 *    working, the name stays gone (a write must not bring it back), a new file
 *    created under the old name is a different file, and the space is given
 *    back when the last descriptor closes. tmpfile() and every "create a
 *    scratch file, unlink it at once" program depend on this.
 *  - rename() over a file that is open: the old file is still what the open
 *    descriptor reads, to the end; the name now leads to the new one. This is
 *    how a file is replaced while programs are using it.
 *  - rename() OF a file that is open: the descriptor follows the file. A
 *    daemon whose log was rotated (mv app.log app.log.1) keeps writing into
 *    app.log.1; it does not re-create app.log.
 *  - A mapping holds the file as well: what a program mapped and has not
 *    touched yet is still there after the descriptor is closed and the file is
 *    unlinked or replaced -- which is what a package upgrade does to the shared
 *    libraries of every running program.
 *  - A full disk says so: the write that cannot store a single byte fails with
 *    ENOSPC. (Reporting "0 bytes written" instead sends every program that
 *    loops until its data is out into an endless loop.)
 *  - A symbolic link leads to a file: opening the link opens that file, for
 *    writing as much as for reading (`echo x > link`), O_CREAT through a link
 *    whose target does not exist yet creates the target, and O_NOFOLLOW
 *    refuses with ELOOP.
 * Runs on the disk filesystem and on tmpfs.
 *
 * Linux fs/namei.c (vfs_unlink, vfs_rename), fs/inode.c (iput, evict):
 * i_nlink 0 + no users = the inode is freed.
 * Success marker: OPENFILE PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static const char *g_dir; /* "" = the disk filesystem's root, "/tmp" = tmpfs */
static char g_path[4][96];
static const char *path_for(int slot, const char *leaf) {
    snprintf(g_path[slot], sizeof g_path[slot], "%s/of_%s", g_dir, leaf);
    return g_path[slot];
}

static long slurp_fd(int fd, char *buf, long cap) {
    long total = 0;
    if (lseek(fd, 0, SEEK_SET) != 0) return -1;
    for (;;) {
        const long n = read(fd, buf + total, (unsigned long)(cap - 1 - total));
        if (n <= 0) break;
        total += n;
    }
    buf[total] = 0;
    return total;
}

static long slurp(const char *path, char *buf, long cap) {
    const int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    const long n = slurp_fd(fd, buf, cap);
    close(fd);
    return n;
}

static int put(const char *path, const char *text) {
    const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    const long n = (long)strlen(text);
    const int ok = write(fd, text, (unsigned long)n) == n;
    close(fd);
    return ok ? 0 : -1;
}

static int exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static long free_inodes(void) {
    struct statfs sf;
    if (statfs(g_dir[0] ? g_dir : "/", &sf)) return -1;
    return (long)sf.f_ffree;
}
static long free_blocks(void) {
    struct statfs sf;
    if (statfs(g_dir[0] ? g_dir : "/", &sf)) return -1;
    return (long)sf.f_bfree;
}

/* ---- 1. unlink while open --------------------------------------------------------- */
static int case_unlinked(void) {
    const char *p = path_for(0, "gone");
    char got[64];
    struct stat st;
    unlink(p);
    const long inodes0 = free_inodes(), blocks0 = free_blocks();
    const int fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 2;
    CHECK(write(fd, "hello", 5) == 5, "write failed");
    CHECK(fstat(fd, &st) == 0 && st.st_nlink == 1, "before unlink: st_nlink %ld", (long)st.st_nlink);
    const unsigned long ino = (unsigned long)st.st_ino;
    CHECK(unlink(p) == 0, "unlink failed: errno %d", errno);
    CHECK(!exists(p), "the name is still there after unlink");
    /* The file is still there for the descriptor. */
    CHECK(fstat(fd, &st) == 0, "fstat of the unlinked file failed: errno %d", errno);
    printf("    after unlink: fstat size %ld, links %ld\n", (long)st.st_size, (long)st.st_nlink);
    CHECK(st.st_size == 5 && st.st_nlink == 0 && (unsigned long)st.st_ino == ino,
          "fstat after unlink: size %ld links %ld ino %lu (was %lu)", (long)st.st_size, (long)st.st_nlink,
          (unsigned long)st.st_ino, ino);
    long n = slurp_fd(fd, got, sizeof got);
    CHECK(n == 5 && memcmp(got, "hello", 5) == 0, "read back %ld bytes \"%s\"", n, got);
    CHECK(write(fd, " world", 6) == 6, "write to the unlinked file failed: errno %d", errno);
    CHECK(!exists(p), "writing through the descriptor brought the name back");
    n = slurp_fd(fd, got, sizeof got);
    printf("    read back through the descriptor: \"%s\"\n", got);
    CHECK(n == 11 && memcmp(got, "hello world", 11) == 0, "after the write: %ld bytes \"%s\"", n, got);
    CHECK(pwrite(fd, "J", 1, 0) == 1 && pread(fd, got, 5, 0) == 5 && memcmp(got, "Jello", 5) == 0,
          "pwrite/pread on the unlinked file");
    CHECK(ftruncate(fd, 4) == 0 && fstat(fd, &st) == 0 && st.st_size == 4, "ftruncate: size %ld", (long)st.st_size);
    CHECK(!exists(p), "ftruncate brought the name back");
    /* A new file under the old name is another file. */
    const int fresh = open(p, O_RDWR | O_CREAT | O_EXCL, 0644);
    CHECK(fresh >= 0, "could not create a new file under the old name: errno %d", errno);
    CHECK(write(fresh, "NEW", 3) == 3, "write failed");
    n = slurp_fd(fd, got, sizeof got);
    CHECK(n == 4 && memcmp(got, "Jell", 4) == 0, "the old descriptor now reads \"%s\"", got);
    n = slurp_fd(fresh, got, sizeof got);
    CHECK(n == 3 && memcmp(got, "NEW", 3) == 0, "the new file reads \"%s\"", got);
    struct stat st2;
    CHECK(fstat(fresh, &st2) == 0 && st2.st_ino != st.st_ino, "the new file has the old file's inode number");
    close(fresh);
    unlink(p);
    /* A duplicate and a forked child keep it alive; the last close frees it. */
    CHECK(lseek(fd, 0, SEEK_END) == 4 && write(fd, "0123456789abcdef", 16) == 16, "write failed");
    const int d = dup(fd);
    close(fd);
    const pid_t c = fork();
    if (c == 0) {
        char b[32];
        const long k = pread(d, b, 20, 0);
        _exit(k == 20 && memcmp(b, "Jell0123456789abcdef", 20) == 0 ? 0 : 1);
    }
    int stc = 0;
    waitpid(c, &stc, 0);
    CHECK(WIFEXITED(stc) && WEXITSTATUS(stc) == 0, "a forked child could not read the unlinked file");
    const long inodes_open = free_inodes();
    close(d);
    const long inodes1 = free_inodes(), blocks1 = free_blocks();
    printf("    free inodes: %ld before, %ld while unlinked-and-open, %ld after the last close\n", inodes0,
           inodes_open, inodes1);
    CHECK(inodes_open == inodes0 - 1, "an unlinked open file does not hold its inode: %ld free, want %ld",
          inodes_open, inodes0 - 1);
    CHECK(inodes1 == inodes0 && blocks1 == blocks0, "after the last close: inodes %ld (was %ld), blocks %ld (was %ld)",
          inodes1, inodes0, blocks1, blocks0);
    return g_wrong;
}

/* ---- 2. tmpfile() ----------------------------------------------------------------- */
static int case_tmpfile(void) {
    const char *p = path_for(0, "scratch");
    unlink(p);
    /* What tmpfile() does, on the filesystem under test. */
    const int fd = open(p, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return 2;
    CHECK(unlink(p) == 0, "unlink failed");
    FILE *f = fdopen(fd, "w+");
    if (f == NULL) return 2;
    unsigned sum = 0;
    for (int i = 0; i < 5000; ++i) {
        fprintf(f, "line %05d of the scratch file\n", i);
        sum += (unsigned)i;
    }
    CHECK(fflush(f) == 0 && !ferror(f), "writing the scratch file failed");
    rewind(f);
    unsigned back = 0;
    int lines = 0, v;
    char line[64];
    while (fgets(line, sizeof line, f) != NULL) {
        if (sscanf(line, "line %d", &v) == 1) back += (unsigned)v;
        ++lines;
    }
    printf("    scratch file: wrote 5000 lines, read back %d\n", lines);
    CHECK(lines == 5000 && back == sum, "read back %d lines (checksum %u, want %u)", lines, back, sum);
    fclose(f);
    CHECK(!exists(p), "the scratch file has a name");
    return g_wrong;
}

/* ---- 3. rename over an open file -------------------------------------------------- */
static int case_replaced(void) {
    const char *a = path_for(0, "config"), *b = path_for(1, "config.new");
    static char big[40000], got[40100];
    for (unsigned i = 0; i < sizeof big - 1; ++i) big[i] = (char)('a' + i % 26);
    big[sizeof big - 1] = 0;
    unlink(a); unlink(b);
    if (put(a, big) || put(b, "the new contents\n")) return 2;
    const int fa = open(a, O_RDONLY);
    if (fa < 0) return 2;
    char head[8];
    CHECK(read(fa, head, 4) == 4 && memcmp(head, "abcd", 4) == 0, "read failed");
    CHECK(rename(b, a) == 0, "rename failed: errno %d", errno);
    /* The reader goes on reading the file it opened, to the end. */
    long total = 4;
    for (;;) {
        const long n = read(fa, got + total, sizeof got - 1 - (unsigned long)total);
        if (n <= 0) break;
        total += n;
    }
    memcpy(got, head, 4);
    printf("    reader of the replaced file got %ld bytes (the old file has %d)\n", total, (int)sizeof big - 1);
    CHECK(total == (long)sizeof big - 1 && memcmp(got, big, sizeof big - 1) == 0,
          "the reader's file changed under it: %ld bytes, starts \"%.16s\"", total, got);
    struct stat st;
    CHECK(fstat(fa, &st) == 0 && st.st_nlink == 0 && st.st_size == (long)sizeof big - 1,
          "fstat of the replaced file: links %ld size %ld", (long)st.st_nlink, (long)st.st_size);
    /* The name leads to the new file. */
    const long n = slurp(a, got, sizeof got);
    CHECK(n == 17 && memcmp(got, "the new contents\n", 17) == 0, "the name leads to \"%.20s\"", got);
    CHECK(!exists(b), "the source name is still there");
    close(fa);
    unlink(a);
    return g_wrong;
}

/* ---- 4. rename of an open file ---------------------------------------------------- */
static int case_rotated(void) {
    const char *log = path_for(0, "app.log"), *old = path_for(1, "app.log.1");
    char got[64];
    unlink(log); unlink(old);
    const int fd = open(log, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return 2;
    CHECK(write(fd, "one\n", 4) == 4, "write failed");
    CHECK(rename(log, old) == 0, "rename failed");
    CHECK(write(fd, "two\n", 4) == 4, "write after the rename failed: errno %d", errno);
    printf("    after rotating: old name exists %d, new name exists %d\n", exists(log), exists(old));
    CHECK(!exists(log), "writing after the rename re-created the old name");
    long n = slurp(old, got, sizeof got);
    CHECK(n == 8 && memcmp(got, "one\ntwo\n", 8) == 0, "the rotated file holds \"%s\"", got);
    /* The program that rotates then starts a fresh log under the old name. */
    CHECK(put(log, "fresh\n") == 0, "could not start a new log");
    CHECK(write(fd, "three\n", 6) == 6, "write failed");
    n = slurp(old, got, sizeof got);
    CHECK(n == 14 && memcmp(got, "one\ntwo\nthree\n", 14) == 0, "the rotated file holds \"%s\"", got);
    n = slurp(log, got, sizeof got);
    CHECK(n == 6 && memcmp(got, "fresh\n", 6) == 0, "the new log holds \"%s\"", got);
    /* fstat follows the file too. */
    struct stat by_fd, by_name;
    CHECK(fstat(fd, &by_fd) == 0 && stat(old, &by_name) == 0 && by_fd.st_ino == by_name.st_ino && by_fd.st_size == 14,
          "fstat after the rename: ino %lu size %ld (the file is ino %lu)", (unsigned long)by_fd.st_ino,
          (long)by_fd.st_size, (unsigned long)by_name.st_ino);
    close(fd);
    unlink(log); unlink(old);
    return g_wrong;
}

/* ---- 5. a killed holder ----------------------------------------------------------- */
static int case_killed(void) {
    const char *p = path_for(0, "held");
    unlink(p);
    const long inodes0 = free_inodes(), blocks0 = free_blocks();
    int ready[2];
    if (pipe(ready)) return 2;
    const pid_t c = fork();
    if (c == 0) {
        static char block[8192];
        const int fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0600);
        for (int i = 0; i < 16; ++i) write(fd, block, sizeof block);
        unlink(p);
        write(ready[1], "r", 1);
        for (;;) pause();
    }
    char r;
    close(ready[1]);
    read(ready[0], &r, 1);
    const long held = free_blocks();
    CHECK(!exists(p), "the name is still there");
    CHECK(held < blocks0, "an unlinked file that is open holds no blocks (%ld free, %ld before)", held, blocks0);
    kill(c, SIGKILL);
    int st = 0;
    waitpid(c, &st, 0);
    long inodes1 = -1, blocks1 = -1;
    for (int i = 0; i < 200; ++i) { /* a killed task's descriptors close a few ticks later */
        inodes1 = free_inodes();
        blocks1 = free_blocks();
        if (inodes1 == inodes0 && blocks1 == blocks0) break;
        usleep(10000);
    }
    printf("    free blocks: %ld before, %ld while a process held the unlinked file, %ld after it was killed\n",
           blocks0, held, blocks1);
    CHECK(inodes1 == inodes0 && blocks1 == blocks0, "after the holder died: inodes %ld (was %ld), blocks %ld (was %ld)",
          inodes1, inodes0, blocks1, blocks0);
    return g_wrong;
}

/* ---- 6. through a symbolic link ---------------------------------------------------- */
static int case_symlink(void) {
    const char *target = path_for(0, "real"), *link = path_for(1, "link"), *dangling = path_for(2, "later");
    const char *link2 = path_for(3, "link2");
    char got[64];
    struct stat st, lst;
    unlink(target); unlink(link); unlink(dangling); unlink(link2);
    if (put(target, "old\n")) return 2;
    CHECK(symlink(target, link) == 0, "symlink failed: errno %d", errno);
    /* Writing through the link writes the file. */
    int fd = open(link, O_WRONLY | O_TRUNC);
    CHECK(fd >= 0, "open of a symbolic link for writing failed: errno %d", errno);
    if (fd >= 0) {
        const long w = write(fd, "through the link\n", 17);
        const int werr = errno;
        CHECK(w == 17, "write through the link: %ld (errno %d)", w, werr);
        CHECK(fstat(fd, &st) == 0 && stat(target, &lst) == 0 && st.st_ino == lst.st_ino && S_ISREG(st.st_mode),
              "the descriptor is not the target file (ino %lu, target %lu, mode %o)", (unsigned long)st.st_ino,
              (unsigned long)lst.st_ino, st.st_mode);
        close(fd);
    }
    long n = slurp(target, got, sizeof got);
    printf("    after writing through the link the file holds %ld bytes\n", n);
    CHECK(n == 17 && memcmp(got, "through the link\n", 17) == 0, "the target holds \"%s\"", got);
    CHECK(lstat(link, &lst) == 0 && S_ISLNK(lst.st_mode), "the link is no longer a symbolic link (mode %o)", lst.st_mode);
    /* Appending and reading through it. */
    fd = open(link, O_WRONLY | O_APPEND);
    CHECK(fd >= 0 && write(fd, "more\n", 5) == 5, "append through the link failed: errno %d", errno);
    if (fd >= 0) close(fd);
    n = slurp(link, got, sizeof got);
    CHECK(n == 22 && memcmp(got, "through the link\nmore\n", 22) == 0, "read through the link: \"%s\"", got);
    /* O_NOFOLLOW refuses a symbolic link. */
    errno = 0;
    fd = open(link, O_RDONLY | O_NOFOLLOW);
    CHECK(fd == -1 && errno == ELOOP, "open(O_NOFOLLOW) of a symbolic link: fd %d errno %d, want ELOOP", fd, errno);
    if (fd >= 0) close(fd);
    fd = open(target, O_RDONLY | O_NOFOLLOW);
    CHECK(fd >= 0, "open(O_NOFOLLOW) of a regular file failed: errno %d", errno);
    if (fd >= 0) close(fd);
    /* O_CREAT through a link whose target does not exist creates the target. */
    CHECK(symlink(dangling, link2) == 0, "symlink failed");
    fd = open(link2, O_WRONLY | O_CREAT, 0644);
    CHECK(fd >= 0 && write(fd, "made\n", 5) == 5, "O_CREAT through a dangling link failed: errno %d", errno);
    if (fd >= 0) close(fd);
    n = slurp(dangling, got, sizeof got);
    CHECK(n == 5 && memcmp(got, "made\n", 5) == 0, "the link's target was not created (read %ld)", n);
    CHECK(lstat(link2, &lst) == 0 && S_ISLNK(lst.st_mode), "the dangling link was replaced by a file");
    /* O_CREAT | O_EXCL never follows: the link itself is in the way. */
    errno = 0;
    fd = open(link, O_WRONLY | O_CREAT | O_EXCL, 0644);
    CHECK(fd == -1 && errno == EEXIST, "O_CREAT|O_EXCL on a symbolic link: fd %d errno %d, want EEXIST", fd, errno);
    if (fd >= 0) close(fd);
    unlink(target); unlink(link); unlink(dangling); unlink(link2);
    return g_wrong;
}

/* ---- 8. several unlinked files, closed in any order ------------------------------- */
static int case_several(void) {
    char got[16];
    int fd[4];
    unlink(path_for(0, "x0")); unlink(path_for(1, "x1")); unlink(path_for(2, "x2")); unlink(path_for(3, "x3"));
    const long inodes0 = free_inodes(), blocks0 = free_blocks();
    for (int i = 0; i < 4; ++i) {
        char leaf[8], text[16];
        snprintf(leaf, sizeof leaf, "x%d", i);
        snprintf(text, sizeof text, "file-%d-contents", i);
        const char *p = path_for(i, leaf);
        fd[i] = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (fd[i] < 0 || write(fd[i], text, 15) != 15) return 2;
    }
    for (int i = 0; i < 4; ++i) CHECK(unlink(g_path[i]) == 0, "unlink %d failed", i);
    CHECK(free_inodes() == inodes0 - 4, "4 unlinked open files hold %ld inodes, want 4", inodes0 - free_inodes());
    /* Close the second, the first, the last, the third: each is still itself until then. */
    static const int order[4] = {1, 0, 3, 2};
    for (int k = 0; k < 4; ++k) {
        const int i = order[k];
        char want[16];
        snprintf(want, sizeof want, "file-%d-contents", i);
        CHECK(pread(fd[i], got, 15, 0) == 15 && memcmp(got, want, 15) == 0, "unlinked file %d reads \"%.15s\"", i, got);
        close(fd[i]);
        CHECK(free_inodes() == inodes0 - (3 - k), "after closing %d of 4: %ld inodes still held, want %d", k + 1,
              inodes0 - free_inodes(), 3 - k);
    }
    printf("    4 unlinked files closed out of order: free inodes %ld (was %ld), free blocks %ld (was %ld)\n",
           free_inodes(), inodes0, free_blocks(), blocks0);
    CHECK(free_inodes() == inodes0 && free_blocks() == blocks0, "space was not given back");
    return g_wrong;
}

/* ---- 9. a full disk ---------------------------------------------------------------- */
static int case_full(void) {
    if (g_dir[0] != 0) { /* the disk only: tmpfs is the kernel's own memory */
        printf("    (not run on tmpfs)\n");
        return 0;
    }
    const char *p = path_for(0, "fill");
    static char block[65536];
    memset(block, 'F', sizeof block);
    unlink(p);
    const long blocks0 = free_blocks();
    const int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 2;
    long total = 0, last = 0;
    int err = 0;
    for (int i = 0; i < 8192; ++i) {
        errno = 0;
        last = write(fd, block, sizeof block);
        if (last <= 0) { err = errno; break; }
        total += last;
    }
    printf("    wrote %ld KiB, then write returned %ld (errno %d); %ld blocks left\n", total / 1024, last, err,
           free_blocks());
    CHECK(last == -1 && err == ENOSPC, "on a full disk write returned %ld with errno %d, want -1 with ENOSPC", last, err);
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == total, "the file holds %ld bytes, %ld were reported written",
          (long)st.st_size, total);
    /* Still full for everyone else, too. */
    const int other = open(path_for(1, "more"), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (other >= 0) {
        errno = 0;
        const long w = write(other, block, sizeof block);
        CHECK(w < (long)sizeof block, "a second file took %ld more bytes on a full disk", w);
        close(other);
        unlink(g_path[1]);
    }
    close(fd);
    CHECK(unlink(p) == 0, "unlink failed");
    CHECK(free_blocks() == blocks0, "after removing the file: %ld blocks free, %ld before", free_blocks(), blocks0);
    return g_wrong;
}

/* ---- 7. a mapping outlives the descriptor and the name ---------------------------- */
static int case_mapped(void) {
    const char *p = path_for(0, "lib"), *other = path_for(1, "churn");
    enum { PAGES = 24, PAGE = 4096 };
    static unsigned char pattern[PAGES * PAGE], junk[PAGES * PAGE];
    for (unsigned i = 0; i < sizeof pattern; ++i) pattern[i] = (unsigned char)(i * 7 + (i >> 12) * 13 + 1);
    memset(junk, 0xEE, sizeof junk);
    unlink(p); unlink(other);
    int fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, pattern, sizeof pattern) != (long)sizeof pattern) return 2;
    close(fd);
    const long inodes0 = free_inodes(); /* with the file in place */
    int ready[2], go[2];
    if (pipe(ready) || pipe(go)) return 2;
    const pid_t c = fork();
    if (c == 0) {
        /* What the dynamic loader does with a library: open, map, close. */
        const int f = open(p, O_RDONLY);
        const unsigned char *m = mmap(NULL, sizeof pattern, PROT_READ, MAP_PRIVATE, f, 0);
        close(f);
        if (m == MAP_FAILED) _exit(2);
        volatile unsigned char first = m[0]; /* one page touched, the others not yet */
        (void)first;
        char t;
        close(go[1]);
        write(ready[1], "m", 1);
        read(go[0], &t, 1); /* until the parent has replaced the file */
        unsigned bad = 0;
        for (unsigned i = 0; i < sizeof pattern; ++i)
            if (m[i] != pattern[i]) ++bad;
        _exit(bad == 0 ? 0 : 1);
    }
    char t;
    close(ready[1]);
    close(go[0]);
    read(ready[0], &t, 1);
    /* The upgrade: the file goes, and new files take whatever space is free. */
    CHECK(unlink(p) == 0, "unlink failed");
    fd = open(other, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    for (int i = 0; fd >= 0 && i < 3; ++i) write(fd, junk, sizeof junk);
    if (fd >= 0) close(fd);
    const long inodes_mapped = free_inodes();
    close(go[1]);
    int st = 0;
    waitpid(c, &st, 0);
    printf("    the mapping after its file was unlinked and other files were written: %s\n",
           WIFEXITED(st) && WEXITSTATUS(st) == 0 ? "intact" : "DAMAGED");
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the mapped file's untouched pages were lost (status %x)", st);
    CHECK(inodes_mapped == inodes0 - 1, "while mapped: %ld free inodes, want %ld (the unlinked file still held)",
          inodes_mapped, inodes0 - 1);
    unlink(other);
    long inodes1 = -1;
    for (int i = 0; i < 200; ++i) { /* the mapper's address space goes a few ticks after it exits */
        inodes1 = free_inodes();
        if (inodes1 == inodes0 + 1) break;
        usleep(10000);
    }
    CHECK(inodes1 == inodes0 + 1, "after the mapper exited: %ld free inodes, want %ld", inodes1, inodes0 + 1);
    return g_wrong;
}

struct tcase { const char *name; int (*run)(void); };
static int run_case(const struct tcase *t, const char *dir, const char *fsname) {
    const pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) {
        alarm(120);
        g_dir = dir;
        const int r = t->run();
        fflush(stdout);
        _exit(r);
    }
    int st = 0;
    waitpid(c, &st, 0);
    const int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    printf("  %s on %s: %s status=%x\n", t->name, fsname, ok ? "ok" : "WRONG", st);
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct tcase cases[] = {
        {"an unlinked file lives while it is open", case_unlinked},
        {"a scratch file without a name", case_tmpfile},
        {"rename over an open file", case_replaced},
        {"rename of an open file", case_rotated},
        {"a killed holder gives the space back", case_killed},
        {"through a symbolic link", case_symlink},
        {"a mapping holds its file", case_mapped},
        {"several unlinked files, closed in any order", case_several},
        {"a full disk says so", case_full},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i], "", "the disk");
        failures += run_case(&cases[i], "/tmp", "tmpfs");
        ran += 2;
    }
    printf("OPENFILE %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
