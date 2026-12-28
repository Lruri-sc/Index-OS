/* File positions and the open file description.
 *
 * open() creates an "open file description": the object that holds the file
 * position and the status flags (O_APPEND, O_NONBLOCK). A descriptor is only a
 * name for one. dup(), fork() and descriptor passing make MORE NAMES for the
 * same description, so they share its position; a second open() of the same
 * file makes a new description with a position of its own (POSIX "File
 * Descriptor" / "Open File Description"; Linux struct file).
 *
 * That sharing is what makes the most ordinary shell lines work:
 *     { date; uname -a; } > info.txt      # two processes, one position
 *     make > build.log 2>&1               # two descriptors, one position
 * With a position per descriptor each writer starts where the description was
 * when the descriptor was copied, and they overwrite each other.
 *
 *  - duplicates (dup, dup2, F_DUPFD) share the position; pread/pwrite leave it;
 *  - a forked child shares it, for writes, reads and lseek, in both directions;
 *  - the commands a shell runs write one after another into its redirection;
 *  - O_APPEND: every write goes to the end of the file as it is at that moment,
 *    whoever extended it; F_GETFL shows the flag, F_SETFL changes it, and the
 *    flag is the description's (shared by duplicates);
 *  - writers that share a description, and writers that each opened the file
 *    with O_APPEND, never overwrite each other;
 *  - a descriptor received over a unix socket (SCM_RIGHTS) shares it too;
 *  - a directory's read position is shared the same way.
 * The file cases run on the disk filesystem and on tmpfs.
 *
 * Linux fs/read_write.c (ksys_write, f_pos), fs/file.c (fdget_pos),
 * fs/fcntl.c (setfl), mm/filemap.c (generic_write_checks: IOCB_APPEND).
 * Success marker: FILEPOS PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static const char *g_dir; /* "" = the disk filesystem's root, "/tmp" = tmpfs */
static char g_path[96];
static const char *path_for(const char *leaf) {
    snprintf(g_path, sizeof g_path, "%s/fp_%s", g_dir, leaf);
    return g_path;
}

static long slurp(const char *path, char *buf, long cap) {
    const int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    long total = 0;
    for (;;) {
        const long n = read(fd, buf + total, (unsigned long)(cap - 1 - total));
        if (n <= 0) break;
        total += n;
    }
    close(fd);
    buf[total] = 0;
    return total;
}

static long pos(int fd) { return (long)lseek(fd, 0, SEEK_CUR); }

/* ---- 1. duplicates ---------------------------------------------------------------- */
static int case_duplicates(void) {
    char p[96], got[64];
    strcpy(p, path_for("dup"));
    unlink(p);
    const int fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 2;
    const int d = dup(fd), d2 = dup2(fd, 50), f = fcntl(fd, F_DUPFD, 51);
    CHECK(d >= 0 && d2 == 50 && f >= 51, "could not duplicate: %d %d %d", d, d2, f);
    CHECK(write(fd, "AAAA", 4) == 4 && write(d, "BBBB", 4) == 4 && write(d2, "CCCC", 4) == 4 &&
          write(f, "DDDD", 4) == 4, "a write failed");
    printf("    positions after 4 writes of 4 bytes through 4 names: %ld %ld %ld %ld\n", pos(fd), pos(d), pos(d2),
           pos(f));
    CHECK(pos(fd) == 16 && pos(d) == 16 && pos(d2) == 16 && pos(f) == 16,
          "positions %ld %ld %ld %ld, want 16 for all", pos(fd), pos(d), pos(d2), pos(f));
    long n = slurp(p, got, sizeof got);
    printf("    file: \"%s\"\n", got);
    CHECK(n == 16 && memcmp(got, "AAAABBBBCCCCDDDD", 16) == 0, "file is \"%s\" (%ld bytes)", got, n);

    /* lseek through one name moves them all; a read through another continues there. */
    char b[8] = {0};
    CHECK(lseek(d, 2, SEEK_SET) == 2, "lseek failed");
    CHECK(read(fd, b, 4) == 4 && memcmp(b, "AABB", 4) == 0, "read after lseek on a duplicate got \"%.4s\"", b);
    CHECK(pos(f) == 6 && pos(d2) == 6, "after lseek(2)+read(4): %ld %ld, want 6", pos(f), pos(d2));
    /* pread / pwrite use their own offset and leave the position alone. */
    CHECK(pread(d2, b, 4, 8) == 4 && memcmp(b, "CCCC", 4) == 0, "pread got \"%.4s\"", b);
    CHECK(pwrite(f, "xx", 2, 0) == 2, "pwrite failed");
    CHECK(pos(fd) == 6, "pread/pwrite moved the position to %ld", pos(fd));
    /* A second open() is a different description. */
    const int other = open(p, O_RDWR);
    CHECK(other >= 0 && pos(other) == 0, "a fresh open starts at %ld", pos(other));
    CHECK(read(other, b, 2) == 2 && memcmp(b, "xx", 2) == 0, "fresh open read \"%.2s\"", b);
    CHECK(pos(fd) == 6 && pos(other) == 2, "an independent open moved the position: %ld / %ld", pos(fd),
          pos(other));
    CHECK(lseek(fd, 0, SEEK_END) == 16 && pos(d) == 16 && pos(other) == 2, "SEEK_END: %ld %ld %ld", pos(fd),
          pos(d), pos(other));
    /* The description lives as long as any name for it. */
    close(fd);
    CHECK(write(d, "E", 1) == 1 && pos(d2) == 17 && pos(f) == 17, "after closing the first name: %ld %ld",
          pos(d2), pos(f));
    /* A vector write is one write. */
    struct iovec iov[2] = {{(void *)"12", 2}, {(void *)"345", 3}};
    CHECK(writev(d2, iov, 2) == 5 && pos(d) == 22, "writev: position %ld, want 22", pos(d));
    n = slurp(p, got, sizeof got);
    CHECK(n == 22 && memcmp(got, "xxAABBBBCCCCDDDDE12345", 22) == 0, "final file \"%s\" (%ld bytes)", got, n);
    close(d); close(d2); close(f); close(other);
    unlink(p);
    return g_wrong;
}

/* ---- 2. fork ---------------------------------------------------------------------- */
static int case_fork(void) {
    char p[96], got[64];
    strcpy(p, path_for("fork"));
    unlink(p);
    const int fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 2;
    CHECK(write(fd, "head\n", 5) == 5, "write failed");
    pid_t c = fork();
    if (c == 0) _exit(write(fd, "child\n", 6) == 6 ? 0 : 1);
    int st = 0;
    waitpid(c, &st, 0);
    printf("    parent's position after the child wrote 6 bytes: %ld\n", pos(fd));
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "child failed");
    CHECK(pos(fd) == 11, "parent's position is %ld after the child's write, want 11", pos(fd));
    CHECK(write(fd, "parent\n", 7) == 7, "write failed");
    long n = slurp(p, got, sizeof got);
    printf("    file: %ld bytes\n", n);
    CHECK(n == 18 && memcmp(got, "head\nchild\nparent\n", 18) == 0, "file is \"%s\" (%ld bytes)", got, n);

    /* Reads and lseek, child to parent. */
    lseek(fd, 0, SEEK_SET);
    c = fork();
    if (c == 0) {
        char b[8];
        const int ok = read(fd, b, 5) == 5 && memcmp(b, "head\n", 5) == 0 && lseek(fd, 6, SEEK_CUR) == 11;
        _exit(ok ? 0 : 1);
    }
    waitpid(c, &st, 0);
    char b[8] = {0};
    const long r = read(fd, b, 7);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "reading child failed");
    CHECK(r == 7 && memcmp(b, "parent\n", 7) == 0, "parent read %ld bytes \"%.7s\" after the child read and skipped",
          r, b);
    /* And parent to child: the child sees what the parent does AFTER the fork. */
    int go[2];
    if (pipe(go)) return 2;
    c = fork();
    if (c == 0) {
        char t;
        close(go[1]);
        read(go[0], &t, 1); /* until the parent has moved */
        _exit(pos(fd) == 3 ? 0 : 1);
    }
    close(go[0]);
    lseek(fd, 3, SEEK_SET);
    close(go[1]);
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the child did not see the parent's later lseek");
    close(fd);
    unlink(p);
    return g_wrong;
}

/* ---- 3. a shell's redirection ----------------------------------------------------- */
static int case_shell(void) {
    char p[96], got[128];
    strcpy(p, path_for("shell"));
    unlink(p);
    const int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 2;
    const pid_t c = fork();
    if (c == 0) {
        dup2(fd, 1);
        dup2(fd, 2); /* the shell's "> file 2>&1" */
        close(fd);
        execl("/bin/sh", "sh", "-c",
              "echo one; /bin/busybox echo two; echo three >&2; "
              "/bin/busybox sh -c 'echo four; echo five >&2'; /bin/busybox echo six >&2; echo seven",
              (char *)NULL);
        _exit(99);
    }
    int st = 0;
    waitpid(c, &st, 0);
    const long n = slurp(p, got, sizeof got);
    static const char want[] = "one\ntwo\nthree\nfour\nfive\nsix\nseven\n";
    printf("    the shell's output file: %ld bytes (want %d)\n", n, (int)sizeof want - 1);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the shell failed: status %x", st);
    if (n != (long)sizeof want - 1 || memcmp(got, want, sizeof want - 1) != 0) {
        g_wrong = 1;
        for (long i = 0; i < n; ++i)
            if (got[i] == '\n') got[i] = '|';
        printf("    WRONG: file is \"%s\"\n", got);
    }
    close(fd);
    unlink(p);
    return g_wrong;
}

/* ---- 4. O_APPEND ------------------------------------------------------------------ */
static int case_append(void) {
    char p[96], got[64];
    strcpy(p, path_for("append"));
    unlink(p);
    const int a = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_APPEND, 0644);
    const int b = open(p, O_WRONLY | O_APPEND);
    if (a < 0 || b < 0) return 2;
    CHECK(write(a, "1", 1) == 1 && write(b, "22", 2) == 2 && write(a, "333", 3) == 3 && write(b, "4", 1) == 1,
          "a write failed");
    long n = slurp(p, got, sizeof got);
    printf("    two O_APPEND descriptions taking turns: \"%s\"\n", got);
    CHECK(n == 7 && memcmp(got, "1223334", 7) == 0, "file is \"%s\"", got);
    CHECK(pos(a) == 6 && pos(b) == 7, "positions after appending: %ld %ld, want 6 7", pos(a), pos(b));
    /* The position does not matter to an appending write. */
    lseek(a, 0, SEEK_SET);
    CHECK(write(a, "5", 1) == 1, "write failed");
    n = slurp(p, got, sizeof got);
    CHECK(n == 8 && memcmp(got, "12233345", 8) == 0, "after lseek(0)+write: \"%s\"", got);
    CHECK(pos(a) == 8, "position after an appending write: %ld, want 8", pos(a));
    /* The flag is visible, and F_SETFL takes it away and gives it. */
    int fl = fcntl(a, F_GETFL);
    CHECK((fl & O_APPEND) && (fl & O_ACCMODE) == O_WRONLY, "F_GETFL = %#x", fl);
    CHECK(fcntl(a, F_SETFL, fl & ~O_APPEND) == 0 && !(fcntl(a, F_GETFL) & O_APPEND), "could not clear O_APPEND");
    lseek(a, 0, SEEK_SET);
    CHECK(write(a, "X", 1) == 1, "write failed");
    n = slurp(p, got, sizeof got);
    CHECK(n == 8 && memcmp(got, "X2233345", 8) == 0, "without O_APPEND the write goes to the position: \"%s\"", got);
    const int c = open(p, O_WRONLY);
    CHECK(c >= 0 && !(fcntl(c, F_GETFL) & O_APPEND), "a plain open has O_APPEND");
    CHECK(fcntl(c, F_SETFL, O_APPEND) == 0 && (fcntl(c, F_GETFL) & O_APPEND), "could not set O_APPEND");
    CHECK(write(c, "Y", 1) == 1, "write failed");
    n = slurp(p, got, sizeof got);
    printf("    after clearing the flag on one and setting it on another: \"%s\"\n", got);
    CHECK(n == 9 && memcmp(got, "X2233345Y", 9) == 0, "file is \"%s\"", got);
    /* pwrite on an appending description appends as well (Linux; pwrite(2), BUGS)
     * and, like every pwrite, leaves the position where it was. */
    const long before_pwrite = pos(c);
    CHECK(pwrite(c, "Q", 1, 0) == 1, "pwrite failed");
    n = slurp(p, got, sizeof got);
    CHECK(n == 10 && memcmp(got, "X2233345YQ", 10) == 0 && pos(c) == before_pwrite,
          "pwrite on an O_APPEND description: \"%s\", position %ld (was %ld)", got, pos(c), before_pwrite);
    /* The flag belongs to the description: a duplicate shows and changes the same one. */
    const int d = dup(c);
    CHECK((fcntl(d, F_GETFL) & O_APPEND), "the duplicate does not show O_APPEND");
    CHECK(fcntl(d, F_SETFL, 0) == 0 && !(fcntl(c, F_GETFL) & O_APPEND),
          "clearing O_APPEND through the duplicate did not clear it on the original");
    /* A child's append is seen by the parent's next append (and the other way). */
    CHECK(fcntl(a, F_SETFL, O_APPEND) == 0, "F_SETFL failed");
    const pid_t k = fork();
    if (k == 0) _exit(write(b, "kk", 2) == 2 ? 0 : 1);
    int st = 0;
    waitpid(k, &st, 0);
    CHECK(write(a, "p", 1) == 1, "write failed");
    n = slurp(p, got, sizeof got);
    CHECK(n == 13 && memcmp(got, "X2233345YQkkp", 13) == 0, "after a child's append: \"%s\"", got);
    close(a); close(b); close(c); close(d);
    unlink(p);
    return g_wrong;
}

/* ---- 5. writers at the same time --------------------------------------------------- */
#define WRITERS 4
#define RECORDS 120
#define RECLEN 16
static void write_records(int fd, int w) {
    char rec[RECLEN + 1];
    for (int i = 0; i < RECORDS; ++i) {
        snprintf(rec, sizeof rec, "w%d-%05d-padpad\n", w, i);
        if (write(fd, rec, RECLEN) != RECLEN) _exit(1);
    }
}

static int check_records(const char *p, const char *what) {
    static char all[WRITERS * RECORDS * RECLEN + 64];
    const long n = slurp(p, all, sizeof all);
    int next[WRITERS] = {0}, damaged = 0, out_of_order = 0;
    for (long o = 0; o + RECLEN <= n; o += RECLEN) {
        int w = -1, i = -1;
        if (sscanf(all + o, "w%1d-%5d-padpad", &w, &i) != 2 || w < 0 || w >= WRITERS ||
            memcmp(all + o + 8, "-padpad\n", 8) != 0) {
            ++damaged;
            continue;
        }
        if (i != next[w]) ++out_of_order;
        next[w] = i + 1;
    }
    int complete = 1;
    for (int w = 0; w < WRITERS; ++w)
        if (next[w] != RECORDS) complete = 0;
    printf("    %s: %ld bytes (want %d), damaged records %d, out of order %d\n", what, n,
           WRITERS * RECORDS * RECLEN, damaged, out_of_order);
    CHECK(n == WRITERS * RECORDS * RECLEN && !damaged && !out_of_order && complete,
          "%s: records were lost or overwritten", what);
    return g_wrong;
}

static int case_writers(void) {
    char p[96];
    strcpy(p, path_for("many"));
    for (int mode = 0; mode < 2; ++mode) {
        unlink(p);
        /* mode 0: one description, inherited by every writer.
         * mode 1: every writer opens the file itself with O_APPEND. */
        const int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) return 2;
        int go[2];
        if (pipe(go)) return 2;
        pid_t kids[WRITERS];
        for (int w = 0; w < WRITERS; ++w) {
            kids[w] = fork();
            if (kids[w] == 0) {
                char t;
                close(go[1]);
                int out = fd;
                if (mode == 1) out = open(p, O_WRONLY | O_APPEND);
                read(go[0], &t, 1); /* all start together */
                write_records(out, w);
                _exit(0);
            }
        }
        close(go[0]);
        close(go[1]);
        int bad = 0;
        for (int w = 0; w < WRITERS; ++w) {
            int st = 0;
            waitpid(kids[w], &st, 0);
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) bad = 1;
        }
        CHECK(!bad, "a writer failed");
        if (mode == 0)
            CHECK(pos(fd) == WRITERS * RECORDS * RECLEN, "the shared position ended at %ld, want %d", pos(fd),
                  WRITERS * RECORDS * RECLEN);
        close(fd);
        check_records(p, mode == 0 ? "4 writers sharing one description" : "4 writers, each with its own O_APPEND open");
    }
    unlink(p);
    return g_wrong;
}

/* ---- 6. a passed descriptor -------------------------------------------------------- */
static int send_fd(int sock, int fd) {
    char dummy = 'X';
    struct iovec iov = {&dummy, 1};
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof cbuf);
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof cbuf;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(int));
    return (int)sendmsg(sock, &msg, 0);
}

static int recv_fd(int sock) {
    char dummy = 0;
    struct iovec iov = {&dummy, 1};
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof cbuf);
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof cbuf;
    if (recvmsg(sock, &msg, 0) < 0) return -1;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (c == NULL || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(c), sizeof(int));
    return fd;
}

static int case_passed(void) {
    char p[96], got[32];
    strcpy(p, path_for("pass"));
    unlink(p);
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) return 2;
    const int fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 2;
    CHECK(write(fd, "ab", 2) == 2, "write failed");
    const pid_t c = fork();
    if (c == 0) {
        close(sv[0]);
        close(fd); /* use only the received name */
        const int r = recv_fd(sv[1]);
        if (r < 0) _exit(2);
        const int ok = pos(r) == 2 && write(r, "cd", 2) == 2;
        _exit(ok ? 0 : 1);
    }
    close(sv[1]);
    CHECK(send_fd(sv[0], fd) == 1, "sendmsg failed");
    int st = 0;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "the receiver saw another position (exit %d)",
          WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    printf("    sender's position after the receiver wrote 2 bytes: %ld\n", pos(fd));
    CHECK(pos(fd) == 4, "sender's position is %ld, want 4", pos(fd));
    CHECK(write(fd, "ef", 2) == 2, "write failed");
    const long n = slurp(p, got, sizeof got);
    CHECK(n == 6 && memcmp(got, "abcdef", 6) == 0, "file is \"%s\"", got);
    close(fd);
    close(sv[0]);
    unlink(p);
    return g_wrong;
}

/* ---- 7. a directory's read position ------------------------------------------------ */
static long dir_entries(int fd) {
    char buf[1024];
    long total = 0;
    for (;;) {
        const long n = syscall(SYS_getdents64, fd, buf, sizeof buf);
        if (n <= 0) return n < 0 ? -1 : total;
        for (long o = 0; o < n;) {
            const unsigned short reclen = *(unsigned short *)(buf + o + 16);
            if (reclen == 0) return -1;
            ++total;
            o += reclen;
        }
    }
}

static int case_directory(void) {
    const int fd = open("/bin", O_RDONLY | O_DIRECTORY);
    if (fd < 0) return 2;
    const int d = dup(fd);
    const long first = dir_entries(fd);
    const long again = dir_entries(d); /* same description: already at the end */
    printf("    /bin: %ld entries through one name, then %ld more through its duplicate\n", first, again);
    CHECK(first > 2, "could not list /bin (%ld)", first);
    CHECK(again == 0, "the duplicate started over (%ld entries)", again);
    CHECK(lseek(d, 0, SEEK_SET) == 0, "rewinding the directory failed");
    const long rewound = dir_entries(fd);
    CHECK(rewound == first, "after rewinding through the duplicate: %ld entries, want %ld", rewound, first);
    const int other = open("/bin", O_RDONLY | O_DIRECTORY);
    const long fresh = dir_entries(other);
    CHECK(fresh == first, "a fresh open listed %ld entries, want %ld", fresh, first);
    close(fd); close(d); close(other);
    return g_wrong;
}

struct tcase { const char *name; int (*run)(void); int per_fs; };
static int run_case(const struct tcase *t, const char *dir, const char *fsname) {
    const pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) {
        g_dir = dir;
        const int r = t->run();
        fflush(stdout);
        _exit(r);
    }
    int st = 0;
    waitpid(c, &st, 0);
    const int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0;
    printf("  %s%s%s: %s status=%x\n", t->name, fsname[0] ? " on " : "", fsname, ok ? "ok" : "WRONG", st);
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct tcase cases[] = {
        {"duplicates share one position", case_duplicates, 1},
        {"a forked child shares the position", case_fork, 1},
        {"a shell's commands write one after another", case_shell, 1},
        {"O_APPEND writes go to the end", case_append, 1},
        {"writers at the same time", case_writers, 1},
        {"a passed descriptor shares the position", case_passed, 0},
        {"a directory's read position", case_directory, 0},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        if (cases[i].per_fs) {
            failures += run_case(&cases[i], "", "the disk");
            failures += run_case(&cases[i], "/tmp", "tmpfs");
            ran += 2;
        } else {
            failures += run_case(&cases[i], "", "");
            ++ran;
        }
    }
    printf("FILEPOS %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
