/* What a program needs is still on the disk: it sleeps until that has come, and begins again.
 *
 * There used to be one way to wait for the disk: on the spot, with the lock of the file systems and with interrupts off. Nothing else ran
 * on that CPU, and nobody else got at a file. Now what is missing is sent for, whatever the attempt has come to is void, the program lies down
 * (state D), and the call is made again (src/index/orsola.hpp). So a call must not have done anything when it fails for that; and one
 * that reads a great deal gets on piece by piece, and lets interrupts in.
 *
 *   again     what programs do with files, each of it once for every single block that the kernel looks at on the way: that one is said to
 *             be missing (prctl('IDJP', 10, n): root only). Nothing of it is to be seen, and nothing is to be left over.
 *   cold      the same, while somebody throws away all the time what is in memory of the disk.
 *   crowd     several of them at a time.
 *   asleep    whoever waits for the disk is asleep, and another one works meanwhile.
 *   let-in    a very long read() does not keep the others from the CPU.
 *   shared    several read from one open file at a time: everybody gets a connected piece, and nobody the same.
 *   ended     one that is killed in the middle, a file that is cut short, a buffer that ends too early.
 *   signals   what comes while it waits: it comes afterwards, and SIGKILL at once.
 *   pages     programs' pages that come from the disk, for many at a time.
 *   tree      a tree of directories, looked through cold and warm.
 * Every group runs in a process of its own.   napping [group [scene [n]]]
 * Success marker: NAPPING PASS.
 * (What hungry.c does for memory is of use here, too: its scenes, and how it counts what is left over.) */
// build with: -lpthread
#include <sys/prctl.h>
#define prctl(what, ...) ((what) == IDHD ? 0 : prctl(what, __VA_ARGS__)) /* (memory is not refused here) */
#define main hungry_main
#include "hungry.c"
#undef main
#undef prctl
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/sendfile.h>

#define IDJP 0x49444A50L
static void forget(void) { prctl(IDJP, 9, 0, 0, 0); }                 /* all that the disk has, too */
static long trial(long n) { return prctl(IDJP, 10, n, 0, 0); }       /* the nth look finds nothing; how many have there been? */
#define SAYS(call, what_) do { errno = 0; const long r_ = (long)(call); const int e_ = errno; atomic_store(&S->where, __LINE__); if (r_ != -1 || e_ != (what_)) { atomic_store(&S->error, r_ == -1 ? e_ : 0); return -1; } } while (0)

/* ---- files whose bytes say where they are ---- */
static void number(void *p, long off, long n) { uint64_t *const w = p; for (long i = 0; i < n / 8; i++) w[i] = (uint64_t)(off / 8 + i) * 0x9E3779B97F4A7C15ull + 1; }
static long where_of(uint64_t w) { return (long)((w - 1) * 0xF1DE83E19937733Dull) * 8; } /* (the inverse) */
static int is_numbered(const void *p, long off, long n) { const uint64_t *const w = p; for (long i = 0; i < n / 8; i++) if (w[i] != (uint64_t)(off / 8 + i) * 0x9E3779B97F4A7C15ull + 1) return 0; return 1; }
static int numbered_file(const char *path, long size) {
    static char b[256 * 1024];
    const int f = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    for (long at = 0; f >= 0 && at < size; at += sizeof b) {
        const long n = size - at < (long)sizeof b ? size - at : (long)sizeof b;
        number(b, at, n);
        if (write(f, b, (size_t)n) != n) { close(f); return -1; }
    }
    if (f < 0 || fsync(f) != 0) return -1;
    return f;
}

/* ---- what programs do with files ---- */
static int n_open(void) {
    int f, g;
    struct stat st;
    MUST(mkdir(DISK "/d", 0755) == 0 && mkdir(DISK "/d/e", 0755) == 0 && symlink("d/e", DISK "/way") == 0 && symlink("nowhere", DISK "/lost") == 0);
    MUST((f = open(DISK "/way/f", O_RDWR | O_CREAT | O_EXCL, 0640)) >= 0 && write(f, g_a, 5000) == 5000 && close(f) == 0);
    SAYS(open(DISK "/d/e/f", O_RDWR | O_CREAT | O_EXCL, 0640), EEXIST);
    SAYS(open(DISK "/d/e/g", O_RDWR), ENOENT);
    SAYS(open(DISK "/d/e/f/x", O_RDWR | O_CREAT, 0600), ENOTDIR);
    SAYS(open(DISK "/d/e/f", O_RDONLY | O_DIRECTORY), ENOTDIR);
    SAYS(open(DISK "/way", O_RDONLY | O_NOFOLLOW), ELOOP);
    SAYS(open(DISK "/lost", O_RDONLY), ENOENT);
    SAYS(open(DISK "/lost/x", O_RDWR | O_CREAT, 0600), ENOENT);
    SAYS(open(DISK "/d", O_RDWR), EISDIR);
    MUST((f = open(DISK "/d/../way/../e/f", O_RDWR | O_APPEND)) >= 0);
    MUST(write(f, "end", 3) == 3 && lseek(f, 0, SEEK_CUR) == 5003);
    MUST(pread(f, g_b, 10, 5000) == 3 && !memcmp(g_b, "end", 3));
    MUST((g = open(DISK "/way/f", O_WRONLY | O_TRUNC)) >= 0);
    MUST(fstat(f, &st) == 0 && st.st_size == 0);
    MUST(write(f, "x", 1) == 1 && lseek(f, 0, SEEK_CUR) == 1);
    MUST(close(f) == 0 && close(g) == 0);
    MUST((f = open(DISK "/lost", O_WRONLY | O_CREAT, 0600)) >= 0); /* (there is something now where it leads) */
    MUST(stat(DISK "/nowhere", &st) == 0 && st.st_mode == (S_IFREG | 0600));
    MUST((f = open(DISK "/d", O_RDONLY | O_DIRECTORY)) >= 0 && (g = openat(f, "e/f", O_RDONLY)) >= 0 && read(g, g_b, 10) == 1);
    return 0;
}
static int n_ask(void) {
    struct stat a, b, c;
    struct statfs s, t;
    struct statx x;
    int f;
    char to[300];
    MUST(mkdir(DISK "/deep", 0755) == 0 && mkdir(DISK "/deep/er", 0750) == 0 && mkdir(DISK "/deep/er/still", 0755) == 0);
    MUST((f = a_file(DISK "/deep/er/f", 0)) >= 0 && pwrite(f, g_a, 3000, 0) == 3000 && pwrite(f, g_a, 3000, 700000) == 3000 && fchmod(f, 0751) == 0 && fchown(f, 3, 4) == 0);
    MUST(symlink("deep/er/f", DISK "/s") == 0);
    MUST(stat(DISK "/s", &a) == 0 && lstat(DISK "/s", &b) == 0 && fstat(f, &c) == 0);
    MUST(a.st_ino == c.st_ino && a.st_size == 703000 && a.st_mode == (S_IFREG | 0751) && a.st_uid == 3 && a.st_gid == 4 && S_ISLNK(b.st_mode) && b.st_size == 9);
    MUST(statx(AT_FDCWD, DISK "/s", 0, STATX_BASIC_STATS, &x) == 0 && x.stx_ino == a.st_ino && x.stx_blocks == (uint64_t)a.st_blocks && a.st_blocks > 0 && a.st_blocks < 100);
    MUST(fstatat(f, "", &b, AT_EMPTY_PATH) == 0 && b.st_ino == a.st_ino);
    MUST(readlink(DISK "/s", to, sizeof to) == 9 && !memcmp(to, "deep/er/f", 9));
    SAYS(readlink(DISK "/deep", to, sizeof to), EINVAL);
    MUST(access(DISK "/deep/er/f", R_OK | W_OK | X_OK) == 0);
    SAYS(access(DISK "/deep/er/none", F_OK), ENOENT);
    SAYS(access(DISK "/deep/er/f/none", F_OK), ENOTDIR);
    MUST(lseek(f, 0, SEEK_END) == 703000 && lseek(f, 100000, SEEK_DATA) == 100000 && lseek(f, 0, SEEK_HOLE) == 703000); /* (an ext2 tells of no holes) */
    SAYS(lseek(f, 703000, SEEK_DATA), ENXIO);
    MUST(lseek(f, 0, SEEK_CUR) == 703000);
    MUST(chdir(DISK "/deep/er/still") == 0 && getcwd(to, sizeof to) && !strcmp(to, DISK "/deep/er/still"));
    MUST(access("../f", R_OK) == 0 && chdir("..") == 0 && getcwd(to, sizeof to) && !strcmp(to, DISK "/deep/er"));
    MUST(statfs(DISK, &s) == 0 && fstatfs(f, &t) == 0 && s.f_type == 0xEF53 && s.f_blocks == t.f_blocks && s.f_bfree == t.f_bfree);
    MUST(rename(DISK "/deep", DISK "/shallow") == 0 && getcwd(to, sizeof to) && !strcmp(to, DISK "/shallow/er"));
    MUST(chdir("/") == 0);
    return 0;
}
static int n_change(void) {
    int f, d;
    struct stat a, b;
    const struct timespec t[2] = {{1000, 5}, {2000, 6}};
    MUST(mkdir(DISK "/a", 0755) == 0 && mkdir(DISK "/b", 0755) == 0 && mkdir(DISK "/b/full", 0755) == 0 && (f = a_file(DISK "/a/f", 0)) >= 0 && write(f, g_a, 90000) == 90000);
    MUST(truncate(DISK "/a/f", 40001) == 0 && ftruncate(f, 60000) == 0 && fstat(f, &a) == 0 && a.st_size == 60000);
    MUST(pread(f, g_b, 100000, 0) == 60000 && !memcmp(g_a, g_b, 40001) && g_b[40001] == 0 && g_b[59999] == 0);
    MUST(link(DISK "/a/f", DISK "/b/g") == 0 && stat(DISK "/b/g", &b) == 0 && b.st_nlink == 2 && b.st_ino == a.st_ino);
    SAYS(link(DISK "/a/f", DISK "/b/g"), EEXIST);
    SAYS(link(DISK "/a", DISK "/b/h"), EPERM);
    SAYS(symlink("x", DISK "/b/g"), EEXIST);
    MUST(symlink("../a", DISK "/b/up") == 0 && chmod(DISK "/b/up/f", 04711) == 0 && lchown(DISK "/b/up", 5, 6) == 0 && chown(DISK "/b/up/f", 7, 8) == 0);
    MUST(lstat(DISK "/b/up", &b) == 0 && b.st_uid == 5 && b.st_gid == 6 && fstat(f, &a) == 0 && a.st_mode == (S_IFREG | 0711) && a.st_uid == 7 && a.st_gid == 8);
    MUST(utimensat(AT_FDCWD, DISK "/b/g", t, 0) == 0 && fstat(f, &a) == 0 && a.st_atime == 1000 && a.st_mtime == 2000);
    SAYS(syscall(SYS_renameat2, AT_FDCWD, DISK "/a/f", AT_FDCWD, DISK "/b/full", 1 /*NOREPLACE*/), EEXIST);
    SAYS(rename(DISK "/a/f", DISK "/b/full"), EISDIR);
    SAYS(rename(DISK "/a", DISK "/a/x"), EINVAL);
    SAYS(rename(DISK "/a", DISK "/b"), ENOTEMPTY);
    MUST(rename(DISK "/a/f", DISK "/a/k") == 0);
    SAYS(stat(DISK "/a/f", &b), ENOENT);
    MUST(rename(DISK "/b/full", DISK "/a/full") == 0 && stat(DISK "/a", &b) == 0 && b.st_nlink == 3 && stat(DISK "/b", &b) == 0 && b.st_nlink == 2);
    SAYS(rmdir(DISK "/b"), ENOTEMPTY);
    SAYS(rmdir(DISK "/b/g"), ENOTDIR);
    SAYS(unlink(DISK "/b"), EISDIR);
    MUST(mkfifo(DISK "/b/p", 0600) == 0);
    SAYS(open(DISK "/b/p", O_WRONLY | O_NONBLOCK), ENXIO);
    MUST((d = open(DISK "/b/p", O_RDWR)) >= 0 && write(d, "ab", 2) == 2 && read(d, g_b, 5) == 2 && close(d) == 0);
    struct sockaddr_un at = {AF_UNIX, DISK "/b/sock"};
    MUST((d = socket(AF_UNIX, SOCK_DGRAM, 0)) >= 0 && bind(d, (void *)&at, sizeof at) == 0);
    MUST(sendto(d, "hello", 5, 0, (void *)&at, sizeof at) == 5 && recv(d, g_b, 10, 0) == 5);
    const pid_t c = fork();
    if (c == 0) _exit(chroot(DISK "/a") != 0 || chdir("/") != 0 || stat("/k", &b) != 0 || b.st_ino != a.st_ino || stat("/../full", &b) != 0);
    int st;
    MUST(waitpid(c, &st, 0) == c && st == 0);
    MUST(fstat(f, &a) == 0 && a.st_nlink == 2 && unlink(DISK "/a/k") == 0 && unlink(DISK "/b/g") == 0 && fstat(f, &a) == 0 && a.st_nlink == 0 && pread(f, g_b, 10, 0) == 10);
    return 0;
}
static int n_events(void) { /* what those hear who watch: all of it, once, in order */
    static char is[1000];
    int i, f;
    is[0] = 0;
    MUST((i = inotify_init1(IN_NONBLOCK)) >= 0 && inotify_add_watch(i, DISK, IN_ALL_EVENTS & ~(IN_MOVE_SELF)) == 1);
    MUST(mkdir(DISK "/d", 0755) == 0 && inotify_add_watch(i, DISK "/d", IN_DELETE_SELF) == 2 && rmdir(DISK "/d") == 0);
    MUST((f = open(DISK "/f", O_WRONLY | O_CREAT, 0600)) >= 0 && write(f, g_a, 5000) == 5000 && close(f) == 0);
    MUST((f = open(DISK "/f", O_RDONLY)) >= 0);
    MUST(close(f) == 0 && truncate(DISK "/f", 100) == 0);
    MUST(rename(DISK "/f", DISK "/g") == 0 && inotify_add_watch(i, DISK "/g", IN_ALL_EVENTS & ~(IN_MOVE_SELF)) == 3);
    MUST((f = open(DISK "/g", O_RDWR | O_TRUNC)) >= 0 && write(f, "x", 1) == 1 && pread(f, g_b, 5, 0) == 1 && close(f) == 0);
    MUST(chmod(DISK "/g", 0640) == 0 && unlink(DISK "/g") == 0);
    for (long n; (n = read(i, g_b, sizeof g_b)) > 0;)
        for (long at = 0; at < n;) {
            const struct inotify_event *const e = (const void *)(g_b + at);
            snprintf(is + strlen(is), sizeof is - strlen(is), "%d:%x/%s ", e->wd, e->mask, e->len ? e->name : "");
            at += (long)sizeof *e + e->len;
        }
    if (getenv("NAPPING_TELL")) printf("    events: %s\n", is);
    /* (what they are is rumour.c's business; here: always the same, and nothing twice) */
    uint32_t sum = 2166136261u;
    for (const char *p = is; *p; p++) sum = (sum ^ (unsigned char)*p) * 16777619u;
    atomic_int *const known = (atomic_int *)&S->n[7];
    int none = 0;
    atomic_compare_exchange_strong(known, &none, (int)(sum | 1));
    MUST(atomic_load(known) == (int)(sum | 1));
    return 0;
}
static int n_list(void) {
    char name[100], seen[80];
    int f, n = 0;
    MUST(mkdir(DISK "/l", 0755) == 0);
    for (int i = 0; i < 70; i++) { snprintf(name, sizeof name, DISK "/l/a-rather-long-name-%d", i); MUST((f = a_file(name, 0)) >= 0 && close(f) == 0); }
    memset(seen, 0, sizeof seen);
    MUST((f = open(DISK "/l", O_RDONLY | O_DIRECTORY)) >= 0);
    for (long r; (r = syscall(SYS_getdents64, f, g_b, 500)) != 0;) {
        MUST(r > 0);
        for (long at = 0; at < r; at += ((struct entry *)(g_b + at))->len) {
            const struct entry *const e = (void *)(g_b + at);
            n++;
            if (e->name[0] == '.') continue;
            const int i = atoi(strrchr(e->name, '-') + 1);
            struct stat st;
            snprintf(name, sizeof name, DISK "/l/%s", e->name);
            MUST(!seen[i]++ && e->type == 8 /* DT_REG */ && stat(name, &st) == 0 && st.st_ino == e->ino);
            if (i % 2) MUST(unlink(name) == 0);
        }
    }
    MUST(n == 72);
    MUST(lseek(f, 0, SEEK_SET) == 0);
    for (long r; (r = syscall(SYS_getdents64, f, g_b, sizeof g_b)) != 0;) {
        MUST(r > 0);
        for (long at = 0; at < r; at += ((struct entry *)(g_b + at))->len) n--;
    }
    MUST(n == 72 - 37);
    return 0;
}
static int n_read(void) { /* long and odd ones: through all kinds of tables */
    enum { SIZE = 700 * 1024 };
    static char b[SIZE + 64];
    static struct iovec v[60];
    int f;
    MUST((f = numbered_file(DISK "/n", SIZE)) >= 0);
    MUST(lseek(f, 0, SEEK_SET) == 0 && read(f, b, SIZE + 64) == SIZE && is_numbered(b, 0, SIZE) && lseek(f, 0, SEEK_CUR) == SIZE && read(f, b, 10) == 0);
    memset(b, 0, sizeof b);
    MUST(lseek(f, 8 * 1001, SEEK_SET) == 8008);
    long all = 0;
    for (int i = 0; i < 60; i++) v[i] = (struct iovec){b + all, (size_t)(i % 7 == 3 ? 0 : i * 400)}, all += (long)v[i].iov_len;
    MUST(readv(f, v, 60) == all && is_numbered(b, 8008, all & -8) && lseek(f, 0, SEEK_CUR) == 8008 + all);
    MUST(syscall(SYS_preadv2, f, v, 60, 100000L, 0L, 0) == all && is_numbered(b, 100000, all & -8) && lseek(f, 0, SEEK_CUR) == 8008 + all);
    MUST(pread(f, b, 5000, SIZE - 1000) == 1000 && is_numbered(b, SIZE - 1000, 1000) && pread(f, b, 1, SIZE) == 0);
    MUST(lseek(f, 0, SEEK_SET) == 0 && read(f, 0, 0) == 0);
    SAYS(read(f, (void *)8, 100), EFAULT);
    MUST(lseek(f, 0, SEEK_CUR) == 0);
    MUST(pwrite(f, "odd", 3, 513 * 1024 + 7) == 3 && pread(f, b, 8, 513 * 1024) == 8 && pread(f, b, 3, 513 * 1024 + 7) == 3 && !memcmp(b, "odd", 3));
    return 0;
}
static int n_map(void) {
    enum { SIZE = 60 * 1024 };
    char *p, *q;
    int f;
    MUST((f = numbered_file(DISK "/n", SIZE)) >= 0);
    MUST((p = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE, f, 0)) != MAP_FAILED && (q = mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, f, 0)) != MAP_FAILED);
    for (long i = 14; i >= 0; i -= 2) MUST(is_numbered(p + i * PAGE, i * PAGE, PAGE));
    for (long i = 1; i < 15; i += 2) p[i * PAGE] ^= 1;
    MUST(is_numbered(q, 0, SIZE));
    memcpy(q + 20000, "changed", 7);
    MUST(msync(q, SIZE, MS_SYNC) == 0 && pread(f, g_b, 7, 20000) == 7 && !memcmp(g_b, "changed", 7) && !memcmp(p + 20000, "changed", 7));
    MUST(write(f, p + 8192, 5000) == 5000); /* (from the memory that is the file) */
    MUST(pread(f, q + 40000, 8, 0) == 8 && is_numbered(q + 40000, 0, 8));
    MUST(munmap(p, SIZE) == 0 && munmap(q, SIZE) == 0);
    return 0;
}
static int n_exec(void) {
    int st, f;
    char *const good[] = {"sh", "-c", "exit 7", 0}, *const script[] = {"script", 0};
    MUST((f = open(DISK "/script", O_WRONLY | O_CREAT, 0755)) >= 0 && write(f, "#!/bin/busybox sh\nexit 9\n", 25) == 25);
    MUST((st = open(DISK "/bad", O_WRONLY | O_CREAT, 0755)) >= 0 && write(st, "nonsense", 8) == 8 && close(st) == 0);
    MUST((st = open(DISK "/lost", O_WRONLY | O_CREAT, 0755)) >= 0 && write(st, "#!/nowhere\n", 11) == 11 && close(st) == 0);
    MUST((st = open(DISK "/closed", O_WRONLY | O_CREAT, 0644)) >= 0 && write(st, "#!/bin/busybox sh\n", 18) == 18 && close(st) == 0);
    SAYS(execve(DISK "/script", script, environ), ETXTBSY);
    MUST(close(f) == 0);
    SAYS(execve(DISK "/bad", script, environ), ENOEXEC);
    SAYS(execve(DISK "/lost", script, environ), ENOENT);
    SAYS(execve(DISK "/closed", script, environ), EACCES);
    SAYS(execve(DISK, script, environ), EACCES);
    pid_t c = fork();
    if (c == 0) { execve("/bin/busybox", good, environ); _exit(1); }
    MUST(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 7);
    c = fork();
    if (c == 0) { execve(DISK "/script", script, environ); _exit(1); }
    MUST(waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 9);
    return 0;
}
static int n_linked(void) { /* a program that has libraries, by its linker */
    int st;
    char *const args[] = {"ld", "--list", "/bin/hellocxx", 0};
    const pid_t c = fork();
    if (c == 0) { const int f = open(DISK "/out", O_WRONLY | O_CREAT, 0600); dup2(f, 1); dup2(f, 2); execve("/lib/ld-musl-aarch64.so.1", args, environ); _exit(1); }
    MUST(waitpid(c, &st, 0) == c && WIFEXITED(st) && (WEXITSTATUS(st) == 0 || WEXITSTATUS(st) == 1));
    MUST(strstr(all_of(DISK "/out"), "libc") != 0);
    return 0;
}
static int n_send(void) {
    enum { SIZE = 200000 };
    static char b[SIZE];
    int f, g, p[2], st;
    MUST((f = numbered_file(DISK "/n", SIZE)) >= 0 && (g = a_file(DISK "/to", 0)) >= 0);
    off_t at = 1000;
    MUST(sendfile(g, f, &at, 150000) == 150000 && at == 151000 && lseek(f, 0, SEEK_CUR) == SIZE && pread(g, b, SIZE, 0) == 150000 && is_numbered(b, 1000, 150000));
    MUST(lseek(f, 0, SEEK_SET) == 0);
    for (int how = 0; how < 2; how++) {
        MUST((how ? socketpair(AF_UNIX, SOCK_STREAM, 0, p) : pipe(p)) == 0);
        const pid_t c = fork();
        if (c == 0) {
            long n = 0, r;
            close(p[1]);
            while ((r = read(p[0], b + n, (size_t)(SIZE - n))) > 0) n += r;
            _exit(n != 100000 || !is_numbered(b, how * 100000, 100000));
        }
        close(p[0]);
        for (long n = 0; n < 100000;) { const long r = sendfile(p[1], f, 0, (size_t)(100000 - n)); MUST(r > 0); n += r; }
        close(p[1]);
        MUST(waitpid(c, &st, 0) == c && st == 0 && lseek(f, 0, SEEK_CUR) == (how + 1) * 100000);
    }
    MUST(sendfile(g, f, 0, 100) == 0);
    return 0;
}
/* In layers a thing goes by its path. Who watches it hears that it has been moved, and goes along. */
static int told_of_moves(int i, int itself, int from, int to) {
    static char b[2000];
    int is[3] = {0, 0, 0};
    for (long n; (n = read(i, b, sizeof b)) > 0;)
        for (long at = 0; at < n; at += (long)sizeof(struct inotify_event) + ((struct inotify_event *)(b + at))->len) {
            const struct inotify_event *const e = (const void *)(b + at);
            is[0] += e->wd == 1 && e->mask == IN_MOVE_SELF;
            is[1] += e->wd == 2 && e->mask == IN_MOVED_FROM;
            is[2] += e->wd == 2 && e->mask == IN_MOVED_TO;
        }
    if (is[0] == itself && is[1] == from && is[2] == to) return 1;
    errno = is[0] * 100 + is[1] * 10 + is[2];
    return 0;
}
static int n_overlay(void) { /* layers on the disk */
    int f, i;
    struct stat st;
    MUST(mkdir(DISK "/low", 0755) == 0 && mkdir(DISK "/up", 0755) == 0 && mkdir(DISK "/work", 0755) == 0 && mkdir(DISK "/all", 0755) == 0 && mkdir(DISK "/low/d", 0755) == 0);
    MUST((f = numbered_file(DISK "/low/f", 20000)) >= 0 && close(f) == 0 && (f = numbered_file(DISK "/low/d/g", 3000)) >= 0 && close(f) == 0 && (f = numbered_file(DISK "/up/h", 100)) >= 0 && close(f) == 0);
    MUST(mount("overlay", DISK "/all", "overlay", 0, "lowerdir=" DISK "/low,upperdir=" DISK "/up,workdir=" DISK "/work") == 0);
    int bad = 0;
#define O_MUST(is) do { if (!bad && !(is)) { bad = __LINE__; atomic_store(&S->where, __LINE__); atomic_store(&S->error, errno); } } while (0)
    O_MUST((f = open(DISK "/all/f", O_RDONLY)) >= 0 && read(f, g_b, 30000) == 20000 && is_numbered(g_b, 0, 20000) && close(f) == 0);
    O_MUST((f = open(DISK "/all/f", O_RDWR)) >= 0 && pwrite(f, "new", 3, 10000) == 3 && close(f) == 0);
    O_MUST(stat(DISK "/up/f", &st) == 0 && st.st_size == 20000 && stat(DISK "/low/f", &st) == 0);
    O_MUST((f = open(DISK "/all/f", O_RDONLY)) >= 0 && pread(f, g_b, 3, 10000) == 3 && !memcmp(g_b, "new", 3) && close(f) == 0);
    O_MUST((f = open(DISK "/low/f", O_RDONLY)) >= 0 && pread(f, g_b, 20000, 0) == 20000 && is_numbered(g_b, 0, 20000) && close(f) == 0);
    O_MUST((i = inotify_init1(IN_NONBLOCK)) >= 0 && inotify_add_watch(i, DISK "/all/f", IN_MOVE_SELF) == 1 && inotify_add_watch(i, DISK "/all", IN_MOVE) == 2);
    O_MUST(rename(DISK "/all/f", DISK "/all/k") == 0 && stat(DISK "/all/f", &st) == -1 && errno == ENOENT && stat(DISK "/all/k", &st) == 0 && st.st_size == 20000);
    O_MUST(told_of_moves(i, 1, 1, 1));
    O_MUST(rename(DISK "/all/k", DISK "/all/l") == 0 && rename(DISK "/all/l", DISK "/all/k") == 0);
    O_MUST(told_of_moves(i, 2, 2, 2));
    O_MUST(close(i) == 0);
    O_MUST(unlink(DISK "/all/d/g") == 0 && stat(DISK "/all/d/g", &st) == -1 && errno == ENOENT && stat(DISK "/low/d/g", &st) == 0);
    O_MUST(rmdir(DISK "/all/d") == 0 && mkdir(DISK "/all/d", 0700) == 0 && stat(DISK "/all/d/g", &st) == -1 && errno == ENOENT);
    O_MUST(chmod(DISK "/all/h", 0600) == 0 && mkdir(DISK "/all/m", 0755) == 0 && symlink("k", DISK "/all/s") == 0);
    char names[200] = "";
    if ((f = open(DISK "/all", O_RDONLY | O_DIRECTORY)) >= 0) {
        for (long r; (r = syscall(SYS_getdents64, f, g_b, 200)) > 0;)
            for (long at = 0; at < r; at += ((struct entry *)(g_b + at))->len) { const char *const n = ((struct entry *)(g_b + at))->name; if (n[0] != '.') names[(unsigned char)n[0]]++; }
        close(f);
    }
    O_MUST(names['k'] == 1 && names['h'] == 1 && names['d'] == 1 && names['m'] == 1 && names['s'] == 1 && names['f'] == 0);
    if (umount(DISK "/all") != 0 && !bad) bad = __LINE__;
    return bad ? -1 : 0;
}
static int n_script(void) { /* what a shell does with a few files */
    int st;
    char *const args[] = {"sh", "-c", "cd " DISK " && echo one > a && cat a a > b && cp b c && mv c d && ln -s d e && test \"$(cat e | wc -l)\" = 2 && grep -q one d && ls -l > /dev/null && rm a b d e && test ! -e d", 0};
    const pid_t c = fork();
    if (c == 0) { execve("/bin/busybox", args, environ); _exit(1); }
    MUST(waitpid(c, &st, 0) == c && st == 0);
    return 0;
}

static const struct { const char *name; int (*act)(void); int few, leaves; } g_more[] = { /* `few`: it takes long, so not every look by itself; `leaves`: something of it stays (the lo of a network namespace) */
    {"open", n_open}, {"ask", n_ask}, {"change", n_change}, {"notes", n_events}, {"names-of", n_list, 1}, {"read", n_read, 1}, {"map", n_map}, {"run", n_exec, 1}, {"linked", n_linked, 1}, {"send", n_send, 1}, {"layers", n_overlay, 1}, {"shell", n_script, 1},
    {"create", s_create}, {"dirs", s_dirs}, {"names", s_names}, {"about", s_about}, {"contents", s_contents, 1}, {"contents-sync", s_contents_sync, 1}, {"maps", s_maps, 1}, {"exec-beside", s_exec_beside, 1}, {"exec-shared", s_exec_shared, 1}, {"spaces", s_spaces, 0, 1}, {"proc", s_proc}, {"core", s_core, 1}};
enum { MORE = sizeof g_more / sizeof *g_more };
static const char *g_scene;
static long g_nth;
static int g_every; /* called by the name of nappingall: only the first group, and every look of all scenes (on a real CPU that is a minute) */

/* One time: the `n`th look finds nothing (0: all do). How many there were; -1: something was wrong. */
static long look(int scene, long n, char *why, size_t room) {
    atomic_store(&S->asked, 0);
    atomic_store(&S->where, 0);
    atomic_store(&S->error, 0);
    trial(n ? n : 1000000000L);
    const pid_t p = child();
    if (p == 0) {
        alarm(60);
        _exit(g_more[scene].act() < 0 ? 1 : 0);
    }
    const int st = ended(p);
    const long looks = trial(0);
    if (st != 0) umount(DISK "/all");
    wipe(MEM);
    wipe(DISK);
    if (st == 0) return looks;
    if (WIFSIGNALED(st)) snprintf(why, room, "signal %d at line %ld", WTERMSIG(st), atomic_load(&S->where));
    else snprintf(why, room, "line %ld: %s (%ld)", atomic_load(&S->where), strerror((int)atomic_load(&S->error)), (long)atomic_load(&S->error));
    return -1;
}
static void counts(long *n) { count(n); struct statvfs s; statvfs(DISK, &s); n[KINDS] = (long)s.f_bfree; n[KINDS + 1] = (long)s.f_ffree; }
static void again(void) {
    long all = 0;
    for (int i = 0; i < MORE; i++) {
        if (g_scene && strcmp(g_scene, g_more[i].name)) continue;
        char why[300] = "";
        long before[KINDS + 2], after[KINDS + 2];
        atomic_store(&S->n[7], 0);
        (void)look(i, 0, why, sizeof why); /* (the first time some things are made that stay) */
        const long since = us(), looks = look(i, 0, why, sizeof why);
        OK(looks >= 0, "%s: %s", g_more[i].name, why);
        if (looks < 0) continue;
        counts(before);
        int bad = 0, ran = 0;
        const long step = g_every ? 1 : g_more[i].few && looks > 60 ? looks / 60 + 1 : looks > 300 ? looks / 300 + 1 : 1;
        for (long n = g_nth ? g_nth : 1; n <= looks && bad < 5; n += g_nth ? looks : n < 20 ? 1 : step, ran++)
            if (look(i, n, why, sizeof why) < 0) { bad++; OK(0, "%s, look %ld of %ld: %s", g_more[i].name, n, looks, why); }
        OK(bad == 0, "%s: %d are wrong", g_more[i].name, bad);
        counts(after);
        for (int k = 0; k < KINDS + 2; k++) OK((k == 0 && g_more[i].leaves) || (k < KINDS ? after[k] <= before[k] + (k == 0 ? 3 : 0) : after[k] == before[k]), "%s: %s%ld before, %ld after", g_more[i].name, k < KINDS ? g_kinds[k] : k == KINDS ? "free blocks: " : "free inodes: ", before[k], after[k]);
        printf("    %-13s %4ld looks, %3d of them missing, %ld ms\n", g_more[i].name, looks, ran, (us() - since) / 1000);
        fflush(stdout);
        all += ran;
    }
    printf("    %ld looks in all that found nothing\n", all);
}

/* ---- everything has to be read again and again ---- */
/* What one page costs that nobody has looked at yet, with all that has to be read to find it: about 120 us on a real CPU, much more on a simulated one. */
static long g_cold = 120;
static void how_cold(void) {
    static char b[PAGE];
    const int f = numbered_file(DISK "/how", 1024 * 1024);
    if (f < 0) return;
    close(f);
    long took[5];
    for (int i = 0; i < 5; i++) {
        forget();
        const long since = us();
        const int r = open(DISK "/how", O_RDONLY);
        (void)!pread(r, b, PAGE, 900 * 1024);
        close(r);
        long t = us() - since;
        for (int k = 0; k < i; k++) if (took[k] > t) { const long was = took[k]; took[k] = t; t = was; }
        took[i] = t;
    }
    if (took[2] > g_cold) g_cold = took[2];
    printf("  a page that is on the disk only, and all on the way to it: %ld us\n", took[2]);
    unlink(DISK "/how");
}
/* Everything is forgotten so often. (Whoever looks for something has to be able to find it in between: on a slow machine it is less often.) */
static pid_t forgetter(long every) {
    const pid_t p = child();
    if (p == 0) for (;;) { forget(); atomic_fetch_add(&S->n[6], 1); nap(every * g_cold / 120); }
    return p;
}
static void cold(void) {
    const pid_t f = forgetter(300);
    for (int i = 0; i < MORE; i++) {
        if (g_scene && strcmp(g_scene, g_more[i].name)) continue;
        char why[300] = "";
        const long since = us(), was = atomic_load(&S->n[6]);
        atomic_store(&S->n[7], 0);
        for (int k = 0; k < 3; k++) OK(look(i, 0, why, sizeof why) >= 0, "%s: %s", g_more[i].name, why);
        if (g_scene) printf("    %-13s %ld ms, forgotten %ld times\n", g_more[i].name, (us() - since) / 1000, atomic_load(&S->n[6]) - was);
    }
    kill(f, SIGKILL);
    ended(f);
    /* It is gone again before anybody can use it: they get there all the same (after many times they wait for it on the spot). */
    const int d = numbered_file(DISK "/n", 512 * 1024);
    NEED(d >= 0);
    const pid_t g = child();
    if (g == 0) for (;;) { forget(); atomic_fetch_add(&S->n[6], 1); nap(10); }
    const pid_t r = child();
    if (r == 0) {
        static char b[3 * PAGE];
        int bad = 0;
        for (int i = 0; i < 3; i++) bad |= pread(d, b, sizeof b, (i * 37 + 1) * PAGE) != sizeof b || !is_numbered(b, (i * 37 + 1) * PAGE, sizeof b);
        struct stat st;
        _exit(bad || stat(DISK "/n", &st) != 0 || st.st_size != 512 * 1024);
    }
    int st = -1;
    for (const long until = us() + 60000000; us() < until && waitpid(r, &st, WNOHANG) == 0;) nap(1000);
    OK(st == 0, "whoever reads what is forgotten all the time: %#x (forgotten %ld times)", st, atomic_load(&S->n[6]));
    if (st == -1) { kill(r, SIGKILL); ended(r); }
    kill(g, SIGKILL);
    ended(g);
    close(d);
}

/* ---- several at a time ---- */
static int worker(int me, long until) {
    char dir[100], a[200], b[200];
    uint32_t x = (uint32_t)me * 7919 + 5;
    static char w[70000], r[70000];
    struct stat st;
    snprintf(dir, sizeof dir, DISK "/w%d", me);
    if (mkdir(dir, 0755) != 0) return __LINE__;
    for (int k = 0; us() < until; k++) {
        x = mix(x);
        const long n = x % 60000 + 8;
        snprintf(a, sizeof a, "%s/a%d", dir, k % 5);
        snprintf(b, sizeof b, "%s/b%d", dir, k % 3);
        fill(w, n, x);
        int f = open(a, O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (f < 0) return __LINE__;
        if (write(f, w, (size_t)n) != n) return __LINE__;
        if (k % 4 == 0) forget();
        if (pread(f, r, sizeof r, 0) != n || differs(r, n, x) >= 0) return __LINE__;
        if (close(f) != 0 || rename(a, b) != 0) return __LINE__;
        if (stat(a, &st) == 0 || errno != ENOENT || stat(b, &st) != 0 || st.st_size != n) return __LINE__;
        if (k % 3 == 0) forget();
        if ((f = open(b, O_RDONLY)) < 0 || read(f, r, sizeof r) != n || differs(r, n, x) >= 0 || close(f) != 0) return __LINE__;
        if (k % 7 == 0 && unlink(b) != 0) return __LINE__;
        atomic_fetch_add(&S->n[0], 1);
    }
    return 0;
}
static void crowd(void) {
    const long until = us() + 2500000;
    pid_t p[6];
    for (int i = 0; i < 6; i++) if ((p[i] = child()) == 0) { const int line = worker(i, until); if (line) printf("    worker %d: line %d: %s\n", i, line, strerror(errno)); fflush(stdout); _exit(line != 0); }
    for (int i = 0; i < 6; i++) OK(ended(p[i]) == 0, "worker %d", i);
    OK(atomic_load(&S->n[0]) > 6, "they have done %ld rounds", atomic_load(&S->n[0]));
    for (int i = 0; i < 6; i++) { char d[60]; snprintf(d, sizeof d, DISK "/w%d", i); wipe(d); rmdir(d); }
}

/* ---- who runs meanwhile ---- */
static char state_of(pid_t p) {
    char path[60], b[400];
    snprintf(path, sizeof path, "/proc/%d/stat", p);
    const int f = open(path, O_RDONLY | O_CLOEXEC);
    const long n = f >= 0 ? read(f, b, sizeof b - 1) : 0;
    if (f >= 0) close(f);
    if (n <= 0) return 0;
    b[n] = 0;
    const char *const e = strrchr(b, ')');
    return e ? e[2] : 0;
}
/* How often it has lain down by itself so far. */
static long laid_down(pid_t p) {
    char path[60], b[3000];
    snprintf(path, sizeof path, "/proc/%d/status", p);
    const int f = open(path, O_RDONLY | O_CLOEXEC);
    const long n = f >= 0 ? read(f, b, sizeof b - 1) : 0;
    if (f >= 0) close(f);
    if (n <= 0) return -1;
    b[n] = 0;
    const char *const e = strstr(b, "\nvoluntary_ctxt_switches:");
    return e ? atol(e + 25) : -1;
}
static void asleep(void) {
    enum { SIZE = 24 * 1024 * 1024, LONG = 512 * 1024 };
    const int f = numbered_file(DISK "/n", SIZE);
    NEED(f >= 0);
    const pid_t r = child();
    if (r == 0) {
        static uint64_t b[512];
        char *const l = some(LONG);
        uint32_t x = 77;
        /* Long pieces first: for a single page the disk may be back before anybody has lain down for it. And it goes before the one who
           looks: with one CPU he gets on only while it lies there, and that is what he sees. */
        setpriority(PRIO_PROCESS, 0, -20);
        for (long n = 0; !atomic_load(&S->go); n++) {
            if (n % 8 == 0) forget();
            x = mix(x);
            const long at = (long)(x % ((SIZE - LONG) / PAGE)) * PAGE;
            if (!l || pread(f, l, LONG, at) != LONG || !is_numbered(l, at, LONG)) atomic_fetch_add(&S->bad, 1);
        }
        setpriority(PRIO_PROCESS, 0, 0);
        for (long n = 0; !atomic_load(&S->stop); n++) {
            if (n % 400 == 0) forget();
            x = mix(x);
            const long at = (long)(x % (SIZE / PAGE)) * PAGE;
            if (pread(f, b, PAGE, at) != PAGE || !is_numbered(b, at, PAGE)) atomic_fetch_add(&S->bad, 1);
            atomic_fetch_add(&S->n[0], 1);
        }
        _exit(0);
    }
    int d = 0, looks = 0;
    setpriority(PRIO_PROCESS, 0, 19);
    /* (Who looks must not wait for a clock: in the simulated CPU that comes together with the disk's answer, and he sees only those who are up again.) */
    for (const long until = us() + 1500000; us() < until; looks++) { d += state_of(r) == 'D'; sched_yield(); }
    const long lain = laid_down(r);
    setpriority(PRIO_PROCESS, 0, 0);
    atomic_store(&S->go, 1);
    /* Somebody on every CPU who counts, alone and beside him. (So he lies down each time, and the disk has to call for him:
     * if it did not he would get up with the next beat of the clock, a hundred times a second.) */
    const long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    pid_t c[64];
    for (long i = 0; i < cpus && i < 64; i++) if ((c[i] = child()) == 0) for (volatile long n = 0;;) if (++n % 1000 == 0) atomic_fetch_add(&S->n[1], 1);
    nap(100000);
    const long n1 = atomic_load(&S->n[1]), r1 = atomic_load(&S->n[0]);
    nap(800000);
    const long n2 = atomic_load(&S->n[1]), r2 = atomic_load(&S->n[0]);
    atomic_store(&S->stop, 1);
    OK(ended(r) == 0 && atomic_load(&S->bad) == 0, "%d pages were wrong", atomic_load(&S->bad));
    nap(100000);
    const long n3 = atomic_load(&S->n[1]);
    nap(800000);
    const long n4 = atomic_load(&S->n[1]);
    for (long i = 0; i < cpus && i < 64; i++) kill(c[i], SIGKILL), ended(c[i]);
    printf("    a reader of %d KiB at a time has lain down %ld times and was seen waiting for the disk %d times of %d\n", LONG / 1024, lain, d, looks);
    printf("    %ld single cold pages in 0.8 s beside %ld who work, who get %ld%% of what they do alone\n", r2 - r1, cpus, (n2 - n1) * 100 / (n4 - n3 + 1));
    OK(d >= 3, "he was seen waiting only %d times of %d", d, looks);
    OK(r2 - r1 >= 300, "only %ld pages: he seems to wait for the clock, and not for the disk", r2 - r1);
    close(f);
}
static void let_in(void) {
    enum { SIZE = 32 * 1024 * 1024 };
    const int f = numbered_file(DISK "/n", SIZE);
    char *const b = some(SIZE);
    NEED(f >= 0 && b);
    memset(b, 1, SIZE);
    const long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    for (int is_cold = 0; is_cold < 2; is_cold++) {
        long longest = 0, took = 0;
        for (int round = 0; round < 3; round++) {
            atomic_store(&S->go, 0), atomic_store(&S->stop, 0), atomic_store(&S->n[2], 0);
            const pid_t c = child();
            if (c == 0) { /* he wants to be woken every millisecond */
                long last = us(), most = 0;
                while (!atomic_load(&S->stop)) {
                    nap(1000);
                    const long now = us();
                    if (atomic_load(&S->go) && now - last > most) most = now - last, atomic_store(&S->n[2], most);
                    last = now;
                }
                _exit(0);
            }
            nap(20000);
            if (is_cold) forget();
            else (void)!pread(f, b, SIZE, 0);
            nap(5000);
            atomic_store(&S->go, 1);
            const long since = us();
            const long n = pread(f, b, SIZE, 0);
            const long t = us() - since;
            nap(3000);
            atomic_store(&S->stop, 1);
            OK(n == SIZE && is_numbered(b, 0, SIZE), "%ld bytes", n);
            ended(c);
            if (round == 0 || atomic_load(&S->n[2]) < longest) longest = atomic_load(&S->n[2]), took = t; /* (the host has a say as well: the best of three) */
        }
        printf("    32 MiB in one read(), %s: %ld us, and somebody who gets up every millisecond got up after %ld us at the latest\n", is_cold ? "cold" : "in memory", took, longest);
        if (cpus == 1 && took > 9000) OK(longest < took / 2, "he could not get up for %ld us of %ld", longest, took);
    }
    munmap(b, SIZE);
    close(f);
}

/* ---- one open file for several ---- */
static void shared(void) {
    enum { SIZE = 12 * 1024 * 1024, READERS = 4 };
    for (int round = 0; round < 6; round++) {
        const int f = numbered_file(DISK "/n", SIZE);
        NEED(f >= 0 && lseek(f, 0, SEEK_SET) == 0);
        _Atomic unsigned char *const got = mmap(0, SIZE / 512, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        NEED(got != MAP_FAILED);
        atomic_store(&S->bad, 0), atomic_store(&S->n[0], 0);
        if (round % 2 == 0) forget();
        pid_t p[READERS];
        for (int i = 0; i < READERS; i++)
            if ((p[i] = child()) == 0) {
                static char b[600 * 1024];
                uint32_t x = (uint32_t)(round * 100 + i + 1);
                for (;;) {
                    x = mix(x);
                    const long n = (long)(x % (sizeof b / 512) + 1) * 512;
                    struct iovec v[3] = {{b, 512 * ((size_t)n / 1536)}, {0, 0}, {0, 0}};
                    v[1] = (struct iovec){b + v[0].iov_len, v[0].iov_len};
                    v[2] = (struct iovec){b + 2 * v[0].iov_len, (size_t)n - 2 * v[0].iov_len};
                    const long r = x & 1024 ? readv(f, v, 3) : read(f, b, (size_t)n);
                    if (r == 0) break;
                    if (r < 0 || r % 512) { atomic_fetch_add(&S->bad, 1); break; }
                    const long at = where_of(*(uint64_t *)b);
                    if (at < 0 || at % 512 || at + r > SIZE || !is_numbered(b, at, r) || (r != n && at + r != SIZE)) { atomic_fetch_add(&S->bad, 1); continue; }
                    for (long k = at / 512; k < (at + r) / 512; k++) if (atomic_fetch_add(&got[k], 1) != 0) atomic_fetch_add(&S->bad, 1);
                    atomic_fetch_add(&S->n[0], r);
                    if (x % 5 == 0) forget();
                }
                _exit(0);
            }
        for (int i = 0; i < READERS; i++) ended(p[i]);
        OK(atomic_load(&S->bad) == 0 && atomic_load(&S->n[0]) == SIZE, "round %d: %d are wrong, and %ld bytes of %d have been read", round, atomic_load(&S->bad), atomic_load(&S->n[0]), SIZE);
        OK(lseek(f, 0, SEEK_CUR) == SIZE, "round %d: it ends at %ld", round, (long)lseek(f, 0, SEEK_CUR));
        munmap((void *)got, SIZE / 512);
        close(f);
    }
}

/* ---- it does not come to its end ---- */
static void ended_early(void) {
    enum { SIZE = 16 * 1024 * 1024 };
    char *const b = some(SIZE + PAGE);
    NEED(b);
    memset(b, 1, SIZE);
    int left = 0;
    for (int round = 0; round < 12; round++) { /* killed */
        const int f = numbered_file(DISK "/n", SIZE);
        NEED(f >= 0 && lseek(f, 4096, SEEK_SET) == 4096);
        forget();
        atomic_store(&S->go, 0);
        const pid_t c = child();
        if (c == 0) { atomic_store(&S->go, 1); _exit(read(f, b, SIZE) != SIZE - 4096); }
        wait_for(&S->go, 1, 2000);
        nap(300 + 700 * round);
        kill(c, SIGKILL);
        const int st = ended(c);
        const long at = lseek(f, 0, SEEK_CUR);
        if (killed(st)) left += at < SIZE;
        OK(killed(st) ? at >= 4096 && at <= SIZE : st == 0 && at == SIZE, "it ended with %#x, and the file is at %ld", st, at);
        const long r = read(f, b, SIZE);
        OK(r == SIZE - at && is_numbered(b, at, r), "from %ld on there are %ld bytes", at, r);
        close(f);
    }
    printf("    %d of 12 were killed in the middle of it\n", left);
    for (int round = 0; round < 8; round++) { /* cut short meanwhile */
        const int f = numbered_file(DISK "/n", SIZE);
        NEED(f >= 0 && lseek(f, 0, SEEK_SET) == 0);
        forget();
        atomic_store(&S->go, 0);
        const pid_t c = child();
        if (c == 0) {
            atomic_store(&S->go, 1);
            const long r = read(f, b, SIZE);
            _exit(!(r >= 0 && r % 8 == 0 && (r == SIZE || r >= SIZE / 2 || r == 0) && is_numbered(b, 0, r < SIZE / 2 ? r : SIZE / 2) && lseek(f, 0, SEEK_CUR) == r));
        }
        wait_for(&S->go, 1, 2000);
        nap(200 + 500 * round);
        OK(ftruncate(f, SIZE / 2) == 0, "ftruncate: %s", strerror(errno));
        const int st = ended(c);
        OK(st == 0, "a read of a file that is cut short: %#x", st);
        close(f);
    }
    /* the destination ends in the middle */
    const int f = numbered_file(DISK "/n", SIZE);
    NEED(f >= 0);
    for (int is_cold = 0; is_cold < 2; is_cold++) {
        NEED(mprotect(b + 5 * MB, PAGE, PROT_READ) == 0);
        if (is_cold) forget();
        NEED(lseek(f, 8, SEEK_SET) == 8);
        const long r = read(f, b, SIZE);
        OK(r > 0 && r <= 5 * MB && r % 8 == 0 && is_numbered(b, 8, r) && lseek(f, 0, SEEK_CUR) == 8 + r, "up to a page that may not be written: %ld bytes, and the file is at %ld", r, (long)lseek(f, 0, SEEK_CUR));
        struct iovec v[3] = {{b, 300000}, {b + 5 * MB, 100}, {b + MB, 100000}};
        NEED(lseek(f, 0, SEEK_SET) == 0);
        IS(readv(f, v, 3), 300000);
        IS(lseek(f, 0, SEEK_CUR), 300000);
        IS(preadv(f, v + 1, 2, 0), -1);
        NEED(mprotect(b + 5 * MB, PAGE, PROT_READ | PROT_WRITE) == 0);
    }
    /* the vector lies where it is read into */
    struct iovec *const v = (void *)(b + 100 * PAGE);
    for (int is_cold = 0; is_cold < 2; is_cold++) {
        for (int i = 0; i < 40; i++) v[i] = (struct iovec){b + i * 32768, 32768};
        if (is_cold) forget();
        IS(preadv(f, v, 40, 0), 40 * 32768);
        OK(is_numbered(b, 0, 40 * 32768), "a vector that is read over");
    }
    close(f);
    munmap(b, SIZE + PAGE);
}

/* ---- signals ---- */
static volatile sig_atomic_t g_heard;
static void hears(int s) { (void)s; g_heard++; }
static void struck(void) {
    enum { SIZE = 8 * 1024 * 1024 };
    char *const b = some(SIZE);
    const int f = numbered_file(DISK "/n", SIZE);
    NEED(b && f >= 0);
    memset(b, 1, SIZE);
    for (int round = 0; round < 10; round++) { /* a handler, without SA_RESTART: the read is not cut short */
        atomic_store(&S->go, 0);
        const pid_t c = child();
        if (c == 0) {
            const struct sigaction a = {.sa_handler = hears};
            sigaction(SIGUSR1, &a, 0);
            int bad = 0;
            atomic_store(&S->go, 1);
            for (int i = 0; i < 6; i++) { forget(); const long r = pread(f, b, SIZE, 0); bad |= r != SIZE || !is_numbered(b, 0, SIZE); }
            _exit(bad ? 1 : g_heard == 0 ? 2 : 0);
        }
        wait_for(&S->go, 1, 2000);
        for (int i = 0; i < 40 && state_of(c) != 'Z'; i++) { kill(c, SIGUSR1); nap(200 + 50 * i); }
        const int st = ended(c);
        OK(st == 0, "a read with signals: %#x", st);
    }
    for (int round = 0; round < 6; round++) { /* stopped, and going on */
        atomic_store(&S->go, 0);
        const pid_t c = child();
        if (c == 0) {
            setpgid(0, 0);
            int bad = 0;
            atomic_store(&S->go, 1);
            for (int i = 0; i < 4; i++) { forget(); const long r = pread(f, b, SIZE, 0); bad |= r != SIZE || !is_numbered(b, 0, SIZE); }
            _exit(bad);
        }
        wait_for(&S->go, 1, 2000);
        nap(500 + 300 * round);
        int st = 0;
        kill(c, SIGSTOP);
        const pid_t w = waitpid(c, &st, WUNTRACED);
        OK(w == c && (WIFSTOPPED(st) || st == 0), "it was to stop: %#x", st);
        if (WIFSTOPPED(st)) { nap(3000); const char is = state_of(c); OK(is == 'T', "it has stopped, and its state is %c", is); kill(c, SIGCONT); st = ended(c); }
        OK(st == 0, "a read that was stopped: %#x", st);
    }
    for (int round = 0; round < 10; round++) { /* SIGKILL */
        atomic_store(&S->go, 0);
        const pid_t c = child();
        if (c == 0) { uint32_t x = (uint32_t)round + 1; atomic_store(&S->go, 1); for (;;) { forget(); for (int i = 0; i < 50; i++) (void)!pread(f, b, PAGE, (long)((x = mix(x)) % (SIZE / PAGE)) * PAGE); } }
        wait_for(&S->go, 1, 2000);
        nap(1000 + 137 * round);
        const long since = us();
        kill(c, SIGKILL);
        const int st = ended(c);
        OK(killed(st) && us() - since < 1000000, "it was killed: %#x after %ld us", st, us() - since);
    }
    close(f);
    munmap(b, SIZE);
}

/* ---- pages of programs ---- */
static const void *g_behind;
static void behind(int sig, siginfo_t *i, void *u) { (void)u; _exit(sig == SIGBUS && i->si_code == BUS_ADRERR && i->si_addr == g_behind ? 77 : 78); }
static void pages(void) {
    enum { SIZE = 6 * 1024 * 1024, MANY = 5 };
    const int f = numbered_file(DISK "/n", SIZE);
    NEED(f >= 0);
    const pid_t g = forgetter(700);
    pid_t p[MANY];
    atomic_store(&S->bad, 0);
    for (int i = 0; i < MANY; i++)
        if ((p[i] = child()) == 0) {
            uint32_t x = (uint32_t)i * 31 + 1;
            for (const long until = us() + 1500000; us() < until;) {
                char *const m = mmap(0, SIZE, PROT_READ | PROT_WRITE, i % 2 ? MAP_SHARED : MAP_PRIVATE, f, 0);
                if (m == MAP_FAILED) { atomic_fetch_add(&S->bad, 1); break; }
                for (int k = 0; k < 200; k++) {
                    const long at = (long)((x = mix(x)) % (SIZE / PAGE)) * PAGE;
                    if (!is_numbered(m + at, at, PAGE)) atomic_fetch_add(&S->bad, 1);
                    if (i % 2 == 0 && k % 5 == 0) m[at + 9] ^= 1, m[at + 9] ^= 1;
                    atomic_fetch_add(&S->n[0], 1);
                }
                munmap(m, SIZE);
            }
            _exit(0);
        }
    for (int i = 0; i < MANY; i++) OK(ended(p[i]) == 0, "one of them ended badly");
    kill(g, SIGKILL);
    ended(g);
    OK(atomic_load(&S->bad) == 0 && atomic_load(&S->n[0]) >= MANY * 200, "%d pages of %ld were wrong", atomic_load(&S->bad), atomic_load(&S->n[0]));
    /* what is behind the end is so when it is cold, too */
    for (int is_cold = 0; is_cold < 2; is_cold++) {
        const pid_t c = child();
        if (c == 0) {
            const struct sigaction a = {.sa_sigaction = behind, .sa_flags = SA_SIGINFO};
            sigaction(SIGBUS, &a, 0);
            NEED(ftruncate(f, 3 * PAGE + 10) == 0);
            volatile char *const m = mmap(0, 8 * PAGE, PROT_READ, MAP_PRIVATE, f, 0);
            g_behind = (const char *)m + 4 * PAGE;
            if (is_cold) forget();
            if (m[3 * PAGE + 10] != 0) _exit(3);
            (void)m[4 * PAGE];
            _exit(4);
        }
        const int st = ended(c);
        OK(WIFEXITED(st) && WEXITSTATUS(st) == 77, "behind the end of the file: %#x", st);
    }
    close(f);
}

/* ---- a tree ---- */
static long walk(const char *dir, int depth, uint32_t *sum) {
    char b[1500], path[300];
    struct stat st;
    long all = 0, n;
    const int f = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (f < 0) return -1000000;
    while ((n = syscall(SYS_getdents64, f, b, sizeof b)) > 0)
        for (long at = 0; at < n;) {
            const struct entry *const e = (const void *)(b + at);
            at += e->len;
            if (e->name[0] == '.') continue;
            snprintf(path, sizeof path, "%s/%s", dir, e->name);
            if (lstat(path, &st) != 0 || st.st_ino != e->ino) return -1000000;
            uint32_t h = (uint32_t)depth;
            for (const char *p = path; *p; p++) h = (h ^ (unsigned char)*p) * 16777619u;
            *sum += h ^ (uint32_t)st.st_size;
            all++;
            if (S_ISDIR(st.st_mode)) all += walk(path, depth + 1, sum);
        }
    close(f);
    return n < 0 ? -1000000 : all;
}
#define TREE DISK "/tree"
static void tree(void) {
    char a[200];
    NEED(mkdir(TREE, 0755) == 0);
    for (int i = 0; i < 12; i++)
        for (int k = 0; k < 6; k++) {
            snprintf(a, sizeof a, TREE "/t%d", i);
            mkdir(a, 0755);
            snprintf(a, sizeof a, TREE "/t%d/u%d", i, k);
            mkdir(a, 0755);
            for (int j = 0; j < 9; j++) { snprintf(a, sizeof a, TREE "/t%d/u%d/file-%d", i, k, j); const int f = open(a, O_WRONLY | O_CREAT, 0644); NEED(f >= 0 && write(f, a, (size_t)j * 10) == j * 10); close(f); }
        }
    sync();
    uint32_t want = 0;
    const long n = walk(TREE, 0, &want);
    IS(n, 12 + 72 + 648);
    for (int i = 0; i < 4; i++) {
        uint32_t sum = 0;
        if (i < 2) forget();
        const long since = us();
        const long m = walk(TREE, 0, &sum);
        OK(m == n && sum == want, "round %d: %ld things, and there are %ld", i, m, n);
        if (i == 0 || i == 2) printf("    %ld things %s: %ld us\n", m, i ? "in memory" : "from the disk", us() - since);
    }
    const pid_t f = forgetter(200);
    for (int i = 0; i < 3; i++) { uint32_t sum = 0; const long m = walk(TREE, 0, &sum); OK(m == n && sum == want, "while they are forgotten: %ld things", m); }
    kill(f, SIGKILL);
    ended(f);
    for (int i = 0; i < 12; i++) for (int k = 0; k < 6; k++) { snprintf(a, sizeof a, TREE "/t%d/u%d", i, k); wipe(a); }
    for (int i = 0; i < 12; i++) { snprintf(a, sizeof a, TREE "/t%d", i); wipe(a); }
}

int main(int argc, char **argv) {
    if (argc > 2 && !strcmp(argv[1], "--run")) return run(argc, argv);
    static const struct { const char *name; void (*run)(void); } groups[] = {
        {"again", again}, {"cold", cold}, {"crowd", crowd}, {"asleep", asleep}, {"let-in", let_in}, {"shared", shared}, {"ended", ended_early}, {"signals", struck}, {"pages", pages}, {"tree", tree}};
    signal(SIGPIPE, SIG_IGN);
    S = mmap(0, sizeof *S, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (prctl(IDJP, 10, 0, 0, 0) < 0) { printf("NAPPING FAIL: this kernel waits on the spot (%s)\n", strerror(errno)); return 1; }
    mkdir(DISK, 0755);
    mkdir(MEM, 0755);
    if (mount("hungry", MEM, "tmpfs", 0, "size=100m") != 0) { printf("NAPPING FAIL: no tmpfs: %s\n", strerror(errno)); return 1; }
    if (argc > 2) g_scene = argv[2];
    if (argc > 3) g_nth = atol(argv[3]);
    g_every = strstr(argv[0], "nappingall") != 0;
    int bad = 0, ran = 0;
    how_cold();
    for (unsigned g = 0; g < sizeof groups / sizeof *groups; g++) {
        if (g_every ? g > 0 : argc > 1 && strcmp(argv[1], groups[g].name)) continue;
        const int cases = atomic_load(&S->cases), wrong = atomic_load(&S->wrong);
        const long since = us();
        memset((char *)S + 2 * sizeof(int), 0, sizeof *S - 2 * sizeof(int));
        const pid_t p = child();
        if (p == 0) { setsid(); groups[g].run(); fflush(stdout); _exit(0); }
        const int st = ended(p);
        trial(0);
        kill(-p, SIGKILL);
        while (waitpid(-1, 0, WNOHANG) > 0) {}
        if (st != 0) { atomic_fetch_add(&S->cases, 1); atomic_fetch_add(&S->wrong, 1); printf("    the group ended with %#x\n", st); }
        wipe(MEM);
        wipe(DISK);
        const int w = atomic_load(&S->wrong) - wrong;
        printf("  %-8s %3d cases, wrong %d, %ld ms\n", groups[g].name, atomic_load(&S->cases) - cases, w, (us() - since) / 1000);
        fflush(stdout);
        bad += w != 0;
        ran++;
    }
    umount(MEM);
    rmdir(MEM);
    rmdir(DISK);
    const int wrong = atomic_load(&S->wrong);
    printf("%s %s cases=%d wrong=%d (groups %d wrong %d)\n", g_every ? "NAPPINGALL" : "NAPPING", wrong == 0 && ran ? "PASS" : "FAIL", atomic_load(&S->cases), wrong, ran, bad);
    return wrong != 0;
}
