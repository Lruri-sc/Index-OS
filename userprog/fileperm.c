/* Who may create and remove names, and what a new file looks like.
 *
 *  - open(O_CREAT, mode) and mkdir(mode) give the new object the mode they were
 *    asked for, less the bits the process's umask takes away. The umask is
 *    inherited by fork and kept across exec. An existing file keeps its mode
 *    when it is reopened with O_CREAT or truncated.
 *  - A new file, directory or symbolic link belongs to whoever made it.
 *  - Creating, removing or renaming a NAME changes the directory it is in: it
 *    needs write + search permission on that directory, not on the file. In a
 *    sticky directory (/tmp) a name may be removed or replaced only by the
 *    owner of the file or of the directory.
 *  - truncate() needs write permission on the file; and a descriptor that was
 *    opened for reading cannot be used to change the file after all: ftruncate
 *    and a writable shared mapping are refused, and only the owner may set a
 *    file's times.
 *  - A process that gives up root has no capabilities left: after setuid() to
 *    an ordinary user (what login, su and sshd do) it cannot chown, mount, set
 *    the host name, lower its nice value, signal other users' processes or
 *    become root again -- and a program it then runs starts with none either.
 *    While only the EFFECTIVE uid is given up, the way back stays open.
 *  - A directory is opened for reading only (EISDIR otherwise) and is listed,
 *    not read (EISDIR); O_DIRECTORY refuses anything else (ENOTDIR).
 *  - /dev/full: writes fail with ENOSPC.
 * The mode and owner cases run on the disk filesystem and on tmpfs.
 *
 * Linux fs/namei.c (may_create, may_delete, vfs_mkdir, do_open), fs/open.c
 * (do_truncate / vfs_truncate), include/linux/fs.h (mode & ~current_umask()).
 * Success marker: FILEPERM PASS.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

#define USER 1000 /* "student" in /etc/passwd */

static const char *g_dir; /* "" = the disk filesystem's root, "/tmp" = tmpfs */
static char g_path[4][96];
static const char *path_for(int slot, const char *leaf) {
    snprintf(g_path[slot], sizeof g_path[slot], "%s/pm_%s", g_dir, leaf);
    return g_path[slot];
}

static int mode_of(const char *p) {
    struct stat st;
    return lstat(p, &st) == 0 ? (int)(st.st_mode & 07777) : -1;
}
static int owner_of(const char *p) {
    struct stat st;
    return lstat(p, &st) == 0 ? (int)st.st_uid : -1;
}

static void rm_rf(const char *p) {
    char cmd[160];
    snprintf(cmd, sizeof cmd, "/bin/busybox rm -rf %s", p);
    system(cmd);
}

/* Run fn as the unprivileged user; returns its result (0 = everything as expected). */
static int as_user(int (*fn)(void)) {
    const pid_t c = fork();
    if (c == 0) {
        if (setgid(USER) != 0 || setuid(USER) != 0 || geteuid() != USER) _exit(120);
        _exit(fn());
    }
    int st = 0;
    waitpid(c, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 121;
}

/* ---- 1. modes and the umask ------------------------------------------------------- */
static int case_modes(void) {
    const char *f = path_for(0, "f"), *d = path_for(1, "d"), *x = path_for(2, "x"), *k = path_for(3, "key");
    unlink(f); unlink(x); unlink(k); rmdir(d);
    umask(027);
    int fd = open(f, O_WRONLY | O_CREAT, 0666);
    close(fd);
    mkdir(d, 0777);
    printf("    umask 027: open(0666) -> %04o, mkdir(0777) -> %04o\n", mode_of(f), mode_of(d));
    CHECK(mode_of(f) == 0640, "open(O_CREAT, 0666) under umask 027 made mode %04o, want 0640", mode_of(f));
    CHECK(mode_of(d) == 0750, "mkdir(0777) under umask 027 made mode %04o, want 0750", mode_of(d));
    fd = open(k, O_WRONLY | O_CREAT | O_EXCL, 0600);
    close(fd);
    CHECK(mode_of(k) == 0600, "open(O_CREAT, 0600) made mode %04o: a private file is not private", mode_of(k));
    umask(0);
    fd = open(x, O_WRONLY | O_CREAT, 0755);
    close(fd);
    CHECK(mode_of(x) == 0755, "open(O_CREAT, 0755) under umask 0 made mode %04o", mode_of(x));
    /* An existing file keeps its mode. */
    fd = open(k, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    close(fd);
    CHECK(mode_of(k) == 0600, "reopening with O_CREAT|O_TRUNC changed the mode to %04o", mode_of(k));
    /* The umask is inherited by fork and kept across exec. */
    umask(077);
    unlink(f);
    const pid_t c = fork();
    if (c == 0) {
        char cmd[128];
        snprintf(cmd, sizeof cmd, ": > %s", f);
        execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(99);
    }
    int st = 0;
    waitpid(c, &st, 0);
    CHECK(mode_of(f) == 0600, "a file made by an exec'd shell under umask 077 has mode %04o, want 0600", mode_of(f));
    CHECK(umask(022) == 077, "umask() did not return the previous mask");
    unlink(f); unlink(x); unlink(k); rmdir(d);
    return g_wrong;
}

/* ---- 2. owner ---------------------------------------------------------------------- */
static char g_home[96];
static int user_makes_things(void) {
    char p[128];
    int bad = 0;
    snprintf(p, sizeof p, "%s/file", g_home);
    const int fd = open(p, O_WRONLY | O_CREAT, 0644);
    if (fd < 0) return 1;
    close(fd);
    if (owner_of(p) != USER) bad |= 2;
    snprintf(p, sizeof p, "%s/dir", g_home);
    if (mkdir(p, 0755) != 0 || owner_of(p) != USER) bad |= 4;
    snprintf(p, sizeof p, "%s/link", g_home);
    if (symlink("file", p) != 0 || owner_of(p) != USER) bad |= 8;
    return bad;
}

static int case_owner(void) {
    snprintf(g_home, sizeof g_home, "%s/pm_home", g_dir);
    rm_rf(g_home);
    if (mkdir(g_home, 0755) != 0 || chown(g_home, USER, USER) != 0) return 2;
    const int r = as_user(user_makes_things);
    char p[128];
    snprintf(p, sizeof p, "%s/file", g_home);
    printf("    made by uid %d in its own directory: result %d, the file's owner is %d\n", USER, r, owner_of(p));
    CHECK(r == 0, "as uid %d: %d (1 = could not create, 2 = the file, 4 = the directory, 8 = the link is not the "
          "user's own)", USER, r);
    rm_rf(g_home);
    return g_wrong;
}

/* ---- 3. a directory's write permission --------------------------------------------- */
static char g_roots[96]; /* a root-owned 0755 directory with one root-owned file in it */
static int user_in_roots_dir(void) {
    char a[128], b[128];
    int bad = 0;
    snprintf(a, sizeof a, "%s/new", g_roots);
    errno = 0;
    if (!(open(a, O_WRONLY | O_CREAT, 0644) == -1 && errno == EACCES)) bad |= 1;
    errno = 0;
    if (!(mkdir(a, 0755) == -1 && errno == EACCES)) bad |= 2;
    errno = 0;
    if (!(symlink("x", a) == -1 && errno == EACCES)) bad |= 4;
    snprintf(b, sizeof b, "%s/theirs", g_roots);
    errno = 0;
    if (!(unlink(b) == -1 && errno == EACCES)) bad |= 8;
    errno = 0;
    if (!(rename(b, a) == -1 && errno == EACCES)) bad |= 16;
    errno = 0;
    if (!(link(b, a) == -1 && errno == EACCES)) bad |= 32;
    snprintf(a, sizeof a, "%s/sub", g_roots);
    errno = 0;
    if (!(rmdir(a) == -1 && errno == EACCES)) bad |= 64;
    return bad;
}
static int user_truncates(void) {
    char b[128];
    int bad = 0;
    snprintf(b, sizeof b, "%s/theirs", g_roots);
    errno = 0;
    if (!(truncate(b, 0) == -1 && errno == EACCES)) bad |= 1;
    /* Reading it is allowed (0644) -- changing it through that descriptor is not. */
    const int fd = open(b, O_RDONLY);
    if (fd < 0) return bad | 2;
    errno = 0;
    if (!(ftruncate(fd, 0) == -1 && (errno == EINVAL || errno == EBADF))) bad |= 4;
    errno = 0;
    void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (!(m == MAP_FAILED && errno == EACCES)) bad |= 8;
    if (m != MAP_FAILED) { memcpy(m, "overwritten", 11); munmap(m, 4096); }
    const struct timespec old[2] = {{1000000000, 0}, {1000000000, 0}};
    errno = 0;
    if (!(futimens(fd, old) == -1 && errno == EPERM)) bad |= 16;
    errno = 0;
    if (!(utimensat(AT_FDCWD, b, NULL, 0) == -1 && errno == EACCES)) bad |= 32;
    errno = 0;
    if (!(open(b, O_WRONLY) == -1 && errno == EACCES)) bad |= 64;
    close(fd);
    return bad;
}

static int case_directory(void) {
    char p[128];
    snprintf(g_roots, sizeof g_roots, "%s/pm_roots", g_dir);
    rm_rf(g_roots);
    umask(022);
    if (mkdir(g_roots, 0755) != 0) return 2;
    snprintf(p, sizeof p, "%s/theirs", g_roots);
    int fd = open(p, O_WRONLY | O_CREAT, 0644);
    write(fd, "root's data\n", 12);
    close(fd);
    snprintf(p, sizeof p, "%s/sub", g_roots);
    mkdir(p, 0755);
    const int r = as_user(user_in_roots_dir);
    printf("    uid %d in a root-owned 0755 directory: %d operations got through (bit mask %#x)\n", USER,
           __builtin_popcount((unsigned)r), r);
    CHECK(r == 0, "as uid %d in root's directory, bit mask %#x: 1 create, 2 mkdir, 4 symlink, 8 unlink, 16 rename, "
          "32 link, 64 rmdir were NOT refused with EACCES", USER, r);
    snprintf(p, sizeof p, "%s/theirs", g_roots);
    struct stat st;
    CHECK(stat(p, &st) == 0 && st.st_size == 12, "root's file is gone or changed (size %ld)", (long)st.st_size);
    const int t = as_user(user_truncates);
    CHECK(t == 0, "another user and a 0644 file of root's, bit mask %#x: 1 truncate, 4 ftruncate on a read-only "
          "descriptor, 8 a writable shared mapping of it, 16 futimens, 32 utimensat(now), 64 open for writing were "
          "not refused", t);
    char back[16] = {0};
    const int rfd = open(p, O_RDONLY);
    const long got = read(rfd, back, 12);
    close(rfd);
    CHECK(stat(p, &st) == 0 && st.st_size == 12 && got == 12 && memcmp(back, "root's data\n", 12) == 0,
          "root's file was changed (size %ld, \"%.12s\")", (long)st.st_size, back);
    /* Root itself is not held back. */
    snprintf(p, sizeof p, "%s/roots-own", g_roots);
    fd = open(p, O_WRONLY | O_CREAT, 0600);
    CHECK(fd >= 0 && unlink(p) == 0, "root could not create and remove in its own directory: errno %d", errno);
    if (fd >= 0) close(fd);
    rm_rf(g_roots);
    return g_wrong;
}

/* ---- 4. the sticky bit ------------------------------------------------------------- */
static char g_sticky[96];
static int user_in_sticky_dir(void) {
    char a[128], mine[128], mine2[128];
    int bad = 0;
    snprintf(a, sizeof a, "%s/theirs", g_sticky);
    snprintf(mine, sizeof mine, "%s/mine", g_sticky);
    snprintf(mine2, sizeof mine2, "%s/mine2", g_sticky);
    const int fd = open(mine, O_WRONLY | O_CREAT, 0644); /* anyone may create here */
    if (fd < 0) bad |= 1; else close(fd);
    errno = 0;
    if (!(unlink(a) == -1 && (errno == EPERM || errno == EACCES))) bad |= 2; /* not someone else's */
    errno = 0;
    if (!(rename(mine, a) == -1 && (errno == EPERM || errno == EACCES))) bad |= 4; /* nor replace it */
    if (rename(mine, mine2) != 0) bad |= 8; /* one's own: yes */
    if (unlink(mine2) != 0) bad |= 16;
    return bad;
}

static int case_sticky(void) {
    char p[128];
    snprintf(g_sticky, sizeof g_sticky, "%s/pm_sticky", g_dir);
    rm_rf(g_sticky);
    if (mkdir(g_sticky, 0755) != 0 || chmod(g_sticky, 01777) != 0) return 2;
    snprintf(p, sizeof p, "%s/theirs", g_sticky);
    close(open(p, O_WRONLY | O_CREAT, 0666));
    chmod(p, 0666);
    const int r = as_user(user_in_sticky_dir);
    printf("    uid %d in a 1777 directory with a file of root's: bit mask %#x\n", USER, r);
    CHECK(r == 0, "bit mask %#x: 1 could not create, 2 removed root's file, 4 replaced root's file, 8 could not "
          "rename its own, 16 could not remove its own", r);
    struct stat st;
    CHECK(stat(p, &st) == 0, "root's file in the sticky directory is gone");
    rm_rf(g_sticky);
    if (g_dir[0] != 0) { /* the tmpfs mount itself is such a directory */
        CHECK((mode_of("/tmp") & 01777) == 01777, "/tmp has mode %04o, want 1777", mode_of("/tmp"));
    }
    return g_wrong;
}

/* ---- 7. giving up root gives up its capabilities ----------------------------------- */
struct cap_hdr { unsigned version; int pid; };
struct cap_data { unsigned effective, permitted, inheritable; };
static int caps_now(unsigned long long *eff, unsigned long long *perm) {
    struct cap_hdr h = {0x20080522 /*_LINUX_CAPABILITY_VERSION_3*/, 0};
    struct cap_data d[2];
    memset(d, 0, sizeof d);
    if (syscall(SYS_capget, &h, d) != 0) return -1;
    *eff = d[0].effective | ((unsigned long long)d[1].effective << 32);
    *perm = d[0].permitted | ((unsigned long long)d[1].permitted << 32);
    return 0;
}

static char g_victim[96];
static int user_tries_privileged_things(void) {
    int bad = 0;
    unsigned long long eff = 1, perm = 1;
    if (caps_now(&eff, &perm) != 0 || eff != 0 || perm != 0) bad |= 1;
    errno = 0;
    if (!(chown(g_victim, USER, USER) == -1 && errno == EPERM)) bad |= 2;
    errno = 0;
    if (!(mount("none", "/mnt", "tmpfs", 0, NULL) == -1 && errno == EPERM)) bad |= 4;
    errno = 0;
    if (!(sethostname("taken", 5) == -1 && errno == EPERM)) bad |= 8;
    errno = 0;
    if (!(setuid(0) == -1 && errno == EPERM) || geteuid() != USER) bad |= 16;
    errno = 0;
    if (!(setpriority(PRIO_PROCESS, 0, -5) == -1 && (errno == EPERM || errno == EACCES))) bad |= 32;
    errno = 0;
    if (!(kill(1, SIGTERM) == -1 && errno == EPERM)) bad |= 64;
    return bad;
}
/* The same from a freshly exec'd program: capabilities do not come back. */
static int user_execs_and_tries(void) {
    char cmd[200];
    snprintf(cmd, sizeof cmd, "/bin/busybox chown %d %s 2>/dev/null && exit 1; exit 0", USER, g_victim);
    execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
    return 99;
}

static int case_capabilities(void) {
    snprintf(g_victim, sizeof g_victim, "/tmp/pm_victim");
    unlink(g_victim);
    close(open(g_victim, O_WRONLY | O_CREAT, 0644));
    unsigned long long eff = 0, perm = 0;
    CHECK(caps_now(&eff, &perm) == 0 && eff != 0, "root has no capabilities? (effective %#llx)", eff);
    const int r = as_user(user_tries_privileged_things);
    printf("    after setuid(%d): bit mask %#x of privileged operations that were not refused\n", USER, r);
    CHECK(r == 0, "bit mask %#x: 1 still has capabilities, 2 chown, 4 mount, 8 sethostname, 16 setuid(0), 32 nice -5, "
          "64 kill(1) were not refused", r);
    CHECK(owner_of(g_victim) == 0, "root's file now belongs to uid %d", owner_of(g_victim));
    const int x = as_user(user_execs_and_tries);
    CHECK(x == 0, "a program run by the user could chown root's file (exit %d)", x);
    CHECK(owner_of(g_victim) == 0, "root's file now belongs to uid %d", owner_of(g_victim));
    /* Giving up only the effective uid keeps the way back; coming back
     * restores the effective capabilities. */
    const pid_t c = fork();
    if (c == 0) {
        unsigned long long e1 = 1, p1 = 0, e2 = 0, p2 = 0;
        if (seteuid(USER) != 0) _exit(1);
        caps_now(&e1, &p1);
        errno = 0;
        const int denied = chown(g_victim, USER, USER) == -1 && errno == EPERM;
        if (seteuid(0) != 0) _exit(2);
        caps_now(&e2, &p2);
        _exit((e1 == 0 && p1 != 0 ? 0 : 4) | (denied ? 0 : 8) | (e2 != 0 && e2 == p2 ? 0 : 16));
    }
    int st = 0;
    waitpid(c, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "seteuid(user) / seteuid(0): exit %d (4: effective set not emptied or "
          "permitted lost, 8: chown allowed meanwhile, 16: not restored)", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    /* PR_SET_KEEPCAPS keeps the PERMITTED set across the loss of the last root uid. */
    const pid_t k = fork();
    if (k == 0) {
        unsigned long long e1 = 1, p1 = 0;
        if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 || prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 1) _exit(1);
        if (setgid(USER) != 0 || setuid(USER) != 0) _exit(2);
        caps_now(&e1, &p1);
        _exit(e1 == 0 && p1 != 0 ? 0 : 3);
    }
    waitpid(k, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "PR_SET_KEEPCAPS: exit %d", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    unlink(g_victim);
    return g_wrong;
}

/* ---- 5. directories are not files -------------------------------------------------- */
static int case_types(void) {
    const char *d = path_for(0, "td"), *f = path_for(1, "tf");
    rm_rf(d); unlink(f);
    mkdir(d, 0755);
    close(open(f, O_WRONLY | O_CREAT, 0644));
    errno = 0;
    int fd = open(d, O_WRONLY);
    CHECK(fd == -1 && errno == EISDIR, "open(directory, O_WRONLY): fd %d errno %d, want EISDIR", fd, errno);
    if (fd >= 0) close(fd);
    errno = 0;
    fd = open(d, O_RDWR);
    CHECK(fd == -1 && errno == EISDIR, "open(directory, O_RDWR): fd %d errno %d, want EISDIR", fd, errno);
    if (fd >= 0) close(fd);
    errno = 0;
    fd = open(d, O_RDONLY | O_CREAT, 0644);
    CHECK(fd == -1 && errno == EISDIR, "open(directory, O_CREAT): fd %d errno %d, want EISDIR", fd, errno);
    if (fd >= 0) close(fd);
    errno = 0;
    fd = open(f, O_RDONLY | O_DIRECTORY);
    CHECK(fd == -1 && errno == ENOTDIR, "open(file, O_DIRECTORY): fd %d errno %d, want ENOTDIR", fd, errno);
    if (fd >= 0) close(fd);
    fd = open(d, O_RDONLY | O_DIRECTORY);
    CHECK(fd >= 0, "open(directory, O_DIRECTORY) failed: errno %d", errno);
    char b[64];
    errno = 0;
    long n = read(fd, b, sizeof b);
    CHECK(n == -1 && errno == EISDIR, "read() of a directory: %ld errno %d, want EISDIR", n, errno);
    n = syscall(SYS_getdents64, fd, b, sizeof b);
    CHECK(n > 0, "getdents64 of a directory: %ld errno %d", n, errno);
    close(fd);
    fd = open(f, O_RDONLY);
    errno = 0;
    n = syscall(SYS_getdents64, fd, b, sizeof b);
    CHECK(n == -1 && errno == ENOTDIR, "getdents64 of a regular file: %ld errno %d, want ENOTDIR", n, errno);
    close(fd);
    errno = 0;
    CHECK(truncate(d, 0) == -1 && errno == EISDIR, "truncate(directory): errno %d, want EISDIR", errno);
    DIR *dp = opendir(f);
    CHECK(dp == NULL && errno == ENOTDIR, "opendir(file) %s (errno %d)", dp ? "succeeded" : "failed otherwise", errno);
    if (dp) closedir(dp);
    rm_rf(d); unlink(f);
    return g_wrong;
}

/* ---- 6. /dev/full ------------------------------------------------------------------ */
static int case_devfull(void) {
    const int fd = open("/dev/full", O_RDWR);
    CHECK(fd >= 0, "open(/dev/full) failed: errno %d", errno);
    if (fd < 0) return g_wrong;
    errno = 0;
    long n = write(fd, "x", 1);
    CHECK(n == -1 && errno == ENOSPC, "write to /dev/full: %ld errno %d, want ENOSPC", n, errno);
    char b[4] = {1, 1, 1, 1};
    n = read(fd, b, 4);
    CHECK(n == 4 && b[0] == 0 && b[3] == 0, "read from /dev/full: %ld", n);
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && S_ISCHR(st.st_mode), "/dev/full is not a character device (mode %o)", st.st_mode);
    close(fd);
    return g_wrong;
}

struct tcase { const char *name; int (*run)(void); int per_fs; };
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
    printf("  %s%s%s: %s status=%x\n", t->name, fsname[0] ? " on " : "", fsname, ok ? "ok" : "WRONG", st);
    return !ok;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct tcase cases[] = {
        {"a new file has the mode it was asked for", case_modes, 1},
        {"a new file belongs to its maker", case_owner, 1},
        {"names need the directory's permission", case_directory, 1},
        {"the sticky bit", case_sticky, 1},
        {"directories are not files", case_types, 1},
        {"the device that is always full", case_devfull, 0},
        {"giving up root gives up its capabilities", case_capabilities, 0},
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
    printf("FILEPERM %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
