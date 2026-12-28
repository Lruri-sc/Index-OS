/* What is open has a name: /proc/<pid>/fd/<N>, /dev/fd/<N>, /dev/stdin, /dev/stdout, /dev/stderr,
 * and /proc/<pid>/{exe,cwd,root}. Such a name leads to the open thing itself.
 *   files    a new open file of the same file: deleted, renamed, nameless, by O_PATH
 *   pipes    another end of the same pipe; FIFOs; what cannot be opened again
 *   devices  terminals and /dev/null
 *   dirs     /dev/fd/<N>/name, cwd, root, "..", in a chroot
 *   names    what the links say, and that stat() agrees
 *   mounted  the same with something mounted
 *   change   chmod, chown, utimes, truncate, access, statfs through such a name
 *   others   another process's; and somebody else's
 *   shell    what a shell makes of it: <(...), /dev/stdin in a pipeline
 *   fdnames [part of a name]
 * Success marker: FDNAMES PASS. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pty.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static int cases, wrong;
static const char *dir; /* where this round's files are */

static void result(const char *what, int ok, long got, int no) {
    cases++;
    if (!ok) wrong++;
    printf("%-5s %s", ok ? "ok" : "WRONG", what);
    if (!ok) printf("   (got %ld, errno %d)", got, no);
    printf("\n");
    fflush(stdout);
}
/* The call answers `want`; or it fails with `no`. */
#define IS(what, call, want) do { errno = 0; const long g_ = (long)(call); result(what, g_ == (long)(want), g_, errno); } while (0)
#define FAILS(what, call, no) do { errno = 0; const long g_ = (long)(call); const int e_ = errno; result(what, g_ == -1 && e_ == (no), g_, e_); } while (0)
#define TRUE(what, x) IS(what, !!(x), 1)
static void same(const char *what, const char *got, const char *want) {
    const int ok = !strcmp(got, want);
    cases++;
    if (!ok) wrong++;
    printf("%-5s %s\n", ok ? "ok" : "WRONG", what);
    if (!ok) printf("      got  %.200s\n      want %.200s\n", got, want);
    fflush(stdout);
}

static char names[8][160];
static const char *in(const char *name) { /* below `dir` */
    static int at;
    char *to = names[at++ & 7];
    snprintf(to, sizeof(names[0]), "%s/%s", dir, name);
    return to;
}
static const char *num(const char *format, int n) {
    static int at;
    static char to[8][160];
    char *t = to[at++ & 7];
    snprintf(t, sizeof(to[0]), format, n);
    return t;
}
static int put(const char *path, const char *text) {
    const int f = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    const int n = f < 0 ? -1 : (int)write(f, text, strlen(text));
    if (f >= 0) close(f);
    return n;
}
static const char *get(int f) { /* what can be read there now */
    static char text[512];
    const ssize_t n = f < 0 ? -1 : read(f, text, sizeof(text) - 1);
    text[n < 0 ? 0 : n] = 0;
    if (n < 0) snprintf(text, sizeof(text), "(%s)", strerror(errno));
    return text;
}
static const char *slurp(const char *path) {
    const int f = open(path, O_RDONLY);
    static char text[1024];
    snprintf(text, sizeof(text), "%s", f < 0 ? strerror(errno) : get(f));
    if (f >= 0) close(f);
    return text;
}
static const char *says(const char *link) {
    static char to[600];
    const ssize_t n = readlink(link, to, sizeof(to) - 1);
    if (n < 0) snprintf(to, sizeof(to), "(%s)", strerror(errno));
    else to[n] = 0;
    return to;
}
static int same_file(int a, int b) {
    struct stat x, y;
    return fstat(a, &x) == 0 && fstat(b, &y) == 0 && x.st_ino == y.st_ino && x.st_dev == y.st_dev;
}
static int opens(const char *path, int how) { /* 0, or the errno */
    const int f = open(path, how);
    if (f < 0) return errno;
    close(f);
    return 0;
}
/* The rest is done by a child, as `uid` if that is not 0; its exit status. */
#define CHILD(uid, body) ({ \
    fflush(stdout); \
    const pid_t c_ = fork(); \
    if (c_ == 0) { if ((uid) != 0 && (setgid(uid) != 0 || setuid(uid) != 0)) _exit(99); body; _exit(98); } \
    int st_ = -1; \
    waitpid(c_, &st_, 0); \
    WIFEXITED(st_) ? WEXITSTATUS(st_) : 1000 + st_; })

static void files(void) {
    put(in("a"), "abcdefgh");
    int f = open(in("a"), O_RDONLY), g;
    lseek(f, 3, SEEK_SET);
    same("a new position", slurp(num("/proc/self/fd/%d", f)), "abcdefgh");
    IS("the old one stays", lseek(f, 0, SEEK_CUR), 3);
    same("by /dev/fd", slurp(num("/dev/fd/%d", f)), "abcdefgh");
    char mine[64];
    snprintf(mine, sizeof(mine), "/proc/%d/fd/%d", getpid(), f);
    same("by the process number", slurp(mine), "abcdefgh");
    g = open(num("/proc/self/fd/%d", f), O_RDWR);
    TRUE("what was opened for reading, for writing", g >= 0 && pwrite(g, "X", 1, 0) == 1);
    same("the same file", slurp(in("a")), "Xbcdefgh");
    close(g);
    g = open(num("/dev/fd/%d", f), O_WRONLY | O_APPEND | O_CLOEXEC | O_NONBLOCK);
    IS("its own flags", fcntl(g, F_GETFL) & (O_ACCMODE | O_APPEND | O_NONBLOCK), O_WRONLY | O_APPEND | O_NONBLOCK);
    IS("close-on-exec", fcntl(g, F_GETFD), FD_CLOEXEC);
    IS("not the other's", fcntl(f, F_GETFL) & (O_APPEND | O_NONBLOCK), 0);
    close(g);
    IS("O_CREAT finds it", opens(num("/dev/fd/%d", f), O_RDONLY | O_CREAT), 0);
    IS("O_CREAT | O_EXCL", opens(num("/dev/fd/%d", f), O_RDONLY | O_CREAT | O_EXCL), EEXIST);
    IS("O_DIRECTORY", opens(num("/dev/fd/%d", f), O_RDONLY | O_DIRECTORY), ENOTDIR);
    IS("O_NOFOLLOW", opens(num("/proc/self/fd/%d", f), O_RDONLY | O_NOFOLLOW), ELOOP);
    IS("a name below a file", opens(num("/dev/fd/%d/x", f), O_RDONLY), ENOTDIR);
    IS("a slash behind a file", opens(num("/dev/fd/%d/", f), O_RDONLY), ENOTDIR);
    /* the name goes to another file, or away */
    rename(in("a"), in("b"));
    put(in("a"), "another");
    same("renamed: the file, not the name", slurp(num("/dev/fd/%d", f)), "Xbcdefgh");
    unlink(in("b"));
    same("deleted: it is still there", slurp(num("/dev/fd/%d", f)), "Xbcdefgh");
    g = open(num("/dev/fd/%d", f), O_WRONLY | O_TRUNC);
    TRUE("deleted: emptied", g >= 0 && write(g, "new", 3) == 3);
    lseek(f, 0, SEEK_SET);
    same("deleted: seen by the first", get(f), "new");
    same("the name's new file is untouched", slurp(in("a")), "another");
    close(g);
    close(f);
    IS("closed", opens(num("/dev/fd/%d", f), O_RDONLY), ENOENT);
    IS("no number", opens("/dev/fd/none", O_RDONLY), ENOENT);
    IS("no such number", opens("/dev/fd/4000000000", O_RDONLY), ENOENT);
    /* one that never had a name */
    f = memfd_create("nameless", 0);
    TRUE("memfd: written", write(f, "in memory", 9) == 9);
    same("memfd: read anew", slurp(num("/proc/self/fd/%d", f)), "in memory");
    g = open(num("/proc/self/fd/%d", f), O_RDONLY);
    FAILS("memfd: opened for reading only", write(g, "x", 1), EBADF);
    TRUE("memfd: the same file", same_file(f, g));
    close(f); close(g);
    /* O_PATH, then open it */
    f = open(in("a"), O_PATH);
    FAILS("O_PATH: not to be read", read(f, names, 1), EBADF);
    same("O_PATH: opened by its number", slurp(num("/proc/self/fd/%d", f)), "another");
    close(f);
    symlink("a", in("link"));
    f = open(in("link"), O_PATH | O_NOFOLLOW);
    TRUE("a link's descriptor", f >= 0);
    IS("a link's descriptor: to open", opens(num("/proc/self/fd/%d", f), O_RDONLY), ELOOP);
    close(f);
    /* what may not be opened by name may not be opened by number either */
    chmod(in("a"), 0600);
    f = open(in("a"), O_RDONLY);
    IS("a user: root's file", CHILD(1000, _exit(opens(num("/dev/fd/%d", f), O_RDONLY))), EACCES);
    IS("a user: reads on, though", CHILD(1000, _exit(pread(f, names, 7, 0) == 7 ? 0 : 1)), 0);
    fchmod(f, 0644);
    IS("a user: to write", CHILD(1000, _exit(opens(num("/dev/fd/%d", f), O_RDWR))), EACCES);
    IS("a user: to read", CHILD(1000, _exit(opens(num("/dev/fd/%d", f), O_RDONLY))), 0);
    close(f);
    f = open("/bin/fdnames", O_RDONLY);
    IS("a running program", opens(num("/dev/fd/%d", f), O_WRONLY), ETXTBSY);
    close(f);
}

static void pipes(void) {
    int p[2], q[2], g;
    pipe(p);
    write(p[1], "one", 3);
    g = open(num("/dev/fd/%d", p[0]), O_RDONLY);
    same("a read end opened again", get(g), "one");
    IS("a pipe's name", strncmp(says(num("/proc/self/fd/%d", g)), "pipe:[", 6), 0);
    TRUE("the same pipe", same_file(p[0], g) && same_file(p[1], g));
    close(p[1]);
    same("no writer: its end", get(g), "");
    /* a write end by the read end's number */
    int w = open(num("/proc/self/fd/%d", p[0]), O_WRONLY);
    TRUE("a write end by the read end", w >= 0 && write(w, "two", 3) == 3);
    same("arrives", get(p[0]), "two");
    fcntl(p[0], F_SETFL, O_NONBLOCK);
    FAILS("a writer again: no end", read(p[0], names, 1), EAGAIN);
    IS("flags of its own", fcntl(g, F_GETFL) & O_NONBLOCK, 0);
    close(w);
    same("closed: its end", get(p[0]), "");
    close(p[0]);
    /* the last reader but one goes: no SIGPIPE */
    signal(SIGPIPE, SIG_IGN);
    pipe(q);
    g = open(num("/dev/fd/%d", q[0]), O_RDONLY | O_NONBLOCK);
    close(q[0]);
    IS("the reader is the new end", write(q[1], "x", 1), 1);
    close(g);
    FAILS("no reader any more", write(q[1], "x", 1), EPIPE);
    struct pollfd pf = {q[1], POLLOUT, 0};
    poll(&pf, 1, 0);
    TRUE("poll says so", pf.revents & POLLERR);
    g = open(num("/dev/fd/%d", q[1]), O_RDONLY | O_NONBLOCK);
    same("the only reader, by the write end", get(g), "x");
    IS("a reader again", write(q[1], "y", 1), 1);
    close(g); close(q[1]);
    pipe(p);
    g = open(num("/dev/fd/%d", p[0]), O_RDWR | O_NONBLOCK);
    TRUE("both ways", write(g, "both", 4) == 4);
    same("both ways: read", get(g), "both");
    close(p[1]);
    FAILS("both ways: it is a writer", read(g, names, 1), EAGAIN);
    close(g); close(p[0]);
    pipe(p);
    IS("a user: root's pipe", CHILD(1000, _exit(opens(num("/dev/fd/%d", p[0]), O_RDONLY))), EACCES);
    IS("a user: one of one's own", CHILD(1000, int o[2]; pipe(o); _exit(opens(num("/dev/fd/%d", o[0]), O_RDONLY))), 0);
    close(p[0]); close(p[1]);
    signal(SIGPIPE, SIG_DFL);
    /* a FIFO */
    mkfifo(in("fifo"), 0600);
    g = open(in("fifo"), O_RDWR);
    w = open(num("/dev/fd/%d", g), O_WRONLY | O_NONBLOCK);
    TRUE("a FIFO by its number", w >= 0 && write(w, "fifo", 4) == 4);
    same("a FIFO: arrives", get(g), "fifo");
    unlink(in("fifo"));
    const int r = open(num("/dev/fd/%d", w), O_RDONLY);
    write(w, "gone", 4);
    same("a deleted FIFO", get(r), "gone");
    close(r); close(w); close(g);
    /* what has no file */
    socketpair(AF_UNIX, SOCK_STREAM, 0, p);
    IS("a socket", opens(num("/dev/fd/%d", p[0]), O_RDWR), ENXIO);
    close(p[0]); close(p[1]);
    g = socket(AF_INET, SOCK_DGRAM, 0);
    IS("a socket of the network", opens(num("/dev/fd/%d", g), O_RDWR), ENXIO);
    close(g);
    g = eventfd(0, 0);
    IS("an eventfd", opens(num("/dev/fd/%d", g), O_RDWR), ENXIO);
    close(g);
    g = epoll_create1(0);
    IS("an epoll", opens(num("/dev/fd/%d", g), O_RDWR), ENXIO);
    close(g);
}

static void devices(void) {
    int f = open("/dev/null", O_RDWR), g = open(num("/dev/fd/%d", f), O_WRONLY), m, s;
    struct stat st;
    TRUE("/dev/null", g >= 0 && write(g, "x", 1) == 1 && fstat(g, &st) == 0 && st.st_rdev == makedev(1, 3));
    same("/dev/null: its name", says(num("/proc/self/fd/%d", g)), "/dev/null");
    IS("a name below a device", opens(num("/dev/fd/%d/x", f), O_RDONLY), ENOTDIR);
    close(f); close(g);
    char name[64] = "", other[64] = "";
    if (openpty(&m, &s, name, NULL, NULL) != 0) { TRUE("a pty", 0); return; }
    g = open(num("/dev/fd/%d", s), O_RDWR | O_NOCTTY);
    TRUE("a terminal", g >= 0 && isatty(g) && ttyname_r(g, other, sizeof(other)) == 0);
    same("a terminal: the same one", other, name);
    write(g, "said\n", 5);
    same("a terminal: arrives", get(m), "said\r\n");
    close(g);
    g = open(num("/dev/fd/%d", m), O_RDWR | O_NOCTTY); /* /dev/ptmx makes a new one */
    int a = -1, b = -1;
    TRUE("a pty's master: a new pty", g >= 0 && ioctl(g, TIOCGPTN, &a) == 0 && ioctl(m, TIOCGPTN, &b) == 0 && a != b);
    if (g >= 0) close(g);
    close(m); close(s);
}

static void dirs(void) {
    mkdir(in("d"), 0755);
    mkdir(in("d/e"), 0755);
    put(in("d/x"), "in d");
    put(in("d/e/y"), "in e");
    int f = open(in("d"), O_RDONLY | O_DIRECTORY);
    same("a name in it", slurp(num("/dev/fd/%d/x", f)), "in d");
    same("deeper", slurp(num("/proc/self/fd/%d/e/y", f)), "in e");
    same("and up again", slurp(num("/dev/fd/%d/e/../x", f)), "in d");
    TRUE("made there", put(num("/dev/fd/%d/made", f), "made") == 4);
    same("is there", slurp(in("d/made")), "made");
    IS("removed there", unlink(num("/dev/fd/%d/made", f)), 0);
    FAILS("is gone", access(in("d/made"), F_OK), ENOENT);
    int g = open(num("/dev/fd/%d", f), O_RDONLY | O_DIRECTORY);
    TRUE("the directory itself", same_file(f, g));
    close(g);
    IS("chdir", CHILD(0, _exit(chdir(num("/dev/fd/%d", f)) == 0 && access("x", F_OK) == 0 ? 0 : 1)), 0);
    DIR *list = opendir(num("/proc/self/fd/%d", f));
    int n = 0;
    for (struct dirent *e; list && (e = readdir(list));) n += e->d_name[0] != '.';
    if (list) closedir(list);
    IS("listed", n, 2);
    /* a link in between */
    symlink(num("/dev/fd/%d", f), in("to"));
    same("through a link of one's own", slurp(in("to/x")), "in d");
    IS("a link back: stat", ({ struct stat st; stat(in("to"), &st) == 0 && S_ISDIR(st.st_mode) ? 0 : 1; }), 0);
    unlink(in("to"));
    /* cwd, root, exe */
    char was[256];
    getcwd(was, sizeof(was));
    chdir(in("d"));
    same("cwd", says("/proc/self/cwd"), in("d"));
    same("in cwd", slurp("/proc/self/cwd/x"), "in d");
    same("root", says("/proc/self/root"), "/");
    same("in root", slurp("/proc/self/root/proc/self/cwd/e/y"), "in e");
    same("exe", says("/proc/self/exe"), "/bin/fdnames");
    TRUE("exe is that file", ({ const int a = open("/proc/self/exe", O_RDONLY), b = open("/bin/fdnames", O_RDONLY); const int yes = same_file(a, b); close(a); close(b); yes; }));
    IS("exe: not to be written", opens("/proc/self/exe", O_WRONLY), ETXTBSY);
    FAILS("below exe", access("/proc/self/exe/x", F_OK), ENOTDIR);
    /* the working directory is gone */
    mkdir(in("d/late"), 0755);
    chdir(in("d/late"));
    rmdir(in("d/late"));
    same("cwd deleted", says("/proc/self/cwd"), strcat(strcpy(names[0], in("d/late")), " (deleted)"));
    chdir(was);
    /* in a chroot: its own descriptors, and nothing above */
    put(in("up"), "above");
    put(in("d/file"), "below");
    mkdir(in("d/dev"), 0755); /* (empty, like the one of a Debian tree) */
    fflush(stdout);
    const int below = open(in("d/file"), O_RDONLY);
    const pid_t c = fork();
    if (c == 0) {
        cases = wrong = 0;
        if (chroot(in("d")) != 0 || chdir("/") != 0) _exit(99);
        same("chroot: by number, without a /proc", slurp(num("/dev/fd/%d", below)), "below");
        dup2(below, 0);
        same("chroot: /dev/stdin", slurp("/dev/stdin"), "below");
        IS("chroot: not out by ..", opens("/dev/fd/../../../up", O_RDONLY), ENOENT);
        same("chroot: a directory of ours", slurp(num("/dev/fd/%d/x", f)), "in d");
        _exit(wrong);
    }
    int st = -1;
    waitpid(c, &st, 0);
    IS("chroot: all of them", st, 0);
    close(below);
    close(f);
}

static void names_(void) {
    struct stat a, b;
    char want[64];
    IS("/dev/fd is a link", lstat("/dev/fd", &a) == 0 && S_ISLNK(a.st_mode), 1);
    same("/dev/fd", says("/dev/fd"), "/proc/self/fd");
    same("/dev/stdin", says("/dev/stdin"), "/proc/self/fd/0");
    same("/dev/stdout", says("/dev/stdout"), "/proc/self/fd/1");
    same("/dev/stderr", says("/dev/stderr"), "/proc/self/fd/2");
    FAILS("/dev/null is none", readlink("/dev/null", want, sizeof(want)), EINVAL);
    /* (With something mounted anywhere, the directory was taken for the link in it: /dev moved.) */
    IS("/dev/stdin: another name", rename("/dev/stdin", "/usr/fdnames.moved"), -1);
    IS("/dev/stdin: another name: /dev stays", stat("/dev/null", &a), 0);
    if (rename("/usr/fdnames.moved", "/dev") == 0) printf("      (and back)\n");
    int p[2], s[2];
    pipe(p);
    fstat(p[0], &a);
    snprintf(want, sizeof(want), "pipe:[%lu]", (unsigned long)a.st_ino);
    same("a pipe says its number", says(num("/proc/self/fd/%d", p[0])), want);
    same("at both ends", says(num("/proc/self/fd/%d", p[1])), want);
    IS("stat goes through", stat(num("/dev/fd/%d", p[0]), &b) == 0 && S_ISFIFO(b.st_mode) && b.st_ino == a.st_ino, 1);
    IS("lstat does not", lstat(num("/proc/self/fd/%d", p[0]), &b) == 0 && S_ISLNK(b.st_mode), 1);
    IS("a pipe's owner", a.st_uid == getuid() && (a.st_mode & 0777) == 0600, 1);
    socketpair(AF_UNIX, SOCK_STREAM, 0, s);
    fstat(s[0], &a);
    snprintf(want, sizeof(want), "socket:[%lu]", (unsigned long)a.st_ino);
    same("a socket says its number", says(num("/proc/self/fd/%d", s[0])), want);
    TRUE("a socket: stat", stat(num("/dev/fd/%d", s[0]), &b) == 0 && S_ISSOCK(b.st_mode));
    TRUE("two sockets differ", fstat(s[1], &b) == 0 && a.st_ino != b.st_ino);
    const int e = eventfd(0, 0);
    same("an eventfd", says(num("/proc/self/fd/%d", e)), "anon_inode:[eventfd]");
    close(e);
    const int f = open(in("n"), O_RDWR | O_CREAT, 0644);
    same("a file", says(num("/proc/self/fd/%d", f)), in("n"));
    unlink(in("n"));
    snprintf(want, sizeof(want), "%s (deleted)", in("n"));
    same("a deleted file", says(num("/proc/self/fd/%d", f)), want);
    TRUE("a deleted file: stat", stat(num("/proc/self/fd/%d", f), &b) == 0 && S_ISREG(b.st_mode) && b.st_nlink == 0);
    close(f);
    FAILS("closed: readlink", readlink(num("/proc/self/fd/%d", f), want, sizeof(want)), ENOENT);
    FAILS("closed: stat", stat(num("/dev/fd/%d", f), &b), ENOENT);
    FAILS("closed: lstat", lstat(num("/proc/self/fd/%d", f), &b), ENOENT);
    /* every one of the list can be read */
    DIR *d = opendir("/dev/fd");
    int n = 0, bad = 0;
    for (struct dirent *x; d && (x = readdir(d));) {
        if (x->d_name[0] == '.') continue;
        char path[300];
        snprintf(path, sizeof(path), "/dev/fd/%s", x->d_name);
        ++n;
        if (readlink(path, want, sizeof(want)) < 0) ++bad;
    }
    if (d) closedir(d);
    TRUE("the list of them", n >= 7 && bad == 0);
    close(p[0]); close(p[1]); close(s[0]); close(s[1]);
}

static void mounted(void) { /* once more, with something mounted */
    mkdir(in("on"), 0755);
    IS("a mount", mount(dir, in("on"), NULL, MS_BIND, NULL), 0);
    names_();
    IS("no mount any more", umount(in("on")), 0);
}

static void change(void) {
    put(in("c"), "0123456789");
    const int f = open(in("c"), O_RDONLY);
    const char *name = num("/proc/self/fd/%d", f);
    char keep[64];
    struct stat st;
    strcpy(keep, name);
    unlink(in("c")); /* no name any more: only the descriptor leads there */
    IS("chmod", chmod(keep, 0640), 0);
    IS("chmod: done", fstat(f, &st) == 0 ? (int)(st.st_mode & 07777) : -1, 0640);
    IS("chown", chown(keep, 12, 34), 0);
    IS("chown: done", fstat(f, &st) == 0 && st.st_uid == 12 && st.st_gid == 34, 1);
    const struct timeval t[2] = {{100, 0}, {200, 0}};
    IS("utimes", utimes(keep, t), 0);
    IS("utimes: done", fstat(f, &st) == 0 && st.st_mtime == 200, 1);
    IS("truncate", truncate(keep, 4), 0);
    IS("truncate: done", fstat(f, &st) == 0 ? (long)st.st_size : -1, 4);
    IS("access", access(keep, R_OK | W_OK), 0);
    IS("access: a user", CHILD(1000, _exit(access(keep, R_OK) == 0 ? 0 : errno)), EACCES);
    IS("chmod: a user", CHILD(1000, _exit(chmod(keep, 0666) == 0 ? 0 : errno)), EPERM);
    IS("truncate: a user", CHILD(1000, _exit(truncate(keep, 0) == 0 ? 0 : errno)), EACCES);
    struct statfs a, b;
    TRUE("statfs", statfs(keep, &a) == 0 && fstatfs(f, &b) == 0 && a.f_type == b.f_type && a.f_type != 0x9fa0);
    close(f);
    int p[2];
    pipe(p);
    IS("access: a pipe", access(num("/dev/fd/%d", p[0]), R_OK), 0);
    FAILS("truncate: a pipe", truncate(num("/dev/fd/%d", p[0]), 0), EINVAL);
    close(p[0]); close(p[1]);
}

static void others(void) {
    int up[2], down[2];
    char path[128], c;
    pipe(up); pipe(down);
    mkdir(in("theirs"), 0755);
    fflush(stdout);
    const pid_t kid = fork();
    if (kid == 0) {
        chdir(in("theirs"));
        const int f = open("file", O_RDWR | O_CREAT, 0600);
        dup2(f, 20);
        write(20, "the child's", 11);
        unlink("file");
        put("beside", "beside it");
        write(up[1], "r", 1);
        read(down[0], &c, 1);
        /* as somebody else, all of it */
        if (setgid(1000) != 0 || setuid(1000) != 0) _exit(9);
        write(up[1], "u", 1);
        read(down[0], &c, 1);
        _exit(0);
    }
    read(up[0], &c, 1);
    snprintf(path, sizeof(path), "/proc/%d/fd/20", kid);
    same("its deleted file", slurp(path), "the child's");
    const int w = open(path, O_WRONLY | O_APPEND);
    TRUE("written", w >= 0 && write(w, "!", 1) == 1);
    if (w >= 0) close(w);
    same("one file", slurp(path), "the child's!");
    snprintf(path, sizeof(path), "/proc/%d/cwd", kid);
    same("its cwd", says(path), in("theirs"));
    snprintf(path, sizeof(path), "/proc/%d/cwd/beside", kid);
    same("in its cwd", slurp(path), "beside it");
    snprintf(path, sizeof(path), "/proc/%d/exe", kid);
    same("its program", says(path), "/bin/fdnames");
    snprintf(path, sizeof(path), "/proc/%d/root/bin/fdnames", kid);
    IS("below its root", access(path, X_OK), 0);
    snprintf(path, sizeof(path), "/proc/%d/fd/20", kid);
    IS("a stranger: open", CHILD(1000, _exit(opens(path, O_RDONLY))), EACCES);
    IS("a stranger: readlink", CHILD(1000, char b[64]; _exit(readlink(path, b, sizeof(b)) < 0 ? errno : 0)), EACCES);
    snprintf(path, sizeof(path), "/proc/%d/cwd/beside", kid);
    IS("a stranger: cwd", CHILD(1000, _exit(opens(path, O_RDONLY))), EACCES);
    write(down[1], "x", 1);
    read(up[0], &c, 1);
    snprintf(path, sizeof(path), "/proc/%d/fd/20", kid);
    IS("root sees all", opens(path, O_RDONLY), 0);
    write(down[1], "x", 1);
    waitpid(kid, NULL, 0);
    IS("ended", opens(path, O_RDONLY), ENOENT);
    close(up[0]); close(up[1]); close(down[0]); close(down[1]);
}

static const char *run(const char *command) { /* its output */
    static char text[1024];
    int p[2];
    size_t n = 0;
    pipe(p);
    fflush(stdout);
    const pid_t c = fork();
    if (c == 0) {
        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]); close(p[1]);
        alarm(20);
        execl("/bin/sh", "sh", "-c", command, (char *)NULL);
        _exit(127);
    }
    close(p[1]);
    for (ssize_t k; n + 1 < sizeof(text) && (k = read(p[0], text + n, sizeof(text) - 1 - n)) > 0;) n += k;
    text[n] = 0;
    close(p[0]);
    waitpid(c, NULL, 0);
    return text;
}
static void shell(void) {
    put(in("s"), "from a file\n");
    same("cat /dev/stdin, a pipe", run("echo piped | cat /dev/stdin"), "piped\n");
    char command[256];
    snprintf(command, sizeof(command), "cat /dev/stdin < %s", in("s"));
    same("cat /dev/stdin, a file", run(command), "from a file\n");
    same("to /dev/stdout", run("echo out > /dev/stdout"), "out\n");
    same("to /dev/stderr", run("echo err > /dev/stderr"), "err\n");
    same("to a chosen one", run("exec 7>&1; echo seven > /dev/fd/7"), "seven\n");
    same("a program that wants a file name", run("printf 'b\\na\\n' | sort /dev/stdin"), "a\nb\n");
    same("dd to /dev/stdout", run("echo copied > /tmp/fdnames.c; dd if=/tmp/fdnames.c of=/dev/stdout 2>/dev/null | cat; rm /tmp/fdnames.c"), "copied\n");
    same("a here document", run("cat /dev/fd/5 5<<X\nhere\nX\n"), "here\n");
    /* <(...), as bash does it: the read end of a pipe stays open under a number, and the
     * program is given the number's name. It sees the end when the writer has gone. */
    int p[2];
    pipe(p);
    fflush(stdout);
    pid_t kid = fork();
    if (kid == 0) {
        dup2(p[1], 1);
        close(p[0]); close(p[1]);
        for (int i = 0; i < 2000; i++) printf("line %d of what is substituted\n", i);
        fflush(stdout);
        _exit(0);
    }
    close(p[1]);
    dup2(p[0], 63);
    close(p[0]);
    same("<(...)", run("wc -l < /dev/fd/63 | tr -d ' '; wc -c /dev/fd/63 | sed 's/^ *//'"), "2000\n0 /dev/fd/63\n");
    close(63);
    waitpid(kid, NULL, 0);
}

int main(int argc, char **argv) {
    static const struct { const char *name; void (*run)(void); } groups[] = {
        {"files", files}, {"pipes", pipes}, {"devices", devices}, {"dirs", dirs}, {"names", names_},
        {"mounted", mounted},
        {"change", change}, {"others", others}, {"shell", shell}};
    static const char *const places[] = {"/tmp/fdnames.d", "/usr/fdnames.d"}; /* tmpfs, ext2 */
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (unsigned at = 0; at < 2; at++) {
        dir = places[at];
        run("rm -rf /tmp/fdnames.d /usr/fdnames.d");
        mkdir(dir, 0755);
        for (unsigned i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
            if (argc > 1 && !strstr(groups[i].name, argv[1])) continue;
            /* pipes, devices and the shell are not of either file system */
            if (at == 1 && (groups[i].run == devices || groups[i].run == shell || groups[i].run == others)) continue;
            printf("-- %s in %s\n", groups[i].name, dir);
            groups[i].run();
        }
    }
    run("rm -rf /tmp/fdnames.d /usr/fdnames.d");
    printf(wrong ? "FDNAMES has cases=%d wrong=%d\n" : "FDNAMES PASS cases=%d wrong=%d\n", cases, wrong);
    return wrong != 0;
}
