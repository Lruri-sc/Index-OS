/* inotify: whatever is done to a file, and in what order it is told.
 *
 * Every scene does something in a fresh directory and compares all that a watcher reads afterwards with what Linux (6.12)
 * says, word for word: "1:CREATE a, 1:OPEN a" is watch 1 hearing that `a` was made and opened, "/" behind the word is
 * IN_ISDIR. Watch 1 is on the directory unless the scene says something else, watch 2 on the thing itself.
 * Once on the disk and once on a tmpfs.
 *
 * Index told seven kinds of the twelve: nobody heard of open(), read() and close(), nor of pwrite(), ftruncate(), fchmod()
 * and the like; names were cut after 63 bytes; there were 8 descriptors with 8 watches and 32 events each; a file that
 * somebody still had open lost its watches when its name went.
 * Success marker: RUMOUR PASS.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_cases, g_wrong;
static const char *g_scene = "?", *g_on = "?";
static int g_tmpfs;
#define CHECK(is, ...) \
    do { ++g_cases; if (!(is)) { ++g_wrong; printf("    wrong: %s: %s: ", g_on, g_scene); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* ---- what has been said --------------------------------------------------------------------------- */
static char g_text[1 << 16];
static unsigned g_cookies[64];
static int g_cookie_count;
static void word(char *to, unsigned mask) {
    static const struct { unsigned bit; const char *name; } kNames[] = {
        {IN_ACCESS, "ACCESS"}, {IN_MODIFY, "MODIFY"}, {IN_ATTRIB, "ATTRIB"}, {IN_CLOSE_WRITE, "CLOSE_WRITE"}, {IN_CLOSE_NOWRITE, "CLOSE_NOWRITE"},
        {IN_OPEN, "OPEN"}, {IN_MOVED_FROM, "MOVED_FROM"}, {IN_MOVED_TO, "MOVED_TO"}, {IN_CREATE, "CREATE"}, {IN_DELETE, "DELETE"},
        {IN_DELETE_SELF, "DELETE_SELF"}, {IN_MOVE_SELF, "MOVE_SELF"}, {IN_UNMOUNT, "UNMOUNT"}, {IN_Q_OVERFLOW, "OVERFLOW"}, {IN_IGNORED, "IGNORED"}};
    to[0] = 0;
    for (unsigned i = 0; i < sizeof kNames / sizeof kNames[0]; ++i)
        if (mask & kNames[i].bit) { if (to[0]) strcat(to, "+"); strcat(to, kNames[i].name); mask &= ~kNames[i].bit; }
    if (mask & IN_ISDIR) { strcat(to, "/"); mask &= ~IN_ISDIR; }
    if (mask) sprintf(to + strlen(to), "+%x", mask);
}
static const char *said(int fd) {
    static char in[65536] __attribute__((aligned(8)));
    char *out = g_text;
    *out = 0;
    g_cookie_count = 0;
    for (ssize_t n; (n = read(fd, in, sizeof in)) > 0;)
        for (char *p = in; p < in + n;) {
            const struct inotify_event *e = (void *)p;
            char w[200];
            word(w, e->mask);
            if (out < g_text + sizeof g_text - 400)
                out += sprintf(out, "%s%d:%s%s%s", out == g_text ? "" : ", ", e->wd, w, e->len ? " " : "", e->len ? e->name : "");
            if (e->cookie && g_cookie_count < 64) g_cookies[g_cookie_count++] = e->cookie;
            p += sizeof *e + e->len;
        }
    return g_text;
}
static void hears(int fd, const char *what) {
    const char *is = said(fd);
    CHECK(strcmp(is, what) == 0, "\n        said \"%s\"\n        not  \"%s\"", is, what);
}

/* ---- places ---------------------------------------------------------------------------------------- */
static char g_dir[100]; /* the scene's directory */
static int ear(void) { const int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC); CHECK(fd >= 0, "inotify_init1: errno %d", errno); return fd; }
static int put(const char *name, const char *text) { /* a file with something in it, before anybody listens */
    const int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    const ssize_t n = write(fd, text, strlen(text));
    close(fd);
    return n == (ssize_t)strlen(text) ? 0 : -1;
}
static int touch_open(const char *name, int flags) { const int fd = open(name, flags, 0644); CHECK(fd >= 0, "open(%s): errno %d", name, errno); return fd; }
static int64_t names(int fd) { static char room[4096]; return syscall(SYS_getdents64, fd, room, sizeof room); }
static pid_t child(void) { fflush(stdout); const pid_t p = fork(); if (p == 0) alarm(20); return p; }
static int over(pid_t p) { int st = -1; waitpid(p, &st, 0); return st; }

/* ---- scenes ---------------------------------------------------------------------------------------- */
static void new_file(void) {
    const int e = ear();
    CHECK(inotify_add_watch(e, ".", IN_ALL_EVENTS) == 1, "the first watch is number 1");
    int fd = touch_open("a", O_CREAT | O_EXCL | O_WRONLY);
    CHECK(write(fd, "abc", 3) == 3, "write");
    CHECK(write(fd, "def", 3) == 3, "write"); /* the same again, and nobody has read the first one: one event */
    close(fd);
    hears(e, "1:CREATE a, 1:OPEN a, 1:MODIFY a, 1:CLOSE_WRITE a");
    char in[10];
    fd = touch_open("a", O_RDONLY);
    CHECK(read(fd, in, 10) == 6 && read(fd, in, 10) == 0, "read"); /* (the end of the file is nothing to tell) */
    close(fd);
    hears(e, "1:OPEN a, 1:ACCESS a, 1:CLOSE_NOWRITE a");
    fd = touch_open("a", O_RDONLY);
    CHECK(pread(fd, in, 3, 1) == 3, "pread");
    hears(e, "1:OPEN a, 1:ACCESS a");
    CHECK(read(fd, in, 1) == 1, "read");
    hears(e, "1:ACCESS a"); /* read in between: said again */
    const int twin = dup(fd);
    close(fd);
    hears(e, ""); /* somebody still has it open */
    close(twin);
    hears(e, "1:CLOSE_NOWRITE a");
    fd = touch_open("a", O_WRONLY | O_TRUNC);
    close(fd);
    hears(e, "1:OPEN a, 1:MODIFY a, 1:CLOSE_WRITE a");
    fd = touch_open("n", O_WRONLY | O_CREAT | O_TRUNC); /* nothing was there to be cut */
    close(fd);
    hears(e, "1:CREATE n, 1:OPEN n, 1:CLOSE_WRITE n");
    fd = touch_open("a", O_RDWR);
    close(fd);
    hears(e, "1:OPEN a, 1:CLOSE_WRITE a"); /* (it could have been written) */
    fd = touch_open("a", O_PATH);
    close(fd);
    hears(e, "");
    CHECK(open("a", O_RDONLY | O_CREAT | O_EXCL, 0644) < 0 && open("none", O_RDONLY) < 0, "neither can be");
    hears(e, "");
    close(e);
}

static void by_descriptor(void) {
    put("a", "0123456789");
    const int e = ear();
    inotify_add_watch(e, ".", IN_ALL_EVENTS);
    CHECK(inotify_add_watch(e, "a", IN_ALL_EVENTS) == 2, "the second watch is number 2");
    const int fd = touch_open("a", O_RDWR);
    hears(e, "1:OPEN a, 2:OPEN");
    CHECK(pwrite(fd, "x", 1, 3) == 1, "pwrite");
    hears(e, "1:MODIFY a, 2:MODIFY");
    struct iovec v[2] = {{"ab", 2}, {"cd", 2}};
    CHECK(pwritev(fd, v, 2, 0) == 4, "pwritev");
    hears(e, "1:MODIFY a, 2:MODIFY");
    char in[4];
    struct iovec w[2] = {{in, 2}, {in + 2, 2}};
    CHECK(readv(fd, w, 2) == 4, "readv"); /* one call, one event */
    hears(e, "1:ACCESS a, 2:ACCESS");
    CHECK(lseek(fd, 0, SEEK_SET) == 0 && writev(fd, v, 2) == 4, "writev");
    hears(e, "1:MODIFY a, 2:MODIFY");
    CHECK(preadv(fd, w, 2, 0) == 4, "preadv");
    hears(e, "1:ACCESS a, 2:ACCESS");
    CHECK(ftruncate(fd, 5) == 0, "ftruncate");
    hears(e, "1:MODIFY a, 2:MODIFY");
    CHECK(truncate("a", 4) == 0, "truncate");
    hears(e, "1:MODIFY a, 2:MODIFY");
    CHECK(fchmod(fd, 0600) == 0, "fchmod");
    hears(e, "1:ATTRIB a, 2:ATTRIB");
    CHECK(chmod("a", 0644) == 0, "chmod");
    hears(e, "1:ATTRIB a, 2:ATTRIB");
    CHECK(fchown(fd, 3, 4) == 0, "fchown");
    hears(e, "1:ATTRIB a, 2:ATTRIB");
    CHECK(chown("a", 0, 0) == 0, "chown");
    hears(e, "1:ATTRIB a, 2:ATTRIB");
    struct timespec t[2] = {{1000, 0}, {2000, 0}};
    CHECK(futimens(fd, t) == 0, "futimens");
    hears(e, "1:ATTRIB a, 2:ATTRIB");
    t[0].tv_nsec = UTIME_OMIT;
    CHECK(futimens(fd, t) == 0, "futimens"); /* what a write would have changed */
    hears(e, "1:MODIFY a, 2:MODIFY");
    t[0].tv_nsec = 0;
    t[1].tv_nsec = UTIME_OMIT;
    CHECK(utimensat(AT_FDCWD, "a", t, 0) == 0, "utimensat"); /* ... and a read */
    hears(e, "1:ACCESS a, 2:ACCESS");
    t[0].tv_nsec = UTIME_OMIT;
    CHECK(utimensat(AT_FDCWD, "a", t, 0) == 0, "utimensat");
    hears(e, "");
    CHECK(fallocate(fd, 0, 0, 8192) == 0, "fallocate: errno %d", errno);
    hears(e, "1:MODIFY a, 2:MODIFY");
    char *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (m != MAP_FAILED) { m[0] = 'z'; msync(m, 4096, MS_SYNC); munmap(m, 4096); }
    CHECK(m != MAP_FAILED, "mmap");
    hears(e, ""); /* memory tells nobody */
    CHECK(fsync(fd) == 0 && lseek(fd, 0, SEEK_SET) == 0, "nothing");
    hears(e, "");
    close(fd);
    hears(e, "1:CLOSE_WRITE a, 2:CLOSE_WRITE");
    close(e);
}

static void names_go(void) {
    put("a", "x");
    const int e = ear();
    inotify_add_watch(e, ".", IN_ALL_EVENTS);
    inotify_add_watch(e, "a", IN_ALL_EVENTS);
    CHECK(link("a", "b") == 0, "link");
    hears(e, "2:ATTRIB, 1:CREATE b"); /* it has one name more */
    int fd = touch_open("b", O_RDONLY);
    close(fd);
    hears(e, "1:OPEN b, 2:OPEN, 1:CLOSE_NOWRITE b, 2:CLOSE_NOWRITE");
    CHECK(unlink("a") == 0, "unlink");
    hears(e, "2:ATTRIB, 1:DELETE a");
    CHECK(chmod("b", 0600) == 0, "chmod");
    hears(e, "1:ATTRIB b, 2:ATTRIB"); /* the watch is on the file */
    CHECK(unlink("b") == 0, "unlink");
    hears(e, "2:ATTRIB, 2:DELETE_SELF, 2:IGNORED, 1:DELETE b");
    CHECK(inotify_rm_watch(e, 2) < 0 && errno == EINVAL, "it has ended");
    CHECK(inotify_add_watch(e, "b", IN_ALL_EVENTS) < 0 && errno == ENOENT, "it is gone");
    put("b", "y"); /* another file, perhaps with the same number */
    hears(e, "1:CREATE b, 1:OPEN b, 1:MODIFY b, 1:CLOSE_WRITE b");
    CHECK(inotify_add_watch(e, "b", IN_ALL_EVENTS) == 3, "numbers are not used again");
    CHECK(symlink("b", "l") == 0, "symlink");
    hears(e, "1:CREATE l");
    fd = touch_open("l", O_RDONLY);
    close(fd);
    hears(e, "1:OPEN b, 3:OPEN, 1:CLOSE_NOWRITE b, 3:CLOSE_NOWRITE"); /* of what it leads to */
    CHECK(lchown("l", 1, 1) == 0, "lchown");
    hears(e, "1:ATTRIB l");
    CHECK(inotify_add_watch(e, "l", IN_ALL_EVENTS | IN_DONT_FOLLOW) == 4, "a link can be watched");
    CHECK(inotify_add_watch(e, "l", IN_ALL_EVENTS) == 3, "or what it leads to");
    CHECK(unlink("l") == 0, "unlink");
    hears(e, "4:ATTRIB, 4:DELETE_SELF, 4:IGNORED, 1:DELETE l");
    close(e);
}

static void open_and_gone(void) {
    put("a", "x");
    const int e = ear(), strict = ear();
    inotify_add_watch(e, ".", IN_ALL_EVENTS);
    inotify_add_watch(e, "a", IN_ALL_EVENTS);
    inotify_add_watch(strict, ".", IN_ALL_EVENTS | IN_EXCL_UNLINK);
    const int fd = touch_open("a", O_RDWR);
    said(e), said(strict);
    CHECK(unlink("a") == 0, "unlink");
    hears(e, "2:ATTRIB, 1:DELETE a"); /* it lives as long as somebody has it open */
    hears(strict, "1:DELETE a");
    CHECK(write(fd, "y", 1) == 1, "write");
    hears(e, "1:MODIFY a, 2:MODIFY");
    hears(strict, ""); /* it is no child of this directory any more */
    CHECK(fchmod(fd, 0600) == 0, "fchmod");
    hears(e, "1:ATTRIB a, 2:ATTRIB");
    close(fd);
    hears(e, "1:CLOSE_WRITE a, 2:CLOSE_WRITE, 2:DELETE_SELF, 2:IGNORED");
    close(e);
    close(strict);
}

static void moves(void) {
    put("a", "x"), put("t", "y");
    mkdir("d", 0755);
    const int e = ear();
    inotify_add_watch(e, ".", IN_ALL_EVENTS);
    inotify_add_watch(e, "a", IN_ALL_EVENTS);
    inotify_add_watch(e, "t", IN_ALL_EVENTS);
    inotify_add_watch(e, "d", IN_ALL_EVENTS);
    CHECK(rename("a", "b") == 0, "rename");
    hears(e, "1:MOVED_FROM a, 1:MOVED_TO b, 2:MOVE_SELF");
    CHECK(g_cookie_count == 2 && g_cookies[0] == g_cookies[1], "one rename(), one cookie");
    const unsigned first = g_cookies[0];
    CHECK(rename("b", "d/c") == 0, "rename");
    hears(e, "1:MOVED_FROM b, 4:MOVED_TO c, 2:MOVE_SELF");
    CHECK(g_cookie_count == 2 && g_cookies[0] == g_cookies[1] && g_cookies[0] != first, "another cookie");
    CHECK(rename("d/c", "t") == 0, "rename"); /* takes the place of another one, whose last name that was */
    hears(e, "4:MOVED_FROM c, 1:MOVED_TO t, 3:ATTRIB, 2:MOVE_SELF, 3:DELETE_SELF, 3:IGNORED");
    CHECK(rename("t", "t") == 0, "rename"); /* nothing happens */
    hears(e, "");
    /* a directory, and what is in it */
    CHECK(rename("d", "dd") == 0, "rename");
    hears(e, "1:MOVED_FROM/ d, 1:MOVED_TO/ dd, 4:MOVE_SELF");
    put("dd/new", "");
    hears(e, "4:CREATE new, 4:OPEN new, 4:CLOSE_WRITE new");
    /* open while it moves: told where it is now */
    const int fd = touch_open("t", O_WRONLY);
    CHECK(rename("t", "dd/u") == 0, "rename");
    said(e);
    CHECK(write(fd, "z", 1) == 1, "write");
    hears(e, "4:MODIFY u, 2:MODIFY");
    close(fd);
    hears(e, "4:CLOSE_WRITE u, 2:CLOSE_WRITE");
    if (g_tmpfs) {
        put("p", ""), put("q", "");
        said(e);
        inotify_add_watch(e, "p", IN_ALL_EVENTS);
        inotify_add_watch(e, "q", IN_ALL_EVENTS);
        CHECK(syscall(SYS_renameat2, AT_FDCWD, "p", AT_FDCWD, "q", 2 /*EXCHANGE*/) == 0, "exchange: errno %d", errno);
        hears(e, "1:MOVED_FROM p, 1:MOVED_TO q, 5:MOVE_SELF, 1:MOVED_FROM q, 1:MOVED_TO p, 6:MOVE_SELF");
        CHECK(g_cookie_count == 4 && g_cookies[0] == g_cookies[1] && g_cookies[2] == g_cookies[3] && g_cookies[0] != g_cookies[2], "two pairs");
    }
    close(e);
}

static void directories(void) {
    const int e = ear();
    inotify_add_watch(e, ".", IN_ALL_EVENTS);
    CHECK(mkdir("d", 0755) == 0, "mkdir");
    hears(e, "1:CREATE/ d");
    CHECK(inotify_add_watch(e, "d", IN_ALL_EVENTS | IN_ONLYDIR) == 2, "a watch");
    int fd = touch_open("d", O_RDONLY | O_DIRECTORY);
    hears(e, "1:OPEN/ d, 2:OPEN/");
    CHECK(names(fd) > 0, "getdents64");
    hears(e, "1:ACCESS/ d, 2:ACCESS/");
    CHECK(names(fd) == 0, "getdents64"); /* the end of a directory is told, unlike a file's */
    hears(e, "1:ACCESS/ d, 2:ACCESS/");
    close(fd);
    hears(e, "1:CLOSE_NOWRITE/ d, 2:CLOSE_NOWRITE/");
    CHECK(chmod("d", 0700) == 0, "chmod");
    hears(e, "1:ATTRIB/ d, 2:ATTRIB/");
    put("d/x", "");
    hears(e, "2:CREATE x, 2:OPEN x, 2:CLOSE_WRITE x");
    CHECK(rmdir("d") < 0 && errno == ENOTEMPTY, "it is not empty");
    hears(e, "");
    unlink("d/x");
    hears(e, "2:DELETE x");
    CHECK(rmdir("d") == 0, "rmdir");
    hears(e, "2:DELETE_SELF, 2:IGNORED, 1:DELETE/ d");
    /* somebody is in it */
    mkdir("d", 0755);
    said(e);
    CHECK(inotify_add_watch(e, "d", IN_ALL_EVENTS) == 3, "a watch");
    fd = touch_open("d", O_RDONLY | O_DIRECTORY);
    said(e);
    CHECK(rmdir("d") == 0, "rmdir");
    hears(e, "1:DELETE/ d");
    CHECK(inotify_rm_watch(e, 1) == 0, "inotify_rm_watch"); /* (that a directory without a name is closed Linux tells the one it was in as well, Index does not) */
    close(fd);
    hears(e, "1:IGNORED, 3:CLOSE_NOWRITE/, 3:DELETE_SELF, 3:IGNORED");
    close(e);
}

static void others(void) { /* FIFOs, sockets, programs, core business */
    const int e = ear();
    inotify_add_watch(e, ".", IN_ALL_EVENTS);
    CHECK(mkfifo("p", 0600) == 0, "mkfifo");
    hears(e, "1:CREATE p");
    const int fd = touch_open("p", O_RDWR);
    char c;
    CHECK(write(fd, "x", 1) == 1 && read(fd, &c, 1) == 1, "through the FIFO");
    close(fd);
    hears(e, "1:OPEN p, 1:MODIFY p, 1:ACCESS p, 1:CLOSE_WRITE p");
    const int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un at = {AF_UNIX, "s"};
    CHECK(bind(s, (void *)&at, sizeof at) == 0, "bind: errno %d", errno);
    close(s);
    hears(e, "1:CREATE s"); /* (the file, not the socket: nobody has opened anything) */
    CHECK(mkdir("deep", 0755) == 0 && mkdir("deep/er", 0755) == 0, "mkdir");
    hears(e, "1:CREATE/ deep"); /* only what is right in it */
    /* a program that is run */
    CHECK(put("prog", "#!/bin/true\n") == 0 && chmod("prog", 0755) == 0, "a script");
    said(e);
    const pid_t p = child();
    if (p == 0) { execl("./prog", "prog", NULL); _exit(9); }
    CHECK(over(p) == 0, "the script ran");
    /* (the kernel reads its first line; /bin/true opens nothing here) */
    hears(e, "1:OPEN prog, 1:ACCESS prog, 1:CLOSE_NOWRITE prog");
    /* a child that ends lets go of what it had open */
    put("a", "x");
    said(e);
    const pid_t q = child();
    if (q == 0) { (void)open("a", O_RDONLY); _exit(0); }
    over(q);
    hears(e, "1:OPEN a, 1:CLOSE_NOWRITE a");
    close(e);
}

static void asking(void) { /* what a watch asks for, and how it is changed */
    put("a", "x");
    const int e = ear();
    CHECK(inotify_add_watch(e, ".", IN_CREATE) == 1, "a watch");
    put("b", "");
    hears(e, "1:CREATE b");
    CHECK(inotify_add_watch(e, ".", IN_DELETE) == 1, "the same watch"); /* asks for something else now */
    put("c", ""), unlink("c");
    hears(e, "1:DELETE c");
    CHECK(inotify_add_watch(e, ".", IN_CREATE | IN_MASK_ADD) == 1, "more of it");
    put("c", ""), unlink("c");
    hears(e, "1:CREATE c, 1:DELETE c");
    errno = 0;
    CHECK(inotify_add_watch(e, ".", IN_OPEN | IN_MASK_CREATE) < 0 && errno == EEXIST, "there is one: errno %d", errno);
    CHECK(inotify_add_watch(e, "a", IN_OPEN | IN_MASK_CREATE) == 2, "there was none");
    errno = 0;
    CHECK(inotify_add_watch(e, "a", IN_OPEN | IN_MASK_CREATE | IN_MASK_ADD) < 0 && errno == EINVAL, "both at once: errno %d", errno);
    CHECK(inotify_add_watch(e, "a", IN_CLOSE | IN_ONESHOT) == 2, "once only");
    close(touch_open("a", O_RDONLY)), close(touch_open("a", O_RDONLY));
    hears(e, "2:CLOSE_NOWRITE, 2:IGNORED");
    CHECK(inotify_rm_watch(e, 1) == 0, "rm_watch");
    put("d", "");
    hears(e, "1:IGNORED");
    CHECK(inotify_rm_watch(e, 1) < 0 && errno == EINVAL, "it has ended");
    /* two who watch the same */
    const int f = ear();
    CHECK(inotify_add_watch(e, "a", IN_ATTRIB) == 3 && inotify_add_watch(f, "a", IN_ATTRIB | IN_OPEN) == 1, "each has numbers of its own");
    chmod("a", 0600);
    hears(e, "3:ATTRIB");
    hears(f, "1:ATTRIB");
    close(e);
    chmod("a", 0644), close(touch_open("a", O_RDONLY));
    hears(f, "1:ATTRIB, 1:OPEN");
    close(f);
}

static void refused(void) {
    put("a", "x"), put("shut", "x"), chmod("shut", 0200);
    const int e = ear();
#define NO(call, no) do { errno = 0; const long r_ = (long)(call); CHECK(r_ < 0 && errno == (no), #call ": %ld errno %d, not %d", r_, errno, no); } while (0)
    NO(syscall(SYS_inotify_init1, 1), EINVAL);
    NO(inotify_add_watch(e, "a", 0), EINVAL);
    NO(inotify_add_watch(e, "a", 0x00100000), EINVAL);
    NO(inotify_add_watch(63, "a", IN_OPEN), EBADF);
    const int plain = open("a", O_RDONLY);
    NO(inotify_add_watch(plain, "a", IN_OPEN), EINVAL);
    NO(inotify_rm_watch(plain, 1), EINVAL);
    NO(inotify_rm_watch(63, 1), EBADF);
    NO(inotify_rm_watch(e, 1), EINVAL);
    NO(inotify_add_watch(e, "none", IN_OPEN), ENOENT);
    NO(inotify_add_watch(e, "a/x", IN_OPEN), ENOTDIR);
    NO(inotify_add_watch(e, "a", IN_OPEN | IN_ONLYDIR), ENOTDIR);
    NO(inotify_add_watch(e, (const char *)8, IN_OPEN), EFAULT);
    const pid_t p = child();
    if (p == 0) {
        if (setgid(1000) || setuid(1000)) _exit(9);
        errno = 0;
        const int shut = inotify_add_watch(e, "shut", IN_OPEN) < 0 && errno == EACCES; /* who may not read it hears nothing, either */
        const int open_one = inotify_add_watch(e, "a", IN_OPEN) == 1;
        _exit((shut ? 0 : 1) | (open_one ? 0 : 2));
    }
    CHECK(over(p) == 0, "a file that may not be read");
    char small[20];
    int waiting = -1;
    said(e);
    NO(read(e, small, sizeof small), EAGAIN);
    close(open("a", O_RDONLY));
    CHECK(ioctl(e, FIONREAD, &waiting) == 0 && waiting == 16, "FIONREAD: %d", waiting);
    NO(read(e, small, 15), EINVAL); /* no room for an event: it stays */
    CHECK(read(e, small, 16) == 16, "read");
    NO(write(e, "x", 1), EBADF);
    NO(lseek(e, 0, SEEK_SET), ESPIPE);
    close(open("a", O_RDONLY));
    NO(read(e, (void *)8, 100), EFAULT);
    said(e); /* (whether that one is lost is nobody's business) */
    close(plain);
    close(e);
}

static void long_names(void) {
    const int e = ear();
    inotify_add_watch(e, ".", IN_CREATE | IN_DELETE);
    static const int kLengths[] = {1, 15, 16, 17, 63, 64, 200, 254, 255};
    int all = 0, waiting = -1;
    for (unsigned i = 0; i < sizeof kLengths / sizeof kLengths[0]; ++i) {
        char name[256];
        memset(name, 'a' + (int)i, sizeof name);
        name[kLengths[i]] = 0;
        close(open(name, O_CREAT | O_WRONLY, 0600));
        unlink(name);
        all += 2 * (16 + (kLengths[i] + 16) / 16 * 16);
    }
    CHECK(ioctl(e, FIONREAD, &waiting) == 0 && waiting == all, "FIONREAD: %d, not %d", waiting, all);
    for (unsigned i = 0; i < 2 * sizeof kLengths / sizeof kLengths[0]; ++i) {
        const int length = kLengths[i / 2], size = 16 + (length + 16) / 16 * 16;
        char in[300] __attribute__((aligned(8)));
        memset(in, 0x55, sizeof in);
        const struct inotify_event *v = (void *)in;
        ssize_t n = read(e, in, (size_t)size - 1);
        CHECK(n < 0 && errno == EINVAL, "a name of %d: %zd bytes", length, n);
        n = read(e, in, (size_t)size + 8); /* exactly one */
        int good = n == size && v->len == (unsigned)size - 16 && (int)strnlen(v->name, v->len) == length;
        for (int k = 0; good && k < (int)v->len; ++k) good = v->name[k] == (k < length ? 'a' + (int)i / 2 : 0);
        CHECK(good, "a name of %d: %zd bytes, len %u", length, n, v->len);
    }
    close(e);
}

static void too_many(void) { /* the queue holds 16384 events; what is lost is said to be */
    if (!g_tmpfs) return; /* (a chmod() on the disk takes its time) */
    put("a", ""), put("b", "");
    const int e = ear();
    inotify_add_watch(e, "a", IN_ATTRIB);
    inotify_add_watch(e, "b", IN_ATTRIB);
    for (int i = 0; i < 16384 + 100; ++i) chmod(i & 1 ? "b" : "a", 0600);
    static char in[1 << 16] __attribute__((aligned(8)));
    int count = 0, lost = 0, strange = 0;
    for (ssize_t n; (n = read(e, in, 16 * 1000)) > 0;)
        for (struct inotify_event *v = (void *)in; (char *)v < in + n; ++v) {
            if (v->mask == IN_Q_OVERFLOW && v->wd == -1 && v->len == 0) { ++lost; if (count != 16384) ++strange; }
            else if (v->mask == IN_ATTRIB && v->wd == 1 + (count & 1)) ++count;
            else ++strange;
        }
    CHECK(count == 16384 && lost == 1 && strange == 0, "%d events, lost some: %d times, strange ones: %d", count, lost, strange);
    chmod("a", 0644);
    hears(e, "1:ATTRIB");
    close(e);
}

static void seen(void) { /* /proc/<pid>/fdinfo */
    put("a", "");
    const int e = ear();
    inotify_add_watch(e, ".", IN_ALL_EVENTS);
    inotify_add_watch(e, "a", IN_OPEN | IN_ONESHOT);
    struct stat st, dir;
    CHECK(stat("a", &st) == 0 && stat(".", &dir) == 0, "stat");
    char path[64], line[300], want[2][200];
    snprintf(path, sizeof path, "/proc/self/fdinfo/%d", e);
    snprintf(want[0], sizeof want[0], "inotify wd:1 ino:%lx sdev:%x mask:%x ignored_mask:0", (long)dir.st_ino, major(dir.st_dev) << 20 | minor(dir.st_dev), IN_ALL_EVENTS);
    snprintf(want[1], sizeof want[1], "inotify wd:2 ino:%lx sdev:%x mask:%x ignored_mask:0", (long)st.st_ino, major(st.st_dev) << 20 | minor(st.st_dev), IN_OPEN | IN_ONESHOT);
    int found[2] = {0, 0}, lines = 0;
    FILE *f = fopen(path, "r");
    while (f && fgets(line, sizeof line, f)) {
        if (strncmp(line, "inotify", 7)) continue;
        ++lines;
        for (int i = 0; i < 2; ++i) found[i] += strncmp(line, want[i], strlen(want[i])) == 0;
    }
    if (f) fclose(f);
    CHECK(found[0] == 1 && found[1] == 1 && lines == 2, "%d lines, %d and %d are \"%s\" and \"%s\"", lines, found[0], found[1], want[0], want[1]);
    close(e);
}

static void unmounted(void) {
    mkdir("m", 0755);
    CHECK(mount("none", "m", "tmpfs", 0, NULL) == 0, "mount: errno %d", errno);
    put("m/f", "x");
    const int e = ear();
    CHECK(inotify_add_watch(e, "m", IN_CREATE) == 1 && inotify_add_watch(e, "m/f", IN_ATTRIB) == 2 && inotify_add_watch(e, ".", IN_ALL_EVENTS) == 3, "watches");
    CHECK(umount("m") == 0, "umount: errno %d", errno);
    const char *is = said(e); /* (in which order they go is nobody's business) */
    CHECK(!strcmp(is, "1:UNMOUNT/, 1:IGNORED, 2:UNMOUNT, 2:IGNORED") || !strcmp(is, "2:UNMOUNT, 2:IGNORED, 1:UNMOUNT/, 1:IGNORED"), "said \"%s\"", is);
    CHECK(rmdir("m") == 0, "rmdir");
    hears(e, "3:DELETE/ m");
    close(e);
}

static void many(void) { /* 500 watches of one descriptor, and each hears its own */
    enum { kMany = 500 };
    const int e = ear();
    char name[20];
    int wrong = 0;
    for (int i = 0; i < kMany; ++i) {
        snprintf(name, sizeof name, "f%d", i);
        close(open(name, O_CREAT | O_WRONLY, 0600));
        if (inotify_add_watch(e, name, IN_OPEN) != i + 1) ++wrong;
    }
    CHECK(wrong == 0, "%d of %d watches", wrong, kMany);
    wrong = 0;
    for (int i = kMany - 1; i >= 0; i -= 7) {
        snprintf(name, sizeof name, "f%d", i);
        close(open(name, O_RDONLY));
        struct inotify_event v = {0};
        if (read(e, &v, sizeof v) != sizeof v || v.wd != i + 1 || v.mask != IN_OPEN) ++wrong;
    }
    CHECK(wrong == 0, "%d heard of another one", wrong);
    for (int i = 0; i < kMany; ++i) { snprintf(name, sizeof name, "f%d", i); unlink(name); }
    int gone = 0;
    struct inotify_event v[64];
    for (ssize_t n; (n = read(e, v, sizeof v)) > 0;) for (int i = 0; i < n / (ssize_t)sizeof v[0]; ++i) gone += v[i].mask == IN_IGNORED;
    CHECK(gone == kMany, "%d of %d have ended", gone, kMany);
    close(e);
}

static long number_in(const char *path) { char t[40] = ""; const int fd = open(path, O_RDONLY); if (fd >= 0) { (void)!read(fd, t, 39); close(fd); } return atol(t); }
static void limits(void) { /* 128 descriptors for one user */
    CHECK(number_in("/proc/sys/fs/inotify/max_user_instances") == 128, "max_user_instances");
    CHECK(number_in("/proc/sys/fs/inotify/max_queued_events") == 16384, "max_queued_events");
    CHECK(number_in("/proc/sys/fs/inotify/max_user_watches") >= 8192, "max_user_watches");
    int up[2], down[2];
    CHECK(pipe(up) == 0 && pipe(down) == 0, "pipe");
    pid_t p[4];
    for (int i = 0; i < 4; ++i)
        if ((p[i] = child()) == 0) {
            if (setgid(1234) || setuid(1234)) _exit(9);
            int got = 0, no = 0;
            for (int k = 0; k < 40; ++k) { errno = 0; if (inotify_init1(IN_CLOEXEC) >= 0) ++got; else if (errno == EMFILE) ++no; }
            char say[2] = {(char)got, (char)no}, c;
            (void)!write(up[1], say, 2);
            close(down[1]);
            (void)!read(down[0], &c, 1); /* they stay until everybody has asked */
            _exit(0);
        }
    int got = 0, no = 0;
    for (int i = 0; i < 4; ++i) { char say[2] = {0, 0}; struct pollfd w = {up[0], POLLIN, 0}; if (poll(&w, 1, 15000) == 1) (void)!read(up[0], say, 2); got += say[0]; no += say[1]; }
    CHECK(got == 128 && no == 32, "160 asked for: %d there, %d refused with EMFILE", got, no);
    for (int i = 0; i < 2; ++i) close(up[i]), close(down[i]);
    for (int i = 0; i < 4; ++i) over(p[i]);
}

struct scene { const char *name; void (*run)(void); };
static const struct scene kScenes[] = {
    {"a file", new_file}, {"through a descriptor", by_descriptor}, {"names", names_go}, {"open, and its name gone", open_and_gone},
    {"rename()", moves}, {"directories", directories}, {"what is no plain file", others}, {"what is asked for", asking}, {"refused", refused},
    {"long names", long_names}, {"too many events", too_many}, {"/proc", seen}, {"umount()", unmounted}, {"many watches", many}, {"limits", limits},
};

static void clean(const char *dir) { /* everything in there, and itself */
    DIR *d = opendir(dir);
    for (struct dirent *e; d && (e = readdir(d));) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char path[600];
        snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
        if (unlink(path) != 0) clean(path);
    }
    if (d) closedir(d);
    rmdir(dir);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGPIPE, SIG_IGN);
    umask(022);
    if (unshare(CLONE_NEWNS) != 0) printf("    no mount namespace: errno %d\n", errno);
    (void)mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
    mkdir("/rumour.d", 0755), mkdir("/rumour.t", 0755);
    if (mount("none", "/rumour.t", "tmpfs", 0, NULL) != 0) printf("    no tmpfs: errno %d\n", errno);
    for (g_tmpfs = 0; g_tmpfs < 2; ++g_tmpfs) {
        g_on = g_tmpfs ? "tmpfs" : "disk";
        for (unsigned i = 0; i < sizeof kScenes / sizeof kScenes[0]; ++i) {
            if (argc > 1 && strcmp(argv[1], kScenes[i].name) != 0) continue;
            g_scene = kScenes[i].name;
            snprintf(g_dir, sizeof g_dir, "%s/s%u", g_tmpfs ? "/rumour.t" : "/rumour.d", i);
            clean(g_dir);
            if (mkdir(g_dir, 0755) != 0 || chdir(g_dir) != 0) { CHECK(0, "no directory %s: errno %d", g_dir, errno); continue; }
            const int before = g_wrong;
            alarm(60);
            kScenes[i].run();
            alarm(0);
            (void)!chdir("/");
            clean(g_dir);
            printf("  %s: %s: %s\n", g_on, g_scene, g_wrong == before ? "ok" : "WRONG");
        }
    }
    umount("/rumour.t");
    clean("/rumour.t"), clean("/rumour.d");
    printf("RUMOUR %s cases=%d wrong=%d\n", g_wrong ? "FAIL" : "PASS", g_cases, g_wrong);
    return g_wrong != 0;
}
