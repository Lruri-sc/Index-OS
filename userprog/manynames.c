// manynames.c: listing a directory (getdents64) while names come and go. Whoever removes what he is shown is shown
// everything; what is there all the time comes once; a large directory is listed to its end.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct entry { uint64_t ino; int64_t off; uint16_t len; uint8_t type; char name[]; };
static int bad;
#define CHECK(c) do { if (!(c)) { bad++; printf("    WRONG line=%d errno=%d\n", __LINE__, errno); } } while (0)
#define SAYS(c, ...) do { if (!(c)) { bad++; printf("    WRONG line=%d ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static char D[64];              // the directory
static int many;                // how many names the large one gets
static char *in(const char *fmt, int i) { static char b[4][400]; static int n; char *p = b[n++ & 3]; int k = sprintf(p, "%s/", D); sprintf(p + k, fmt, i); return p; }
static int touch(const char *p) { int f = open(p, O_CREAT | O_EXCL | O_WRONLY, 0644); if (f < 0) return -1; close(f); return 0; }
static void fill(int n) { for (int i = 0; i < n; i++) if (touch(in("name-%d", i))) { printf("    cannot make number %d: errno %d\n", i, errno); bad++; return; } }
static long names(int fd, void *b, size_t n) { return syscall(SYS_getdents64, fd, b, n); }
static int number(const char *name, const char *prefix) { size_t k = strlen(prefix); return strncmp(name, prefix, k) || name[k] < '0' || name[k] > '9' ? -1 : atoi(name + k); }

// Lists the directory once: how often each of `n` names is there, the dots, and whatever else.
static int times[4000], dots, others;
static void look(size_t room, int n) {
    static _Alignas(8) char b[65536];
    memset(times, 0, sizeof times); dots = others = 0;
    int fd = open(D, O_RDONLY | O_DIRECTORY);
    CHECK(fd >= 0);
    for (long got; (got = names(fd, b, room)) != 0;) {
        if (got < 0) { CHECK(!"getdents64"); break; }
        for (long at = 0; at < got;) {
            struct entry *e = (void *)(b + at);
            int i = number(e->name, "name-");
            if (!strcmp(e->name, ".") || !strcmp(e->name, "..")) dots++;
            else if (i >= 0 && i < n) times[i]++;
            else others++;
            at += e->len;
        }
    }
    close(fd);
}
static int not_once(int n) { int w = 0; for (int i = 0; i < n; i++) w += times[i] != 1; return w; }
static int empty(void) { look(4096, 0); return dots == 2 && others == 0; }
static void wipe(const char *dir) { // whatever is in it, however often one has to look
    for (int round = 0, left = 1; left && round < 80; round++) {
        DIR *d = opendir(dir);
        if (!d) return;
        left = 0;
        for (struct dirent *e; (e = readdir(d));) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            left++;
            if (!unlinkat(dirfd(d), e->d_name, 0)) continue;
            char p[400]; snprintf(p, sizeof p, "%s/%s", dir, e->d_name);
            wipe(p); rmdir(p);
        }
        closedir(d);
    }
}
static void clear(void) { wipe(D); }

static void large(void) {
    fill(many);
    look(32768, many);
    SAYS(not_once(many) == 0, "%d of %d names not there once", not_once(many), many);
    CHECK(dots == 2 && others == 0);
    look(2048, many);
    SAYS(not_once(many) == 0, "%d of %d names not there once", not_once(many), many);
    DIR *d = opendir(D); int n = 0, fails = 0;
    for (struct dirent *e; (e = readdir(d));) { // what musl's and busybox's `rm -r` do
        if (e->d_name[0] == '.') continue;
        n++; fails += unlinkat(dirfd(d), e->d_name, 0) != 0;
    }
    closedir(d);
    SAYS(n == many && fails == 0, "removed %d of %d, %d failed", n - fails, many, fails);
    CHECK(empty());
}
static void removed_as_shown(void) {
    static const int rooms[] = {40, 300, 1000, 4096, 30000};
    static _Alignas(8) char b[30000];
    for (unsigned r = 0; r < 5; r++) {
        fill(260);
        int fd = open(D, O_RDONLY | O_DIRECTORY), n = 0;
        for (long got; (got = names(fd, b, rooms[r])) > 0;)
            for (long at = 0; at < got;) { struct entry *e = (void *)(b + at); if (e->name[0] != '.') { n++; CHECK(!unlinkat(fd, e->name, 0)); } at += e->len; }
        close(fd);
        SAYS(n == 260, "a buffer of %d: %d of 260 shown", rooms[r], n);
        CHECK(empty());
        clear();
    }
}
static void directories(void) { // `rm -r` of a tree
    for (int i = 0; i < 90; i++) { CHECK(!mkdir(in("name-%d", i), 0755)); CHECK(!touch(in("name-%d/x", i))); }
    DIR *d = opendir(D); int n = 0;
    for (struct dirent *e; (e = readdir(d));) {
        if (e->d_name[0] == '.') continue;
        SAYS(e->d_type == DT_DIR, "type %d", e->d_type);
        char p[300]; snprintf(p, sizeof p, "%s/x", e->d_name);
        CHECK(!unlinkat(dirfd(d), p, 0)); CHECK(!unlinkat(dirfd(d), e->d_name, AT_REMOVEDIR)); n++;
    }
    closedir(d);
    SAYS(n == 90, "%d of 90", n);
    CHECK(empty());
}
static void kept_positions(void) {
    static _Alignas(8) char b[30000];
    static struct { char name[32]; int64_t after; } was[400];
    fill(300);
    int fd = open(D, O_RDONLY | O_DIRECTORY), n = 0;
    for (long got; (got = names(fd, b, 500)) > 0;)
        for (long at = 0; at < got && n < 400;) { struct entry *e = (void *)(b + at); snprintf(was[n].name, 32, "%s", e->name); was[n++].after = e->off; at += e->len; }
    CHECK(n == 302);
    int wrong = 0;
    for (int i = 0; i + 1 < n; i += 7) { // back to each, the last ones first
        int k = n - 2 - i;
        CHECK(lseek(fd, was[k].after, SEEK_SET) == was[k].after);
        long got = names(fd, b, 60);
        wrong += got <= 0 || strcmp(((struct entry *)b)->name, was[k + 1].name);
    }
    SAYS(wrong == 0, "%d positions lead to another name", wrong);
    // Every name but one of three goes, and each position leads to the next one that is left.
    for (int k = 0; k < n; k++) if (k % 3 != 1 && was[k].name[0] != '.') CHECK(!unlinkat(fd, was[k].name, 0));
    wrong = 0;
    for (int k = 0; k + 4 < n; k += 5) {
        int next = k + 1;
        while (next < n && next % 3 != 1 && was[next].name[0] != '.') next++;
        lseek(fd, was[k].after, SEEK_SET);
        long got = names(fd, b, 60);
        wrong += next < n ? got <= 0 || strcmp(((struct entry *)b)->name, was[next].name) : got != 0;
    }
    SAYS(wrong == 0, "%d positions lead to another name after others have gone", wrong);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    int left = 0;
    for (long got; (got = names(fd, b, 5000)) > 0;) for (long at = 0; at < got; at += ((struct entry *)(b + at))->len) left++;
    SAYS(left >= 100 && left <= 102, "%d left", left);
    close(fd);
    // libc's
    DIR *d = opendir(D); long mark = -1; char name[300] = "", then[300] = "";
    for (int i = 0; i < 40; i++) { struct dirent *e = readdir(d); if (!e) break; if (i == 20) mark = telldir(d); if (i == 21) strcpy(name, e->d_name); }
    seekdir(d, mark); struct dirent *e = readdir(d); if (e) strcpy(then, e->d_name);
    SAYS(name[0] && !strcmp(name, then), "seekdir: %s, not %s", then, name);
    closedir(d);
}
static void made_meanwhile(void) {
    static char seen[1000];
    memset(seen, 0, sizeof seen);
    fill(250);
    DIR *d = opendir(D); int all = 0, twice = 0, old = 0;
    for (struct dirent *e; all < 5000 && (e = readdir(d));) {
        all++;
        int i = number(e->d_name, "name-");
        if (i < 0) continue;
        old++; twice += seen[i]++ != 0;
        CHECK(!touch(in("made-%d", i)));
    }
    closedir(d);
    SAYS(old == 250 && twice == 0 && all <= 502, "%d names, %d of the 250 old ones, %d twice", all, old, twice);
    d = opendir(D); int n = 0;
    while (readdir(d)) n++;
    rewinddir(d); int again = 0;
    CHECK(!touch(in("one-more-%d", 1)));
    while (readdir(d)) again++;
    closedir(d);
    SAYS(n == 502 && again == 503, "%d, and after one more %d", n, again);
}
static void renamed_meanwhile(void) {
    static char seen[1000];
    memset(seen, 0, sizeof seen);
    fill(250);
    DIR *d = opendir(D); int all = 0, twice = 0, old = 0;
    for (struct dirent *e; all < 5000 && (e = readdir(d));) {
        all++;
        int i = number(e->d_name, "name-");
        if (i < 0) continue;
        old++; twice += seen[i]++ != 0;
        if (i % 2) CHECK(!rename(in("name-%d", i), in("renamed-to-something-longer-%d", i)));
    }
    closedir(d);
    SAYS(old == 250 && twice == 0 && all <= 377, "%d names, %d of the 250 old ones, %d twice", all, old, twice);
}
static void linked(void) { // several names of one file, removed as they are shown
    for (int f = 0; f < 12; f++) { CHECK(!touch(in("name-%d", f * 10))); for (int k = 1; k < 10; k++) CHECK(!link(in("name-%d", f * 10), in("name-%d", f * 10 + k))); }
    static _Alignas(8) char b[300];
    int fd = open(D, O_RDONLY | O_DIRECTORY), n = 0;
    for (long got; (got = names(fd, b, 100)) > 0;)
        for (long at = 0; at < got;) { struct entry *e = (void *)(b + at); if (e->name[0] != '.') { n++; unlinkat(fd, e->name, 0); } at += e->len; }
    close(fd);
    SAYS(n == 120, "%d of 120 shown", n);
    CHECK(empty());
}
static void one_at_a_time(void) { // the room there is, and the address
    char longest[256]; memset(longest, 'l', 255); longest[255] = 0;
    CHECK(!touch(in("name-%d", 1))); char *p = in("", 0); strcat(p, longest);
    size_t most = 255; // (a whole path may not have the room that a name has)
    for (; touch(p) && errno == ENAMETOOLONG && most > 200; most--) p[strlen(p) - 1] = 0;
    CHECK(most > 200);
    static _Alignas(8) char b[8192];
    int fd = open(D, O_RDONLY | O_DIRECTORY), n = 0, l = 0;
    errno = 0; CHECK(names(fd, b, 20) == -1 && errno == EINVAL);
    errno = 0; CHECK(names(fd, b, 0) == -1 && errno == EINVAL);
    for (long got; (got = names(fd, b, 280)) != 0 && n < 9; n++) { if (got < 0) { CHECK(!"280"); break; } for (long at = 0; at < got; at += ((struct entry *)(b + at))->len) l += strlen(((struct entry *)(b + at))->name) == most; }
    CHECK(l == 1);
    CHECK(names(fd, b, 20) == 0); // at the end nothing has to have room
    close(fd);
    fd = open(D, O_RDONLY | O_DIRECTORY);
    long page = 4096; char *m = mmap(0, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    mprotect(m + page, page, PROT_READ);
    errno = 0; CHECK(names(fd, m + page, 4096) == -1 && errno == EFAULT);
    errno = 0; CHECK(names(fd, (void *)8, 4096) == -1 && errno == EFAULT);
    long got = names(fd, m + page - 24, 24 + 4096); // one name has room, the next would not
    CHECK(got == 24 && !strcmp(((struct entry *)(m + page - 24))->name, ".") );
    int rest = 0;
    while ((got = names(fd, b, 8192)) > 0) for (long at = 0; at < got; at += ((struct entry *)(b + at))->len) rest++;
    SAYS(rest == 3, "%d after the first one", rest);
    close(fd);
    errno = 0; CHECK(names(fd, b, 100) == -1 && errno == EBADF);
    fd = open(in("name-%d", 1), O_RDONLY);
    errno = 0; CHECK(names(fd, b, 100) == -1 && errno == ENOTDIR);
    close(fd);
    fd = open(D, O_PATH);
    errno = 0; CHECK(names(fd, b, 100) == -1 && errno == EBADF);
    close(fd);
}
static void what_it_says(void) { // the number and the type that stat() has
    CHECK(!touch(in("name-%d", 0))); CHECK(!mkdir(in("name-%d", 1), 0755)); CHECK(!symlink("nowhere", in("name-%d", 2))); CHECK(!mkfifo(in("name-%d", 3), 0644));
    CHECK(!link(in("name-%d", 0), in("name-%d", 4)));
    DIR *d = opendir(D); int n = 0; struct stat s, up;
    CHECK(!stat(D, &s)); char p[80]; snprintf(p, sizeof p, "%s/..", D); CHECK(!stat(p, &up));
    for (struct dirent *e; (e = readdir(d)); n++) {
        struct stat t;
        CHECK(!fstatat(dirfd(d), e->d_name, &t, AT_SYMLINK_NOFOLLOW));
        SAYS(e->d_type == (t.st_mode >> 12 & 15), "%s: type %d, mode %o", e->d_name, e->d_type, t.st_mode);
        SAYS(e->d_ino == t.st_ino, "%s: number %lu, stat says %lu", e->d_name, (unsigned long)e->d_ino, (unsigned long)t.st_ino);
    }
    closedir(d);
    CHECK(n == 7);
}
static void shared(void) { // one place for all who have the open directory
    static _Alignas(8) char b[400];
    fill(50);
    int fd = open(D, O_RDONLY | O_DIRECTORY), two = dup(fd), n = 0; long got;
    for (int turn = 0;; turn++) {
        int pid = turn % 3 == 2 ? fork() : -1, st;
        if (pid == 0) { got = names(fd, b, 400); int k = 0; for (long at = 0; at < got; at += ((struct entry *)(b + at))->len) k++; _exit(k); }
        if (pid > 0) { waitpid(pid, &st, 0); n += WEXITSTATUS(st); if (WEXITSTATUS(st) == 0) break; continue; }
        got = names(turn % 3 ? two : fd, b, 400);
        if (got <= 0) break;
        for (long at = 0; at < got; at += ((struct entry *)(b + at))->len) n++;
    }
    SAYS(n == 52, "%d of 52", n);
    close(fd); close(two);
    fd = open(D, O_RDONLY | O_DIRECTORY); // removed while it is open
    clear();
    CHECK(!rmdir(D));
    errno = 0; got = names(fd, b, 400); CHECK(got == -1 && errno == ENOENT);
    close(fd);
    CHECK(!mkdir(D, 0755));
}
static void processes(void) { // /proc, while some come and go
    int stay[6], go[2];
    CHECK(!pipe(go));
    for (int i = 0; i < 6; i++) if (!(stay[i] = fork())) { char c; close(go[1]); read(go[0], &c, 1); _exit(0); }
    for (int round = 0; round < 12; round++) {
        int fd = open("/proc", O_RDONLY | O_DIRECTORY), seen[6] = {0}, self = 0, twice = 0, last = 0; long got;
        static _Alignas(8) char b[150];
        CHECK(fd >= 0);
        while ((got = names(fd, b, 150)) > 0) {
            for (long at = 0; at < got; at += ((struct entry *)(b + at))->len) {
                int pid = atoi(((struct entry *)(b + at))->name);
                if (pid > 0) { twice += pid <= last; last = pid; }
                self += pid == getpid();
                for (int i = 0; i < 6; i++) seen[i] += pid == stay[i];
            }
            int p = fork(); if (!p) _exit(0); // (they are at other places of the table each time)
            waitpid(p, 0, 0);
        }
        close(fd);
        int all = self == 1; for (int i = 0; i < 6; i++) all = all && seen[i] == 1;
        SAYS(all && !twice, "round %d: self %d, others %d%d%d%d%d%d, %d not in order", round, self, seen[0], seen[1], seen[2], seen[3], seen[4], seen[5], twice);
    }
    close(go[1]); close(go[0]);
    for (int i = 0; i < 6; i++) waitpid(stay[i], 0, 0);
    int fds[9]; for (int i = 0; i < 9; i++) fds[i] = open("/", O_RDONLY);
    int fd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY), n = 0; static _Alignas(8) char b[60]; char there[64] = {0};
    for (long got; (got = names(fd, b, 60)) > 0;) for (long at = 0; at < got; at += ((struct entry *)(b + at))->len) { char *s = ((struct entry *)(b + at))->name; if (*s != '.') { n++; there[atoi(s) & 63]++; } }
    for (int i = 0; i < 9; i++) CHECK(there[fds[i]] == 1);
    int open_now = 0; for (int i = 0; i < 64; i++) open_now += fcntl(i, F_GETFD) != -1;
    SAYS(n == open_now, "%d in /proc/self/fd, %d open", n, open_now);
    close(fd); for (int i = 0; i < 9; i++) close(fds[i]);
}
static void layers(void) { // an overlay: names of all layers, each once, and gone when it is removed
    char low[80], up[80], work[80], to[80], how[400];
    snprintf(low, 80, "%s/low", D); snprintf(up, 80, "%s/up", D); snprintf(work, 80, "%s/work", D); snprintf(to, 80, "%s/to", D);
    CHECK(!mkdir(low, 0755)); CHECK(!mkdir(up, 0755)); CHECK(!mkdir(work, 0755)); CHECK(!mkdir(to, 0755));
    char p[200];
    for (int i = 0; i < 120; i++) { snprintf(p, 200, "%s/name-%d", low, i); CHECK(!touch(p)); }
    for (int i = 100; i < 160; i++) { snprintf(p, 200, "%s/name-%d", up, i); CHECK(!touch(p)); }
    snprintf(how, 400, "lowerdir=%s,upperdir=%s,workdir=%s", low, up, work);
    if (mount("overlay", to, "overlay", 0, how)) { CHECK(!"mount"); return; }
    char was[64]; strcpy(was, D); strcpy(D, to);
    look(300, 160);
    SAYS(not_once(160) == 0 && dots == 2 && others == 0, "%d of 160 not once, %d dots, %d others", not_once(160), dots, others);
    int fd = open(D, O_RDONLY | O_DIRECTORY), n = 0; static _Alignas(8) char b[500];
    for (long got; (got = names(fd, b, 500)) > 0;)
        for (long at = 0; at < got;) { struct entry *e = (void *)(b + at); if (e->name[0] != '.') { n++; CHECK(!unlinkat(fd, e->name, 0)); } at += e->len; }
    close(fd);
    SAYS(n == 160, "%d of 160 removed", n);
    CHECK(empty());
    strcpy(D, was);
    CHECK(!umount(to));
    const char *all[] = {low, up};
    for (int k = 0; k < 2; k++) { strcpy(D, all[k]); clear(); strcpy(D, was); CHECK(!rmdir(all[k])); }
    clear();
}

enum { kOnce = 1, kFilesOnly = 2 }; // (what the host shares can have new files and nothing else)
static const struct { const char *name; void (*run)(void); int how; } cases[] = {
    {"a large directory", large, kFilesOnly}, {"removed as they are shown", removed_as_shown, kFilesOnly}, {"a tree, removed", directories, 0},
    {"positions", kept_positions, kFilesOnly}, {"made meanwhile", made_meanwhile, kFilesOnly}, {"renamed meanwhile", renamed_meanwhile, 0},
    {"several names of a file", linked, 0}, {"room for one", one_at_a_time, kFilesOnly}, {"numbers and types", what_it_says, 0},
    {"shared, and removed", shared, 0}, {"an overlay", layers, 0}, {"processes", processes, kOnce}};
int main(int argc, char **argv) {
    setvbuf(stdout, 0, _IOLBF, 0);
    alarm(280);
    int wrong = 0, n = 0, host = strstr(argv[0], "host") != 0; // manyhost: what the host shares, if it does
    static const char *const names[] = {"disk", "tmpfs", "host"};
    for (int fs = host ? 2 : 0; fs < 2 + host; fs++) {
        snprintf(D, sizeof D, "%s/manynames", fs == 0 ? "" : fs == 1 ? "/tmp" : "/host"); many = fs ? 700 : 2300;
        clear(); if (!host) rmdir(D);
        for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
            if ((cases[i].how & kOnce && fs) || (host && !(cases[i].how & kFilesOnly)) || (argc > 1 && !strstr(cases[i].name, argv[1]))) continue;
            struct timespec a, b;
            clock_gettime(CLOCK_MONOTONIC, &a);
            if (!host && mkdir(D, 0755)) { perror(D); return 1; }
            bad = 0; cases[i].run(); n++;
            clear();
            if (!host && rmdir(D)) { bad++; printf("    WRONG: the directory is not empty in the end\n"); return printf("MANYNAMES FAIL\n"), 1; }
            clock_gettime(CLOCK_MONOTONIC, &b);
            printf("  %-6s %-28s %s (%ld ms)\n", cases[i].how & kOnce ? "" : names[fs], cases[i].name, bad ? "WRONG" : "ok", (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000);
            wrong += bad != 0;
        }
    }
    printf("%s %s cases=%d wrong=%d\n", host ? "MANYHOST" : "MANYNAMES", wrong ? "FAIL" : "PASS", n, wrong);
    return wrong != 0;
}
