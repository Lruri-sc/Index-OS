// jptest: what is there when the power has gone in the middle: scenarios for [JohannsPen], the ext2 journal.
//
//   jptest run <scenario> <k>   set the scenario up, sync(), ARM a simulated power loss
//                               before the disk is given block number k, do the
//                               operation, sync(). The kernel halts in the middle; if k
//                               is behind the last block all of it is done
//                               and this prints "JPTEST NOCRASH count=<blocks>".
//   jptest check <scenario>     run on the NEXT boot of the same, untouched disk:
//                               the filesystem must be exactly the state before
//                               the operation or exactly the state after it.
//   jptest abort <scenario>     the operation fails when it has changed everything:
//                               it must say so and change nothing.
//   jptest again <scenario>     the operation has to be done twice, as if the open
//                               transaction had no more room: it must be as if once.
//
// The driver (tools/run_journal_crash.py) sweeps k over every block of every
// scenario, and additionally requires the host's `e2fsck -fn` to find nothing
// after the recovery boot. Each scenario is one user-visible operation whose
// half-applied forms are what a journal exists to rule out: a rename that lost
// its destination, a directory entry naming a free inode, a size that exposes
// blocks the write never filled, bitmaps that disagree with the superblock.
// ("fsync", "dsync" and "bulk" say JPTEST ONDISK as soon as they have been told so.)
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define PR_INDEX_JOURNAL 0x49444A50 /* 'IDJP' */
#define DIR_ "/jt"
#define LONG_TARGET "/jt/a-symlink-target-name-deliberately-longer-than-sixty-characters-so-it-needs-a-block"

static long jctl(long op, long arg) { return prctl(PR_INDEX_JOURNAL, op, arg, 0, 0); }

// Deterministic content: byte i of stream `seed`.
static unsigned char pat(unsigned seed, unsigned long i) {
    unsigned long x = (i + 1) * 2654435761ul + seed * 40503ul;
    return (unsigned char)((x >> 11) ^ (x >> 3) ^ seed);
}

static int put(const char *path, int flags, unsigned seed, long stream_off, long len) {
    unsigned char *b = malloc((size_t)len ? (size_t)len : 1);
    if (!b) return -1;
    for (long i = 0; i < len; ++i) b[i] = pat(seed, (unsigned long)(stream_off + i));
    int fd = open(path, flags, 0644);
    if (fd < 0) { free(b); return -1; }
    long done = 0;
    while (done < len) {
        long w = write(fd, b + done, (size_t)(len - done));
        if (w <= 0) { close(fd); free(b); return -1; }
        done += w;
    }
    close(fd);
    free(b);
    return 0;
}

// -1: does not exist; -2: other error; else the size.
static long size_of(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT ? -1 : -2;
    return (long)st.st_size;
}

// Bytes [0, len) of `path` must equal stream `seed` starting at `stream_off`,
// with the file read from `file_off`.
static int same(const char *path, long file_off, unsigned seed, long stream_off, long len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    unsigned char buf[4096];
    long done = 0;
    int ok = 1;
    while (ok && done < len) {
        long want = len - done > (long)sizeof buf ? (long)sizeof buf : len - done;
        long r = pread(fd, buf, (size_t)want, file_off + done);
        if (r <= 0) { ok = 0; break; }
        for (long i = 0; i < r; ++i)
            if (buf[i] != pat(seed, (unsigned long)(stream_off + done + i))) { ok = 0; break; }
        done += r;
    }
    close(fd);
    return ok;
}

static int is_dir(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

// Entries in a directory other than "." and ".."; -1 if it cannot be read.
static int entries(const char *path, int *subdirs) {
    DIR *d = opendir(path);
    if (!d) return -1;
    int n = 0;
    if (subdirs) *subdirs = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        ++n;
        if (subdirs) {
            char p[512];
            snprintf(p, sizeof p, "%s/%s", path, e->d_name);
            if (is_dir(p)) ++*subdirs;
        }
    }
    closedir(d);
    return n;
}

static long nlink_of(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 ? (long)st.st_nlink : -1;
}

#define FAIL(...) do { printf("JPTEST CHECK FAIL " __VA_ARGS__); printf("\n"); return 1; } while (0)
#define PASS(state) do { printf("JPTEST CHECK PASS state=%s\n", state); return 0; } while (0)

// ---------------------------------------------------------------- scenarios
static int s_none(void) { return 0; }

// create: a new 3000-byte file.
static int op_create(void) { return put(DIR_ "/new", O_CREAT | O_WRONLY | O_EXCL, 1, 0, 3000); }
static int ck_create(void) {
    long s = size_of(DIR_ "/new");
    if (s == -1) PASS("absent");
    if (s < 0 || s > 3000) FAIL("create: size %ld", s);
    if (!same(DIR_ "/new", 0, 1, 0, s)) FAIL("create: %ld bytes present but not what was written", s);
    PASS(s == 3000 ? "complete" : "prefix");
}

// unlink: remove a 5000-byte file.
static int su_unlink(void) { return put(DIR_ "/victim", O_CREAT | O_WRONLY, 2, 0, 5000); }
static int op_unlink(void) { return unlink(DIR_ "/victim"); }
static int ck_unlink(void) {
    long s = size_of(DIR_ "/victim");
    if (s == -1) PASS("removed");
    if (s != 5000 || !same(DIR_ "/victim", 0, 2, 0, 5000)) FAIL("unlink: survivor is damaged (size %ld)", s);
    PASS("intact");
}

// rename over an existing file: the destination must never be missing.
static int su_rename(void) {
    return put(DIR_ "/a", O_CREAT | O_WRONLY, 3, 0, 4000) || put(DIR_ "/b", O_CREAT | O_WRONLY, 4, 0, 2500);
}
static int op_rename(void) { return rename(DIR_ "/a", DIR_ "/b"); }
static int ck_rename(void) {
    long a = size_of(DIR_ "/a"), b = size_of(DIR_ "/b");
    if (a == 4000 && b == 2500 && same(DIR_ "/a", 0, 3, 0, 4000) && same(DIR_ "/b", 0, 4, 0, 2500)) PASS("before");
    if (a == -1 && b == 4000 && same(DIR_ "/b", 0, 3, 0, 4000)) PASS("after");
    FAIL("rename: a=%ld b=%ld -- neither the old pair nor the new one", a, b);
}

// RENAME_NOREPLACE into another parent: the child's name, its contents,
// both parent link counts and the on-disk ".." (checked by fsck) move together.
static int su_movedir(void) {
    return mkdir(DIR_ "/p",0755) || mkdir(DIR_ "/q",0755) || mkdir(DIR_ "/p/d",0755) ||
        put(DIR_ "/p/d/file",O_CREAT|O_WRONLY,8,0,64);
}
static int op_movedir(void) {
    return syscall(SYS_renameat2, AT_FDCWD, DIR_ "/p/d", AT_FDCWD, DIR_ "/q/d", 1);
}
static int ck_movedir(void) {
    const long p=nlink_of(DIR_ "/p"), q=nlink_of(DIR_ "/q");
    if (p==3 && q==2 && size_of(DIR_ "/q/d")==-1 && is_dir(DIR_ "/p/d") &&
        size_of(DIR_ "/p/d/file")==64 && same(DIR_ "/p/d/file",0,8,0,64)) PASS("before");
    if (p==2 && q==3 && size_of(DIR_ "/p/d")==-1 && is_dir(DIR_ "/q/d") &&
        size_of(DIR_ "/q/d/file")==64 && same(DIR_ "/q/d/file",0,8,0,64)) PASS("after");
    FAIL("movedir: partial move or wrong link counts %ld/%ld",p,q);
}

// mkdir / rmdir: the directory and its parent's link count move together.
static int ck_dir(const char *what) {
    int subdirs = 0;
    if (entries(DIR_, &subdirs) < 0) FAIL("%s: " DIR_ " unreadable", what);
    long pl = nlink_of(DIR_);
    if (pl != 2 + subdirs) FAIL("%s: " DIR_ " has nlink %ld with %d subdir(s)", what, pl, subdirs);
    if (size_of(DIR_ "/d") == -1) PASS("absent");
    if (!is_dir(DIR_ "/d")) FAIL("%s: d exists but is not a directory", what);
    if (entries(DIR_ "/d", NULL) != 0) FAIL("%s: d is not an empty directory", what);
    if (nlink_of(DIR_ "/d") != 2) FAIL("%s: d has nlink %ld", what, nlink_of(DIR_ "/d"));
    PASS("present");
}
static int op_mkdir(void) { return mkdir(DIR_ "/d", 0755); }
static int ck_mkdir(void) { return ck_dir("mkdir"); }
static int su_rmdir(void) { return mkdir(DIR_ "/d", 0755); }
static int op_rmdir(void) { return rmdir(DIR_ "/d"); }
static int ck_rmdir(void) { return ck_dir("rmdir"); }

// append 14000 bytes (into the indirect range) to a 10000-byte file: whatever
// length was committed, every byte below it must be what was written.
static int su_append(void) { return put(DIR_ "/log", O_CREAT | O_WRONLY, 5, 0, 10000); }
static int op_append(void) { return put(DIR_ "/log", O_WRONLY | O_APPEND, 6, 0, 14000); }
static int ck_append(void) {
    long s = size_of(DIR_ "/log");
    if (s < 10000 || s > 24000) FAIL("append: size %ld", s);
    if (!same(DIR_ "/log", 0, 5, 0, 10000)) FAIL("append: the original 10000 bytes changed");
    if (!same(DIR_ "/log", 10000, 6, 0, s - 10000)) FAIL("append: size %ld exposes bytes that were never written", s);
    PASS(s == 10000 ? "before" : s == 24000 ? "after" : "prefix");
}

// The same with fsync(): when it has returned nothing may be missing.
static int op_fsync(void) {
    int fd = open(DIR_ "/log", O_WRONLY | O_APPEND);
    if (fd < 0) return -1;
    static unsigned char b[14000];
    for (unsigned i = 0; i < sizeof b; ++i) b[i] = pat(6, i);
    int ok = write(fd, b, sizeof b) == (long)sizeof b && fsync(fd) == 0;
    if (ok) printf("JPTEST ONDISK\n");
    close(fd);
    return ok ? 0 : -1;
}

// Written over in place, with O_DSYNC: each byte is what it was or what it should be. All of them are that when
// write() has returned.
static int su_dsync(void) { return put(DIR_ "/log", O_CREAT | O_WRONLY, 13, 0, 10000); }
static int op_dsync(void) {
    int fd = open(DIR_ "/log", O_WRONLY | O_DSYNC);
    if (fd < 0) return -1;
    unsigned char b[6000];
    for (unsigned i = 0; i < sizeof b; ++i) b[i] = pat(14, 2000ul + i);
    int ok = pwrite(fd, b, sizeof b, 2000) == (long)sizeof b;
    if (ok) printf("JPTEST ONDISK\n");
    close(fd);
    return ok ? 0 : -1;
}
static int ck_dsync(void) {
    static unsigned char b[10001];
    int fd = open(DIR_ "/log", O_RDONLY);
    long n = fd < 0 ? -1 : read(fd, b, sizeof b), old = 0, new = 0;
    if (n != 10000) FAIL("dsync: size %ld", n);
    for (long i = 0; i < n; ++i) {
        const unsigned char was = pat(13, (unsigned long)i), is = pat(14, (unsigned long)i);
        if (i < 2000 || i >= 8000 ? b[i] != was : b[i] != was && b[i] != is) FAIL("dsync: byte %ld is damaged", i);
        if (i >= 2000 && i < 8000 && was != is) b[i] == was ? ++old : ++new;
    }
    PASS(new == 0 ? "before" : old == 0 ? "after" : "mixed");
}

// Three operations that belong to one another only because they are done at the same time: all or none.
static int op_several(void) {
    return put(DIR_ "/s", O_CREAT | O_WRONLY, 15, 0, 1000) || mkdir(DIR_ "/d", 0755) || rename(DIR_ "/s", DIR_ "/d/s");
}
static int ck_several(void) {
    const long s = size_of(DIR_ "/s"), d = size_of(DIR_ "/d"), in = size_of(DIR_ "/d/s");
    if (s == -1 && d == -1) PASS("before");
    if (s == -1 && in == 1000 && same(DIR_ "/d/s", 0, 15, 0, 1000)) PASS("after");
    FAIL("several: s=%ld d=%ld d/s=%ld -- some of it", s, d, in);
}

// The first large sparse write adds a triple-indirect path, updates i_size
// and records the standard large_file bit in the same transaction.
#define LARGE_AT (5L << 30)
static int su_largefile(void) { return put(DIR_ "/sparse", O_CREAT | O_WRONLY, 17, 0, 1); }
static int op_largefile(void) {
    int fd = open(DIR_ "/sparse", O_RDWR);
    if (fd < 0) return -1;
    unsigned char b = pat(18, 0);
    long r = pwrite(fd, &b, 1, LARGE_AT);
    close(fd);
    return r == 1 ? 0 : -1;
}
static int ck_largefile(void) {
    long n = size_of(DIR_ "/sparse");
    if (!same(DIR_ "/sparse", 0, 17, 0, 1)) FAIL("largefile: low byte changed");
    if (n == 1) PASS("before");
    if (n == LARGE_AT + 1 && same(DIR_ "/sparse", LARGE_AT, 18, 0, 1)) PASS("after");
    FAIL("largefile: size %ld or missing tail", n);
}

// truncate 60000 -> 1500.
static int su_truncate(void) { return put(DIR_ "/big", O_CREAT | O_WRONLY, 7, 0, 60000); }
static int op_truncate(void) { return truncate(DIR_ "/big", 1500); }
static int ck_truncate(void) {
    long s = size_of(DIR_ "/big");
    if (s == 60000 && same(DIR_ "/big", 0, 7, 0, 60000)) PASS("before");
    if (s == 1500 && same(DIR_ "/big", 0, 7, 0, 1500)) PASS("after");
    FAIL("truncate: size %ld, or the surviving bytes are damaged", s);
}

// link: a second name and the link count move together.
static int su_link(void) { return put(DIR_ "/orig", O_CREAT | O_WRONLY, 8, 0, 2000); }
static int op_link(void) { return link(DIR_ "/orig", DIR_ "/alias"); }
static int ck_link(void) {
    if (size_of(DIR_ "/orig") != 2000 || !same(DIR_ "/orig", 0, 8, 0, 2000)) FAIL("link: orig is damaged");
    long n = nlink_of(DIR_ "/orig");
    if (size_of(DIR_ "/alias") == -1) {
        if (n != 1) FAIL("link: no alias but nlink %ld", n);
        PASS("before");
    }
    struct stat a, b;
    if (stat(DIR_ "/orig", &a) || stat(DIR_ "/alias", &b) || a.st_ino != b.st_ino) FAIL("link: alias is not the same inode");
    if (n != 2) FAIL("link: two names but nlink %ld", n);
    PASS("after");
}

// symlink whose target needs a data block.
static int op_symlink(void) { return symlink(LONG_TARGET, DIR_ "/sl"); }
static int ck_symlink(void) {
    char buf[256];
    long r = readlink(DIR_ "/sl", buf, sizeof buf - 1);
    if (r < 0) {
        if (errno == ENOENT) PASS("absent");
        FAIL("symlink: readlink errno %d", errno);
    }
    buf[r] = 0;
    if (strcmp(buf, LONG_TARGET) != 0) FAIL("symlink: target is '%s'", buf);
    PASS("present");
}

// mkfifo: an inode of another type (no blocks) and its directory entry.
static int op_mkfifo(void) { return mkfifo(DIR_ "/ff", 0640); }
static int ck_mkfifo(void) {
    struct stat st;
    if (stat(DIR_ "/ff", &st)) {
        if (errno == ENOENT) PASS("absent");
        FAIL("mkfifo: stat errno %d", errno);
    }
    if (!S_ISFIFO(st.st_mode) || (st.st_mode & 07777) != 0640 || st.st_nlink != 1 || st.st_size != 0)
        FAIL("mkfifo: mode %o nlink %ld size %ld", (unsigned)st.st_mode, (long)st.st_nlink, (long)st.st_size);
    PASS("present");
}

// unlink a file that is OPEN, read it through the descriptor, close it. The
// name goes in one transaction (the inode moves to the orphan list); the file
// itself -- inode and blocks -- goes in a second one, at the close. Wherever
// the power fails, the next boot must find the whole file or no file, and the
// host's fsck must find no nameless inode still holding blocks: the kernel
// releases what is left on the orphan list when it mounts.
static int su_unlinkopen(void) { return put(DIR_ "/held", O_CREAT | O_WRONLY, 10, 0, 30000); }
static int op_unlinkopen(void) {
    int fd = open(DIR_ "/held", O_RDONLY);
    if (fd < 0) return -1;
    if (unlink(DIR_ "/held") != 0) { close(fd); return -1; }
    unsigned char b[64];
    int ok = pread(fd, b, sizeof b, 20000) == (long)sizeof b;
    for (unsigned i = 0; ok && i < sizeof b; ++i) ok = b[i] == pat(10, 20000ul + i);
    if (close(fd) != 0) return -1;
    return ok ? 0 : -1;
}
static int ck_unlinkopen(void) {
    long s = size_of(DIR_ "/held");
    if (s == -1) PASS("removed");
    if (s != 30000 || !same(DIR_ "/held", 0, 10, 0, 30000)) FAIL("unlinkopen: survivor is damaged (size %ld)", s);
    PASS("intact");
}

// rename over a file that is OPEN, then close it: the replaced file leaves the
// same way (orphan list, then freed at the close).
static int su_replaceopen(void) {
    return put(DIR_ "/new", O_CREAT | O_WRONLY, 11, 0, 4000) || put(DIR_ "/cur", O_CREAT | O_WRONLY, 12, 0, 26000);
}
static int op_replaceopen(void) {
    int fd = open(DIR_ "/cur", O_RDONLY);
    if (fd < 0) return -1;
    if (rename(DIR_ "/new", DIR_ "/cur") != 0) { close(fd); return -1; }
    unsigned char b[64];
    int ok = pread(fd, b, sizeof b, 25000) == (long)sizeof b; /* still the replaced file */
    for (unsigned i = 0; ok && i < sizeof b; ++i) ok = b[i] == pat(12, 25000ul + i);
    if (close(fd) != 0) return -1;
    return ok ? 0 : -1;
}
static int ck_replaceopen(void) {
    long n = size_of(DIR_ "/new"), c = size_of(DIR_ "/cur");
    if (n == 4000 && c == 26000 && same(DIR_ "/new", 0, 11, 0, 4000) && same(DIR_ "/cur", 0, 12, 0, 26000)) PASS("before");
    if (n == -1 && c == 4000 && same(DIR_ "/cur", 0, 11, 0, 4000)) PASS("after");
    FAIL("replaceopen: new=%ld cur=%ld -- neither the old pair nor the new one", n, c);
}

// A file is written anew, and is much longer now: what it had is given up, and there are thousands of blocks to be
// written, in several transactions perhaps. However far it has come, there is never anything in it but what has been
// written to it, from the beginning on; and when fsync() has returned, all of it.
#define BULK_OLD 1500000l
#define BULK_NEW 6000000l
static int su_bulk(void) { return put(DIR_ "/bulk", O_CREAT | O_WRONLY, 20, 0, BULK_OLD); }
static int op_bulk(void) {
    static unsigned char b[65536];
    int fd = open(DIR_ "/bulk", O_WRONLY | O_TRUNC);
    if (fd < 0) return -1;
    for (long done = 0; done < BULK_NEW;) {
        const long n = BULK_NEW - done < (long)sizeof b ? BULK_NEW - done : (long)sizeof b;
        for (long i = 0; i < n; ++i) b[i] = pat(21, (unsigned long)(done + i));
        if (write(fd, b, (size_t)n) != n) { close(fd); return -1; }
        done += n;
    }
    if (fsync(fd) != 0) { close(fd); return -1; }
    printf("JPTEST ONDISK\n");
    return close(fd);
}
static int ck_bulk(void) {
    const long s = size_of(DIR_ "/bulk");
    if (s == BULK_OLD && same(DIR_ "/bulk", 0, 20, 0, BULK_OLD)) PASS("before");
    if (s < 0 || s > BULK_NEW || !same(DIR_ "/bulk", 0, 21, 0, s)) FAIL("bulk: %ld bytes, and there is something in them that nobody has written there", s);
    if (s == BULK_NEW) PASS("after");
    PASS("partly");
}

static const struct {
    const char *name;
    int (*setup)(void), (*op)(void), (*check)(void);
} S[] = {
    {"create", s_none, op_create, ck_create},     {"unlink", su_unlink, op_unlink, ck_unlink},
    {"movedir", su_movedir, op_movedir, ck_movedir},
    {"rename", su_rename, op_rename, ck_rename},  {"mkdir", s_none, op_mkdir, ck_mkdir},
    {"rmdir", su_rmdir, op_rmdir, ck_rmdir},      {"append", su_append, op_append, ck_append},
    {"truncate", su_truncate, op_truncate, ck_truncate}, {"link", su_link, op_link, ck_link},
    {"symlink", s_none, op_symlink, ck_symlink},
    {"mkfifo", s_none, op_mkfifo, ck_mkfifo},
    {"largefile", su_largefile, op_largefile, ck_largefile},
    {"unlinkopen", su_unlinkopen, op_unlinkopen, ck_unlinkopen},
    {"replaceopen", su_replaceopen, op_replaceopen, ck_replaceopen},
    {"fsync", su_append, op_fsync, ck_append},    {"dsync", su_dsync, op_dsync, ck_dsync},
    {"several", s_none, op_several, ck_several},
    {"bulk", su_bulk, op_bulk, ck_bulk},
};

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) { printf("usage: jptest run <scenario> <k> | check <scenario>\n"); return 2; }
    int si = -1;
    for (unsigned i = 0; i < sizeof S / sizeof S[0]; ++i)
        if (!strcmp(S[i].name, argv[2])) si = (int)i;
    if (si < 0) { printf("JPTEST unknown scenario %s\n", argv[2]); return 2; }

    if (!strcmp(argv[1], "check")) {
        if (size_of(DIR_ "/armed") == -1) { printf("JPTEST CHECK FAIL the setup itself did not survive\n"); return 1; }
        return S[si].check();
    }
    // ---- two ways that a power loss does not come by ----
    if (!strcmp(argv[1], "abort") || !strcmp(argv[1], "again")) {
        const int again = !strcmp(argv[1], "again");
        if (mkdir(DIR_, 0755) != 0 || S[si].setup() != 0 ||
            put(DIR_ "/armed", O_CREAT | O_WRONLY, 9, 0, 16) != 0) {
            printf("JPTEST SETUP-FAIL errno=%d\n", errno);
            return 2;
        }
        sync();
        long a0 = jctl(6, 0), s0 = jctl(5, 0), c0 = jctl(4, 0);
        jctl(again ? 7 : 8, 0);
        int rc = S[si].op();
        sync();
        long da = jctl(6, 0) - a0, ds = jctl(5, 0) - s0, dc = jctl(4, 0) - c0;
        printf("JPTEST %s scenario=%s rc=%d undone=%ld again=%ld transactions=%ld\n",
               again ? "AGAIN" : "ABORT", S[si].name, rc, da, ds, dc);
        if (again ? (rc != 0 || ds != 1) : (rc == 0 || da != 1)) {
            printf("JPTEST CHECK FAIL the %s did not take the expected way\n", argv[1]);
            return 1;
        }
        return S[si].check(); // prints JPTEST CHECK PASS state=...
    }
    if (strcmp(argv[1], "run") || argc < 4) { printf("usage: jptest run <scenario> <k>\n"); return 2; }
    long k = atol(argv[3]);
    if (mkdir(DIR_, 0755) != 0 || S[si].setup() != 0 ||
        put(DIR_ "/armed", O_CREAT | O_WRONLY, 9, 0, 16) != 0) {
        printf("JPTEST SETUP-FAIL errno=%d\n", errno);
        return 2;
    }
    sync();
    long journal = jctl(0, 0), c0 = jctl(4, 0), s0 = jctl(5, 0);
    if (journal < 0) { printf("JPTEST SETUP-FAIL prctl errno=%d\n", errno); return 2; }
    printf("JPTEST ARMED scenario=%s k=%ld journal=%ld\n", S[si].name, k, journal);
    jctl(1, k);
    int rc = S[si].op();
    sync();
    long count = jctl(2, 0);
    jctl(3, 0);
    printf("JPTEST NOCRASH count=%ld commits=%ld again=%ld rc=%d\n", count, jctl(4, 0) - c0, jctl(5, 0) - s0, rc);
    return 0;
}
