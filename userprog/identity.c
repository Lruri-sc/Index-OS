// Who a process is, and when it may become somebody else: the ids and what they ask for (a
// capability, not uid 0), the capabilities and their rules, what prctl() keeps, who takes in
// orphans, and the numbers of a user namespace. What is expected is what Linux 6.12 does.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { CHOWN = 0, SETPCAP = 8, SETGID = 6, SETUID = 7, NET_RAW = 13, SYS_TIME = 25 };
#define BIT(cap) (1ull << (cap))
#define VERSION 0x20080522u

static int bad;
static char said[1200];
static void wrong(int line, const char *form, ...) {
    va_list a;
    bad++;
    size_t n = strlen(said);
    if (n > sizeof said - 200) return;
    n += (size_t)snprintf(said + n, 40, "%sline %d: ", n ? "; " : "", line);
    va_start(a, form);
    vsnprintf(said + n, 150, form, a);
    va_end(a);
}
// What a call answers: its result, or -errno.
static long said_by(long r) { return r == -1 ? -errno : r; }
#define IS(call, want) do { errno = 0; const long r_ = said_by((long)(call)), w_ = (want); if (r_ != w_) wrong(__LINE__, "%s: %ld, not %ld", #call, r_, w_); } while (0)
#define OK(is) do { if (!(is)) wrong(__LINE__, "%s", #is); } while (0)

static long set3(int group, long r, long e, long s) { return syscall(group ? SYS_setresgid : SYS_setresuid, r, e, s); }
static long set2(int group, long r, long e) { return syscall(group ? SYS_setregid : SYS_setreuid, r, e); }
static long set1(int group, long id) { return syscall(group ? SYS_setgid : SYS_setuid, id); }
static int are(int group, unsigned r, unsigned e, unsigned s) {
    unsigned x[3] = {77, 77, 77};
    if (syscall(group ? SYS_getresgid : SYS_getresuid, &x[0], &x[1], &x[2]) != 0) return 0;
    const unsigned f = (unsigned)syscall(group ? SYS_setfsgid : SYS_setfsuid, -1); // (only asks)
    if (x[0] == r && x[1] == e && x[2] == s && f == e) return 1;
    size_t n = strlen(said);
    if (n < sizeof said - 100) snprintf(said + n, 90, "%s[they are %u %u %u, for files %u] ", n ? "; " : "", x[0], x[1], x[2], f);
    return 0;
}

struct sets { uint64_t eff, perm, inh; };
static long cap_get(struct sets *s) {
    uint32_t h[2] = {VERSION, 0}, d[6] = {0};
    const long r = syscall(SYS_capget, h, d);
    s->eff = d[0] | (uint64_t)d[3] << 32;
    s->perm = d[1] | (uint64_t)d[4] << 32;
    s->inh = d[2] | (uint64_t)d[5] << 32;
    return r;
}
static long cap_set(uint64_t eff, uint64_t perm, uint64_t inh) {
    uint32_t h[2] = {VERSION, 0};
    uint32_t d[6] = {(uint32_t)eff, (uint32_t)perm, (uint32_t)inh, (uint32_t)(eff >> 32), (uint32_t)(perm >> 32), (uint32_t)(inh >> 32)};
    return syscall(SYS_capset, h, d);
}
static uint64_t now(char which) {
    struct sets s = {0};
    cap_get(&s);
    return which == 'e' ? s.eff : which == 'p' ? s.perm : s.inh;
}

static char file[4096];
static const char *whole(const char *path) {
    const int f = open(path, O_RDONLY);
    const ssize_t n = f >= 0 ? read(f, file, sizeof file - 1) : 0;
    file[n > 0 ? n : 0] = 0;
    if (f >= 0) close(f);
    return file;
}
static long put(const char *path, const char *text) {
    const int f = open(path, O_WRONLY);
    if (f < 0) return -errno;
    const ssize_t n = write(f, text, strlen(text));
    const long r = n < 0 ? -errno : 0;
    close(f);
    return r;
}
static uint64_t line_of(const char *text, const char *name, int base) {
    const char *p = strstr(text, name);
    return p ? strtoull(p + strlen(name), NULL, base) : 77;
}
static int ended(pid_t c) {
    int st = 0;
    while (waitpid(c, &st, 0) < 0) if (errno != EINTR) return -errno;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1000 + WTERMSIG(st);
}
// This program again, as "again <what>": see again().
static int run(const char *what) {
    const pid_t c = fork();
    if (c == 0) {
        execl("/proc/self/exe", "identity", "again", what, (char *)NULL);
        _exit(99);
    }
    return ended(c);
}

// ---- the ids --------------------------------------------------------------------------------

static void t_keep(int group) { // the way of setpriv, and of a daemon that keeps one capability
    IS(prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0), 0);
    IS(set3(0, 1000, 1000, 1000), 0);
    OK(now('e') == 0);
    OK((now('p') & (BIT(SETGID) | BIT(SETUID))) == (BIT(SETGID) | BIT(SETUID)));
    const gid_t g[2] = {3000, 2000};
    if (group) {
        IS(set3(1, 1000, 1000, 1000), -EPERM);
        IS(syscall(SYS_setgroups, 2, g), -EPERM);
        IS(cap_set(BIT(SETGID), BIT(SETGID), 0), 0);
        IS(set3(1, 1000, 1001, 1002), 0);
        OK(are(1, 1000, 1001, 1002));
        IS(syscall(SYS_setgroups, 2, g), 0);
        gid_t l[4] = {0};
        IS(getgroups(4, l), 2);
        OK(l[0] == 2000 && l[1] == 3000);
        IS(set1(1, 5000), 0);
        OK(are(1, 5000, 5000, 5000));
        IS(set2(1, 6000, 7000), 0);
        OK(are(1, 6000, 7000, 7000));
        IS(set1(0, 2000), -EPERM); // (that one it has not)
    } else {
        IS(cap_set(BIT(SETUID), BIT(SETUID), 0), 0);
        IS(set3(0, 1000, 1001, 1002), 0);
        OK(are(0, 1000, 1001, 1002));
        IS(set2(0, 6000, 7000), 0);
        OK(are(0, 6000, 7000, 7000));
        IS(set1(0, 5000), 0);
        OK(are(0, 5000, 5000, 5000));
        IS(set1(0, 0), 0); // root again: nothing had been given up
        OK(are(0, 0, 0, 0));
        OK(now('e') == BIT(SETUID));
        IS(set1(1, 2000), -EPERM);
    }
}
static void t_keep_groups(void) { t_keep(1); }
static void t_keep_users(void) { t_keep(0); }
static void t_only_zero(void) { // uid 0 without the capability: as anybody
    const uint64_t all = now('p');
    IS(cap_set(all & ~(BIT(SETUID) | BIT(SETGID)), all & ~(BIT(SETUID) | BIT(SETGID)), 0), 0);
    for (int g = 0; g < 2; g++) {
        IS(set1(g, 1000), -EPERM);
        IS(set2(g, -1, 1000), -EPERM);
        IS(set3(g, -1, 1000, -1), -EPERM);
        IS(syscall(g ? SYS_setfsgid : SYS_setfsuid, 1000), 0);
        OK(are(g, 0, 0, 0));
    }
    IS(syscall(SYS_setgroups, 0, NULL), -EPERM);
}
static void t_rules(void) { // what somebody without a capability may do with three different ids
    for (int g = 1; g >= 0; g--) {
        for (int i = 0; i < 9; i++) {
            const pid_t c = fork();
            if (c == 0) {
                bad = 0, said[0] = 0;
                if (g) { IS(set3(1, 1000, 2000, 3000), 0); IS(set3(0, 1000, 1000, 1000), 0); }
                else IS(set3(0, 1000, 2000, 3000), 0);
                switch (i) {
                case 0: IS(set2(g, 2000, -1), 0); OK(are(g, 2000, 2000, 2000)); break;    // the saved one goes along
                case 1: IS(set2(g, 3000, -1), -EPERM); IS(set2(g, -1, 4000), -EPERM); OK(are(g, 1000, 2000, 3000)); break;
                case 2: IS(set2(g, -1, 3000), 0); OK(are(g, 1000, 3000, 3000)); break;
                case 3: IS(set2(g, -1, 1000), 0); OK(are(g, 1000, 1000, 3000)); break;    // and here it does not
                case 4: IS(set2(g, 2000, 1000), 0); OK(are(g, 2000, 1000, 1000)); break;  // the two change places
                case 5: IS(set1(g, 2000), -EPERM); IS(set1(g, 3000), 0); OK(are(g, 1000, 3000, 3000));
                        IS(set1(g, 1000), 0); OK(are(g, 1000, 1000, 3000)); break;
                case 6: IS(set3(g, 3000, 1000, 2000), 0); OK(are(g, 3000, 1000, 2000)); break;
                case 7: IS(set3(g, 1000, 3000, 4000), -EPERM); OK(are(g, 1000, 2000, 3000)); break;
                case 8: IS(set1(g, -1), -EINVAL); IS(set2(g, -1, -1), 0); OK(are(g, 1000, 2000, 3000));
                        IS(syscall(g ? SYS_setfsgid : SYS_setfsuid, 3000), 2000);
                        IS(syscall(g ? SYS_setfsgid : SYS_setfsuid, 4000), 3000);
                        IS(syscall(g ? SYS_setfsgid : SYS_setfsuid, -1), 3000); break;
                }
                if (bad) printf("    %s, %d: %s\n", g ? "groups" : "users", i, said);
                _exit(bad != 0);
            }
            IS(ended(c), 0);
        }
    }
}
static void t_told(void) { // the ids go where the pointers say, or it is an error
    unsigned x[3] = {77, 77, 77};
    IS(set3(1, 1, 2, 3), 0);
    IS(syscall(SYS_getresgid, &x[0], NULL, &x[2]), -EFAULT);
    IS(syscall(SYS_getresuid, NULL, NULL, NULL), -EFAULT);
    IS(syscall(SYS_getresgid, &x[0], &x[1], &x[2]), 0);
    OK(x[0] == 1 && x[1] == 2 && x[2] == 3);
    IS(syscall(SYS_getgroups, -1, NULL), -EINVAL);
    const gid_t g[3] = {9, 7, 8}, b[2] = {5, (gid_t)-1};
    IS(syscall(SYS_setgroups, 3, g), 0);
    IS(syscall(SYS_getgroups, 0, NULL), 3);
    IS(syscall(SYS_getgroups, 2, x), -EINVAL);
    IS(syscall(SYS_getgroups, 3, NULL), -EFAULT);
    IS(syscall(SYS_setgroups, 2, b), -EINVAL);
    IS(syscall(SYS_setgroups, 2, NULL), -EFAULT);
    IS(syscall(SYS_setgroups, 1 << 20, g), -EINVAL);
    IS(syscall(SYS_getgroups, 3, x), 3);
    OK(x[0] == 7 && x[1] == 8 && x[2] == 9);
}

// ---- the capabilities -------------------------------------------------------------------------

static void t_header(void) {
    uint32_t h[2] = {0, 0}, d[6] = {0};
    IS(syscall(SYS_capget, h, NULL), 0); // (which version is there?)
    OK(h[0] == VERSION);
    h[0] = 5;
    IS(syscall(SYS_capget, h, d), -EINVAL);
    OK(h[0] == VERSION);
    h[0] = 5;
    IS(syscall(SYS_capset, h, d), -EINVAL);
    OK(h[0] == VERSION);
    IS(syscall(SYS_capget, NULL, d), -EFAULT);
    IS(syscall(SYS_capset, NULL, d), -EFAULT);
    h[1] = (uint32_t)-1;
    IS(syscall(SYS_capget, h, d), -EINVAL);
    h[1] = 30000;
    IS(syscall(SYS_capget, h, d), -ESRCH);
    h[1] = 1; // nobody else's
    IS(syscall(SYS_capget, h, d), 0);
    IS(syscall(SYS_capset, h, d), -EPERM);
    h[1] = (uint32_t)getpid();
    IS(syscall(SYS_capget, h, d), 0);
    IS(syscall(SYS_capset, h, d), 0);
    IS(syscall(SYS_capset, h, NULL), -EFAULT);
    IS(syscall(SYS_capget, h, (void *)8), -EFAULT);
    const uint64_t all = now('p');
    OK(all >> 32 != 0);
    h[0] = 0x19980330; // version 1: 32 of them, and the others are given up
    IS(syscall(SYS_capget, h, d), 0);
    OK(d[1] == (uint32_t)all);
    IS(syscall(SYS_capset, h, d), 0);
    OK(now('p') == (uint32_t)all);
}
static void t_less(void) { // there is a way down and none up
    const uint64_t all = now('p');
    IS(cap_set(BIT(CHOWN), all & ~BIT(CHOWN), 0), -EPERM); // in effect and not permitted
    IS(cap_set(0, all & ~BIT(NET_RAW), 0), 0);
    OK(now('e') == 0 && now('p') == (all & ~BIT(NET_RAW)));
    IS(cap_set(0, all, 0), -EPERM);
    IS(cap_set(BIT(CHOWN), all & ~BIT(NET_RAW), 0), 0);
    // Without SETPCAP one may only hand on what one has; with it whatever is in the bounding set.
    IS(cap_set(0, BIT(CHOWN), BIT(NET_RAW)), -EPERM);
    IS(cap_set(BIT(SETPCAP), BIT(SETPCAP) | BIT(CHOWN), BIT(NET_RAW)), -EPERM);
    IS(cap_set(BIT(SETPCAP), BIT(SETPCAP) | BIT(CHOWN), 0), 0);
    IS(cap_set(BIT(SETPCAP), BIT(SETPCAP) | BIT(CHOWN), BIT(NET_RAW)), 0);
    IS(prctl(PR_CAPBSET_DROP, SYS_TIME, 0, 0, 0), 0);
    IS(prctl(PR_CAPBSET_READ, SYS_TIME, 0, 0, 0), 0);
    IS(prctl(PR_CAPBSET_READ, CHOWN, 0, 0, 0), 1);
    IS(cap_set(BIT(SETPCAP), BIT(SETPCAP), BIT(SYS_TIME) | BIT(NET_RAW)), -EPERM);
    IS(prctl(PR_CAPBSET_READ, 63, 0, 0, 0), -EINVAL);
    IS(prctl(PR_CAPBSET_DROP, 63, 0, 0, 0), -EINVAL);
    IS(cap_set(0, 0, 0), 0);
    IS(prctl(PR_CAPBSET_DROP, CHOWN, 0, 0, 0), -EPERM);
}
static void t_bits(void) { // PR_SET_SECUREBITS
    enum { NOFIX = 1 << 2, NOFIX_LOCK = 1 << 3, KEEP = 1 << 4, KEEP_LOCK = 1 << 5, NOAMB = 1 << 6 };
    IS(prctl(PR_GET_SECUREBITS, 0, 0, 0, 0), 0);
    IS(prctl(PR_SET_SECUREBITS, 1 << 12, 0, 0, 0), -EPERM);
    IS(prctl(PR_SET_KEEPCAPS, 2, 0, 0, 0), -EINVAL);
    IS(prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0), 0);
    IS(prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0), 1);
    IS(prctl(PR_GET_SECUREBITS, 0, 0, 0, 0), KEEP);
    IS(prctl(PR_SET_SECUREBITS, NOFIX | NOFIX_LOCK | KEEP_LOCK, 0, 0, 0), 0);
    IS(prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0), 0);
    IS(prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0), -EPERM);
    IS(prctl(PR_SET_SECUREBITS, NOFIX_LOCK | KEEP_LOCK, 0, 0, 0), -EPERM); // what is locked,
    IS(prctl(PR_SET_SECUREBITS, NOFIX | KEEP_LOCK, 0, 0, 0), -EPERM);      // and the lock itself
    const uint64_t all = now('p');
    IS(set3(0, 1000, 1000, 1000), 0); // the capabilities do not follow the ids now
    OK(now('p') == all && now('e') == all);
    IS(prctl(PR_SET_SECUREBITS, NOFIX | NOFIX_LOCK | KEEP_LOCK | NOAMB, 0, 0, 0), 0);
    IS(cap_set(all, all, BIT(CHOWN)), 0);
    IS(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CHOWN, 0, 0), -EPERM);
    IS(cap_set(0, 0, 0), 0);
    IS(prctl(PR_SET_SECUREBITS, NOFIX | NOFIX_LOCK | KEEP_LOCK | NOAMB, 0, 0, 0), -EPERM);
}
static void t_exec(void) { // what a program starts with
    OK(run("caps=all") == 0);
    pid_t c = fork();
    if (c == 0) { // uid 0 is nobody special: a program it starts gets nothing
        if (prctl(PR_SET_SECUREBITS, 1, 0, 0, 0) != 0) _exit(50);
        _exit(run("caps=none"));
    }
    IS(ended(c), 0);
    c = fork();
    if (c == 0) { // what is not in the bounding set is gone with the next program
        if (prctl(PR_CAPBSET_DROP, CHOWN, 0, 0, 0) != 0) _exit(50);
        _exit(run("caps=nochown"));
    }
    IS(ended(c), 0);
    c = fork();
    if (c == 0) { // somebody else's program has only what is ambient
        if (cap_set(now('p'), now('p'), BIT(NET_RAW)) != 0 || prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0) _exit(50);
        if (set3(0, 1000, 1000, 1000) != 0) _exit(51);
        if (run("caps=none") != 0) _exit(52);
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CHOWN, 0, 0) != -1 || errno != EPERM) _exit(53); // not inheritable
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, NET_RAW, 0, 0) != 0) _exit(54);
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, NET_RAW, 0, 0) != 1) _exit(55);
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, NET_RAW, 1, 0) != -1 || errno != EINVAL) _exit(56);
        if (run("caps=raw") != 0) _exit(57);
        if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0) _exit(58);
        _exit(run("caps=none"));
    }
    IS(ended(c), 0);
}

// ---- the rest of prctl() -----------------------------------------------------------------------

static void t_name(void) {
    char *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), got[17];
    munmap(m + 4096, 4096);
    memset(got, 'x', sizeof got);
    strcpy(m + 4096 - 4, "abc"); // ends with the page, and nothing is behind it
    IS(prctl(PR_SET_NAME, m + 4096 - 4, 0, 0, 0), 0);
    IS(prctl(PR_GET_NAME, got, 0, 0, 0), 0);
    OK(memcmp(got, "abc\0\0\0\0\0\0\0\0\0\0\0\0\0x", 17) == 0);
    IS(prctl(PR_SET_NAME, "0123456789abcdefgh", 0, 0, 0), 0);
    IS(prctl(PR_GET_NAME, got, 0, 0, 0), 0);
    OK(memcmp(got, "0123456789abcde\0x", 17) == 0);
    OK(strcmp(whole("/proc/self/comm"), "0123456789abcde\n") == 0);
    memcpy(m + 4096 - 4, "wxyz", 4); // no end within what there is
    IS(prctl(PR_SET_NAME, m + 4096 - 4, 0, 0, 0), -EFAULT);
    IS(prctl(PR_SET_NAME, NULL, 0, 0, 0), -EFAULT);
    IS(prctl(PR_GET_NAME, m + 4096 - 4, 0, 0, 0), -EFAULT);
    OK(strcmp(whole("/proc/self/comm"), "0123456789abcde\n") == 0);
}
static void t_numbers(void) { // what it keeps, and that it says no to what there is not
    int n = 77;
    IS(prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0), 50000);
    IS(prctl(PR_SET_TIMERSLACK, 1234, 0, 0, 0), 0);
    const pid_t c = fork();
    if (c == 0) {
        if (prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0) != 1234 || prctl(PR_SET_TIMERSLACK, 9, 0, 0, 0) != 0) _exit(1);
        if (prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0) != 9 || prctl(PR_SET_TIMERSLACK, 0, 0, 0, 0) != 0) _exit(2);
        _exit(prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0) == 1234 ? 0 : 3); // whoever made it had that
    }
    IS(ended(c), 0);
    IS(prctl(PR_SET_TIMERSLACK, 0, 0, 0, 0), 0);
    IS(prctl(PR_GET_TIMERSLACK, 0, 0, 0, 0), 50000);
    IS(prctl(PR_SET_PDEATHSIG, 65, 0, 0, 0), -EINVAL);
    IS(prctl(PR_SET_PDEATHSIG, SIGUSR1, 0, 0, 0), 0);
    IS(prctl(PR_GET_PDEATHSIG, NULL, 0, 0, 0), -EFAULT);
    IS(prctl(PR_GET_PDEATHSIG, &n, 0, 0, 0), 0);
    OK(n == SIGUSR1);
    IS(prctl(PR_SET_DUMPABLE, 2, 0, 0, 0), -EINVAL);
    IS(prctl(PR_SET_DUMPABLE, 0, 0, 0, 0), 0);
    IS(prctl(PR_GET_DUMPABLE, 0, 0, 0, 0), 0);
    IS(prctl(PR_SET_NO_NEW_PRIVS, 1, 1, 0, 0), -EINVAL);
    IS(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), 0);
    IS(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
    IS(prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0), -EINVAL);
    IS(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0), 1);
    IS(prctl(987654, 0, 0, 0, 0), -EINVAL);
    IS(prctl(PR_GET_SECCOMP, 0, 0, 0, 0), 0);
    OK(prctl(PR_SET_SECCOMP, 2, NULL, 0, 0) == -1); // a filter that would not be there
}

// ---- orphans --------------------------------------------------------------------------------------

struct seen { pid_t child, parent; };
static void t_orphans(void) { // PR_SET_CHILD_SUBREAPER
    int p[2], is = 77;
    IS(prctl(PR_GET_CHILD_SUBREAPER, &is, 0, 0, 0), 0);
    OK(is == 0);
    IS(prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0), 0);
    IS(prctl(PR_GET_CHILD_SUBREAPER, &is, 0, 0, 0), 0);
    OK(is == 1);
    IS(prctl(PR_GET_CHILD_SUBREAPER, NULL, 0, 0, 0), -EFAULT);
    OK(pipe(p) == 0);
    const pid_t me = getpid(), middle = fork();
    if (middle == 0) {
        int mine = 77;
        prctl(PR_GET_CHILD_SUBREAPER, &mine, 0, 0, 0);
        if (mine != 0) _exit(1); // no child inherits that
        for (int i = 0; i < 2; i++) {
            const pid_t c = fork();
            if (c == 0) {
                if (i == 0) _exit(41); // over before its parent is, and nobody has asked for it
                struct seen s = {getpid(), 0};
                for (int k = 0; k < 2000 && (s.parent = getppid()) != me; k++) usleep(5000);
                write(p[1], &s, sizeof s);
                _exit(42);
            }
            if (i == 0) {
                char path[40];
                snprintf(path, sizeof path, "/proc/%d/stat", c);
                for (int k = 0; k < 2000 && strstr(whole(path), ") Z ") == NULL; k++) usleep(5000);
            }
        }
        _exit(7);
    }
    IS(ended(middle), 7);
    struct seen s = {0};
    IS(read(p[0], &s, sizeof s), sizeof s);
    OK(s.parent == me);
    int got = 0, st = 0;
    pid_t c;
    while ((c = waitpid(-1, &st, 0)) > 0) {
        if (WIFEXITED(st) && WEXITSTATUS(st) == 41 && c != s.child) got |= 1;
        if (WIFEXITED(st) && WEXITSTATUS(st) == 42 && c == s.child) got |= 2;
    }
    OK(got == 3);
    OK(errno == ECHILD);
}
static void t_number_one(void) { // in a pid namespace they go to its first process
    int p[2];
    OK(pipe(p) == 0);
    IS(unshare(CLONE_NEWPID), 0);
    const pid_t one = fork();
    if (one == 0) {
        if (getpid() != 1) _exit(1);
        const pid_t middle = fork();
        if (middle == 0) {
            if (fork() == 0) {
                pid_t up = 0;
                for (int k = 0; k < 2000 && (up = getppid()) != 1; k++) usleep(5000);
                _exit(up == 1 ? 42 : 43);
            }
            _exit(7);
        }
        if (ended(middle) != 7) _exit(2);
        int st = 0;
        const pid_t c = waitpid(-1, &st, 0);
        _exit(c > 0 && WIFEXITED(st) && WEXITSTATUS(st) == 42 ? 0 : 3);
    }
    IS(ended(one), 0);
}

// ---- a user namespace ------------------------------------------------------------------------------

static int as_user(void) { // uid 1000, and what is in /proc of it is its own
    return set3(1, 1000, 1000, 1000) == 0 && set3(0, 1000, 1000, 1000) == 0 && prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) == 0;
}
static void t_space(void) { // where the children of who has made one go, and how it ends
    int p[2], q[2];
    char c;
    OK(pipe(p) == 0 && pipe(q) == 0);
    IS(unshare(CLONE_NEWPID), 0);
    const pid_t one = fork();
    if (one == 0) _exit(close(q[1]) == 0 && read(q[0], &c, 1) == 1 && getpid() == 1 && getppid() == 0 ? 5 : 1);
    const pid_t two = fork(); // not just the first
    if (two == 0) _exit(getpid() == 2 && getppid() == 0 ? 6 : 1);
    IS(ended(two), 6);
    const pid_t three = fork();
    if (three == 0) {
        if (getpid() != 3) _exit(1);
        if (fork() == 0) { if (write(p[1], "x", 1) != 1) _exit(1); for (;;) pause(); }
        for (;;) pause();
    }
    IS(read(p[0], &c, 1), 1);
    // No thread of ours can be made: it would be in there, and we are not.
    IS(syscall(SYS_clone, CLONE_VM | CLONE_SIGHAND | CLONE_THREAD, 0, 0, 0, 0), -EINVAL);
    // Its number 1 ends: everybody in there does, and is gone by the time one hears of it.
    IS(write(q[1], "x", 1), 1);
    close(p[1]);
    IS(ended(three), 1000 + SIGKILL);
    IS(ended(one), 5);
    struct pollfd f = {p[0], POLLIN, 0};
    IS(poll(&f, 1, 0), 1);
    OK(f.revents == POLLHUP);
    const pid_t late = fork(); // there is nobody to count them any more
    if (late == 0) _exit(0);
    OK(late == -1 && errno == ENOMEM);
}
static void t_many(void) { // as many as one likes, one after the other (there was room for 63)
    for (int i = 0; i < 70; i++) {
        const pid_t box = fork();
        if (box == 0) {
            if (unshare(CLONE_NEWPID) != 0) _exit(1);
            const pid_t one = fork();
            if (one == 0) {
                const pid_t two = fork();
                if (two == 0) _exit(getpid() == 2 && getppid() == 1 ? 0 : 4);
                _exit(getpid() != 1 ? 5 : ended(two));
            }
            _exit(ended(one));
        }
        const int r = ended(box);
        if (r != 0) { printf("    round %d\n", i); IS(r, 0); return; }
    }
}
static void t_clocks(void) { // and the same for the clocks
    struct timespec a, b;
    int i = 0;
    while (i < 70 && unshare(CLONE_NEWTIME) == 0) i++;
    IS(i, 70);
    IS(clock_gettime(CLOCK_MONOTONIC, &a), 0);
    const int f = open("/proc/self/timens_offsets", O_WRONLY);
    OK(f >= 0);
    IS(write(f, "monotonic 1000 0\nboottime 1000 0\n", 33), 33);
    close(f);
    const pid_t c = fork();
    if (c == 0) {
        if (clock_gettime(CLOCK_MONOTONIC, &b) != 0) _exit(1);
        const long more = b.tv_sec - a.tv_sec;
        if (more < 1000 || more > 1100) _exit(2);
        if (unshare(CLONE_NEWTIME) != 0) _exit(3); // a new one begins with what the old one had
        const pid_t d = fork();
        if (d == 0) _exit(clock_gettime(CLOCK_BOOTTIME, &b) == 0 && b.tv_sec - a.tv_sec >= 1000 ? 0 : 4);
        _exit(ended(d));
    }
    IS(ended(c), 0);
}
static void t_nobody(void) { // until the maps are written nobody is anybody in there
    OK(as_user());
    IS(unshare(CLONE_NEWUSER), 0);
    IS(getuid(), 65534);
    IS(getegid(), 65534);
    OK(whole("/proc/self/uid_map")[0] == 0);
    IS(set1(0, 0), -EINVAL);
    IS(set1(0, 1000), -EINVAL);
    IS(put("/proc/self/uid_map", "0 1000 1\n"), 0);
    IS(getuid(), 0);
    OK(are(0, 0, 0, 0));
    IS(set3(0, 0, 0, 0), 0);
    IS(set1(0, 1), -EINVAL);
    IS(set2(0, 0, 1000), -EINVAL);
    IS(syscall(SYS_setgroups, 0, NULL), -EPERM);
    IS(put("/proc/self/setgroups", "deny"), 0);
    IS(put("/proc/self/gid_map", "5 1000 1"), 0);
    IS(getgid(), 5);
    OK(are(1, 5, 5, 5));
    IS(set3(1, 5, 5, 5), 0);
    IS(run("aux"), 0);
    // And one in it: whom it means by its numbers is known here.
    IS(unshare(CLONE_NEWUSER), 0);
    IS(getuid(), 65534);
    IS(put("/proc/self/uid_map", "7 1000 1"), -EPERM);
    IS(put("/proc/self/uid_map", "7 0 1"), 0);
    IS(getuid(), 7);
    unsigned a = 9, b = 9, c = 9;
    OK(sscanf(whole("/proc/self/uid_map"), "%u %u %u", &a, &b, &c) == 3 && a == 7 && b == 0 && c == 1);
}
static void t_ranges(void) { // several of them, by root from outside
    int p[2], q[2];
    char path[40], x;
    OK(pipe(p) == 0 && pipe(q) == 0);
    const pid_t c = fork();
    if (c == 0) {
        if (unshare(CLONE_NEWUSER) != 0) _exit(1);
        write(p[1], "u", 1);
        read(q[0], &x, 1);
        bad = 0, said[0] = 0;
        IS(set3(1, 3, 4, 3), 0);
        IS(set3(0, 2, 11, 0), -EINVAL); // 11 is nobody
        const gid_t g[2] = {2, 1}, h[1] = {50};
        gid_t l[2] = {0};
        IS(syscall(SYS_setgroups, 1, h), -EINVAL);
        IS(syscall(SYS_setgroups, 2, g), 0);
        IS(syscall(SYS_getgroups, 2, l), 2);
        OK(l[0] == 1 && l[1] == 2);
        IS(set3(0, 2, 10, 0), 0);
        OK(are(0, 2, 10, 0));
        OK(are(1, 3, 4, 3));
        if (bad) printf("    inside: %s\n", said);
        write(p[1], "v", 1);
        read(q[0], &x, 1);
        _exit(bad != 0);
    }
    IS(read(p[0], &x, 1), 1);
    snprintf(path, sizeof path, "/proc/%d/uid_map", c);
    IS(put(path, "0 1000 1\n1 1000 10\n"), -EINVAL); // twice the same one
    IS(put(path, "0 1000 2\n1 5000 10\n"), -EINVAL);
    IS(put(path, "0 1000 1\n1 5000\n"), -EINVAL);
    IS(put(path, "0 1000 1\n1 5000 10\n"), 0);
    IS(put(path, "0 1000 1\n1 5000 10\n"), -EPERM);
    unsigned v[6] = {0};
    OK(sscanf(whole(path), "%u %u %u %u %u %u", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) == 6 && v[1] == 1000 && v[3] == 1 && v[4] == 5000 && v[5] == 10);
    snprintf(path, sizeof path, "/proc/%d/gid_map", c);
    IS(put(path, "0 7000 10"), 0);
    write(q[1], "x", 1);
    IS(read(p[0], &x, 1), 1);
    snprintf(path, sizeof path, "/proc/%d/status", c);
    whole(path);
    OK(strstr(file, "Uid:\t5001\t5009\t1000\t5009\n") != NULL);
    OK(strstr(file, "Gid:\t7003\t7004\t7003\t7004\n") != NULL);
    OK(strstr(file, "Groups:\t7001 7002") != NULL);
    write(q[1], "x", 1);
    IS(ended(c), 0);
}

static int again(const char *what) {
    if (strcmp(what, "aux") == 0) return getauxval(AT_UID) == 0 && getauxval(AT_EUID) == 0 && getauxval(AT_GID) == 5 && getauxval(AT_EGID) == 5 ? 0 : 1;
    const char *text = whole("/proc/self/status");
    const uint64_t bnd = line_of(text, "CapBnd:", 16), eff = line_of(text, "CapEff:", 16), perm = line_of(text, "CapPrm:", 16);
    const uint64_t want = strcmp(what, "caps=none") == 0 ? 0 : strcmp(what, "caps=raw") == 0 ? BIT(NET_RAW) : bnd;
    if (strcmp(what, "caps=nochown") == 0 && (bnd & BIT(CHOWN)) != 0) return 2;
    if (prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) != 0) return 3;
    return eff == want && perm == want && now('e') == want ? 0 : 1;
}

int main(int argc, char **argv) {
    static const struct { const char *name; void (*run)(void); } cases[] = {
        {"another group with CAP_SETGID and without uid 0", t_keep_groups},
        {"another user with CAP_SETUID and without uid 0", t_keep_users},
        {"uid 0 without the two", t_only_zero},
        {"three ids and no capability", t_rules},
        {"where they are told", t_told},
        {"capget, capset: header and pointers", t_header},
        {"capabilities only go down", t_less},
        {"the bits that rule them", t_bits},
        {"what a new program has", t_exec},
        {"the name", t_name},
        {"what prctl keeps, and what it refuses", t_numbers},
        {"orphans go to who asked for them", t_orphans},
        {"or to number 1 of their namespace", t_number_one},
        {"a namespace lives by its number 1", t_space},
        {"seventy of them", t_many},
        {"and of the clocks", t_clocks},
        {"a user namespace before and after its maps", t_nobody},
        {"maps of several ranges", t_ranges},
    };
    if (argc == 3 && strcmp(argv[1], "again") == 0) return again(argv[2]);
    int failed = 0;
    const int n = sizeof cases / sizeof *cases;
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int i = 0; i < n; i++) {
        const pid_t c = fork();
        if (c == 0) {
            alarm(60);
            cases[i].run();
            if (bad) printf("  WRONG %s: %s\n", cases[i].name, said);
            else printf("  ok %s\n", cases[i].name);
            fflush(stdout);
            _exit(bad != 0);
        }
        const int r = ended(c);
        if (r != 0) failed++;
        if (r > 1) printf("  WRONG %s: ended with %d\n", cases[i].name, r);
    }
    printf("IDENTITY %s cases=%d wrong=%d\n", failed ? "FAIL" : "PASS", n, failed);
    return failed != 0;
}
