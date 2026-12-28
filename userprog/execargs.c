/* What a program is given when it starts, and which file starts it.
 *   many     thousands of arguments, long ones, long environments
 *   limits   where that ends (E2BIG), by RLIMIT_STACK; bad pointers (EFAULT)
 *   layout   the order of the texts on the stack, and the auxiliary vector
 *   scripts  #! lines, scripts that are run by scripts, their names and errors
 *   at       execveat() and fexecve()
 *   failed   an exec that fails leaves all as it was and takes no memory
 *   lent     a set-user-ID program, and one whose owner is nobody in the caller's user namespace
 *   execargs [part of a name]
 * The program starts itself. Success marker: EXECARGS PASS. */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef SYS_execveat
#define SYS_execveat 281
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
static const char me[] = "/bin/execargs";
static int cases, wrong;
extern char **environ;

static void check(const char *what, int ok, const char *format, long a, long b) {
    cases++;
    if (!ok) wrong++;
    printf("%-5s %s (", ok ? "ok" : "WRONG", what);
    printf(format, a, b);
    printf(")\n");
    fflush(stdout);
}
static void same(const char *what, const char *got, const char *want) {
    cases++;
    const int ok = !strcmp(got, want);
    if (!ok) wrong++;
    printf("%-5s %s\n", ok ? "ok" : "WRONG", what);
    if (!ok) printf("      got  %.300s\n      want %.300s\n", got, want);
    fflush(stdout);
}
static uint32_t sum(const char *s) {
    uint32_t h = 2166136261u;
    for (; *s; s++) h = (h ^ (uint8_t)*s) * 16777619u;
    return h;
}

/* ---- the program that is started ---- */
static void say(const char *s) {
    size_t n = strlen(s);
    if (n > 120) printf("[%zu:%08x]", n, sum(s));
    else printf("[%s]", s);
}
static int show(int argc, char **argv) { /* every argument, and the name */
    char name[17] = "";
    prctl(PR_GET_NAME, name);
    printf("%s:", name);
    for (int i = 0; i < argc; i++) say(argv[i]);
    printf("\n");
    return 0;
}
static int count(int argc, char **argv) { /* how many, and a sum over all of them */
    uint32_t a = 0, e = 0;
    int n = 0;
    for (int i = 0; i < argc; i++) a = a * 31 + sum(argv[i]);
    for (; environ[n]; n++) e = e * 31 + sum(environ[n]);
    printf("%d %08x %d %08x\n", argc, a, n, e);
    return 0;
}
static int layout(int argc, char **argv) {
    const char *next = argv[0];
    int good = (uintptr_t)(argv - 1) % 16 == 0 && *(long *)(argv - 1) == argc;
    printf("sp %d", good);
    good = 1;
    for (int i = 0; i < argc; i++) { good &= argv[i] == next; next = argv[i] + strlen(argv[i]) + 1; }
    printf(" args %d", good);
    good = environ == argv + argc + 1;
    for (char **e = environ; *e; e++) { good &= *e == next; next = *e + strlen(*e) + 1; }
    printf(" env %d", good);
    const char *name = (const char *)getauxval(AT_EXECFN), *platform = (const char *)getauxval(AT_PLATFORM);
    const uint8_t *r = (const uint8_t *)getauxval(AT_RANDOM);
    int zero = 1;
    for (int i = 0; r && i < 16; i++) zero &= r[i] == 0;
    printf(" name %d %s platform %s random %d clktck %lu secure %lu page %lu minsig %d\n", name == next, name ? name : "-",
           platform ? platform : "-", r && !zero, getauxval(AT_CLKTCK), getauxval(AT_SECURE), getauxval(AT_PAGESZ),
           getauxval(51) >= 4720);
    return 0;
}
static int randoms(void) {
    const uint8_t *r = (const uint8_t *)getauxval(AT_RANDOM);
    for (int i = 0; r && i < 16; i++) printf("%02x", r[i]);
    printf("\n");
    return 0;
}

/* ---- starting it ---- */
static char out[8192];
enum How { by_path, by_fd };
static int at_dir, at_flags;
/* What became of it: the error of exec, or 0; what it said is in `out`. */
static int start_with(enum How how, const char *path, char *const *argv, char *const *envp) {
    int said[2], bad[2];
    if (pipe(said) || pipe2(bad, O_CLOEXEC)) { perror("pipe"); exit(2); }
    const pid_t p = fork();
    if (p < 0) { perror("fork"); exit(2); }
    if (!p) {
        dup2(said[1], 1);
        close(said[0]);
        close(said[1]);
        if (how == by_path) syscall(SYS_execve, path, argv, envp);
        else syscall(SYS_execveat, at_dir, path, argv, envp, at_flags);
        const int e = errno;
        if (write(bad[1], &e, sizeof e) < 0) _exit(98);
        _exit(99);
    }
    close(said[1]);
    close(bad[1]);
    size_t n = 0;
    for (ssize_t got; n < sizeof out - 1 && (got = read(said[0], out + n, sizeof out - 1 - n)) > 0;) n += got;
    out[n] = 0;
    if (n && out[n - 1] == '\n') out[n - 1] = 0;
    int e = 0, st = 0;
    if (read(bad[0], &e, sizeof e) != sizeof e) e = 0;
    close(said[0]);
    close(bad[0]);
    waitpid(p, &st, 0);
    if (!e && st) snprintf(out, sizeof out, "ended with %#x", st);
    return e;
}
static int start(const char *path, char *const *argv, char *const *envp) { return start_with(by_path, path, argv, envp); }
static int start_at(int dir, const char *path, int flags, char *const *argv, char *const *envp) {
    at_dir = dir;
    at_flags = flags;
    return start_with(by_fd, path, argv, envp);
}
static char *plain[] = {"PATH=/bin", "A=b", 0};

static void expect_sums(const char *what, char **argv, char **envp) {
    uint32_t a = 0, e = 0;
    int n = 0, m = 0;
    for (; argv[n]; n++) a = a * 31 + sum(argv[n]);
    for (; envp[m]; m++) e = e * 31 + sum(envp[m]);
    char want[80];
    snprintf(want, sizeof want, "%d %08x %d %08x", n, a, m, e);
    const int error = start(me, argv, envp);
    if (error) snprintf(out, sizeof out, "error %d", error);
    same(what, out, want);
}
static char **list(int n, int each, const char *first, const char *second) { /* n texts of `each` letters */
    char **v = calloc(n + 1, sizeof *v), *t = malloc((size_t)n * (each + 1));
    for (int i = 0; i < n; i++) {
        char *s = t + (size_t)i * (each + 1);
        for (int k = 0; k < each; k++) s[k] = 'a' + (i + k * 7) % 26;
        s[each] = 0;
        v[i] = s;
    }
    if (first) v[0] = (char *)first;
    if (second) v[1] = (char *)second;
    return v;
}

static void many(void) {
    expect_sums("many: 65 arguments", list(65, 3, me, "count"), plain);
    expect_sums("many: 20000 arguments", list(20000, 6, me, "count"), plain);
    expect_sums("many: 100000 empty ones", list(100000, 0, me, "count"), plain);
    expect_sums("many: an argument of 100000 letters", (char *[]){(char *)me, "count", list(1, 100000, 0, 0)[0], 0}, plain);
    expect_sums("many: 100 variables", (char *[]){(char *)me, "count", 0}, list(100, 20, "PATH=/bin", 0));
    expect_sums("many: a variable of 100000 letters", (char *[]){(char *)me, "count", 0}, list(1, 100000, 0, 0));
    expect_sums("many: 1 MiB of both", list(4000, 130, me, "count"), list(4000, 130, 0, 0));
}

static void limits(void) {
    struct rlimit old, r;
    getrlimit(RLIMIT_STACK, &old);
    char *args[] = {(char *)me, "count", 0, 0};
    args[2] = list(1, 131071, 0, 0)[0];
    expect_sums("limits: one of 128 KiB with its end", args, plain);
    args[2] = list(1, 131072, 0, 0)[0];
    check("limits: one letter more", start(me, args, plain) == E2BIG, "%ld", errno, 0);
    r = old;
    r.rlim_cur = 1 << 20; /* a quarter: 256 KiB */
    setrlimit(RLIMIT_STACK, &r);
    expect_sums("limits: stack of 1 MiB, 200 KiB", list(200, 1000, me, "count"), plain);
    int e = start(me, list(300, 1000, me, "count"), plain);
    check("limits: stack of 1 MiB, 300 KiB", e == E2BIG, "error %ld", e, 0);
    e = start(me, list(33000, 0, me, "count"), plain);
    check("limits: the pointers count too", e == E2BIG, "error %ld", e, 0);
    r.rlim_cur = 64 << 10; /* never less than 128 KiB */
    setrlimit(RLIMIT_STACK, &r);
    expect_sums("limits: stack of 64 KiB, 100 KiB", list(100, 1000, me, "count"), plain);
    e = start(me, list(150, 1000, me, "count"), plain);
    check("limits: stack of 64 KiB, 150 KiB", e == E2BIG, "error %ld", e, 0);
    setrlimit(RLIMIT_STACK, &old);

    char *hole = mmap(0, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    munmap(hole + 4096, 4096);
    memset(hole, 'x', 4096);
    e = start(me, (char *[]){(char *)me, "show", hole + 4000, 0}, plain);
    check("limits: a text that runs into nothing", e == EFAULT, "error %ld", e, 0);
    char **v = (char **)(hole + 4096 - 3 * 8);
    v[0] = (char *)me;
    v[1] = "show";
    v[2] = "x";
    e = start(me, v, plain);
    check("limits: a list that runs into nothing", e == EFAULT, "error %ld", e, 0);
    v[2] = 0;
    e = start(me, v, plain);
    same("limits: a list that ends where the memory ends", e ? "error" : out, "execargs:[/bin/execargs][show]");
    e = start(me, (char *[]){(char *)me, (char *)8, 0}, plain);
    check("limits: a pointer to nothing", e == EFAULT, "error %ld", e, 0);
    e = start("/bin/no-such-program", (char **)8, plain);
    check("limits: the file is asked for first", e == ENOENT, "error %ld", e, 0);
    e = start(me, 0, (char *[]){"EXECARGS=show", 0});
    same("limits: no list at all", e ? "error" : out, "execargs:[]");
    e = start(me, (char *[]){0}, (char *[]){"EXECARGS=show", 0});
    same("limits: an empty list", e ? "error" : out, "execargs:[]");
    e = start(me, (char *[]){(char *)me, "count", 0}, 0);
    char want[40];
    snprintf(want, sizeof want, "2 %08x 0 00000000", sum(me) * 31 + sum("count"));
    same("limits: no environment", e ? "error" : out, want);
}

static void order(void) {
    start(me, (char *[]){"zero", "layout", "two", "three", 0}, (char *[]){"X=1", "Y=22", 0});
    same("layout: what is where", out,
         "sp 1 args 1 env 1 name 1 /bin/execargs platform aarch64 random 1 clktck 100 secure 0 page 4096 minsig 1");
    char first[64];
    start(me, (char *[]){(char *)me, "randoms", 0}, plain);
    snprintf(first, sizeof first, "%s", out);
    start(me, (char *[]){(char *)me, "randoms", 0}, plain);
    check("layout: other random bytes each time", strlen(first) == 32 && strlen(out) == 32 && strcmp(first, out), "%ld and %ld", strlen(first), strlen(out));
}

static void put(const char *path, const char *text, size_t n, int mode) {
    unlink(path);
    const int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0 || write(fd, text, n) != (ssize_t)n) { perror(path); exit(2); }
    fchmod(fd, mode);
    close(fd);
}
#define PUT(path, text) put(path, text, strlen(text), 0755)
static void script(const char *what, const char *path, const char *want) {
    const int e = start(path, (char *[]){"zero", "one", "t w o", 0}, plain);
    char got[64];
    if (e) snprintf(got, sizeof got, "error %d", e);
    same(what, e ? got : out, want);
}
static void scripts(void) {
    mkdir("/tmp/ea", 0755);
    chdir("/tmp/ea");
    PUT("a", "#!/bin/execargs show\n");
    script("scripts: an argument", "/tmp/ea/a", "a:[/bin/execargs][show][/tmp/ea/a][one][t w o]");
    script("scripts: called by a relative name", "./a", "a:[/bin/execargs][show][./a][one][t w o]");
    PUT("b", "#! \t /bin/execargs \t show  a b \t \nshow");
    script("scripts: blanks", "/tmp/ea/b", "b:[/bin/execargs][show  a b][/tmp/ea/b][one][t w o]");
    PUT("c", "#!/tmp/ea/a x\n");
    script("scripts: a script that a script runs", "/tmp/ea/c", "c:[/bin/execargs][show][/tmp/ea/a][x][/tmp/ea/c][one][t w o]");
    PUT("d", "#!./c\n");
    script("scripts: and one more, by a relative name", "/tmp/ea/d", "d:[/bin/execargs][show][/tmp/ea/a][x][./c][/tmp/ea/d][one][t w o]");
    PUT("e1", "#!/bin/execargs show\n");
    PUT("e2", "#!/tmp/ea/e1\n");
    PUT("e3", "#!/tmp/ea/e2\n");
    PUT("e4", "#!/tmp/ea/e3\n");
    PUT("e5", "#!/tmp/ea/e4\n");
    PUT("e6", "#!/tmp/ea/e5\n");
    script("scripts: five in a row", "/tmp/ea/e5",
           "e5:[/bin/execargs][show][/tmp/ea/e1][/tmp/ea/e2][/tmp/ea/e3][/tmp/ea/e4][/tmp/ea/e5][one][t w o]");
    script("scripts: six in a row", "/tmp/ea/e6", "error 40");
    put("f", "#!/bin/execargs show", 20, 0755);
    script("scripts: no end of the line", "/tmp/ea/f", "f:[/bin/execargs][show][/tmp/ea/f][one][t w o]");
    PUT("g", "#!\n");
    script("scripts: no name", "/tmp/ea/g", "error 8");
    PUT("h", "#!  \t \n");
    script("scripts: only blanks", "/tmp/ea/h", "error 8");
    char line[400] = "#!/";
    memset(line + 3, 'x', 300);
    strcpy(line + 303, "\n");
    PUT("i", line);
    script("scripts: a name that does not fit", "/tmp/ea/i", "error 8");
    strcpy(line, "#!/bin/execargs show ");
    memset(line + 21, 'y', 300);
    strcpy(line + 321, "\n");
    PUT("j", line);
    line[255] = 0;
    char want[400];
    snprintf(want, sizeof want, "j:[/bin/execargs][%zu:%08x][/tmp/ea/j][one][t w o]", strlen(line + 16), sum(line + 16));
    script("scripts: a line that is cut off", "/tmp/ea/j", want);
    PUT("k", "#!/bin/no-such-interpreter\n");
    script("scripts: an interpreter that is not there", "/tmp/ea/k", "error 2");
    PUT("l", "#!/bin/execargs show\r\n");
    script("scripts: a line from another system", "/tmp/ea/l", "l:[/bin/execargs][show\r][/tmp/ea/l][one][t w o]");
    PUT("m", "#!/bin/execargs\r\n");
    script("scripts: and its name", "/tmp/ea/m", "error 2");
    put("n", "#!/bin/execargs show\n", 21, 0644);
    script("scripts: no x bit", "/tmp/ea/n", "error 13");
    PUT("o", "#!/tmp/ea/n\n");
    script("scripts: an interpreter without one", "/tmp/ea/o", "error 13");
    PUT("p", "echo hello\n");
    script("scripts: no such line", "/tmp/ea/p", "error 8");
    put("q", "", 0, 0755);
    script("scripts: an empty file", "/tmp/ea/q", "error 8");
    script("scripts: a directory", "/tmp/ea", "error 13");
    PUT("a-name-of-more-than-fifteen", "#!/bin/execargs show\n");
    script("scripts: a long name", "/tmp/ea/a-name-of-more-than-fifteen",
           "a-name-of-more-:[/bin/execargs][show][/tmp/ea/a-name-of-more-than-fifteen][one][t w o]");
    int e = start("/tmp/ea/a", 0, plain);
    same("scripts: without any argument", e ? "error" : out, "a:[/bin/execargs][show][/tmp/ea/a]");
    const int fd = open("a", O_WRONLY);
    e = start("/tmp/ea/a", (char *[]){"a", 0}, plain);
    check("scripts: one that somebody writes to", e == ETXTBSY, "error %ld", e, 0);
    close(fd);
}

static void at(void) {
    mkdir("/tmp/ea", 0755);
    chdir("/tmp/ea");
    PUT("a", "#!/bin/execargs show\n");
    char *args[] = {"zero", "show", "x", 0}, want[100];
    const int bin = open("/bin", O_PATH | O_DIRECTORY), prog = open(me, O_RDONLY | O_CLOEXEC), word = open("a", O_RDONLY),
              shut = open("a", O_RDONLY | O_CLOEXEC), path = open(me, O_PATH);
    int e = start_at(bin, "execargs", 0, args, plain);
    same("at: a name below a directory", e ? "error" : out, "execargs:[zero][show][x]");
    e = start_at(AT_FDCWD, "a", 0, args, plain);
    same("at: a name below the working directory", e ? "error" : out, "a:[/bin/execargs][show][a][show][x]");
    e = start_at(prog, "", AT_EMPTY_PATH, args, plain);
    same("at: a program by its descriptor", e ? "error" : out, "execargs:[zero][show][x]");
    e = start_at(path, "", AT_EMPTY_PATH, args, plain);
    same("at: by one that is only a place", e ? "error" : out, "execargs:[zero][show][x]");
    e = start_at(word, "", AT_EMPTY_PATH, args, plain);
    snprintf(want, sizeof want, "a:[/bin/execargs][show][/dev/fd/%d][show][x]", word);
    same("at: a script by its descriptor", e ? "error" : out, want);
    e = start_at(shut, "", AT_EMPTY_PATH, args, plain);
    check("at: a script whose descriptor is gone by then", e == ENOENT, "error %ld", e, 0);
    const int dir = open("/tmp/ea", O_RDONLY | O_DIRECTORY);
    e = start_at(dir, "a", 0, args, plain);
    snprintf(want, sizeof want, "a:[/bin/execargs][show][/dev/fd/%d/a][show][x]", dir);
    same("at: a script below a directory", e ? "error" : out, want);
    e = start_at(prog, "", 0, args, plain);
    check("at: no name", e == ENOENT, "error %ld", e, 0);
    e = start_at(63, "", AT_EMPTY_PATH, args, plain);
    check("at: no such descriptor", e == EBADF, "error %ld", e, 0);
    e = start_at(63, "/bin/execargs", 0, args, plain);
    same("at: one that is not needed", e ? "error" : out, "execargs:[zero][show][x]");
    e = start_at(prog, "a", 0, args, plain);
    check("at: below a file", e == ENOTDIR, "error %ld", e, 0);
    e = start_at(dir, "", AT_EMPTY_PATH, args, plain);
    check("at: a directory", e == EACCES, "error %ld", e, 0);
    e = start_at(bin, "execargs", 0x4000, args, plain);
    check("at: a flag that does not exist", e == EINVAL, "error %ld", e, 0);
    unlink("link");
    if (symlink(me, "link")) perror("symlink");
    e = start_at(dir, "link", 0, args, plain);
    snprintf(want, sizeof want, "link:[zero][show][x]");
    same("at: a link", e ? "error" : out, want);
    e = start_at(dir, "link", AT_SYMLINK_NOFOLLOW, args, plain);
    check("at: a link that is not to be followed", e == ELOOP, "error %ld", e, 0);
    const pid_t p = fork();
    if (!p) { fexecve(prog, (char *[]){"zero", "status", 0}, plain); _exit(99); }
    int st = 0;
    waitpid(p, &st, 0);
    check("at: fexecve() of the C library", WIFEXITED(st) && WEXITSTATUS(st) == 42, "status %#lx", st, 0);
}

static volatile int rung;
static void ring(int s) { (void)s; rung++; }
static void failed(void) {
    char name[17] = "", *huge = list(1, 131072, 0, 0)[0];
    prctl(PR_SET_NAME, "before");
    signal(SIGUSR1, ring);
    const int fd = open("/bin", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    execve("/bin/no-such-program", (char *[]){"x", 0}, plain);
    execve(me, (char *[]){"x", huge, 0}, plain);
    execve("/etc/inittab", (char *[]){"x", 0}, plain);
    prctl(PR_GET_NAME, name);
    raise(SIGUSR1);
    check("failed: name, handler and descriptor are still there", !strcmp(name, "before") && rung == 1 && fcntl(fd, F_GETFD) == FD_CLOEXEC,
          "handler %ld, flags %ld", rung, fcntl(fd, F_GETFD));
    struct sysinfo a, b;
    char **big = list(1900, 1000, me, huge); /* the second does not fit: all of the first ones were taken by then */
    big[1] = big[2];
    big[1890] = huge;
    execve(me, big, plain);
    sysinfo(&a);
    int e2big = 0;
    for (int i = 0; i < 100; i++) e2big += execve(me, big, plain) == -1 && errno == E2BIG;
    sysinfo(&b);
    const long lost = ((long)a.freeram - (long)b.freeram) * a.mem_unit / 1024;
    check("failed: a hundred times 1.9 MiB, given back", e2big == 100 && lost < 4096, "%ld KiB less, %ld refused", lost, e2big);
}

/* A set-user-ID program acts as its owner, whoever starts it. Not if the owner is nobody in the
 * user namespace the caller is in: there anybody may say that they are uid 0. */
static int borrowed(void) { /* [the program] 1: it is uid 0 (as far as it knows), 2: it may read what is root's */
    return (geteuid() == 0) | (open("/ea-root", O_RDONLY) >= 0) << 1;
}
static int lend(int apart) {
    const pid_t p = fork();
    if (!p) {
        if (syscall(SYS_setgid, 1000) || syscall(SYS_setuid, 1000)) _exit(90);
        if (apart) {
            prctl(PR_SET_DUMPABLE, 1);
            if (unshare(CLONE_NEWUSER)) _exit(91);
            const int f = open("/proc/self/uid_map", O_WRONLY);
            if (f < 0 || write(f, "0 1000 1\n", 9) != 9) _exit(92);
        }
        execve("/ea-su", (char *[]){"x", "borrowed", 0}, plain);
        _exit(93);
    }
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1000 + st;
}
static void lent(void) {
    static char part[65536];
    const int from = open(me, O_RDONLY), to = open("/ea-su", O_WRONLY | O_CREAT | O_TRUNC, 0755);
    for (ssize_t n; (n = read(from, part, sizeof part)) > 0;) if (write(to, part, n) != n) perror("write");
    fchmod(to, 04755);
    close(from);
    close(to);
    close(open("/ea-root", O_WRONLY | O_CREAT, 0600));
    int r = lend(0);
    check("lent: it acts as its owner", r == 3, "%ld", r, 0);
    r = lend(1);
    check("lent: not in a user namespace that does not know the owner", r == 1, "%ld", r, 0);
    unlink("/ea-su");
    unlink("/ea-root");
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : getenv("EXECARGS");
    if (mode && !strcmp(mode, "count")) return count(argc, argv);
    if (mode && !strcmp(mode, "layout")) return layout(argc, argv);
    if (mode && !strcmp(mode, "randoms")) return randoms();
    if (mode && !strcmp(mode, "status")) return 42;
    if (mode && !strcmp(mode, "borrowed")) return borrowed();
    if (mode && (!strncmp(mode, "show", 4) || (argc > 1 && getenv("EXECARGS")))) return show(argc, argv);
    if (argc > 2) return show(argc, argv); /* started by a script without an argument */
    const char *only = argc > 1 ? argv[1] : "";
    setvbuf(stdout, 0, _IOLBF, 0);
    if (strstr("many", only)) many();
    if (strstr("limits", only)) limits();
    if (strstr("layout", only) || !strcmp(only, "order")) order();
    if (strstr("scripts", only)) scripts();
    if (strstr("at", only)) at();
    if (strstr("failed", only)) failed();
    if (strstr("lent", only)) lent();
    printf("EXECARGS %s cases=%d wrong=%d\n", wrong ? "FAIL" : "PASS", cases, wrong);
    return wrong != 0;
}
