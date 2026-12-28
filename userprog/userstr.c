/*
 * User-string boundary regression for Index's AArch64 Linux ABI.
 *
 * Build using the same static-musl toolchain as userprog/elfguard.c:
 *   zig cc -target aarch64-linux-musl -static -Os -Wall -Wextra \
 *     -o userstr userstr.c
 * Install the binary as /bin/userstr in a PRIVATE regression disk copy.
 *
 * /bin/userstr [all|CASE]
 * The default/all group EXCLUDES argv-ceiling and envp-ceiling. Run each
 * ceiling case in its own QEMU boot: the unfixed kernel can hang at EL1.
 * Every other named case can also be selected for an independent boot.
 * A child process contains chdir/chroot/pivot_root and exec side effects.
 * Temporary symlinks use the child's PID and are removed only if created.
 *
 * Contract: inaccessible strings -> EFAULT; 64 and 65 argv/envp entries and
 * a text of 32 KiB arrive as they are (where that ends: execargs). A crash,
 * signal, or a setup error is a failure, never a skip or pass.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#define PAGE_SIZE 4096u
#define USER_CEILING UINT64_C(0x8000000000)
#define ARG_PATTERN_LEN 8192u
#define ENV_PATTERN_LEN 6144u

static const char *self_path;

static int fail(const char *what)
{
    printf("USERSTR DETAIL %s errno=%d\n", what, errno);
    return 1;
}

static int expect_errno(long result, int error, const char *what)
{
    int observed = errno;
    if (result == -1 && observed == error) return 0;
    printf("USERSTR DETAIL %s result=%ld errno=%d expected=%d\n",
           what, result, observed, error);
    return 1;
}

/* Map one page followed by an actual hole. PROT_NONE would test a different
 * property: this kernel currently derives read permission independently. */
static char *page_before_hole(void)
{
    char *p = mmap(NULL, PAGE_SIZE * 2, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    if (munmap(p + PAGE_SIZE, PAGE_SIZE) != 0) {
        int saved = errno;
        munmap(p, PAGE_SIZE * 2);
        errno = saved;
        return NULL;
    }
    return p;
}

static char *bad_string(char **mapping)
{
    char *p = page_before_hole();
    if (p == NULL) return NULL;
    memset(p + PAGE_SIZE - 8, 'x', 8);
    *mapping = p;
    return p + PAGE_SIZE - 8;
}

static int path_fault(int which)
{
    char *mapping = NULL;
    char *bad = bad_string(&mapping);
    char linkpath[96];
    char *args[] = { (char *)self_path, (char *)"_unexpected-exec", NULL };
    char *env[] = { NULL };
    long rc;
    if (bad == NULL) return fail("path boundary mmap/munmap");
    if ((which == 2 || which == 3) && geteuid() != 0) {
        munmap(mapping, PAGE_SIZE);
        return fail("chroot/pivot_root test requires guest root");
    }
    snprintf(linkpath, sizeof linkpath, "/tmp/userstr-%ld-fault", (long)getpid());
    errno = 0;
    switch (which) {
    case 0: rc = syscall(SYS_chdir, bad); break;
    case 1: rc = syscall(SYS_execve, bad, args, env); break;
    case 2: rc = syscall(SYS_pivot_root, bad, "/tmp"); break;
    case 3: rc = syscall(SYS_chroot, bad); break;
    default: rc = syscall(SYS_symlinkat, bad, -100, linkpath); break;
    }
    int failed = expect_errno(rc, EFAULT, "path crossed unmapped page");
    if (which == 4 && rc == 0) unlink(linkpath);
    munmap(mapping, PAGE_SIZE);
    return failed;
}

static int chdir_fault(void) { return path_fault(0); }
static int execpath_fault(void) { return path_fault(1); }
static int pivot_fault(void) { return path_fault(2); }
static int chroot_fault(void) { return path_fault(3); }
static int symlink_fault(void) { return path_fault(4); }

static int resolveat_fault(void)
{
    char *mapping = NULL;
    char *bad = bad_string(&mapping);
    if (bad == NULL) return fail("openat boundary mmap/munmap");
    errno = 0;
    long rc = syscall(SYS_openat, -100, bad, O_RDONLY, 0);
    int failed = expect_errno(rc, EFAULT, "openat path crossed unmapped page");
    if (rc >= 0) close((int)rc);
    munmap(mapping, PAGE_SIZE);
    return failed;
}

static int protected_string(void)
{
    char *p = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return fail("PROT_NONE mmap");
    p[0] = '/'; p[1] = 0;
    if (mprotect(p, PAGE_SIZE, PROT_NONE) != 0) {
        munmap(p, PAGE_SIZE); return fail("PROT_NONE mprotect");
    }
    errno = 0;
    long rc = syscall(SYS_chdir, p);
    int failed = expect_errno(rc, EFAULT, "PROT_NONE path must be inaccessible");
    munmap(p, PAGE_SIZE);
    return failed;
}

static int path_capacity(void)
{
    static char path[PATH_MAX + 2]; /* PATH_MAX counts the zero at the end */
    for (size_t i = 0; i < sizeof(path) - 1; ++i) path[i] = '/';
    for (size_t n = PATH_MAX - 2; n <= PATH_MAX - 1; ++n) {
        path[n] = 0;
        errno = 0;
        if (syscall(SYS_chdir, path) != 0) return fail("fitting path rejected");
        path[n] = '/';
    }
    path[PATH_MAX] = 0;
    errno = 0;
    int failed = expect_errno(syscall(SYS_chdir, path), ENAMETOOLONG,
                              "overlong path must not truncate");
    errno = 0;
    long fd = syscall(SYS_openat, -100, path, O_RDONLY, 0);
    failed |= expect_errno(fd, ENAMETOOLONG, "overlong openat path must not truncate");
    if (fd >= 0) close((int)fd);
    return failed;
}

static int failed_exec_state(void)
{
    char before[256] = {}, after[256] = {};
    ssize_t bn = readlink("/proc/self/exe", before, sizeof(before) - 1);
    if (bn < 0) return fail("readlink before failed exec");
    before[bn] = 0;
    const char *bad = "/tmp/userstr-not-elf";
    int fd = open(bad, O_CREAT | O_TRUNC | O_WRONLY, 0755);
    if (fd < 0) return fail("create non-ELF");
    const char text[] = "ordinary text, no shebang\n";
    if (write(fd, text, sizeof(text) - 1) != (ssize_t)(sizeof(text) - 1)) {
        close(fd); unlink(bad); return fail("write non-ELF");
    }
    close(fd);
    chmod(bad, 0755);
    char *args[] = { (char *)bad, NULL };
    char *env[] = { NULL };
    errno = 0;
    long rc = syscall(SYS_execve, bad, args, env);
    int failed = expect_errno(rc, ENOEXEC, "non-ELF exec errno");
    ssize_t an = readlink("/proc/self/exe", after, sizeof(after) - 1);
    if (an < 0) failed |= fail("readlink after failed exec");
    else {
        after[an] = 0;
        if (strcmp(before, after) != 0) failed |= fail("failed exec changed /proc/self/exe");
    }
    unlink(bad);
    return failed;
}

static int exec_string_fault(int in_env, int at_ceiling)
{
    char *mapping = NULL;
    char *bad;
    if (at_ceiling) {
        void *wanted = (void *)(uintptr_t)(USER_CEILING - PAGE_SIZE);
        /* A hint, not MAP_FIXED: never replace an existing mapping. Index
         * honors a free hint; a different result is a visible setup failure. */
        mapping = mmap(wanted, PAGE_SIZE, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mapping == MAP_FAILED) return fail("highest user page mmap");
        if (mapping != wanted) {
            munmap(mapping, PAGE_SIZE);
            return fail("highest user page unavailable (hint moved)");
        }
        bad = mapping + PAGE_SIZE - 1;
        *bad = 'X';
    } else {
        bad = bad_string(&mapping);
        if (bad == NULL) return fail("exec boundary mmap/munmap");
    }
    char *args[] = { (char *)self_path, (char *)"_unexpected-exec", NULL, NULL };
    char *env[] = { NULL, NULL };
    if (in_env) env[0] = bad;
    else args[2] = bad;
    errno = 0;
    long rc = syscall(SYS_execve, self_path, args, env);
    int failed = expect_errno(rc, EFAULT, "exec string crossed user mapping");
    munmap(mapping, PAGE_SIZE);
    return failed;
}

static int argv_fault(void) { return exec_string_fault(0, 0); }
static int envp_fault(void) { return exec_string_fault(1, 0); }
static int argv_ceiling(void) { return exec_string_fault(0, 1); }
static int envp_ceiling(void) { return exec_string_fault(1, 1); }

static int nul_edge(void)
{
    char *mapping = page_before_hole();
    if (mapping == NULL) return fail("NUL boundary mmap/munmap");
    char *path = mapping + PAGE_SIZE - 2;
    path[0] = '/';
    path[1] = '\0';
    if (chdir(path) != 0) {
        munmap(mapping, PAGE_SIZE);
        return fail("valid chdir NUL at mapped-page end");
    }
    char linkpath[96], target[8];
    snprintf(linkpath, sizeof linkpath, "/tmp/userstr-%ld-edge", (long)getpid());
    if (symlink(path, linkpath) != 0) {
        munmap(mapping, PAGE_SIZE);
        return fail("valid symlink NUL at mapped-page end");
    }
    ssize_t n = readlink(linkpath, target, sizeof target);
    int failed = n != 1 || target[0] != '/';
    if (failed) fail("symlink target was not preserved");
    if (unlink(linkpath) != 0) failed = fail("temporary symlink cleanup");
    munmap(mapping, PAGE_SIZE);
    return failed;
}

/* The argv table contains two arguments plus NULL at the end of a mapping.
 * Validating a fixed 64-pointer range would incorrectly reject this case. */
static int short_vector_edge(void)
{
    char *mapping = page_before_hole();
    if (mapping == NULL) return fail("short vector mmap/munmap");
    char **args = (char **)(mapping + PAGE_SIZE - 3 * sizeof(char *));
    args[0] = (char *)self_path;
    args[1] = (char *)"_check-empty-env";
    args[2] = NULL;
    char *env[] = { NULL };
    execve(self_path, args, env);
    int saved = errno;
    munmap(mapping, PAGE_SIZE);
    errno = saved;
    return fail("valid short argv table at page end rejected");
}

static void pattern(char *s, size_t n, unsigned seed)
{
    for (size_t i = 0; i < n; ++i) s[i] = (char)('a' + (i + seed) % 26);
    s[n] = '\0';
}

static int pattern_ok(const char *s, size_t n, unsigned seed)
{
    if (s == NULL || strlen(s) != n) return 0;
    for (size_t i = 0; i < n; ++i)
        if (s[i] != (char)('a' + (i + seed) % 26)) return 0;
    return 1;
}

static int long_strings(void)
{
    char *arg = malloc(ARG_PATTERN_LEN + 1);
    const char prefix[] = "USERSTR_LONG=";
    char *envline = malloc(sizeof prefix + ENV_PATTERN_LEN);
    if (arg == NULL || envline == NULL) {
        free(arg); free(envline);
        return fail("long-string allocation");
    }
    pattern(arg, ARG_PATTERN_LEN, 3);
    memcpy(envline, prefix, sizeof prefix - 1);
    pattern(envline + sizeof prefix - 1, ENV_PATTERN_LEN, 11);
    char *args[] = { (char *)self_path, (char *)"_check-long", arg,
                     (char *)"tail-arg-marker", NULL };
    char *env[] = { envline, (char *)"USERSTR_TAIL=retained-after-long-env", NULL };
    execve(self_path, args, env);
    int saved = errno;
    free(arg); free(envline);
    errno = saved;
    return fail("valid long argv/envp exec rejected");
}

static int vector_count(int in_env, int count)
{
    char *args[67] = { NULL };
    char *env[66] = { NULL };
    char entries[65][32];
    args[0] = (char *)self_path;
    char mode[24];
    snprintf(mode, sizeof mode, "_check-%s%d", in_env ? "envc" : "argc", count);
    args[1] = mode;
    if (in_env) {
        for (int i = 0; i < count; ++i) {
            snprintf(entries[i], sizeof entries[i], "USERSTR_%02d=value-%02d", i, i);
            env[i] = entries[i];
        }
    } else {
        for (int i = 2; i < count; ++i) args[i] = (char *)"preserved";
    }
    errno = 0;
    syscall(SYS_execve, self_path, args, env);
    return fail("valid vector rejected");
}

static int argv64(void) { return vector_count(0, 64); }
static int envp64(void) { return vector_count(1, 64); }
static int argv65(void) { return vector_count(0, 65); }
static int envp65(void) { return vector_count(1, 65); }

static int stage_overflow(void)
{
    char *arg = malloc(32769);
    if (arg == NULL) return fail("stage-overflow allocation");
    pattern(arg, 32768, 7);
    char *args[] = { (char *)self_path, (char *)"_check-stage", arg, NULL };
    char *env[] = { NULL };
    errno = 0;
    syscall(SYS_execve, self_path, args, env);
    free(arg);
    return fail("valid argument of 32 KiB rejected");
}

static int env_count(void)
{
    int n = 0;
    while (environ[n] != NULL) ++n;
    return n;
}

static int receiver(int argc, char **argv)
{
    const char *mode = argv[1];
    if (strcmp(mode, "_unexpected-exec") == 0) {
        printf("USERSTR DETAIL exec unexpectedly succeeded argc=%d envc=%d\n",
               argc, env_count());
        return 91;
    }
    if (strcmp(mode, "_check-empty-env") == 0)
        return (argc == 2 && env_count() == 0) ? 0 : fail("short vector changed");
    if (strcmp(mode, "_check-long") == 0) {
        if (argc != 4 || !pattern_ok(argv[2], ARG_PATTERN_LEN, 3) ||
            strcmp(argv[3], "tail-arg-marker") != 0 || env_count() != 2 ||
            !pattern_ok(getenv("USERSTR_LONG"), ENV_PATTERN_LEN, 11) ||
            getenv("USERSTR_TAIL") == NULL ||
            strcmp(getenv("USERSTR_TAIL"), "retained-after-long-env") != 0)
            return fail("long argv/envp content or tail marker changed");
        return 0;
    }
    if (strcmp(mode, "_check-stage") == 0)
        return argc == 3 && pattern_ok(argv[2], 32768, 7) ? 0 : fail("argument of 32 KiB changed");
    if (strncmp(mode, "_check-argc", 11) == 0) {
        if (argc != atoi(mode + 11) || env_count() != 0) return fail("argument count changed");
        for (int i = 2; i < argc; ++i)
            if (strcmp(argv[i], "preserved") != 0) return fail("argument content changed");
        return 0;
    }
    if (strncmp(mode, "_check-envc", 11) == 0) {
        const int count = atoi(mode + 11);
        if (argc != 2 || env_count() != count) return fail("environment count changed");
        char expected[32];
        for (int i = 0; i < count; ++i) {
            snprintf(expected, sizeof expected, "USERSTR_%02d=value-%02d", i, i);
            if (strcmp(environ[i], expected) != 0) return fail("environment content changed");
        }
        return 0;
    }
    return fail("unknown internal receiver mode");
}

struct test_case { const char *name; int (*run)(void); int separate_boot; };
static const struct test_case cases[] = {
    { "chdir-fault", chdir_fault, 0 },
    { "execpath-fault", execpath_fault, 0 },
    { "pivot-fault", pivot_fault, 0 },
    { "chroot-fault", chroot_fault, 0 },
    { "symlink-fault", symlink_fault, 0 },
    { "resolveat-fault", resolveat_fault, 0 },
    { "protected-string", protected_string, 0 },
    { "path-capacity", path_capacity, 0 },
    { "failed-exec-state", failed_exec_state, 0 },
    { "argv-fault", argv_fault, 0 },
    { "envp-fault", envp_fault, 0 },
    { "nul-edge", nul_edge, 0 },
    { "short-vector", short_vector_edge, 0 },
    { "long", long_strings, 0 },
    { "argv64", argv64, 0 },
    { "envp64", envp64, 0 },
    { "argv65", argv65, 0 },
    { "envp65", envp65, 0 },
    { "stage-overflow", stage_overflow, 0 },
    { "argv-ceiling", argv_ceiling, 1 },
    { "envp-ceiling", envp_ceiling, 1 },
};

static int run_child(const struct test_case *test)
{
    printf("USERSTR CASE START %s\n", test->name);
    pid_t child = fork();
    if (child < 0) return fail("fork");
    if (child == 0) _exit(test->run());
    int status = 0;
    pid_t got;
    do { got = waitpid(child, &status, 0); } while (got < 0 && errno == EINTR);
    if (got != child) return fail("waitpid");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("USERSTR CASE FAIL %s status=%d\n", test->name, status);
        return 1;
    }
    printf("USERSTR CASE OK %s\n", test->name);
    return 0;
}

int main(int argc, char **argv)
{
    setbuf(stdout, NULL);
    self_path = argv[0];
    if (argc >= 2 && argv[1][0] == '_') return receiver(argc, argv);
    if (argc > 2 || self_path == NULL || strchr(self_path, '/') == NULL) {
        printf("USERSTR FAIL usage: /bin/userstr [all|CASE]\n");
        return 2;
    }
    const char *selected = argc == 2 ? argv[1] : "all";
    int all = strcmp(selected, "all") == 0;
    unsigned ran = 0;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (all ? cases[i].separate_boot : strcmp(selected, cases[i].name) != 0) continue;
        ++ran;
        if (run_child(&cases[i]) != 0) {
            printf("USERSTR FAIL %s\n", cases[i].name);
            return 1;
        }
    }
    if (ran == 0) {
        printf("USERSTR FAIL unknown case %s\n", selected);
        return 2;
    }
    printf("USERSTR PASS group=%s cases=%u%s\n", selected, ran,
           all ? " (ceiling cases require separate boots)" : "");
    return 0;
}
