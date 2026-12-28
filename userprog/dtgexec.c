/* execve() in a multi-threaded process (D batch: de-thread).
 * Linux v6.12 fs/exec.c de_thread / begin_new_exec: before the new image
 * starts, every other thread of the group is killed; when the caller is not
 * the group leader it takes over the leader's identity, so the new program
 * always runs as the process id -- getpid() == gettid() == the old tgid -- and
 * its old thread id no longer exists. The parent sees one process throughout:
 * no SIGCHLD and nothing to reap until the new program exits. A failed exec
 * leaves all threads running. A process that merely shares the address space
 * (CLONE_VM without CLONE_THREAD) is not part of the group.
 * The new image does not start before nothing is left of the other threads:
 * what one of them had for itself can be had again, and its number means nobody.
 * Leaving the old address space also follows kernel/fork.c mm_release: a tid
 * word registered with CLONE_CHILD_CLEARTID is zeroed and its futex woken when
 * somebody else still lives in that space, exactly as at exit.
 * https://github.com/torvalds/linux/blob/v6.12/fs/exec.c
 * https://github.com/torvalds/linux/blob/v6.12/kernel/fork.c
 *
 * The file is its own exec target: `dtgexec --helper REPORT_FD GO_FD CODE
 * [WAIT_PID RELEASE_FD]` reports who it is, optionally reaps a child, waits
 * for a byte on GO_FD and exits with CODE. `dtgexec --after REPORT_FD PATH TID`
 * takes the lock on PATH at once, if it is free, and says what it has found.
 * Every case runs in its own forked process under an external deadline. Raw
 * threads use a private clone trampoline and errno-free inline syscalls only.
 * Success marker: DTGEXEC PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long sc(long n, long a, long b, long c, long d, long e) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4)
                     : "memory", "cc");
    return x0;
}

long raw_clone(int (*fn)(void *), void *stack_top, unsigned long flags, void *arg,
               int *ptid, void *tls, int *ctid);
__asm__(".text\n"
        ".global raw_clone\n"
        ".type raw_clone,%function\n"
        "raw_clone:\n"
        "  and x1, x1, #-16\n"
        "  stp x0, x3, [x1, #-16]!\n"
        "  mov x0, x2\n"
        "  mov x2, x4\n"
        "  mov x3, x5\n"
        "  mov x4, x6\n"
        "  mov x8, #220\n"
        "  svc #0\n"
        "  cbz x0, 1f\n"
        "  ret\n"
        "1: mov x29, #0\n"
        "  ldp x1, x0, [sp], #16\n"
        "  blr x1\n"
        "  mov x8, #93\n"
        "  svc #0\n"
        "  brk #1\n");

#define THREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM)
#define SELF "/bin/dtgexec"

static void nap_ms(long ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000L};
    while (sc(SYS_nanosleep, (long)&t, (long)&t, 0, 0, 0) == -EINTR) {}
}
static long now_ms(void) {
    struct timespec t;
    sc(SYS_clock_gettime, CLOCK_MONOTONIC, (long)&t, 0, 0, 0);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}

static int g_wrong;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)
#define EXITED(st, code) (WIFEXITED(st) && WEXITSTATUS(st) == (code))

static char g_stack[2][32768] __attribute__((aligned(16)));
#define STACK_TOP(i) ((void *)(g_stack[i] + sizeof g_stack[i]))

struct report { long pid, tid, ppid, waited, wstatus; };

/* ---- the exec target ------------------------------------------------------ */
static int helper_main(int argc, char **argv) {
    if (argc < 5) return 80;
    const int report_fd = atoi(argv[2]), go_fd = atoi(argv[3]), code = atoi(argv[4]);
    struct report r = {sc(SYS_getpid, 0, 0, 0, 0, 0), sc(SYS_gettid, 0, 0, 0, 0, 0),
                       sc(SYS_getppid, 0, 0, 0, 0, 0), 0, 0};
    if (argc >= 7) {
        const int child = atoi(argv[5]), release_fd = atoi(argv[6]);
        int st = 0;
        write(release_fd, "G", 1);
        r.waited = sc(SYS_wait4, child, (long)&st, 0, 0, 0);
        r.wstatus = st;
    }
    if (write(report_fd, &r, sizeof r) != (ssize_t)sizeof r) return 81;
    char b;
    read(go_fd, &b, 1); /* a byte, or EOF when the observer is gone */
    return code;
}

/* The other one: is anything left of the program before? */
struct after { long lock, old_tid; };
static int after_main(char **argv) {
    struct after a;
    const long fd = sc(SYS_openat, AT_FDCWD, (long)argv[3], O_RDWR, 0, 0);
    a.lock = fd < 0 ? fd : sc(SYS_flock, fd, LOCK_EX | LOCK_NB, 0, 0, 0);
    a.old_tid = sc(SYS_tgkill, sc(SYS_getpid, 0, 0, 0, 0, 0), atoi(argv[4]), 0, 0, 0);
    return write(atoi(argv[2]), &a, sizeof a) == (ssize_t)sizeof a ? 0 : 81;
}

/* ---- exec plumbing shared by the cases ------------------------------------- */
static char g_arg[6][16];
static char *g_argv[8];
static char *g_envp[] = {NULL};
static void helper_args(int report_fd, int go_fd, int code, int wait_pid, int release_fd) {
    int n = 0;
    g_argv[n++] = (char *)"dtgexec";
    g_argv[n++] = (char *)"--helper";
    snprintf(g_arg[0], sizeof g_arg[0], "%d", report_fd); g_argv[n++] = g_arg[0];
    snprintf(g_arg[1], sizeof g_arg[1], "%d", go_fd);     g_argv[n++] = g_arg[1];
    snprintf(g_arg[2], sizeof g_arg[2], "%d", code);      g_argv[n++] = g_arg[2];
    if (wait_pid > 0) {
        snprintf(g_arg[3], sizeof g_arg[3], "%d", wait_pid);   g_argv[n++] = g_arg[3];
        snprintf(g_arg[4], sizeof g_arg[4], "%d", release_fd); g_argv[n++] = g_arg[4];
    }
    g_argv[n] = NULL;
}
static long exec_helper(void) {
    return sc(SYS_execve, (long)SELF, (long)g_argv, (long)g_envp, 0, 0);
}

static atomic_long g_beats;
static atomic_int g_beat_fd;
static int beater(void *arg) { /* proves this thread is still running */
    (void)arg;
    for (;;) {
        atomic_fetch_add(&g_beats, 1);
        const int fd = atomic_load(&g_beat_fd);
        if (fd >= 0) sc(SYS_write, fd, (long)"w", 1, 0, 0);
        nap_ms(5);
    }
    return 0;
}

static int read_report(int fd, struct report *r) {
    return read(fd, r, sizeof *r) == (ssize_t)sizeof *r;
}
static int reap_within(long pid, int *st, long ms) {
    const long deadline = now_ms() + ms;
    for (;;) {
        const long r = sc(SYS_wait4, pid, (long)st, WNOHANG | __WALL, 0, 0);
        if (r == pid) return 1;
        if (r < 0 && r != -EINTR) return 0;
        if (now_ms() > deadline) return 0;
        nap_ms(5);
    }
}
static void put_down(long pid) {
    int st;
    sc(SYS_kill, pid, SIGKILL, 0, 0, 0);
    sc(SYS_wait4, pid, (long)&st, __WALL, 0, 0);
}
static atomic_int g_chld;
static void on_chld(int sig) { (void)sig; atomic_fetch_add(&g_chld, 1); }
static void count_sigchld(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_chld;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sa, NULL);
}
/* Bytes arriving on a non-blocking pipe during `ms`, after discarding what is there. */
static long beats_during(int fd, long ms) {
    char buf[256];
    fcntl(fd, F_SETFL, O_NONBLOCK);
    while (read(fd, buf, sizeof buf) > 0) {}
    nap_ms(ms);
    long total = 0, n;
    while ((n = read(fd, buf, sizeof buf)) > 0) total += n;
    return total;
}

/* ---- 1. exec by the leader: the other threads are gone before it runs ------ */
static atomic_long *g_spin_word; /* in memory shared with the observer */
static int spinner(void *arg) { /* never enters the kernel */
    (void)arg;
    for (;;) atomic_fetch_add(g_spin_word, 1);
    return 0;
}
static int case_leader_exec(void) {
    count_sigchld();
    int rep[2], go[2], beat[2], cx[2];
    if (pipe(rep) || pipe(go) || pipe(beat) || pipe(cx)) return 2;
    fcntl(cx[1], F_SETFD, FD_CLOEXEC);
    atomic_long *spin = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (spin == MAP_FAILED) return 2;
    pid_t g = fork();
    if (g == 0) {
        close(rep[0]); close(go[1]); close(beat[0]); close(cx[0]);
        atomic_store(&g_beat_fd, beat[1]);
        g_spin_word = spin;
        helper_args(rep[1], go[0], 7, 0, 0);
        if (raw_clone(beater, STACK_TOP(0), THREAD_FLAGS, NULL, NULL, NULL, NULL) <= 0) _exit(90);
        if (raw_clone(spinner, STACK_TOP(1), THREAD_FLAGS, NULL, NULL, NULL, NULL) <= 0) _exit(90);
        nap_ms(30);
        exec_helper();
        _exit(91);
    }
    close(rep[1]); close(go[0]); close(beat[1]); close(cx[1]);
    struct report r;
    if (!read_report(rep[0], &r)) { CHECK(0, "the new program never reported"); put_down(g); return 1; }
    const long after = beats_during(beat[0], 200);
    const long s1 = atomic_load(spin);
    nap_ms(100);
    const long s2 = atomic_load(spin);
    /* The threads' descriptor table goes with them: a close-on-exec pipe end
     * that only the old program held reads end-of-file. */
    fcntl(cx[0], F_SETFL, O_NONBLOCK);
    int eof = 0;
    for (const long deadline = now_ms() + 2000; !eof && now_ms() < deadline; nap_ms(5)) {
        char b;
        eof = read(cx[0], &b, 1) == 0;
    }
    printf("    new program pid/tid=%ld/%ld (process %d); worker beats after exec: %ld; "
           "spinner %ld -> %ld; close-on-exec end closed: %d\n", r.pid, r.tid, g, after, s1, s2, eof);
    CHECK(r.pid == g && r.tid == g, "identity after exec by the leader");
    CHECK(after == 0, "a thread of the old program is still running");
    CHECK(s1 > 0 && s2 == s1, "a thread of the old program is still spinning");
    CHECK(eof, "a close-on-exec descriptor of the old program is still open");
    CHECK(atomic_load(&g_chld) == 0, "SIGCHLD before the new program exited");
    write(go[1], "G", 1);
    int st = 0;
    const int reaped = reap_within(g, &st, 3000);
    CHECK(reaped && EXITED(st, 7), "exit status of the new program: reaped=%d status=%x", reaped, st);
    if (!reaped) put_down(g);
    return g_wrong;
}

/* ---- 2/3. exec by a worker: it becomes the process ------------------------- */
static int g_tid_fd;
static int exec_thread(void *arg) {
    long tid = sc(SYS_gettid, 0, 0, 0, 0, 0);
    sc(SYS_write, g_tid_fd, (long)&tid, sizeof tid, 0, 0);
    if (arg != NULL) nap_ms(60); /* let the leader finish exiting first */
    exec_helper();
    sc(SYS_exit_group, 92, 0, 0, 0, 0);
    return 0;
}
static int worker_exec(int leader_exits_first) {
    count_sigchld();
    int rep[2], go[2], tidp[2], hold[2];
    if (pipe(rep) || pipe(go) || pipe(tidp) || pipe(hold)) return 2;
    pid_t g = fork();
    if (g == 0) {
        close(rep[0]); close(go[1]); close(tidp[0]); close(hold[1]);
        g_tid_fd = tidp[1];
        helper_args(rep[1], go[0], 7, 0, 0);
        if (raw_clone(exec_thread, STACK_TOP(0), THREAD_FLAGS, leader_exits_first ? (void *)1 : NULL,
                      NULL, NULL, NULL) <= 0) _exit(90);
        if (leader_exits_first) sc(SYS_exit, 0, 0, 0, 0, 0); /* the leader alone */
        char b;
        sc(SYS_read, hold[0], (long)&b, 1, 0, 0); /* parked until the exec removes it */
        sc(SYS_exit_group, 93, 0, 0, 0, 0);
    }
    close(rep[1]); close(go[0]); close(tidp[1]); close(hold[0]);
    long wt = 0;
    struct report r;
    if (read(tidp[0], &wt, sizeof wt) != (ssize_t)sizeof wt || !read_report(rep[0], &r)) {
        CHECK(0, "the new program never reported");
        close(hold[1]);
        put_down(g);
        return 1;
    }
    const long old_tid = sc(SYS_tgkill, g, wt, 0, 0, 0), as_pid = sc(SYS_tgkill, g, g, 0, 0, 0);
    int st = 0;
    const long early = sc(SYS_wait4, g, (long)&st, WNOHANG, 0, 0);
    printf("    worker tid %ld exec'd: new program pid/tid=%ld/%ld (process %d); old tid probe %ld\n",
           wt, r.pid, r.tid, g, old_tid);
    CHECK(wt != g, "the worker had the process id as its tid");
    CHECK(r.pid == g && r.tid == g, "the new program is not the process: pid/tid %ld/%ld", r.pid, r.tid);
    CHECK(old_tid == -ESRCH, "the worker's old tid still exists");
    CHECK(as_pid == 0, "the process id is not a thread of the process");
    CHECK(early == 0 && atomic_load(&g_chld) == 0, "the parent saw an exit before the new program ended");
    write(go[1], "G", 1);
    const int reaped = early == 0 && reap_within(g, &st, 3000);
    CHECK(reaped && EXITED(st, 7), "exit status of the new program: reaped=%d status=%x", reaped, st);
    nap_ms(50);
    CHECK(atomic_load(&g_chld) == 1, "SIGCHLD count %d, want 1", atomic_load(&g_chld));
    close(hold[1]);
    if (!reaped && early == 0) put_down(g);
    return g_wrong;
}
static int case_worker_exec(void) { return worker_exec(0); }
static int case_worker_exec_leader_gone(void) { return worker_exec(1); }

/* ---- 4. a failed exec changes nothing --------------------------------------- */
static int case_failed_exec(void) {
    atomic_store(&g_beat_fd, -1);
    if (raw_clone(beater, STACK_TOP(0), THREAD_FLAGS, NULL, NULL, NULL, NULL) <= 0) return 2;
    helper_args(0, 0, 0, 0, 0);
    const long pid = sc(SYS_getpid, 0, 0, 0, 0, 0);
    const long r1 = sc(SYS_execve, (long)"/no/such/program", (long)g_argv, (long)g_envp, 0, 0);
    const long r2 = sc(SYS_execve, (long)"/etc", (long)g_argv, (long)g_envp, 0, 0);
    const long b1 = atomic_load(&g_beats);
    nap_ms(100);
    const long b2 = atomic_load(&g_beats);
    printf("    execve results %ld, %ld; worker beats %ld -> %ld\n", r1, r2, b1, b2);
    CHECK(r1 == -ENOENT, "exec of a missing file returned %ld", r1);
    CHECK(r2 < 0, "exec of a directory succeeded");
    CHECK(b2 > b1, "a failed exec stopped the other thread");
    CHECK(sc(SYS_getpid, 0, 0, 0, 0, 0) == pid && sc(SYS_gettid, 0, 0, 0, 0, 0) == pid, "identity changed");
    return g_wrong;
}

/* ---- 5. children of the killed threads belong to the new program ------------ */
static atomic_long g_child;
static int g_child_rel;
static int forking_thread(void *arg) {
    (void)arg;
    const long c = sc(SYS_clone, SIGCHLD, 0, 0, 0, 0);
    if (c == 0) {
        char b;
        sc(SYS_read, g_child_rel, (long)&b, 1, 0, 0);
        sc(SYS_exit_group, 9, 0, 0, 0, 0);
    }
    atomic_store(&g_child, c);
    for (;;) nap_ms(5);
    return 0;
}
static int case_children_follow(void) {
    int rep[2], go[2], rel[2];
    if (pipe(rep) || pipe(go) || pipe(rel)) return 2;
    pid_t g = fork();
    if (g == 0) {
        close(rep[0]); close(go[1]);
        g_child_rel = rel[0];
        if (raw_clone(forking_thread, STACK_TOP(0), THREAD_FLAGS, NULL, NULL, NULL, NULL) <= 0) _exit(90);
        const long deadline = now_ms() + 3000;
        while (atomic_load(&g_child) == 0 && now_ms() < deadline) nap_ms(2);
        if (atomic_load(&g_child) <= 0) _exit(94);
        helper_args(rep[1], go[0], 7, (int)atomic_load(&g_child), rel[1]);
        exec_helper();
        _exit(91);
    }
    close(rep[1]); close(go[0]); close(rel[0]); close(rel[1]);
    struct report r;
    if (!read_report(rep[0], &r)) { CHECK(0, "the new program never reported"); put_down(g); return 1; }
    printf("    new program reaped child %ld with status %lx\n", r.waited, r.wstatus);
    CHECK(r.waited > 0 && EXITED((int)r.wstatus, 9), "a killed thread's child was lost to the new program");
    write(go[1], "G", 1);
    int st = 0;
    const int reaped = reap_within(g, &st, 3000);
    CHECK(reaped && EXITED(st, 7), "exit status: reaped=%d status=%x", reaped, st);
    if (!reaped) put_down(g);
    return g_wrong;
}

/* ---- 6. a CLONE_VM process of its own execs without touching its creator ---- */
static int vm_exec_child(void *arg) {
    (void)arg;
    exec_helper();
    sc(SYS_exit_group, 95, 0, 0, 0, 0);
    return 0;
}
static int case_vm_sharer_exec(void) {
    int rep[2], go[2];
    if (pipe(rep) || pipe(go)) return 2;
    atomic_store(&g_beat_fd, -1);
    if (raw_clone(beater, STACK_TOP(0), THREAD_FLAGS, NULL, NULL, NULL, NULL) <= 0) return 2;
    helper_args(rep[1], go[0], 7, 0, 0);
    const long me = sc(SYS_getpid, 0, 0, 0, 0, 0);
    const long q = raw_clone(vm_exec_child, STACK_TOP(1), CLONE_VM | SIGCHLD, NULL, NULL, NULL, NULL);
    if (q <= 0) { CHECK(0, "clone returned %ld", q); return 1; }
    struct report r;
    if (!read_report(rep[0], &r)) { CHECK(0, "the new program never reported"); return 1; }
    const long b1 = atomic_load(&g_beats);
    nap_ms(100);
    const long b2 = atomic_load(&g_beats);
    printf("    sharer %ld exec'd as pid/tid/ppid=%ld/%ld/%ld; creator beats %ld -> %ld\n", q, r.pid,
           r.tid, r.ppid, b1, b2);
    CHECK(r.pid == q && r.tid == q && r.ppid == me, "identity of the exec'd sharer");
    CHECK(b2 > b1, "the sharer's exec stopped a thread of its creator");
    CHECK(sc(SYS_getpid, 0, 0, 0, 0, 0) == me, "the creator's identity changed");
    write(go[1], "G", 1);
    int st = 0;
    const long w = sc(SYS_wait4, q, (long)&st, 0, 0, 0);
    CHECK(w == q && EXITED(st, 7), "wait for the sharer: %ld status=%x", w, st);
    return g_wrong;
}

/* ---- 7. leaving the address space clears the registered tid word ----------- */
static atomic_int g_ctid;
static int vm_exec_later(void *arg) {
    (void)arg;
    nap_ms(150); /* the creator is waiting on the word by then */
    exec_helper();
    sc(SYS_exit_group, 95, 0, 0, 0, 0);
    return 0;
}
static int case_exec_clears_tid_word(void) {
    long w = -1;
    int word = -1;
    for (int attempt = 0; attempt < 3 && w != 0 && !g_wrong; ++attempt) {
        int rep[2], go[2];
        if (pipe(rep) || pipe(go)) return 2;
        helper_args(rep[1], go[0], 7, 0, 0);
        atomic_store(&g_ctid, -1);
        const long q = raw_clone(vm_exec_later, STACK_TOP(1),
                                 CLONE_VM | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID | SIGCHLD, NULL,
                                 NULL, NULL, (int *)&g_ctid);
        if (q <= 0) { CHECK(0, "clone returned %ld", q); return 1; }
        for (const long deadline = now_ms() + 1000; atomic_load(&g_ctid) != q && now_ms() < deadline;) {}
        const int set = atomic_load(&g_ctid);
        struct timespec to = {3, 0};
        do w = sc(SYS_futex, (long)&g_ctid, 0 /*FUTEX_WAIT*/, q, (long)&to, 0); while (w == -EINTR);
        word = atomic_load(&g_ctid);
        struct report r;
        const int reported = read_report(rep[0], &r);
        printf("    process %ld: tid word set to %d; futex wait returned %ld; word after exec %d\n", q,
               set, w, word);
        CHECK(set == q, "CLONE_CHILD_SETTID stored %d", set);
        CHECK(reported && r.pid == q && r.tid == q, "the exec'd process never reported as %ld", q);
        CHECK(word == 0, "the tid word still holds %d after the exec", word);
        CHECK(w == 0 || w == -EAGAIN, "no wake on the tid word: futex wait returned %ld", w);
        write(go[1], "G", 1);
        int st = 0;
        const long reaped = sc(SYS_wait4, q, (long)&st, 0, 0, 0);
        CHECK(reaped == q && EXITED(st, 7), "wait for the exec'd process: %ld status=%x", reaped, st);
        close(rep[0]); close(rep[1]); close(go[0]); close(go[1]);
    }
    CHECK(w == 0, "the exec never woke a waiter on the tid word (last result %ld)", w);
    return g_wrong;
}

/* ---- 8/9. nothing is left of them when it begins ------------------------------ */
/* A thread with a descriptor table of its own: thousands of files, and behind all of
 * them one with a lock that nobody else has. It takes a while to close them all. On a
 * CPU of its own it does so itself, after the exec has ended it: a new program that
 * begins before that finds the lock taken, and the number still there. */
enum { MANY = 3500, ROUNDS = 8 };
static const char g_lock_path[] = "/tmp/dtgexec-lock";
static atomic_int g_holds;
static int holder(void *arg) {
    (void)arg;
    long fd;
    do fd = sc(SYS_openat, AT_FDCWD, (long)"/dev/null", O_RDONLY, 0, 0);
    while (fd >= 0 && fd < MANY);
    if (fd >= 0) fd = sc(SYS_openat, AT_FDCWD, (long)g_lock_path, O_RDWR | O_CREAT, 0644, 0);
    atomic_store(&g_holds, fd < 0 ? (int)fd : sc(SYS_flock, fd, LOCK_EX | LOCK_NB, 0, 0, 0) == 0 ? 1 : -1);
    for (;;) atomic_fetch_add(&g_beats, 1);
    return 0;
}
static void digits(char *to, long n) { /* (a raw thread has no libc) */
    char at[24];
    int k = 0;
    do at[k++] = (char)('0' + n % 10);
    while ((n /= 10) != 0);
    while (k > 0) *to++ = at[--k];
    *to = 0;
}
static int execs_after(void *arg) { /* `arg`: the thread whose number is asked for; NULL: this one */
    while (atomic_load(&g_holds) == 0) nap_ms(1);
    if (atomic_load(&g_holds) != 1) sc(SYS_exit_group, 94, 0, 0, 0, 0);
    nap_ms(2); /* it runs in user mode, on a CPU of its own if there is one */
    digits(g_arg[1], arg != NULL ? *(int *)arg : sc(SYS_gettid, 0, 0, 0, 0, 0));
    exec_helper();
    sc(SYS_exit_group, 92, 0, 0, 0, 0);
    return 0;
}
static int nothing_left(int by_worker) {
    int free_lock = 0, free_number = 0, done = 0;
    for (int round = 0; round < ROUNDS; ++round) {
        int rep[2], st = 0;
        if (pipe(rep)) return 2;
        const pid_t g = fork();
        if (g == 0) {
            const struct rlimit many = {4096, 4096};
            static int tid;
            close(rep[0]);
            alarm(30);
            if (setrlimit(RLIMIT_NOFILE, &many)) _exit(95);
            snprintf(g_arg[0], sizeof g_arg[0], "%d", rep[1]);
            g_argv[0] = (char *)"dtgexec"; g_argv[1] = (char *)"--after"; g_argv[2] = g_arg[0];
            g_argv[3] = (char *)g_lock_path; g_argv[4] = g_arg[1]; g_argv[5] = NULL;
            if (raw_clone(by_worker ? execs_after : holder, STACK_TOP(0), (THREAD_FLAGS & ~CLONE_FILES) | CLONE_PARENT_SETTID, NULL, &tid, NULL, NULL) <= 0) _exit(90);
            _exit(by_worker ? holder(NULL) : execs_after(&tid));
        }
        close(rep[1]);
        struct after a = {-1, -1};
        const int said = read(rep[0], &a, sizeof a) == (ssize_t)sizeof a;
        close(rep[0]);
        waitpid(g, &st, 0);
        if (!said || !EXITED(st, 0)) { CHECK(0, "round %d: the new program said nothing, status %#x", round, st); break; }
        ++done;
        free_lock += a.lock == 0;
        free_number += a.old_tid == -ESRCH;
        if (a.lock != 0 && a.lock != -EAGAIN) CHECK(0, "round %d: flock() returned %ld", round, a.lock);
    }
    unlink(g_lock_path);
    printf("    %d new programs: the lock of a thread before was free for %d, and its number for %d\n", done, free_lock, free_number);
    CHECK(done == ROUNDS && free_lock == done && free_number == done, "a new program has begun, and something of the old one was there still");
    return g_wrong;
}
static int case_nothing_left(void) { return nothing_left(0); }
static int case_nothing_left_worker(void) { return nothing_left(1); }

struct tcase { const char *name; int (*run)(void); };
static int run_case(const struct tcase *t) {
    pid_t c = fork();
    if (c < 0) return 1;
    if (c == 0) {
        const int r = t->run();
        sc(SYS_exit_group, r, 0, 0, 0, 0);
    }
    const long deadline = now_ms() + 20000;
    int st = 0;
    for (;;) {
        const long r = sc(SYS_wait4, c, (long)&st, WNOHANG, 0, 0);
        if (r == c) break;
        if (r < 0 && r != -EINTR) { st = 0xdead00; break; }
        if (now_ms() > deadline) {
            sc(SYS_kill, c, SIGKILL, 0, 0, 0);
            sc(SYS_wait4, c, (long)&st, 0, 0, 0);
            st = 0xdead01; /* case hung */
            break;
        }
        nap_ms(10);
    }
    const int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0 && st != 0xdead00 && st != 0xdead01;
    printf("  %s: %s status=%x\n", t->name, ok ? "ok" : "WRONG", st);
    return !ok;
}

int main(int argc, char **argv) {
    if (argc >= 5 && strcmp(argv[1], "--after") == 0) return after_main(argv);
    if (argc >= 2 && strcmp(argv[1], "--helper") == 0) return helper_main(argc, argv);
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct tcase cases[] = {
        {"exec by the leader ends the other threads", case_leader_exec},
        {"exec by a worker: the new program is the process", case_worker_exec},
        {"exec by a worker after the leader exited", case_worker_exec_leader_gone},
        {"a failed exec leaves every thread running", case_failed_exec},
        {"children of the ended threads follow the new program", case_children_follow},
        {"a CLONE_VM process execs without touching its creator", case_vm_sharer_exec},
        {"exec clears the tid word in the address space it leaves", case_exec_clears_tid_word},
        {"nothing is left of the other threads when it begins", case_nothing_left},
        {"exec by a worker: nothing is left of the leader", case_nothing_left_worker},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("DTGEXEC %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
