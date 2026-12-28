/* Thread exit, process exit and group-wide child waits.
 * Linux v6.12: kernel/exit.c do_exit / synchronize_group_exit / exit_notify /
 * find_new_reaper / wait_consider_task (delay_group_leader) / eligible_child /
 * __do_wait (__WNOTHREAD), kernel/signal.c complete_signal / do_notify_parent.
 * https://github.com/torvalds/linux/blob/v6.12/kernel/exit.c
 * https://github.com/torvalds/linux/blob/v6.12/kernel/signal.c
 *
 * Every case runs in its own forked process under an external deadline.
 * Threads are raw CLONE_THREAD clones made with a private trampoline (current
 * musl rejects CLONE_THREAD in clone(3), and a raw SYS_exit from a pthread
 * would bypass musl's own exit protocol). A raw thread shares its creator's
 * TLS pointer, so it only issues errno-free inline syscalls and never calls
 * libc. Ordering uses pipes; the only timed checks are "has not happened yet".
 * Not covered here (later D steps): shared pending, a stop signal aimed at a
 * single thread, exec de-thread, ptrace of threads, PID-namespace views,
 * /proc task trees.
 * Success marker: DTGEXIT PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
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

/* x0=fn x1=stack_top x2=flags x3=arg x4=ptid x5=tls x6=ctid. The child runs
 * fn(arg) on the new stack and leaves through a raw SYS_exit(fn's result). */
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

#define THREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | \
                      CLONE_SYSVSEM | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID)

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

static char g_stack[3][32768] __attribute__((aligned(16)));
#define STACK_TOP(i) ((void *)(g_stack[i] + sizeof g_stack[i]))

static long start_thread(int (*fn)(void *), void *arg, atomic_int *tidword, int stack) {
    atomic_store(tidword, -1);
    return raw_clone(fn, STACK_TOP(stack), THREAD_FLAGS, arg, (int *)tidword, 0, (int *)tidword);
}
static int thread_gone(atomic_int *tidword, long ms) {
    const long deadline = now_ms() + ms;
    while (atomic_load(tidword) != 0 && now_ms() < deadline) nap_ms(2);
    return atomic_load(tidword) == 0;
}
/* Reap `pid` within `ms`; 1 = reaped (status in *st), 0 = still there. */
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
static void put_down(long pid) { /* cleanup for a process that outlived its case */
    int st;
    sc(SYS_kill, pid, SIGKILL, 0, 0, 0);
    sc(SYS_wait4, pid, (long)&st, __WALL, 0, 0);
}

static atomic_int g_chld, g_usr2;
static void on_chld(int sig) { (void)sig; atomic_fetch_add(&g_chld, 1); }
static void on_usr2(int sig) { (void)sig; atomic_fetch_add(&g_usr2, 1); }
static void count_signal(int sig, void (*fn)(int)) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = fn;
    sa.sa_flags = SA_RESTART;
    sigaction(sig, &sa, NULL);
}

static int ret9(void *arg) { (void)arg; return 9; }
static atomic_int g_done;
static int idle_until_done(void *arg) {
    (void)arg;
    while (!atomic_load(&g_done)) nap_ms(5);
    return 0;
}
/* Park in a read that only an outside byte or EOF ends, then leave the process. */
static int hold_then_exit_group(void *arg) {
    char b;
    sc(SYS_read, *(int *)arg, (long)&b, 1, 0, 0);
    sc(SYS_exit_group, 98, 0, 0, 0, 0);
    return 0;
}

/* ---- 1. a raw SYS_exit ends one thread, silently -------------------------- */
static int case_thread_exit_private(void) {
    count_signal(SIGCHLD, on_chld);
    const long pid = sc(SYS_getpid, 0, 0, 0, 0, 0);
    atomic_int tw;
    const long t = start_thread(ret9, NULL, &tw, 0);
    if (t <= 0) { CHECK(0, "thread clone returned %ld", t); return 1; }
    CHECK(thread_gone(&tw, 3000), "CHILD_CLEARTID never cleared the tid word");
    nap_ms(50);
    const long w = sc(SYS_wait4, -1, 0, WNOHANG | __WALL, 0, 0);
    printf("    thread=%ld wait4(-1)=%ld SIGCHLD=%d\n", t, w, atomic_load(&g_chld));
    CHECK(atomic_load(&g_chld) == 0, "thread exit raised SIGCHLD");
    CHECK(w == -ECHILD, "a finished thread was waitable: wait4=%ld", w);
    CHECK(sc(SYS_getpid, 0, 0, 0, 0, 0) == pid, "process identity changed");
    CHECK(sc(SYS_tgkill, pid, t, 0, 0, 0) == -ESRCH, "an exited thread is still addressable");
    return g_wrong;
}

/* ---- 2. exit_group from a worker ends the process with that status -------- */
static int do_exit_group42(void *arg) { (void)arg; sc(SYS_exit_group, 42, 0, 0, 0, 0); return 0; }
static int case_worker_exit_group(void) {
    int hold[2];
    if (pipe(hold) != 0) return 2;
    pid_t g = fork();
    if (g == 0) {
        close(hold[1]);
        atomic_int tw;
        start_thread(do_exit_group42, NULL, &tw, 0);
        char b;
        sc(SYS_read, hold[0], (long)&b, 1, 0, 0);
        sc(SYS_exit_group, 99, 0, 0, 0, 0);
    }
    close(hold[0]);
    int st = 0;
    const int reaped = reap_within(g, &st, 3000);
    printf("    reaped=%d status=%x\n", reaped, st);
    CHECK(reaped && EXITED(st, 42), "want exit status 42 from the worker's exit_group");
    close(hold[1]);
    if (!reaped) put_down(g);
    return g_wrong;
}

/* ---- 3. the leader may exit first; the process lives until its last thread - */
static int release_then_ret5(void *arg) {
    char b;
    sc(SYS_read, *(int *)arg, (long)&b, 1, 0, 0);
    return 5;
}
static int case_leader_exits_first(void) {
    count_signal(SIGCHLD, on_chld);
    int note[2], rel[2];
    if (pipe(note) || pipe(rel)) return 2;
    pid_t g = fork();
    if (g == 0) {
        close(note[0]);
        close(rel[1]);
        atomic_int tw;
        if (start_thread(release_then_ret5, &rel[0], &tw, 0) <= 0) sc(SYS_exit_group, 97, 0, 0, 0, 0);
        sc(SYS_write, note[1], (long)"L", 1, 0, 0);
        sc(SYS_exit, 3, 0, 0, 0, 0); /* the leader alone; not exit_group */
    }
    close(note[1]);
    close(rel[0]);
    char b = 0;
    if (read(note[0], &b, 1) != 1) { CHECK(0, "leader never reported"); put_down(g); return 1; }
    nap_ms(200); /* the leader's exit follows its note immediately */
    int st = 0;
    const long early = sc(SYS_wait4, g, (long)&st, WNOHANG, 0, 0);
    printf("    after leader exit: wait4(WNOHANG)=%ld status=%x SIGCHLD=%d\n", early, st,
           atomic_load(&g_chld));
    CHECK(early == 0, "process reaped while a thread was alive");
    CHECK(atomic_load(&g_chld) == 0, "SIGCHLD before the last thread left");
    if (early == 0) {
        CHECK(sc(SYS_kill, g, 0, 0, 0, 0) == 0, "kill(pid, 0) lost the process");
        write(rel[1], "G", 1);
        const int reaped = reap_within(g, &st, 3000);
        printf("    after last thread: reaped=%d status=%x\n", reaped, st);
        CHECK(reaped && EXITED(st, 5), "want the last thread's exit status 5");
        nap_ms(50);
        CHECK(atomic_load(&g_chld) == 1, "SIGCHLD count %d, want 1", atomic_load(&g_chld));
        CHECK(sc(SYS_kill, g, 0, 0, 0, 0) == -ESRCH, "reaped process still addressable");
        if (!reaped) put_down(g);
    } else {
        write(rel[1], "G", 1);
    }
    return g_wrong;
}

/* ---- 4-6. children belong to the process, not to the creating thread ------ */
struct forker {
    atomic_long child, own_nothread;
    int exit_first, code, rel_fd;
};
static int forker_thread(void *arg) {
    struct forker *f = arg;
    const long c = sc(SYS_clone, SIGCHLD, 0, 0, 0, 0);
    if (c == 0) {
        char b;
        sc(SYS_read, f->rel_fd, (long)&b, 1, 0, 0);
        sc(SYS_exit_group, f->code, 0, 0, 0, 0);
    }
    if (c > 0)
        atomic_store(&f->own_nothread, sc(SYS_wait4, c, 0, WNOHANG | __WNOTHREAD, 0, 0));
    atomic_store(&f->child, c);
    if (!f->exit_first) while (!atomic_load(&g_done)) nap_ms(5);
    return 0;
}
static long wait_forked(struct forker *f) {
    const long deadline = now_ms() + 3000;
    while (atomic_load(&f->child) == 0 && now_ms() < deadline) nap_ms(2);
    return atomic_load(&f->child);
}
static int case_sibling_waits(void) {
    int rel[2];
    if (pipe(rel) != 0) return 2;
    struct forker f;
    memset(&f, 0, sizeof f);
    f.code = 23;
    f.rel_fd = rel[0];
    atomic_int tw;
    if (start_thread(forker_thread, &f, &tw, 0) <= 0) return 2;
    const long c = wait_forked(&f);
    if (c <= 0) { CHECK(0, "worker fork returned %ld", c); atomic_store(&g_done, 1); return 1; }
    int st = 0;
    const long peek = sc(SYS_wait4, c, (long)&st, WNOHANG, 0, 0);
    CHECK(peek == 0, "a sibling thread's live child: wait4(WNOHANG)=%ld, want 0", peek);
    write(rel[1], "G", 1);
    const long w = peek == 0 ? sc(SYS_wait4, c, (long)&st, 0, 0, 0) : peek;
    printf("    sibling-thread child=%ld wait=%ld status=%x\n", c, w, st);
    CHECK(w == c && EXITED(st, 23), "blocking wait for a sibling thread's child");
    atomic_store(&g_done, 1);
    CHECK(thread_gone(&tw, 3000), "worker did not finish");
    return g_wrong;
}
static int case_creator_exits(void) {
    int rel[2];
    if (pipe(rel) != 0) return 2;
    struct forker f;
    memset(&f, 0, sizeof f);
    f.code = 24;
    f.rel_fd = rel[0];
    f.exit_first = 1;
    atomic_int tw;
    if (start_thread(forker_thread, &f, &tw, 0) <= 0) return 2;
    const long c = wait_forked(&f);
    if (c <= 0) { CHECK(0, "worker fork returned %ld", c); return 1; }
    CHECK(thread_gone(&tw, 3000), "creating thread did not exit");
    nap_ms(20);
    int st = 0;
    const long peek = sc(SYS_wait4, c, (long)&st, WNOHANG, 0, 0);
    CHECK(peek == 0, "child lost when its creating thread exited: wait4(WNOHANG)=%ld", peek);
    write(rel[1], "G", 1);
    const long w = peek == 0 ? sc(SYS_wait4, c, (long)&st, 0, 0, 0) : peek;
    printf("    orphaned-in-group child=%ld wait=%ld status=%x\n", c, w, st);
    CHECK(w == c && EXITED(st, 24), "wait after the creating thread exited");
    return g_wrong;
}
static int case_wnothread(void) {
    int rel[2];
    if (pipe(rel) != 0) return 2;
    struct forker f;
    memset(&f, 0, sizeof f);
    f.code = 25;
    f.rel_fd = rel[0];
    atomic_store(&f.own_nothread, 12345);
    atomic_int tw;
    if (start_thread(forker_thread, &f, &tw, 0) <= 0) return 2;
    const long c = wait_forked(&f);
    if (c <= 0) { CHECK(0, "worker fork returned %ld", c); atomic_store(&g_done, 1); return 1; }
    int st = 0;
    const long mine = sc(SYS_wait4, c, (long)&st, WNOHANG | __WNOTHREAD, 0, 0);
    const long any = sc(SYS_wait4, c, (long)&st, WNOHANG, 0, 0);
    printf("    __WNOTHREAD: other thread=%ld creator=%ld; without it=%ld\n", mine,
           atomic_load(&f.own_nothread), any);
    CHECK(mine == -ECHILD, "__WNOTHREAD saw another thread's child");
    CHECK(atomic_load(&f.own_nothread) == 0, "__WNOTHREAD hid the creator's own child");
    CHECK(any == 0, "without __WNOTHREAD the child must be visible");
    write(rel[1], "G", 1);
    const long w = any == 0 ? sc(SYS_wait4, c, (long)&st, 0, 0, 0) : any;
    CHECK(w == c && EXITED(st, 25), "final wait=%ld status=%x", w, st);
    atomic_store(&g_done, 1);
    CHECK(thread_gone(&tw, 3000), "worker did not finish");
    return g_wrong;
}

/* ---- 7. two threads wait for one child: exactly one consumes it ----------- */
struct waiter { long pid; atomic_long result; atomic_int status; };
static int waiter_thread(void *arg) {
    struct waiter *w = arg;
    int st = 0;
    const long r = sc(SYS_wait4, w->pid, (long)&st, 0, 0, 0);
    atomic_store(&w->status, st);
    atomic_store(&w->result, r);
    return 0;
}
static int case_two_waiters(void) {
    int rel[2];
    if (pipe(rel) != 0) return 2;
    pid_t c = fork();
    if (c == 0) {
        char b;
        close(rel[1]);
        sc(SYS_read, rel[0], (long)&b, 1, 0, 0);
        sc(SYS_exit_group, 26, 0, 0, 0, 0);
    }
    close(rel[0]);
    struct waiter w[2];
    atomic_int tw[2];
    for (int i = 0; i < 2; ++i) {
        w[i].pid = c;
        atomic_store(&w[i].result, 12345);
        atomic_store(&w[i].status, 0);
        if (start_thread(waiter_thread, &w[i], &tw[i], i) <= 0) return 2;
    }
    nap_ms(150);
    CHECK(atomic_load(&w[0].result) == 12345 && atomic_load(&w[1].result) == 12345,
          "a waiter returned before the child exited: %ld %ld", atomic_load(&w[0].result),
          atomic_load(&w[1].result));
    write(rel[1], "G", 1);
    CHECK(thread_gone(&tw[0], 4000) && thread_gone(&tw[1], 4000), "a waiter never returned");
    const long r0 = atomic_load(&w[0].result), r1 = atomic_load(&w[1].result);
    printf("    child=%d waiters returned %ld (status %x) and %ld (status %x)\n", c, r0,
           atomic_load(&w[0].status), r1, atomic_load(&w[1].status));
    const int a = r0 == c && r1 == -ECHILD && EXITED(atomic_load(&w[0].status), 26);
    const int b = r1 == c && r0 == -ECHILD && EXITED(atomic_load(&w[1].status), 26);
    CHECK(a || b, "want exactly one waiter to get the child and the other ECHILD");
    CHECK(sc(SYS_wait4, c, 0, WNOHANG, 0, 0) == -ECHILD, "child was not consumed");
    close(rel[1]);
    return g_wrong;
}

/* ---- 8. one SIGCHLD per child process, none per thread -------------------- */
static int case_sigchld_once(void) {
    count_signal(SIGCHLD, on_chld);
    atomic_int tw[2];
    for (int i = 0; i < 2; ++i)
        if (start_thread(idle_until_done, NULL, &tw[i], i) <= 0) return 2;
    pid_t c = fork();
    if (c == 0) sc(SYS_exit_group, 27, 0, 0, 0, 0);
    const long deadline = now_ms() + 3000;
    while (atomic_load(&g_chld) == 0 && now_ms() < deadline) nap_ms(2);
    nap_ms(100);
    CHECK(atomic_load(&g_chld) == 1, "child exit: SIGCHLD count %d, want 1", atomic_load(&g_chld));
    int st = 0;
    const long w = sc(SYS_wait4, c, (long)&st, 0, 0, 0);
    CHECK(w == c && EXITED(st, 27), "wait=%ld status=%x", w, st);
    atomic_store(&g_done, 1);
    CHECK(thread_gone(&tw[0], 3000) && thread_gone(&tw[1], 3000), "workers did not finish");
    nap_ms(50);
    printf("    SIGCHLD after one child and two thread exits: %d\n", atomic_load(&g_chld));
    CHECK(atomic_load(&g_chld) == 1, "thread exits raised SIGCHLD: count %d", atomic_load(&g_chld));
    return g_wrong;
}

/* ---- 9. a fatal signal ends every thread of the process ------------------- */
static void fatal_variant(int sig, int how, const char *label) { /* how: 0 tgkill worker, 1 kill tgid, 2 kill worker tid */
    int note[2], hold[2];
    if (pipe(note) || pipe(hold)) { g_wrong = 1; return; }
    pid_t g = fork();
    if (g == 0) {
        close(note[0]);
        close(hold[1]);
        atomic_int tw;
        long t = start_thread(hold_then_exit_group, &hold[0], &tw, 0);
        sc(SYS_write, note[1], (long)&t, sizeof t, 0, 0);
        char b;
        sc(SYS_read, hold[0], (long)&b, 1, 0, 0);
        sc(SYS_exit_group, 99, 0, 0, 0, 0);
    }
    close(note[1]);
    close(hold[0]);
    long t = 0;
    if (read(note[0], &t, sizeof t) != (ssize_t)sizeof t || t <= 0) {
        CHECK(0, "%s: no worker tid", label);
        close(hold[1]);
        put_down(g);
        return;
    }
    nap_ms(30); /* let both threads park */
    const long sent = how == 0 ? sc(SYS_tgkill, g, t, sig, 0, 0)
                               : sc(SYS_kill, how == 1 ? g : t, sig, 0, 0, 0);
    CHECK(sent == 0, "%s: send returned %ld", label, sent);
    int st = 0;
    const int reaped = reap_within(g, &st, 2500);
    printf("    %s: reaped=%d status=%x\n", label, reaped, st);
    CHECK(reaped && WIFSIGNALED(st) && WTERMSIG(st) == sig, "%s: want death by signal %d", label, sig);
    if (reaped) {
        nap_ms(20);
        const long a = sc(SYS_tgkill, g, t, 0, 0, 0), b = sc(SYS_kill, t, 0, 0, 0, 0);
        CHECK(a == -ESRCH && b == -ESRCH, "%s: a thread outlived its process (%ld, %ld)", label, a, b);
    }
    close(hold[1]); /* EOF releases anything that survived */
    if (!reaped) put_down(g);
    close(note[0]);
}
static int case_fatal_signal(void) {
    fatal_variant(SIGTERM, 0, "tgkill(worker, SIGTERM)");
    fatal_variant(SIGKILL, 1, "kill(tgid, SIGKILL)");
    fatal_variant(SIGUSR1, 2, "kill(worker tid, SIGUSR1)");
    return g_wrong;
}

/* ---- 10. the clone exit signal selects the notification and the waiters ---- */
static long clone_exiting_child(unsigned long exit_signal, int code) {
    int eof[2];
    if (pipe(eof) != 0) return -1;
    const long c = sc(SYS_clone, (long)exit_signal, 0, 0, 0, 0);
    if (c == 0) sc(SYS_exit_group, code, 0, 0, 0, 0);
    close(eof[1]);
    char b;
    while (read(eof[0], &b, 1) > 0) {} /* EOF: the child released its descriptors */
    close(eof[0]);
    nap_ms(50);
    return c;
}
static int case_exit_signal(void) {
    count_signal(SIGCHLD, on_chld);
    count_signal(SIGUSR2, on_usr2);
    int st = 0;
    long c = clone_exiting_child(0, 31);
    if (c <= 0) { CHECK(0, "clone with no exit signal returned %ld", c); return 1; }
    long plain = sc(SYS_wait4, c, (long)&st, WNOHANG, 0, 0);
    long any = sc(SYS_wait4, -1, (long)&st, WNOHANG, 0, 0);
    long wclone = sc(SYS_wait4, c, (long)&st, WNOHANG | __WCLONE, 0, 0);
    printf("    exit signal 0: plain=%ld any=%ld __WCLONE=%ld status=%x SIGCHLD=%d\n", plain, any,
           wclone, st, atomic_load(&g_chld));
    CHECK(atomic_load(&g_chld) == 0, "a child with exit signal 0 raised SIGCHLD");
    CHECK(plain == -ECHILD && any == -ECHILD, "a plain wait saw a clone child");
    CHECK(wclone == c && EXITED(st, 31), "__WCLONE wait");

    c = clone_exiting_child(SIGUSR2, 32);
    if (c <= 0) { CHECK(0, "clone with exit signal SIGUSR2 returned %ld", c); return 1; }
    plain = sc(SYS_wait4, c, (long)&st, WNOHANG, 0, 0);
    const long wall = sc(SYS_wait4, c, (long)&st, WNOHANG | __WALL, 0, 0);
    printf("    exit signal SIGUSR2: plain=%ld __WALL=%ld status=%x SIGUSR2=%d SIGCHLD=%d\n", plain,
           wall, st, atomic_load(&g_usr2), atomic_load(&g_chld));
    CHECK(atomic_load(&g_usr2) == 1 && atomic_load(&g_chld) == 0, "exit notification signal");
    CHECK(plain == -ECHILD, "a plain wait saw a clone child");
    CHECK(wall == c && EXITED(st, 32), "__WALL wait");
    return g_wrong;
}

/* ---- 11. finished threads give their task slots back ---------------------- */
static int case_many_threads(void) {
    atomic_int tw;
    int made = 0;
    for (; made < 200; ++made) {
        const long t = start_thread(ret9, NULL, &tw, 0);
        if (t <= 0) { CHECK(0, "thread %d: clone returned %ld", made, t); break; }
        if (!thread_gone(&tw, 3000)) { CHECK(0, "thread %d never finished", made); break; }
    }
    printf("    sequential threads created and finished: %d\n", made);
    return g_wrong;
}

/* ---- 12. job control acts on the process: every thread stops and continues -- */
struct tick_page { atomic_long a, b; };
static struct tick_page *g_ticks;
static int ticker_b(void *arg) {
    (void)arg;
    for (;;) { atomic_fetch_add(&g_ticks->b, 1); nap_ms(5); }
    return 0;
}
static int ticks_pass(long a, long b, long ms) { /* both counters move beyond (a, b) */
    const long deadline = now_ms() + ms;
    while (now_ms() < deadline) {
        if (atomic_load(&g_ticks->a) > a && atomic_load(&g_ticks->b) > b) return 1;
        nap_ms(5);
    }
    return 0;
}
static int case_group_stop(void) {
    count_signal(SIGCHLD, on_chld);
    g_ticks = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (g_ticks == MAP_FAILED) return 2;
    pid_t g = fork();
    if (g == 0) {
        atomic_int tw;
        if (start_thread(ticker_b, NULL, &tw, 0) <= 0) sc(SYS_exit_group, 97, 0, 0, 0, 0);
        for (;;) { atomic_fetch_add(&g_ticks->a, 1); nap_ms(5); }
    }
    CHECK(ticks_pass(3, 3, 3000), "the two threads never started ticking");
    CHECK(sc(SYS_kill, g, SIGSTOP, 0, 0, 0) == 0, "kill(tgid, SIGSTOP)");
    int st = 0;
    long w = sc(SYS_wait4, g, (long)&st, WUNTRACED, 0, 0);
    CHECK(w == g && WIFSTOPPED(st) && WSTOPSIG(st) == SIGSTOP, "stop report: wait=%ld status=%x", w, st);
    nap_ms(200);
    const long a1 = atomic_load(&g_ticks->a), b1 = atomic_load(&g_ticks->b);
    nap_ms(250);
    const long a2 = atomic_load(&g_ticks->a), b2 = atomic_load(&g_ticks->b);
    printf("    stopped: leader ticks %ld->%ld worker ticks %ld->%ld\n", a1, a2, b1, b2);
    CHECK(a1 == a2 && b1 == b2, "a thread kept running after the process stopped");
    CHECK(sc(SYS_kill, g, SIGCONT, 0, 0, 0) == 0, "kill(tgid, SIGCONT)");
    w = sc(SYS_wait4, g, (long)&st, WCONTINUED, 0, 0);
    CHECK(w == g && WIFCONTINUED(st), "continue report: wait=%ld status=%x", w, st);
    CHECK(ticks_pass(a2, b2, 3000), "a thread did not resume after SIGCONT");
    nap_ms(50);
    CHECK(atomic_load(&g_chld) == 2, "SIGCHLD count %d, want one stop and one continue",
          atomic_load(&g_chld));
    put_down(g);
    return g_wrong;
}

/* ---- 13. a thread ends its own process through a signal a sibling takes ---- */
static int g_after_fd;
static int self_kill_worker(void *arg) {
    const long pid = sc(SYS_getpid, 0, 0, 0, 0, 0);
    if ((long)arg == 0) sc(SYS_kill, pid, SIGTERM, 0, 0, 0);  /* process-directed: the parked leader takes it */
    else sc(SYS_tgkill, pid, pid, SIGKILL, 0, 0);            /* thread-directed at the leader */
    /* The whole process is dead now, this thread included: it must not run on. */
    sc(SYS_write, g_after_fd, (long)"X", 1, 0, 0);
    for (;;) nap_ms(5);
    return 0;
}
static void self_kill_variant(long how, int sig, const char *label) {
    int hold[2], after[2];
    if (pipe(hold) || pipe(after)) { g_wrong = 1; return; }
    pid_t g = fork();
    if (g == 0) {
        close(hold[1]);
        close(after[0]);
        g_after_fd = after[1];
        atomic_int tw;
        start_thread(self_kill_worker, (void *)how, &tw, 0);
        char b;
        sc(SYS_read, hold[0], (long)&b, 1, 0, 0);
        sc(SYS_exit_group, 99, 0, 0, 0, 0);
    }
    close(hold[0]);
    close(after[1]);
    int st = 0;
    const int reaped = reap_within(g, &st, 3000);
    printf("    %s: reaped=%d status=%x\n", label, reaped, st);
    CHECK(reaped && WIFSIGNALED(st) && WTERMSIG(st) == sig, "%s: want death by signal %d", label, sig);
    if (reaped) {
        char b;
        const long n = read(after[0], &b, 1); /* EOF once every descriptor of the dead process is gone */
        CHECK(n == 0, "%s: the sending thread ran on after its process was killed", label);
    }
    close(hold[1]);
    if (!reaped) put_down(g);
    close(after[0]);
}
static int case_self_kill(void) {
    self_kill_variant(0, SIGTERM, "worker kill(getpid(), SIGTERM)");
    self_kill_variant(1, SIGKILL, "worker tgkill(leader, SIGKILL)");
    return g_wrong;
}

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
    setvbuf(stdout, NULL, _IONBF, 0);
    static const struct tcase cases[] = {
        {"raw exit ends one thread without SIGCHLD or a zombie", case_thread_exit_private},
        {"worker exit_group ends the process with its status", case_worker_exit_group},
        {"leader exits first; process lasts until the last thread", case_leader_exits_first},
        {"a thread waits for a sibling thread's child", case_sibling_waits},
        {"children survive their creating thread's exit", case_creator_exits},
        {"__WNOTHREAD limits a wait to the calling thread", case_wnothread},
        {"two waiting threads: one consumes, one gets ECHILD", case_two_waiters},
        {"one SIGCHLD per child process, none per thread", case_sigchld_once},
        {"a fatal signal ends every thread", case_fatal_signal},
        {"clone exit signal selects notification and waiters", case_exit_signal},
        {"finished threads return their slots", case_many_threads},
        {"a stop signal stops every thread; SIGCONT resumes them", case_group_stop},
        {"a thread's fatal signal to its own process ends it at once", case_self_kill},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("DTGEXIT %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
