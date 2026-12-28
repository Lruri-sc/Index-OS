/* Thread-group identity and clone-flag contract.
 * Linux v6.12: kernel/fork.c copy_process (flag validation, exit_signal,
 * real_parent, tgid), kernel/sys.c getpid/gettid/getppid, kernel/signal.c
 * kill_pid_info_type / do_send_specific / complete_signal.
 * https://github.com/torvalds/linux/blob/v6.12/kernel/fork.c
 * https://github.com/torvalds/linux/blob/v6.12/kernel/signal.c
 *
 * Every case runs in its own forked process under an external deadline.
 * Raw threads use a private clone trampoline: current musl rejects
 * CLONE_THREAD in clone(3). A raw thread shares its creator's TLS pointer, so
 * it only issues errno-free inline syscalls and never calls libc.
 * Not covered here (later D steps): shared pending for a signal every thread
 * blocks, exec de-thread, PID-namespace views, /proc task trees.
 * Success marker: DTGCLONE PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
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
static long g_supervisor;
#define CHECK(cond, ...) \
    do { if (!(cond)) { g_wrong = 1; printf("    WRONG: " __VA_ARGS__); printf("\n"); } } while (0)

static char g_stack[2][32768] __attribute__((aligned(16)));
#define STACK_TOP(i) ((void *)(g_stack[i] + sizeof g_stack[i]))

/* ---- 1. pthreads share getpid/getppid and have their own gettid ---------- */
struct ids { long pid, tid, ppid, setpgid_rc, exe_len, child_ok; };
static long g_leader_pid;
static void *ids_thread(void *arg) {
    struct ids *o = arg;
    o->pid = sc(SYS_getpid, 0, 0, 0, 0, 0);
    o->tid = sc(SYS_gettid, 0, 0, 0, 0, 0);
    o->ppid = sc(SYS_getppid, 0, 0, 0, 0, 0);
    /* The process group belongs to the process, whichever thread sets it. */
    o->setpgid_rc = sc(SYS_setpgid, 0, 0, 0, 0, 0);
    /* /proc/<getpid()> must name this process from any of its threads. */
    char path[64], buf[256];
    snprintf(path, sizeof path, "/proc/%ld/exe", o->pid);
    o->exe_len = readlink(path, buf, sizeof buf);
    /* A child forked by a worker thread has the PROCESS as its parent. */
    pid_t c = fork();
    if (c == 0) _exit(sc(SYS_getppid, 0, 0, 0, 0, 0) == g_leader_pid ? 0 : 1);
    int st = 0;
    o->child_ok = c > 0 && waitpid(c, &st, 0) == c && WIFEXITED(st) && WEXITSTATUS(st) == 0;
    return NULL;
}
static int case_thread_identity(void) {
    struct ids me = {sc(SYS_getpid, 0, 0, 0, 0, 0), sc(SYS_gettid, 0, 0, 0, 0, 0),
                     sc(SYS_getppid, 0, 0, 0, 0, 0), 0, 0, 0};
    struct ids th = {0, 0, 0, 0, 0, 0};
    g_leader_pid = me.pid;
    const long pgrp_before = sc(SYS_getpgid, 0, 0, 0, 0, 0);
    pthread_t t;
    if (pthread_create(&t, NULL, ids_thread, &th) != 0) return 2;
    pthread_join(t, NULL);
    const long pgrp_after = sc(SYS_getpgid, 0, 0, 0, 0, 0);
    printf("    leader pid/tid/ppid=%ld/%ld/%ld thread pid/tid/ppid=%ld/%ld/%ld pgrp %ld->%ld\n",
           me.pid, me.tid, me.ppid, th.pid, th.tid, th.ppid, pgrp_before, pgrp_after);
    CHECK(me.pid == me.tid, "leader tid differs from its pid");
    CHECK(th.pid == me.pid, "thread getpid is not the thread-group id");
    CHECK(th.tid > 0 && th.tid != me.tid, "thread has no distinct tid");
    CHECK(me.ppid == g_supervisor && th.ppid == g_supervisor,
          "getppid is not the parent process %ld", g_supervisor);
    CHECK(pgrp_before != me.pid && th.setpgid_rc == 0 && pgrp_after == me.pid,
          "a thread's setpgid(0, 0) did not move the whole process (rc %ld)", th.setpgid_rc);
    CHECK(th.exe_len > 0, "/proc/<getpid()>/exe from a worker thread: %ld", th.exe_len);
    CHECK(th.child_ok, "a worker thread's child does not see the process as its parent");
    return g_wrong;
}

/* ---- 2. CLONE_VM without CLONE_THREAD is a separate process -------------- */
struct vmshare { atomic_long pid, tid, ppid; int closefd, ignore_usr2; };
static int vm_child(void *arg) {
    struct vmshare *s = arg;
    atomic_store(&s->pid, sc(SYS_getpid, 0, 0, 0, 0, 0));
    atomic_store(&s->tid, sc(SYS_gettid, 0, 0, 0, 0, 0));
    atomic_store(&s->ppid, sc(SYS_getppid, 0, 0, 0, 0, 0));
    if (s->closefd >= 0) sc(SYS_close, s->closefd, 0, 0, 0, 0);
    if (s->ignore_usr2) {
        long act[3] = {1 /*SIG_IGN*/, 0, 0}; /* aarch64 kernel layout, no restorer */
        sc(SYS_rt_sigaction, SIGUSR2, (long)act, 0, 8, 0);
    }
    sc(SYS_exit_group, 7, 0, 0, 0, 0); /* what _exit() issues */
    return 0;
}
static void vm_process_variant(unsigned long extra, const char *label) {
    int p[2];
    if (pipe(p) != 0) { g_wrong = 1; return; }
    struct vmshare s;
    memset(&s, 0, sizeof s);
    s.closefd = (extra & CLONE_FILES) ? p[0] : -1;
    s.ignore_usr2 = (extra & CLONE_SIGHAND) != 0;
    signal(SIGUSR2, SIG_DFL);
    const long me = sc(SYS_getpid, 0, 0, 0, 0, 0);
    const long c = raw_clone(vm_child, STACK_TOP(0), CLONE_VM | extra | SIGCHLD, &s, 0, 0, 0);
    if (c <= 0) { CHECK(0, "%s: clone returned %ld", label, c); return; }
    int st = 0;
    const long r = sc(SYS_wait4, c, (long)&st, 0, 0, 0);
    printf("    %s: child=%ld wait=%ld status=%x child pid/tid/ppid=%ld/%ld/%ld\n", label, c, r,
           st, atomic_load(&s.pid), atomic_load(&s.tid), atomic_load(&s.ppid));
    CHECK(r == c && WIFEXITED(st) && WEXITSTATUS(st) == 7, "%s: wrong wait result", label);
    CHECK(atomic_load(&s.pid) == c && atomic_load(&s.tid) == c,
          "%s: child is not its own thread group", label);
    CHECK(atomic_load(&s.ppid) == me, "%s: child getppid", label);
    const int fdflags = fcntl(p[0], F_GETFD);
    if (extra & CLONE_FILES) CHECK(fdflags == -1 && errno == EBADF, "%s: fd table not shared", label);
    else CHECK(fdflags != -1, "%s: fd table was shared", label);
    struct sigaction old;
    sigaction(SIGUSR2, NULL, &old);
    if (extra & CLONE_SIGHAND) CHECK(old.sa_handler == SIG_IGN, "%s: dispositions not shared", label);
    else CHECK(old.sa_handler == SIG_DFL, "%s: dispositions were shared", label);
    signal(SIGUSR2, SIG_DFL);
    close(p[0]);
    close(p[1]);
}
static int case_vm_process(void) {
    vm_process_variant(0, "CLONE_VM");
    vm_process_variant(CLONE_FILES | CLONE_SIGHAND, "CLONE_VM|FILES|SIGHAND");
    return g_wrong;
}

/* ---- 3. copy_process flag validation ------------------------------------- */
static int nop_child(void *arg) { (void)arg; return 0; }
static long try_clone(unsigned long flags) {
    const long r = raw_clone(nop_child, STACK_TOP(1), flags, 0, 0, 0, 0);
    if (r > 0) { /* created: reap a process, let a thread finish */
        if (!(flags & CLONE_THREAD)) sc(SYS_wait4, r, 0, __WALL, 0, 0);
        else nap_ms(50);
    }
    return r;
}
static int sub_status(pid_t s) {
    int st = 0;
    while (waitpid(s, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) ? WEXITSTATUS(st) : 255;
}
static int case_clone_flags(void) {
    static const struct { unsigned long flags; const char *what; } bad[] = {
        {CLONE_THREAD | CLONE_VM, "THREAD without SIGHAND"},
        {CLONE_THREAD, "THREAD alone"},
        {CLONE_SIGHAND | SIGCHLD, "SIGHAND without VM"},
        {CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | CLONE_NEWPID, "THREAD with NEWPID"},
        {CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | CLONE_NEWUSER, "THREAD with NEWUSER"},
        {CLONE_NEWNS | CLONE_FS | SIGCHLD, "NEWNS with FS"},
        {CLONE_NEWUSER | CLONE_FS | SIGCHLD, "NEWUSER with FS"},
    };
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        const long r = try_clone(bad[i].flags);
        CHECK(r == -EINVAL, "%s: clone returned %ld, want -EINVAL", bad[i].what, r);
    }
    const long ok = try_clone(CLONE_VM | CLONE_SIGHAND | SIGCHLD);
    CHECK(ok > 0, "VM|SIGHAND process: clone returned %ld", ok);

    /* unshare(CLONE_NEWPID) makes pid_ns_for_children differ: no new threads. */
    pid_t s = fork();
    if (s == 0) {
        if (unshare(CLONE_NEWPID) != 0) _exit(50);
        _exit(try_clone(CLONE_VM | CLONE_SIGHAND | CLONE_THREAD) == -EINVAL ? 0 : 51);
    }
    int rc = s > 0 ? sub_status(s) : 255;
    CHECK(rc == 0, "THREAD after unshare(NEWPID): sub-status %d", rc);

    /* A pid-namespace init may not hand its children to an outside parent. */
    s = fork();
    if (s == 0) {
        if (unshare(CLONE_NEWPID) != 0) _exit(50);
        pid_t init = fork();
        if (init == 0) {
            const long r = try_clone(CLONE_PARENT | SIGCHLD);
            _exit(getpid() != 1 ? 53 : (r == -EINVAL ? 0 : 52));
        }
        _exit(init > 0 ? sub_status(init) : 54);
    }
    rc = s > 0 ? sub_status(s) : 255;
    CHECK(rc == 0, "CLONE_PARENT from a namespace init: sub-status %d", rc);
    return g_wrong;
}

/* ---- 4. CLONE_PARENT: the creator's parent owns the new process ----------- */
struct parent_ctx { int ppid_fd, go_fd; };
static int parent_child(void *arg) {
    struct parent_ctx *c = arg;
    long ppid = sc(SYS_getppid, 0, 0, 0, 0, 0);
    sc(SYS_write, c->ppid_fd, (long)&ppid, sizeof ppid, 0, 0);
    char b;
    sc(SYS_read, c->go_fd, (long)&b, 1, 0, 0);
    return 33;
}
static int case_clone_parent(void) {
    int rep[2], pp[2], go[2];
    if (pipe(rep) || pipe(pp) || pipe(go)) return 2;
    const long me = sc(SYS_getpid, 0, 0, 0, 0, 0);
    pid_t b = fork();
    if (b == 0) {
        struct parent_ctx ctx = {pp[1], go[0]};
        long r[2];
        r[0] = raw_clone(parent_child, STACK_TOP(0), CLONE_PARENT | SIGCHLD, &ctx, 0, 0, 0);
        r[1] = r[0] > 0 ? sc(SYS_wait4, r[0], 0, WNOHANG | __WALL, 0, 0) : 0;
        write(rep[1], r, sizeof r);
        _exit(0);
    }
    close(rep[1]);
    close(pp[1]);
    close(go[0]);
    long r[2] = {0, 0}, ppid = 0;
    if (read(rep[0], r, sizeof r) != (ssize_t)sizeof r) { CHECK(0, "no report from the creator"); return 1; }
    CHECK(r[0] > 0, "clone(CLONE_PARENT) returned %ld", r[0]);
    CHECK(r[1] == -ECHILD, "creator could wait for it: wait4=%ld, want -ECHILD", r[1]);
    if (r[0] > 0) {
        if (read(pp[0], &ppid, sizeof ppid) != (ssize_t)sizeof ppid) ppid = -1;
        CHECK(ppid == me, "child getppid=%ld, want the creator's parent %ld", ppid, me);
        write(go[1], "G", 1);
        int st = 0;
        const long w = sc(SYS_wait4, r[0], (long)&st, 0, 0, 0);
        printf("    creator-parent wait=%ld child=%ld status=%x\n", w, r[0], st);
        CHECK(w == r[0] && WIFEXITED(st) && WEXITSTATUS(st) == 33, "grandparent wait");
    }
    CHECK(sub_status(b) == 0, "creator exit status");
    return g_wrong;
}

/* ---- 5. raw thread: SETTID value, CLEARTID, not a waitable child ---------- */
static atomic_int g_chld;
static void on_chld(int sig) { (void)sig; atomic_fetch_add(&g_chld, 1); }
struct rawt { atomic_int tidword; atomic_long pid, tid; };
static int raw_ids(void *arg) {
    struct rawt *r = arg;
    atomic_store(&r->pid, sc(SYS_getpid, 0, 0, 0, 0, 0));
    atomic_store(&r->tid, sc(SYS_gettid, 0, 0, 0, 0, 0));
    return 0;
}
static int case_raw_thread(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_chld;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGCHLD, &sa, NULL);
    struct rawt r;
    memset(&r, 0, sizeof r);
    atomic_store(&r.tidword, -1);
    const long me = sc(SYS_getpid, 0, 0, 0, 0, 0);
    const long t = raw_clone(raw_ids, STACK_TOP(0), THREAD_FLAGS, &r, (int *)&r.tidword, 0,
                             (int *)&r.tidword);
    const int seen = atomic_load(&r.tidword);
    if (t <= 0) { CHECK(0, "thread clone returned %ld", t); return 1; }
    CHECK(seen == t || seen == 0, "PARENT_SETTID wrote %d, clone returned %ld", seen, t);
    const long deadline = now_ms() + 3000;
    while (atomic_load(&r.tidword) != 0 && now_ms() < deadline) nap_ms(2);
    CHECK(atomic_load(&r.tidword) == 0, "CHILD_CLEARTID never cleared the tid word");
    printf("    raw thread clone=%ld tid=%ld pid=%ld leader=%ld\n", t, atomic_load(&r.tid),
           atomic_load(&r.pid), me);
    CHECK(atomic_load(&r.tid) == t && t != me, "thread tid");
    CHECK(atomic_load(&r.pid) == me, "thread getpid is not the thread-group id");
    nap_ms(50);
    const long w = sc(SYS_wait4, -1, 0, WNOHANG | __WALL, 0, 0);
    CHECK(w == -ECHILD, "a finished thread was waitable: wait4=%ld", w);
    CHECK(atomic_load(&g_chld) == 0, "thread exit raised SIGCHLD %d time(s)", atomic_load(&g_chld));
    return g_wrong;
}

/* ---- shared idle pthread for the signal cases ---------------------------- */
static atomic_long w_tid, h_tid;
static atomic_int w_stop, w_ready, h_count;
static void *idle_thread(void *arg) {
    if (arg != NULL) { /* unblock SIGUSR1 in this thread only */
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, SIGUSR1);
        pthread_sigmask(SIG_UNBLOCK, &s, NULL);
    }
    atomic_store(&w_tid, sc(SYS_gettid, 0, 0, 0, 0, 0));
    atomic_store(&w_ready, 1);
    while (!atomic_load(&w_stop)) nap_ms(5);
    return NULL;
}
static void on_usr(int sig) {
    (void)sig;
    atomic_store(&h_tid, sc(SYS_gettid, 0, 0, 0, 0, 0));
    atomic_fetch_add(&h_count, 1);
}
static int start_idle(pthread_t *t, void *arg) {
    atomic_store(&w_ready, 0);
    atomic_store(&w_stop, 0);
    if (pthread_create(t, NULL, idle_thread, arg) != 0) return -1;
    const long deadline = now_ms() + 3000;
    while (!atomic_load(&w_ready) && now_ms() < deadline) nap_ms(2);
    return atomic_load(&w_ready) ? 0 : -1;
}
static long wait_handler(long ms) {
    const long deadline = now_ms() + ms;
    while (atomic_load(&h_tid) == 0 && now_ms() < deadline) nap_ms(2);
    return atomic_load(&h_tid);
}

/* ---- 6. tgkill/tkill/kill target validation ------------------------------ */
static int case_tgkill_checks(void) {
    pthread_t t;
    if (start_idle(&t, NULL) != 0) return 2;
    const long pid = sc(SYS_getpid, 0, 0, 0, 0, 0), wt = atomic_load(&w_tid);
    const struct { long nr, a, b, c, want; const char *what; } q[] = {
        {SYS_tgkill, pid, wt, 0, 0, "tgkill(tgid, worker)"},
        {SYS_tgkill, pid, pid, 0, 0, "tgkill(tgid, leader)"},
        {SYS_tgkill, wt, wt, 0, -ESRCH, "tgkill(worker tid as tgid, worker)"},
        {SYS_tgkill, wt, pid, 0, -ESRCH, "tgkill(worker tid as tgid, leader)"},
        {SYS_tgkill, pid, 0x7ffffff0, 0, -ESRCH, "tgkill(tgid, unused tid)"},
        {SYS_tgkill, 0, wt, 0, -EINVAL, "tgkill(0, worker)"},
        {SYS_tgkill, pid, 0, 0, -EINVAL, "tgkill(tgid, 0)"},
        {SYS_tgkill, -1, wt, 0, -EINVAL, "tgkill(-1, worker)"},
        {SYS_tkill, wt, 0, 0, 0, "tkill(worker)"},
        {SYS_tkill, 0, 0, 0, -EINVAL, "tkill(0)"},
        {SYS_tkill, -1, 0, 0, -EINVAL, "tkill(-1)"},
        {SYS_kill, pid, 0, 0, 0, "kill(tgid)"},
        {SYS_kill, wt, 0, 0, 0, "kill(worker tid)"},
    };
    for (unsigned i = 0; i < sizeof q / sizeof q[0]; ++i) {
        const long r = sc(q[i].nr, q[i].a, q[i].b, q[i].c, 0, 0);
        CHECK(r == q[i].want, "%s returned %ld, want %ld", q[i].what, r, q[i].want);
    }
    atomic_store(&w_stop, 1);
    pthread_join(t, NULL);
    return g_wrong;
}

/* ---- 7. a thread-directed signal runs its handler in that thread ---------- */
static int case_thread_directed(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &sa, NULL);
    pthread_t t;
    if (start_idle(&t, NULL) != 0) return 2;
    const long pid = sc(SYS_getpid, 0, 0, 0, 0, 0), wt = atomic_load(&w_tid);
    for (int i = 0; i < 4; ++i) {
        atomic_store(&h_tid, 0);
        CHECK(sc(SYS_tgkill, pid, wt, SIGUSR1, 0, 0) == 0, "tgkill to the worker");
        const long ran = wait_handler(3000);
        CHECK(ran == wt, "round %d: handler ran in %ld, want worker %ld", i, ran, wt);
    }
    atomic_store(&h_tid, 0);
    CHECK(sc(SYS_tgkill, pid, pid, SIGUSR1, 0, 0) == 0, "tgkill to the leader");
    CHECK(wait_handler(3000) == pid, "leader-directed handler ran in %ld", atomic_load(&h_tid));
    CHECK(atomic_load(&h_count) == 5, "handler count %d, want 5", atomic_load(&h_count));
    atomic_store(&w_stop, 1);
    pthread_join(t, NULL);
    return g_wrong;
}

/* ---- 8. a process-directed signal goes to a thread that does not block it -- */
static int case_process_directed(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr;
    sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &sa, NULL);
    sigset_t usr1, pending;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &usr1, NULL); /* the worker inherits it, then unblocks */
    pthread_t t;
    if (start_idle(&t, &usr1) != 0) return 2;
    const long pid = sc(SYS_getpid, 0, 0, 0, 0, 0), wt = atomic_load(&w_tid);

    atomic_store(&h_tid, 0);
    CHECK(sc(SYS_kill, pid, SIGUSR1, 0, 0, 0) == 0, "kill(own tgid)");
    long ran = wait_handler(3000);
    CHECK(ran == wt, "self kill: handler ran in %ld, want the unblocked thread %ld", ran, wt);

    atomic_store(&h_tid, 0);
    pid_t x = fork();
    if (x == 0) {
        sc(SYS_kill, sc(SYS_getppid, 0, 0, 0, 0, 0), SIGUSR1, 0, 0, 0);
        _exit(0);
    }
    if (x > 0) sub_status(x);
    ran = wait_handler(3000);
    CHECK(ran == wt, "outside kill: handler ran in %ld, want the unblocked thread %ld", ran, wt);

    atomic_store(&w_stop, 1);
    pthread_join(t, NULL);

    /* One thread left and it blocks the signal: it stays pending until unblocked. */
    atomic_store(&h_tid, 0);
    CHECK(sc(SYS_kill, pid, SIGUSR1, 0, 0, 0) == 0, "kill(own tgid) while blocked");
    nap_ms(50);
    CHECK(atomic_load(&h_tid) == 0, "a blocked signal ran its handler");
    sigemptyset(&pending);
    sigpending(&pending);
    CHECK(sigismember(&pending, SIGUSR1) == 1, "blocked process signal is not pending");
    pthread_sigmask(SIG_UNBLOCK, &usr1, NULL);
    CHECK(atomic_load(&h_tid) == pid, "after unblock: handler ran in %ld, want %ld",
          atomic_load(&h_tid), pid);
    return g_wrong;
}

/* ---- 9. kill(0) / kill(-pgid) reach each process of the group once -------- */
static atomic_int pg_usr1, pg_usr2;
static void on_pg1(int sig) { (void)sig; atomic_fetch_add(&pg_usr1, 1); }
static void on_pg2(int sig) { (void)sig; atomic_fetch_add(&pg_usr2, 1); }
/* Joins process group `pgid` (0 = lead a new one), optionally runs a second
 * thread, reports ready, then serves one-byte requests: K = kill(0, SIGUSR2)
 * and report {result, own SIGUSR2 count}, Q = report both counters, X = exit. */
static void pg_member(int pgid, int threaded, int ready_fd, int ask_fd, int ans_fd) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_flags = SA_RESTART;
    sa.sa_handler = on_pg1;
    sigaction(SIGUSR1, &sa, NULL);
    sa.sa_handler = on_pg2;
    sigaction(SIGUSR2, &sa, NULL);
    if (setpgid(0, pgid) != 0) _exit(60);
    pthread_t t;
    if (threaded && start_idle(&t, NULL) != 0) _exit(61);
    char b = 'R';
    write(ready_fd, &b, 1);
    for (;;) {
        if (read(ask_fd, &b, 1) != 1) _exit(62);
        long rep[2];
        if (b == 'K') {
            rep[0] = sc(SYS_kill, 0, SIGUSR2, 0, 0, 0);
            rep[1] = atomic_load(&pg_usr2); /* a single-threaded sender has handled it by now */
        } else if (b == 'Q') {
            rep[0] = atomic_load(&pg_usr1);
            rep[1] = atomic_load(&pg_usr2);
        } else {
            _exit(0);
        }
        write(ans_fd, rep, sizeof rep);
    }
}
static int case_process_group(void) {
    enum { N = 4 }; /* 0: threaded leader of the group, 1: member, 2: member + sender, 3: bystander */
    int ready[2], ask[N][2], ans[N][2];
    pid_t pid[N];
    if (pipe(ready) != 0) return 2;
    for (int i = 0; i < N; ++i) {
        if (pipe(ask[i]) || pipe(ans[i])) return 2;
        pid[i] = fork();
        if (pid[i] == 0)
            pg_member(i == 0 || i == 3 ? 0 : pid[0], i == 0, ready[1], ask[i][0], ans[i][1]);
        char b = 0;
        if (pid[i] < 0 || read(ready[0], &b, 1) != 1) { CHECK(0, "member %d never became ready", i); return 1; }
    }
    const long pgid = pid[0];
    long rep[2] = {0, 0};
    CHECK(sc(SYS_kill, -pgid, 0, 0, 0, 0) == 0, "kill(-pgid, 0) on a live group");
    CHECK(sc(SYS_kill, -0x7ffffff0L, 0, 0, 0, 0) == -ESRCH, "kill(-pgid, 0) on an empty group");
    CHECK(sc(SYS_kill, -pgid, SIGUSR1, 0, 0, 0) == 0, "kill(-pgid, SIGUSR1)");
    nap_ms(150);
    write(ask[2][1], "K", 1);
    if (read(ans[2][0], rep, sizeof rep) != (ssize_t)sizeof rep) rep[0] = rep[1] = -99;
    CHECK(rep[0] == 0 && rep[1] == 1, "kill(0, SIGUSR2): result %ld, sender's own count %ld", rep[0], rep[1]);
    nap_ms(150);
    for (int i = 0; i < N; ++i) {
        write(ask[i][1], "Q", 1);
        if (read(ans[i][0], rep, sizeof rep) != (ssize_t)sizeof rep) rep[0] = rep[1] = -99;
        const long want = i == 3 ? 0 : 1;
        printf("    member %d (pid %d): SIGUSR1=%ld SIGUSR2=%ld\n", i, pid[i], rep[0], rep[1]);
        CHECK(rep[0] == want && rep[1] == want, "member %d: want %ld of each", i, want);
    }
    for (int i = 0; i < N; ++i) {
        write(ask[i][1], "X", 1);
        CHECK(sub_status(pid[i]) == 0, "member %d exit status", i);
    }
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
    const long deadline = now_ms() + 15000;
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
    g_supervisor = sc(SYS_getpid, 0, 0, 0, 0, 0);
    static const struct tcase cases[] = {
        {"threads share getpid/getppid and own a gettid", case_thread_identity},
        {"CLONE_VM without CLONE_THREAD is a separate process", case_vm_process},
        {"invalid clone flag combinations are refused", case_clone_flags},
        {"CLONE_PARENT gives the child to the creator's parent", case_clone_parent},
        {"raw thread tid words and no waitable thread", case_raw_thread},
        {"tgkill/tkill/kill target validation", case_tgkill_checks},
        {"thread-directed signal runs in that thread", case_thread_directed},
        {"process-directed signal picks an unblocked thread", case_process_directed},
        {"kill(0)/kill(-pgid) reach each process once", case_process_group},
    };
    int failures = 0, ran = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strstr(cases[i].name, argv[1]) == NULL) continue;
        failures += run_case(&cases[i]);
        ++ran;
    }
    printf("DTGCLONE %s cases=%d failures=%d\n", failures || !ran ? "FAIL" : "PASS", ran, failures);
    return failures != 0 || !ran;
}
