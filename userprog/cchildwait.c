/* Ordinary SIGCHLD / child-wait regression; no exceptional signal frames.
 * Linux v6.12: kernel/signal.c do_notify_parent/do_notify_parent_cldstop,
 * kernel/exit.c wait_task_zombie, wait_task_stopped, kernel_wait4/waitid.
 * https://github.com/torvalds/linux/blob/v6.12/kernel/signal.c
 * https://github.com/torvalds/linux/blob/v6.12/kernel/exit.c
 * Each case has an independent parent and an external 6-second supervisor.
 * Children are pipe-controlled and registered before their first command.
 * Cleanup targets exact recorded PIDs and has separate finite deadlines.
 * No SIGALRM is installed. Raw wait syscalls avoid libc retry conventions.
 * SIGCHLD payload beyond the signal number is deliberately not asserted;
 * waitid's own pid/code/status fields are part of the tested contract.
 * Optional argv[1] selects one case. Success marker: CCHILDWAIT PASS.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { MAX_CHILDREN = 3, DFL, IGN, CAUGHT };
enum { EXIT_CASE, CONSUME_FIRST, SIGNALFD_AFTER, COALESCE, MULTIPLE,
       STOP_CONTINUE, RUNNING_CONTINUE, BAD_COPY, EXIT_NOWAIT, HANDLER_REENTER };
struct child_slot { int pid, live; };
struct shared_state { struct child_slot child[MAX_CHILDREN]; };
struct child { pid_t pid; int command, reply, slot; };
struct test_case {
    const char *name;
    int kind, disposition, blocked, deferred, flags, waitid, readonly, nowait;
};
static struct shared_state *shared;
static struct child children[MAX_CHILDREN];
static int child_count;
static volatile sig_atomic_t handled, returned, handler_after_return;
static volatile sig_atomic_t nested_target, nested_result, nested_error;

static void finish(int status) __attribute__((noreturn));
static void finish(int status) { syscall(SYS_exit, status); __builtin_unreachable(); }
static long now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) finish(90);
    return t.tv_sec * 1000L + t.tv_nsec / 1000000L;
}
static void delay_ms(long ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000L};
    while (nanosleep(&t, &t) != 0) if (errno != EINTR) finish(91);
}
static void caught(int sig) {
    (void)sig;
    int saved_errno = errno;
    ++handled;
    if (returned) ++handler_after_return;
    if (nested_target > 0) {
        int status = 0;
        errno = 0;
        nested_result = (sig_atomic_t)syscall(SYS_wait4, (pid_t)nested_target, &status, WNOHANG, NULL);
        nested_error = errno;
    }
    errno = saved_errno;
}
static int setup(int disposition, int blocked, int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = disposition == IGN ? SIG_IGN : disposition == CAUGHT ? caught : SIG_DFL;
    sa.sa_flags = flags | (disposition == CAUGHT ? SA_RESTART : 0);
    if (sigaction(SIGCHLD, &sa, NULL) != 0) return 0;
    sigset_t mask;
    sigemptyset(&mask);
    if (blocked) sigaddset(&mask, SIGCHLD);
    return sigprocmask(SIG_SETMASK, &mask, NULL) == 0;
}
static long raw_wait(pid_t pid, int *status, int options) {
    return syscall(SYS_wait4, pid, status, options, NULL);
}
static long raw_id(pid_t pid, void *info, int options) {
    return syscall(SYS_waitid, P_PID, pid, info, options, NULL);
}
static void mark_gone(pid_t pid) {
    for (int i = 0; i < child_count; ++i)
        if (children[i].pid == pid) __atomic_store_n(&shared->child[i].live, 0, __ATOMIC_RELEASE);
}
static int byte_write(int fd, char c) {
    ssize_t r;
    do { r = write(fd, &c, 1); } while (r < 0 && errno == EINTR);
    return r == 1;
}
static int byte_read(int fd, char wanted) {
    char c = 0;
    ssize_t r;
    do { r = read(fd, &c, 1); } while (r < 0 && errno == EINTR);
    return r == 1 && c == wanted;
}
static struct child *spawn_child(void) {
    if (child_count == MAX_CHILDREN) return NULL;
    int command[2], reply[2];
    if (pipe2(command, O_CLOEXEC) != 0) return NULL;
    if (pipe2(reply, O_CLOEXEC) != 0) { close(command[0]); close(command[1]); return NULL; }
    pid_t pid = fork();
    if (pid == 0) {
        close(command[1]); close(reply[0]);
        for (int i = 0; i < child_count; ++i) {
            close(children[i].command); close(children[i].reply);
        }
        if (!byte_write(reply[1], 'R')) finish(92);
        for (int step = 0; step < 8; ++step) {
            char c = 0;
            ssize_t n;
            do { n = read(command[0], &c, 1); } while (n < 0 && errno == EINTR);
            if (n != 1) finish(93);
            if (c == 'x' || c == 's') delay_ms(150);
            if (c == 'X' || c == 'x') finish(7);
            if (c == 'S' || c == 's') {
                if (kill(getpid(), SIGSTOP) != 0) finish(94);
            } else if (c != 'A') finish(95);
            if (!byte_write(reply[1], 'A')) finish(96);
        }
        finish(97);
    }
    close(command[0]); close(reply[1]);
    if (pid < 0) { close(command[1]); close(reply[0]); return NULL; }
    int i = child_count++;
    children[i] = (struct child){pid, command[1], reply[0], i};
    __atomic_store_n(&shared->child[i].pid, pid, __ATOMIC_RELAXED);
    __atomic_store_n(&shared->child[i].live, 1, __ATOMIC_RELEASE);
    if (!byte_read(reply[0], 'R')) return NULL;
    return &children[i];
}
static int command(struct child *c, char cmd) { return c && byte_write(c->command, cmd); }
static int pending_chld(void) {
    sigset_t set;
    if (sigpending(&set) != 0) return -1;
    return sigismember(&set, SIGCHLD);
}
static long take_chld(void) {
    uint64_t mask = UINT64_C(1) << (SIGCHLD - 1);
    const struct timespec zero = {0, 0};
    return syscall(SYS_rt_sigtimedwait, &mask, NULL, &zero, 8);
}
static int queue_is(int wanted) {
    int pending = pending_chld();
    long first = 0, second = 0;
    int e = 0;
    if (wanted) {
        first = take_chld();
        errno = 0; second = take_chld(); e = errno;
    }
    int after = pending_chld();
    printf("    queue wanted=%d pending=%d first=%ld second=%ld/%d after=%d\n",
           wanted, pending, first, second, e, after);
    return pending == wanted && (!wanted || (first == SIGCHLD && second == -1 && e == EAGAIN)) && after == 0;
}
static int peek_ready(struct child *c, int options, siginfo_t *info) {
    long deadline = now_ms() + 1800;
    for (int attempt = 0; attempt < 900 && now_ms() < deadline; ++attempt) {
        memset(info, 0, sizeof *info);
        long r = raw_id(c->pid, info, options | WNOWAIT | WNOHANG);
        if (r == 0 && info->si_pid == c->pid) return 1;
        if (r < 0 && errno != EINTR) return 0;
        delay_ms(2);
    }
    return 0;
}
static long autoreap_ready(struct child *c, int *status, int *error) {
    long deadline = now_ms() + 1800, r = 0;
    for (int attempt = 0; attempt < 900 && now_ms() < deadline; ++attempt) {
        errno = 0; r = raw_wait(c->pid, status, WNOHANG); *error = errno;
        if (r != 0 && !(r == -1 && *error == EINTR)) return r;
        delay_ms(2);
    }
    *error = ETIMEDOUT;
    return 0;
}
static int exited_seven(long r, pid_t pid, int status) {
    return r == pid && WIFEXITED(status) && WEXITSTATUS(status) == 7;
}
static int exit_case(const struct test_case *t) {
    if (!setup(t->disposition, t->blocked, t->flags)) return 0;
    struct child *c = spawn_child();
    if (!command(c, t->deferred ? 'x' : 'X')) return 0;
    int automatic = t->disposition == IGN || (t->flags & SA_NOCLDWAIT);
    int status = 0, e = 0, before = -2;
    long r;
    if (!t->deferred && automatic) r = autoreap_ready(c, &status, &e);
    else {
        if (!t->deferred) {
            siginfo_t info;
            if (!peek_ready(c, WEXITED, &info)) return 0;
            before = pending_chld();
        }
        errno = 0; r = raw_wait(c->pid, &status, 0); e = errno;
    }
    int at_return = handled;
    returned = 1;
    if (r == c->pid || (r == -1 && e == ECHILD)) mark_gone(c->pid);
    int want_queue = t->blocked && t->disposition != IGN;
    int want_handler = !t->blocked && t->disposition == CAUGHT;
    int ok = automatic ? r == -1 && e == ECHILD : exited_seven(r, c->pid, status);
    ok &= at_return == want_handler && handler_after_return == 0;
    if (before != -2) ok &= before == want_queue;
    printf("    wait=%ld/%d status=0x%x automatic=%d handler-at-return=%d later=%d before=%d\n",
           r, e, status, automatic, at_return, (int)handler_after_return, before);
    return queue_is(want_queue) && ok;
}
static int independent_case(const struct test_case *t) {
    if (!setup(DFL, 1, 0)) return 0;
    struct child *a = spawn_child(), *b = NULL;
    if (t->kind == COALESCE) b = spawn_child();
    if (!command(a, 'X') || (t->kind == COALESCE && !command(b, 'X'))) return 0;
    siginfo_t info;
    if (!peek_ready(a, WEXITED, &info) || (b && !peek_ready(b, WEXITED, &info))) return 0;
    int before = pending_chld(), first_ok = 1;
    if (t->kind == CONSUME_FIRST) first_ok = queue_is(1);
    int status = 0;
    long r = raw_wait(a->pid, &status, 0);
    int ok = exited_seven(r, a->pid, status);
    if (r == a->pid) mark_gone(a->pid);
    if (b) {
        r = raw_wait(b->pid, &status, 0);
        ok &= exited_seven(r, b->pid, status);
        if (r == b->pid) mark_gone(b->pid);
    }
    if (t->kind == SIGNALFD_AFTER) {
        sigset_t mask; sigemptyset(&mask); sigaddset(&mask, SIGCHLD);
        int fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
        if (fd < 0) return 0;
        struct signalfd_siginfo record;
        memset(&record, 0, sizeof record);
        ssize_t n = read(fd, &record, sizeof record);
        errno = 0; ssize_t next = read(fd, &record, sizeof record); int e = errno;
        printf("    signalfd bytes=%ld signo=%u next=%ld/%d\n", (long)n, record.ssi_signo, (long)next, e);
        ok &= n == (ssize_t)sizeof record && record.ssi_signo == SIGCHLD && next == -1 && e == EAGAIN;
        close(fd);
        ok &= pending_chld() == 0;
    } else ok &= queue_is(t->kind != CONSUME_FIRST);
    return before == 1 && first_ok && ok;
}
static int multiple_case(const struct test_case *t) {
    if (!setup(t->disposition, 1, t->flags)) return 0;
    struct child *a = spawn_child(), *b = spawn_child();
    if (!a || !b || !command(a, 'X')) return 0;
    int status = 0, e1 = 0;
    long first = autoreap_ready(a, &status, &e1);
    if (first == a->pid || (first == -1 && e1 == ECHILD)) mark_gone(a->pid);
    errno = 0; long still_live = raw_wait(-1, &status, WNOHANG); int e2 = errno;
    if (!command(b, 'x')) return 0;
    errno = 0; long last = raw_wait(-1, &status, 0); int e3 = errno;
    if (last == b->pid || (last == -1 && e3 == ECHILD)) mark_gone(b->pid);
    printf("    first=%ld/%d live=%ld/%d last=%ld/%d\n", first, e1, still_live, e2, last, e3);
    int ok = first == -1 && e1 == ECHILD && still_live == 0 && last == -1 && e3 == ECHILD;
    return queue_is(t->disposition != IGN) && ok;
}
static int id_event(const siginfo_t *info, pid_t pid, int code, int status) {
    return info->si_pid == pid && info->si_code == code && info->si_status == status;
}
static int stop_continue_case(const struct test_case *t) {
    if (!setup(t->disposition, t->blocked, t->flags)) return 0;
    struct child *c = spawn_child();
    if (!command(c, t->deferred ? 's' : 'S')) return 0;
    int notify = t->disposition != IGN && !(t->flags & SA_NOCLDSTOP);
    int want_queue = notify && t->blocked, want_handler = notify && t->disposition == CAUGHT && !t->blocked;
    siginfo_t first, again, empty;
    memset(&first, 0, sizeof first);
    int ready = t->deferred ? raw_id(c->pid, &first, WSTOPPED | WNOWAIT) == 0
                            : peek_ready(c, WSTOPPED, &first);
    int stop_handler = handled;
    memset(&again, 0, sizeof again);
    long twice = raw_id(c->pid, &again, WSTOPPED | WNOWAIT | WNOHANG);
    int ok = ready && id_event(&first, c->pid, CLD_STOPPED, SIGSTOP) && twice == 0 &&
             id_event(&again, c->pid, CLD_STOPPED, SIGSTOP) && stop_handler == want_handler;
    ok &= queue_is(want_queue);
    int status = 0;
    long consumed = raw_wait(c->pid, &status, WUNTRACED | WNOHANG);
    ok &= consumed == c->pid && WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP;
    memset(&empty, 0, sizeof empty);
    long no_more = raw_id(c->pid, &empty, WSTOPPED | WNOHANG);
    ok &= no_more == 0 && empty.si_pid == 0;
    if (kill(c->pid, SIGCONT) != 0) return 0;
    memset(&first, 0, sizeof first);
    long cont = raw_id(c->pid, &first, WCONTINUED | WNOWAIT);
    int cont_handler = handled;
    memset(&again, 0, sizeof again);
    twice = raw_id(c->pid, &again, WCONTINUED | WNOWAIT | WNOHANG);
    ok &= cont == 0 && id_event(&first, c->pid, CLD_CONTINUED, SIGCONT) && twice == 0 &&
          id_event(&again, c->pid, CLD_CONTINUED, SIGCONT) && cont_handler == 2 * want_handler;
    ok &= queue_is(want_queue);
    status = 0; consumed = raw_wait(c->pid, &status, WCONTINUED | WNOHANG);
    ok &= consumed == c->pid && WIFCONTINUED(status);
    memset(&empty, 0, sizeof empty);
    no_more = raw_id(c->pid, &empty, WCONTINUED | WNOHANG);
    ok &= no_more == 0 && empty.si_pid == 0 && byte_read(c->reply, 'A');
    printf("    stop-handler=%d continue-handler=%d notify=%d events=%s\n",
           stop_handler, cont_handler, notify, ok ? "ok" : "WRONG");
    return ok;
}
static int running_continue_case(void) {
    if (!setup(DFL, 1, 0)) return 0;
    struct child *c = spawn_child();
    if (!c || kill(c->pid, SIGCONT) != 0 || !command(c, 'A') || !byte_read(c->reply, 'A')) return 0;
    siginfo_t info; memset(&info, 0, sizeof info);
    long r = raw_id(c->pid, &info, WCONTINUED | WNOHANG);
    return r == 0 && info.si_pid == 0 && queue_is(0);
}
static int exit_nowait_case(void) {
    if (!setup(DFL, 1, 0)) return 0;
    struct child *c = spawn_child();
    if (!command(c, 'x')) return 0;
    siginfo_t first, again, final;
    memset(&first, 0, sizeof first); memset(&again, 0, sizeof again); memset(&final, 0, sizeof final);
    long a = raw_id(c->pid, &first, WEXITED | WNOWAIT);
    long b = raw_id(c->pid, &again, WEXITED | WNOWAIT | WNOHANG);
    long d = raw_id(c->pid, &final, WEXITED | WNOHANG);
    if (d == 0 && final.si_pid == c->pid) mark_gone(c->pid);
    errno = 0; long last = raw_wait(c->pid, NULL, WNOHANG); int e = errno;
    int ok = a == 0 && b == 0 && d == 0 && id_event(&first, c->pid, CLD_EXITED, 7) &&
             id_event(&again, c->pid, CLD_EXITED, 7) && id_event(&final, c->pid, CLD_EXITED, 7) &&
             last == -1 && e == ECHILD;
    printf("    waitid repeats=%ld,%ld consume=%ld after=%ld/%d\n", a, b, d, last, e);
    return queue_is(1) && ok;
}
static int handler_reenter_case(void) {
    if (!setup(CAUGHT, 0, 0)) return 0;
    struct child *c = spawn_child(), *live = spawn_child();
    if (!c || !live) return 0;
    /* A different, still-live child makes this valid even if scheduling lets
     * the handler run immediately before the outer wait enters the kernel. */
    nested_target = live->pid;
    if (!command(c, 'x')) return 0;
    int status = 0;
    long r = raw_wait(c->pid, &status, 0);
    int at_return = handled;
    returned = 1;
    if (r == c->pid) mark_gone(c->pid);
    printf("    outer=%ld status=0x%x handler=%d nested=%d/%d later=%d\n",
           r, status, at_return, (int)nested_result, (int)nested_error, (int)handler_after_return);
    return exited_seven(r, c->pid, status) && at_return == 1 && handler_after_return == 0 &&
           nested_result == 0 && nested_error == 0 && pending_chld() == 0;
}
static int bad_copy_case(const struct test_case *t) {
    if (!setup(DFL, 1, 0)) return 0;
    long length = sysconf(_SC_PAGESIZE);
    if (length <= 0) return 0;
    void *page = MAP_FAILED, *bad = (void *)(uintptr_t)1;
    if (t->readonly) {
        page = mmap(NULL, (size_t)length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (page == MAP_FAILED) return 0;
        memset(page, 0xa7, (size_t)length);
        if (mprotect(page, (size_t)length, PROT_READ) != 0) { munmap(page, (size_t)length); return 0; }
        bad = page;
    }
    struct child *c = spawn_child();
    int ok = command(c, t->deferred ? 'x' : 'X');
    siginfo_t info;
    if (ok && !t->deferred) ok = peek_ready(c, WEXITED, &info);
    if (!ok) { if (page != MAP_FAILED) munmap(page, (size_t)length); return 0; }
    errno = 0;
    long r = t->waitid ? raw_id(c->pid, bad, WEXITED | (t->nowait ? WNOWAIT : 0))
                       : raw_wait(c->pid, bad, 0);
    int e = errno, status = 0;
    errno = 0; long next = raw_wait(c->pid, &status, WNOHANG); int next_e = errno;
    if (next == c->pid || (next == -1 && next_e == ECHILD)) mark_gone(c->pid);
    ok = r == -1 && e == EFAULT;
    ok &= t->nowait ? exited_seven(next, c->pid, status) : next == -1 && next_e == ECHILD;
    int unchanged = 1;
    if (page != MAP_FAILED) {
        const unsigned char *p = page;
        for (long i = 0; i < length; ++i) if (p[i] != 0xa7) unchanged = 0;
        munmap(page, (size_t)length);
    }
    printf("    copyout=%ld/%d followup=%ld/%d nowait=%d unchanged=%d\n", r, e, next, next_e, t->nowait, unchanged);
    return queue_is(1) && unchanged && ok;
}

#define EX(name, disp, block, delay, fl) {name, EXIT_CASE, disp, block, delay, fl, 0, 0, 0}
#define ST(name, disp, block, delay, fl) {name, STOP_CONTINUE, disp, block, delay, fl, 0, 0, 0}
#define BC(name, id, delay, ro, nw) {name, BAD_COPY, DFL, 1, delay, 0, id, ro, nw}
static const struct test_case cases[] = {
    EX("dfl-blocked-ready", DFL, 1, 0, 0),
    EX("dfl-blocked-deferred", DFL, 1, 1, 0),
    EX("dfl-unblocked-ready", DFL, 0, 0, 0),
    EX("ign-blocked-ready", IGN, 1, 0, 0),
    EX("ign-blocked-deferred", IGN, 1, 1, 0),
    EX("ign-unblocked-ready", IGN, 0, 0, 0),
    EX("ign-unblocked-deferred", IGN, 0, 1, 0),
    EX("nocldwait-dfl-blocked-ready", DFL, 1, 0, SA_NOCLDWAIT),
    EX("nocldwait-dfl-blocked-deferred", DFL, 1, 1, SA_NOCLDWAIT),
    EX("nocldwait-dfl-unblocked-ready", DFL, 0, 0, SA_NOCLDWAIT),
    EX("nocldwait-dfl-unblocked-deferred", DFL, 0, 1, SA_NOCLDWAIT),
    EX("nocldwait-handler-blocked-ready", CAUGHT, 1, 0, SA_NOCLDWAIT),
    EX("nocldwait-handler-blocked-deferred", CAUGHT, 1, 1, SA_NOCLDWAIT),
    EX("nocldwait-handler-unblocked-ready", CAUGHT, 0, 0, SA_NOCLDWAIT),
    EX("nocldwait-handler-unblocked-deferred", CAUGHT, 0, 1, SA_NOCLDWAIT),
    EX("handler-before-wait-return", CAUGHT, 0, 1, 0),
    {"consume-signal-before-wait", CONSUME_FIRST, 0, 0, 0, 0, 0, 0, 0},
    {"signalfd-after-wait", SIGNALFD_AFTER, 0, 0, 0, 0, 0, 0, 0},
    {"two-exits-one-pending", COALESCE, 0, 0, 0, 0, 0, 0, 0},
    {"ign-multiple-live-child", MULTIPLE, IGN, 1, 0, 0, 0, 0, 0},
    {"nocldwait-multiple-live-child", MULTIPLE, CAUGHT, 1, 0, SA_NOCLDWAIT, 0, 0, 0},
    ST("stop-dfl-blocked-ready", DFL, 1, 0, 0),
    ST("stop-dfl-blocked-deferred", DFL, 1, 1, 0),
    ST("stop-ign-blocked-deferred", IGN, 1, 1, 0),
    ST("stop-handler-deferred", CAUGHT, 0, 1, 0),
    ST("stop-nocldstop-handler", CAUGHT, 0, 1, SA_NOCLDSTOP),
    ST("stop-nocldstop-dfl-blocked", DFL, 1, 1, SA_NOCLDSTOP),
    {"running-cont-no-event", RUNNING_CONTINUE, 0, 0, 0, 0, 0, 0, 0},
    BC("wait4-ready-errno14", 0, 0, 0, 0),
    BC("wait4-deferred-errno14", 0, 1, 0, 0),
    BC("wait4-ready-readonly", 0, 0, 1, 0),
    BC("wait4-deferred-readonly", 0, 1, 1, 0),
    BC("waitid-ready-errno14", 1, 0, 0, 0),
    BC("waitid-deferred-errno14", 1, 1, 0, 0),
    BC("waitid-ready-readonly", 1, 0, 1, 0),
    BC("waitid-deferred-readonly", 1, 1, 1, 0),
    BC("waitid-nowait-errno14", 1, 0, 0, 1),
    BC("waitid-nowait-readonly", 1, 0, 1, 1),
    {"waitid-exit-nowait-repeat", EXIT_NOWAIT, 0, 0, 0, 0, 0, 0, 0},
    {"handler-reenter-wait", HANDLER_REENTER, 0, 0, 0, 0, 0, 0, 0},
};
static int execute_case(const struct test_case *t) {
    switch (t->kind) {
    case EXIT_CASE: return exit_case(t);
    case CONSUME_FIRST: case SIGNALFD_AFTER: case COALESCE: return independent_case(t);
    case MULTIPLE: return multiple_case(t);
    case STOP_CONTINUE: return stop_continue_case(t);
    case RUNNING_CONTINUE: return running_continue_case();
    case BAD_COPY: return bad_copy_case(t);
    case EXIT_NOWAIT: return exit_nowait_case();
    case HANDLER_REENTER: return handler_reenter_case();
    }
    return 0;
}
static int cleanup_children(void) {
    if (!setup(DFL, 1, 0)) return 0;
    for (int i = 0; i < child_count; ++i) {
        close(children[i].command); close(children[i].reply);
        if (__atomic_load_n(&shared->child[i].live, __ATOMIC_ACQUIRE)) kill(children[i].pid, SIGKILL);
    }
    long deadline = now_ms() + 900;
    for (int attempt = 0; attempt < 450 && now_ms() < deadline; ++attempt) {
        int left = 0;
        for (int i = 0; i < child_count; ++i) {
            if (!__atomic_load_n(&shared->child[i].live, __ATOMIC_ACQUIRE)) continue;
            int status; long r = raw_wait(children[i].pid, &status, WNOHANG);
            if (r == children[i].pid || (r == -1 && errno == ECHILD)) mark_gone(children[i].pid);
            else ++left;
        }
        if (!left) return 1;
        delay_ms(2);
    }
    return 0;
}
static void supervisor_kill_children(void) {
    for (int i = 0; i < MAX_CHILDREN; ++i) {
        if (!__atomic_load_n(&shared->child[i].live, __ATOMIC_ACQUIRE)) continue;
        pid_t pid = __atomic_load_n(&shared->child[i].pid, __ATOMIC_RELAXED);
        if (pid > 0) kill(pid, SIGKILL);
    }
}
static int supervisor_reap(pid_t pid, int *status, long milliseconds) {
    long deadline = now_ms() + milliseconds;
    for (int attempt = 0; attempt < 4000 && now_ms() < deadline; ++attempt) {
        long r = raw_wait(pid, status, WNOHANG);
        if (r == pid) return 1;
        if (r == -1 && errno != EINTR) return 0;
        delay_ms(2);
    }
    return 0;
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED || !setup(DFL, 0, 0) || signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 2;
    int ran = 0, failed = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        if (argc > 1 && strcmp(argv[1], cases[i].name) != 0) continue;
        memset(shared, 0, sizeof *shared);
        printf("CASE %s\n", cases[i].name);
        ++ran;
        pid_t worker = fork();
        if (worker == 0) {
            int ok = execute_case(&cases[i]);
            int clean = cleanup_children();
            printf("    case-result=%s cleanup=%s\n", ok ? "ok" : "WRONG", clean ? "ok" : "WRONG");
            finish(ok && clean ? 0 : 1);
        }
        if (worker < 0) { ++failed; printf("  %s WRONG fork errno=%d\n", cases[i].name, errno); continue; }
        int status = 0, reaped = supervisor_reap(worker, &status, 6000), timeout = !reaped;
        if (!reaped) {
            supervisor_kill_children();
            reaped = supervisor_reap(worker, &status, 1000);
            if (!reaped) { kill(worker, SIGKILL); reaped = supervisor_reap(worker, &status, 1000); }
        }
        int left = 0;
        for (int k = 0; k < MAX_CHILDREN; ++k)
            left += __atomic_load_n(&shared->child[k].live, __ATOMIC_ACQUIRE) != 0;
        if (left) supervisor_kill_children();
        int ok = reaped && !timeout && !left && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        printf("  %s %s status=0x%x timeout=%d reaped=%d remaining=%d\n",
               cases[i].name, ok ? "ok" : "WRONG", status, timeout, reaped, left);
        failed += !ok;
        if (!reaped || left) { printf("  stopped after incomplete cleanup\n"); break; }
    }
    munmap(shared, 4096);
    if (!ran) { printf("unknown test case\n"); return 2; }
    printf("CCHILDWAIT %s (%d/%d cases)\n", failed ? "FAIL" : "PASS", ran - failed, ran);
    return failed != 0;
}
