// Shared-table lifetime regression for Index, aarch64 Linux / static musl.
// Build: zig cc -target aarch64-linux-musl -static -Os -Wall -Wextra
//        -o /private/tmp/clonelife.elf clonelife.c
// No pthread or CLONE_THREAD is used; clone children request SIGCHLD.
//
// --fd: ordinary fork control, then CLONE_FILES child exec must preserve the
//       parent's CLOEXEC descriptor and descriptor flags.
// --sigh: a CLONE_VM|CLONE_VFORK|CLONE_SIGHAND child exec must preserve the
//         parent's caught handler. musl supplies the signal restorer.
// --owner: owner exits first; a borrower retains its table through slot churn,
//          writes afterward, and its exit must release the final pipe writer.
// No argument runs all cases. This is not a deterministic SMP race reproducer.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { WAIT_MS = 15000, CHURN_COUNT = 8 };
static unsigned char child_stack[65536] __attribute__((aligned(16)));
static volatile int child_exec_error;

static void raw_exit(int code) __attribute__((noreturn));
static void raw_exit(int code) {
    // _exit() in musl issues exit_group. On the shared-mm exec failure path,
    // Index would then terminate the parent too; SYS_exit exits only this child.
    syscall(SYS_exit, code);
    for (;;) {}
}

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void short_pause(void) {
    const struct timespec ts = { 0, 10000000 };
    nanosleep(&ts, 0);
}

static int expired(int64_t start) {
    int64_t now = now_ms();
    if (start < 0 || now < 0) return 1;
    if (now - start < WAIT_MS) return 0;
    errno = ETIMEDOUT;
    return 1;
}

static int nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int write_exact(int fd, const void *buf, size_t size) {
    const char *p = buf;
    while (size) {
        ssize_t n = write(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += n;
        size -= (size_t)n;
    }
    return 0;
}

// All callers use a nonblocking pipe read end. An early EOF is failure while
// waiting for a protocol message, not successful completion.
static int read_exact(int fd, void *buf, size_t size) {
    char *p = buf;
    int64_t start = now_ms();
    while (size) {
        if (expired(start)) return -1;
        ssize_t n = read(fd, p, size);
        if (n > 0) {
            p += n;
            size -= (size_t)n;
            continue;
        }
        if (n == 0) { errno = EPIPE; return -1; }
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return -1;
        short_pause();
    }
    return 0;
}

static int await_eof(int fd) {
    int64_t start = now_ms();
    for (;;) {
        if (expired(start)) return -1;
        char byte;
        ssize_t n = read(fd, &byte, 1);
        if (n == 0) return 0;
        if (n > 0) { errno = EPROTO; return -1; }
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return -1;
        short_pause();
    }
}

static int wait_child(pid_t child, int *status) {
    int64_t start = now_ms();
    for (;;) {
        if (expired(start)) return -1;
        pid_t result = waitpid(child, status, WNOHANG);
        if (result == child) return 0;
        if (result < 0 && errno != EINTR) return -1;
        short_pause();
    }
}

static int status_ok(int status) {
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void stop_child(pid_t child) {
    if (child <= 0) return;
    kill(child, SIGKILL); // only the exact PID created by this test
    int ignored;
    (void)wait_child(child, &ignored);
}

static void exec_true(void) {
    char *const argv[] = { (char *)"/bin/true", 0 };
    char *const envp[] = { 0 };
    execve(argv[0], argv, envp);
}

static int fd_exec_case(unsigned long flags, const char *label) {
    int fd = open("/etc/hostname", O_RDONLY);
    if (fd < 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
        printf("CLONELIFE FAIL %s setup errno=%d\n", label, errno);
        if (fd >= 0) close(fd);
        return 1;
    }
    // No CLONE_VM: both returns use independent copies of the original stack.
    long child = syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0);
    if (child == 0) {
        exec_true();
        raw_exit(111);
    }
    if (child < 0) {
        printf("CLONELIFE FAIL %s clone errno=%d\n", label, errno);
        close(fd);
        return 1;
    }
    int status = 0;
    if (wait_child((pid_t)child, &status) != 0) {
        printf("CLONELIFE FAIL %s wait errno=%d\n", label, errno);
        stop_child((pid_t)child);
        close(fd);
        return 1;
    }
    if (!status_ok(status)) {
        printf("CLONELIFE FAIL %s child status=%#x (111 means exec failed)\n",
               label, status);
        close(fd);
        return 1;
    }
    errno = 0;
    int got_flags = fcntl(fd, F_GETFD);
    int saved_errno = errno;
    close(fd);
    if (got_flags < 0 || !(got_flags & FD_CLOEXEC)) {
        printf("CLONELIFE FAIL %s parent fd flags=%d errno=%d\n",
               label, got_flags, saved_errno);
        return 1;
    }
    printf("CLONELIFE PASS %s\n", label);
    return 0;
}

static void caught_usr1(int sig) { (void)sig; }

static int sigh_child(void *unused) {
    (void)unused;
    exec_true();
    child_exec_error = errno;
    raw_exit(111);
}

static int sigh_exec_case(void) {
    struct sigaction action, saved, got;
    memset(&action, 0, sizeof action);
    memset(&got, 0, sizeof got);
    action.sa_handler = caught_usr1;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, &saved) != 0) {
        printf("CLONELIFE FAIL sigh-exec setup errno=%d\n", errno);
        return 1;
    }
    child_exec_error = 0;
    int flags = CLONE_VM | CLONE_VFORK | CLONE_SIGHAND | SIGCHLD;
    pid_t child = clone(sigh_child, child_stack + sizeof child_stack, flags, 0);
    if (child < 0) {
        int saved_errno = errno;
        sigaction(SIGUSR1, &saved, 0);
        printf("CLONELIFE FAIL sigh-exec clone errno=%d\n", saved_errno);
        return 1;
    }
    // VFORK resumes the parent only after exec/exit. Query before installing
    // anything else; restoring the old disposition below cannot mask the bug.
    int query = sigaction(SIGUSR1, 0, &got);
    int query_errno = errno;
    int status = 0;
    int waited = wait_child(child, &status);
    int wait_errno = errno;
    if (waited != 0) stop_child(child);
    int restored = sigaction(SIGUSR1, &saved, 0);
    if (waited != 0 || !status_ok(status) || child_exec_error) {
        printf("CLONELIFE FAIL sigh-exec child wait=%d errno=%d status=%#x exec_errno=%d\n",
               waited, wait_errno, status, child_exec_error);
        return 1;
    }
    if (query != 0 || got.sa_handler != caught_usr1 || restored != 0) {
        printf("CLONELIFE FAIL sigh-exec parent handler changed query=%d errno=%d restored=%d\n",
               query, query_errno, restored);
        return 1;
    }
    printf("CLONELIFE PASS sigh-exec\n");
    return 0;
}

struct owner_message { int32_t borrower; int32_t error; };

static void run_owner(int tx, int gate) __attribute__((noreturn));
static void run_owner(int tx, int gate) {
    long borrower = syscall(SYS_clone, (unsigned long)(CLONE_FILES | SIGCHLD),
                            0, 0, 0, 0);
    if (borrower == 0) {
        char go = 0;
        if (read_exact(gate, &go, 1) != 0 || go != 'G') raw_exit(112);
        // The owner is already reaped and several Esper allocations have run.
        // Do not close tx: EOF must be caused by the last borrower's EXIT.
        char done = 'D';
        if (write_exact(tx, &done, 1) != 0) raw_exit(113);
        raw_exit(0);
    }
    struct owner_message message = {
        (int32_t)borrower, borrower < 0 ? errno : 0
    };
    if (write_exact(tx, &message, sizeof message) != 0) raw_exit(114);
    raw_exit(borrower < 0 ? 115 : 0);
}

static int owner_exit_case(void) {
    int data[2] = { -1, -1 }, gate[2] = { -1, -1 };
    pid_t owner = -1, borrower = -1;
    int owner_reaped = 0, bad = 1;
    const char *phase = "setup";
    if (pipe(data) != 0 || pipe(gate) != 0 ||
        nonblock(data[0]) != 0 || nonblock(gate[0]) != 0) goto cleanup;
    owner = (pid_t)syscall(SYS_clone, (unsigned long)SIGCHLD, 0, 0, 0, 0);
    if (owner == 0) {
        // Drop unused ends BEFORE borrowing the table. After CLONE_FILES,
        // either process closing them would close the same shared descriptor.
        close(data[0]);
        close(gate[1]);
        run_owner(data[1], gate[0]);
    }
    if (owner < 0) { phase = "owner-clone"; goto cleanup; }
    close(data[1]); data[1] = -1;
    close(gate[0]); gate[0] = -1;

    struct owner_message message;
    phase = "owner-message";
    if (read_exact(data[0], &message, sizeof message) != 0) goto cleanup;
    if (message.borrower <= 0 || message.error) {
        errno = message.error ? message.error : EPROTO;
        goto cleanup;
    }
    borrower = (pid_t)message.borrower;
    phase = "owner-wait";
    int status = 0;
    if (wait_child(owner, &status) != 0) goto cleanup;
    owner_reaped = 1;
    if (!status_ok(status)) { errno = EPROTO; goto cleanup; }

    // A missing owner-slot pin would let one of these constructors reset its
    // table before the borrower resumes. Only one churn process runs at a time.
    phase = "slot-churn";
    for (int i = 0; i < CHURN_COUNT; ++i) {
        pid_t child = (pid_t)syscall(SYS_clone, (unsigned long)SIGCHLD, 0, 0, 0, 0);
        if (child == 0) raw_exit(0);
        if (child < 0) goto cleanup;
        if (wait_child(child, &status) != 0) {
            stop_child(child);
            goto cleanup;
        }
        if (!status_ok(status)) { errno = EPROTO; goto cleanup; }
    }

    phase = "borrower-release";
    char go = 'G';
    if (write_exact(gate[1], &go, 1) != 0) goto cleanup;
    close(gate[1]); gate[1] = -1;
    phase = "borrower-write-after-owner-exit";
    char done = 0;
    if (read_exact(data[0], &done, 1) != 0) goto cleanup;
    if (done != 'D') { errno = EPROTO; goto cleanup; }
    phase = "last-borrower-exit-eof";
    if (await_eof(data[0]) != 0) goto cleanup;
    // The borrower was reparented when its owner exited; waitpid(borrower)
    // from this monitor would legitimately return ECHILD. EOF is the oracle.
    bad = 0;

cleanup:
    if (bad) {
        int saved_errno = errno;
        if (!owner_reaped) stop_child(owner);
        if (borrower > 0) kill(borrower, SIGKILL);
        printf("CLONELIFE FAIL owner-exit phase=%s errno=%d\n", phase, saved_errno);
    }
    for (int i = 0; i < 2; ++i) {
        if (data[i] >= 0) close(data[i]);
        if (gate[i] >= 0) close(gate[i]);
    }
    if (!bad) printf("CLONELIFE PASS owner-exit\n");
    return bad;
}

int main(int argc, char **argv) {
    int do_fd = argc == 1, do_sigh = argc == 1, do_owner = argc == 1;
    if (argc == 2) {
        do_fd = strcmp(argv[1], "--fd") == 0;
        do_sigh = strcmp(argv[1], "--sigh") == 0;
        do_owner = strcmp(argv[1], "--owner") == 0;
    }
    if (argc > 2 || !(do_fd || do_sigh || do_owner)) {
        printf("CLONELIFE FAIL usage: clonelife [--fd|--sigh|--owner]\n");
        return 1;
    }
    // On a broken ownership path, protocol writes should report EPIPE instead
    // of killing the test and concealing which lifetime assertion failed.
    struct sigaction ignore;
    memset(&ignore, 0, sizeof ignore);
    ignore.sa_handler = SIG_IGN;
    sigemptyset(&ignore.sa_mask);
    if (sigaction(SIGPIPE, &ignore, 0) != 0 || now_ms() < 0) {
        printf("CLONELIFE FAIL common-setup errno=%d\n", errno);
        return 1;
    }
    int bad = 0;
    if (do_fd) {
        bad |= fd_exec_case(0, "fork-exec-control");
        bad |= fd_exec_case(CLONE_FILES, "files-exec");
    }
    if (do_sigh) bad |= sigh_exec_case();
    if (do_owner) bad |= owner_exit_case();
    printf("CLONELIFE %s\n", bad ? "FAIL" : "PASS");
    return bad ? 1 : 0;
}
