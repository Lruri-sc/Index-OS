// Cross-process kill with a caught (non-SA_RESTART) signal must interrupt the
// victim's blocking read() with EINTR -- NOT EBADF. Pre-fix,
// prep_interrupt_wait_locked clobbered the parked svc's saved x0 (the fd) with
// -EINTR, so the replayed read ran read(-4) and the victim saw EBADF.
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <sys/wait.h>

static volatile sig_atomic_t g_usr1 = 0;
static void on_usr1(int s) { (void)s; g_usr1 = 1; }

int main(void) {
    int p[2];
    if (pipe(p) != 0) { printf("EINTRKILL FAIL pipe\n"); return 1; }

    pid_t c = fork();
    if (c < 0) { printf("EINTRKILL FAIL fork\n"); return 1; }
    if (c == 0) {
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_usr1;
        sa.sa_flags = 0; // no SA_RESTART
        sigaction(SIGUSR1, &sa, 0);
        close(p[1]);
        char b;
        ssize_t r = read(p[0], &b, 1); // blocks; parent SIGUSR1s us
        int err = errno;
        if (r == -1 && err == EINTR && g_usr1) _exit(42); // correct
        if (r == -1 && err == EBADF) _exit(9);            // the pre-fix bug
        _exit(1);
    }
    close(p[0]);
    usleep(300000); // let the child reach the blocking read
    kill(c, SIGUSR1);
    int st = 0;
    if (waitpid(c, &st, 0) != c || !WIFEXITED(st)) {
        printf("EINTRKILL FAIL waitpid st=0x%x\n", st);
        return 1;
    }
    if (WEXITSTATUS(st) == 42) {
        printf("EINTRKILL PASS (victim read returned EINTR, handler ran)\n");
        return 0;
    }
    printf("EINTRKILL FAIL child exit=%d (9=EBADF clobber bug, 1=other)\n",
           WEXITSTATUS(st));
    return 1;
}
