// rt_sigtimedwait test: synchronous signal acceptance (was an EAGAIN stub).
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>
#include <sys/wait.h>

int main(void) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigaddset(&set, SIGUSR2);
    sigprocmask(SIG_BLOCK, &set, NULL); // block so they stay pending for us

    // 1) already-pending: raise SIGUSR1, then accept it synchronously.
    raise(SIGUSR1);
    siginfo_t info;
    int r = sigtimedwait(&set, &info, NULL);
    if (r == SIGUSR1 && info.si_signo == SIGUSR1) printf("PENDING_OK sig=%d\n", r);
    else { printf("PENDING_FAIL r=%d errno=%d si=%d\n", r, errno, info.si_signo); return 1; }

    // 2) timeout: nothing pending, wait 200ms for SIGUSR2 -> EAGAIN.
    struct timespec ts = { 0, 200 * 1000 * 1000 };
    sigset_t only2; sigemptyset(&only2); sigaddset(&only2, SIGUSR2);
    r = sigtimedwait(&only2, NULL, &ts);
    if (r < 0 && errno == EAGAIN) printf("TIMEOUT_OK\n");
    else { printf("TIMEOUT_FAIL r=%d errno=%d\n", r, errno); return 1; }

    // 3) blocking: child sends SIGUSR2 after a short sleep; parent waits (NULL = block).
    pid_t pid = fork();
    if (pid == 0) {
        struct timespec d = { 0, 100 * 1000 * 1000 };
        nanosleep(&d, NULL);
        kill(getppid(), SIGUSR2);
        _exit(0);
    }
    sigset_t w2; sigemptyset(&w2); sigaddset(&w2, SIGUSR2);
    r = sigtimedwait(&w2, &info, NULL);
    if (r == SIGUSR2) printf("BLOCKING_OK sig=%d\n", r);
    else { printf("BLOCKING_FAIL r=%d errno=%d\n", r, errno); return 1; }
    int st; waitpid(pid, &st, 0);

    printf("SIGTW_OK\n");
    return 0;
}
