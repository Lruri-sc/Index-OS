// SIGSEGV wait-status regression: a child killed by a fatal fault must be reported
// to wait4 as WIFSIGNALED(SIGSEGV), not WIFEXITED(128+11). Pre-fix
// esper_group_exit_and_pick set exit_code but not term_signal.
#include <unistd.h>
#include <stdio.h>
#include <signal.h>
#include <sys/wait.h>

int main(void) {
    pid_t c = fork();
    if (c == 0) { volatile int *p = 0; *p = 1; _exit(0); } // SIGSEGV
    if (c < 0) { printf("SIGSTAT FORK-FAIL\n"); return 1; }
    int st = 0;
    waitpid(c, &st, 0);
    if (WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV)
        printf("SIGSTAT PASS signalled=SIGSEGV\n");
    else
        printf("SIGSTAT FAIL signalled=%d term=%d exited=%d code=%d\n",
               WIFSIGNALED(st), WIFSIGNALED(st) ? WTERMSIG(st) : 0,
               WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : 0);
    return (WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV) ? 0 : 1;
}
