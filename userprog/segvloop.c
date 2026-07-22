// Fatal-fault group-teardown leak regression (usermode.cpp SIGSEGV path). Each
// iteration forks a child that segfaults; the parent is in wait4, so the crashing
// child is AUTO-REAPED (state -> free, not exited). The buggy teardown loop gated
// resource release on state==exited, so it skipped auto-reaped members and leaked
// their reality (mm) slot every crash -- the 128-slot pool exhausts in ~128 iters
// and fork() then fails. The fix gates on mm alone, so this runs cleanly.
#include <unistd.h>
#include <stdio.h>
#include <signal.h>
#include <sys/wait.h>

int main(void) {
    const int N = 300; // > the 128 reality-pool slots, so a per-crash leak shows
    for (int i = 0; i < N; ++i) {
        pid_t c = fork();
        if (c == 0) {
            volatile int *p = 0;
            *p = 1;        // SIGSEGV
            _exit(0);      // unreachable
        }
        if (c < 0) {
            printf("SEGVLOOP FAIL fork failed at i=%d (leaked reality pool exhausted)\n", i);
            return 1;
        }
        int st = 0;
        pid_t w = waitpid(c, &st, 0);
        // Accept either reporting of the crash: WIFSIGNALED(SIGSEGV) or this
        // kernel's WIFEXITED(128+SIGSEGV). The leak is detected by fork() failing
        // above (reality-pool exhaustion), not by the exact status encoding.
        int crashed = (WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV) ||
                      (WIFEXITED(st) && WEXITSTATUS(st) == 128 + SIGSEGV);
        if (w != c || !crashed) {
            printf("SEGVLOOP FAIL i=%d w=%d st=0x%x signalled=%d term=%d exited=%d code=%d\n",
                   i, w, st, WIFSIGNALED(st), WIFSIGNALED(st) ? WTERMSIG(st) : 0,
                   WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : 0);
            return 1;
        }
    }
    printf("SEGVLOOP PASS n=%d\n", N);
    return 0;
}
