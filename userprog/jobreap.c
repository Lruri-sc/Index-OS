// Fatal-kill reap-predicate regression (fortis931 kill_one_locked ->
// esper_notify_parent_of_exit_locked). The bug is only reachable when ANOTHER
// process kills the victim via kill(pid,sig) -> fortis931_kill (a self-raise
// takes the linux_exit_running path, which already uses the canonical notifier).
//
// Layout: main forks a victim child C (long sleep) and a killer sibling K. Main
// (C's parent) parks in nanosleep(300ms) -- a NON-wait4 blocker (wake_cntpct!=0).
// K waits 50ms then kill(C, SIGKILL). The old loose predicate treated main's
// nanosleep park as a wait4 waiter: it woke main early with regs[0]=C.pid AND
// force-freed C, so main's waitpid(C) then returns ECHILD. The fix leaves C a
// zombie for main's own wait and never disturbs the nanosleep.
#include <unistd.h>
#include <stdio.h>
#include <signal.h>
#include <sys/wait.h>
#include <time.h>

int main(void) {
    pid_t c = fork();
    if (c == 0) { struct timespec s = {5, 0}; nanosleep(&s, 0); _exit(0); } // victim
    if (c < 0) { printf("JOBREAP FORK-FAIL c\n"); return 1; }

    pid_t k = fork();
    if (k == 0) {
        struct timespec s = {0, 50L * 1000 * 1000}; // 50ms: main parks first
        nanosleep(&s, 0);
        kill(c, SIGKILL);   // EXTERNAL kill of the sibling -> fortis931_kill
        _exit(0);
    }
    if (k < 0) { printf("JOBREAP FORK-FAIL k\n"); kill(c, SIGKILL); return 1; }

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    struct timespec ts = {0, 300L * 1000 * 1000}, rem = {0, 0};
    int r = nanosleep(&ts, &rem);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;

    int st = 0, stk = 0;
    pid_t w = waitpid(c, &st, 0);   // must reap the SIGKILLed victim here
    waitpid(k, &stk, 0);            // reap the killer

    int ok_sleep = (ms >= 250);                    // not woken early by C's death
    int ok_reap  = (w == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
    if (ok_sleep && ok_reap)
        printf("JOBREAP PASS ms=%ld\n", ms);
    else
        printf("JOBREAP FAIL r=%d ms=%ld w=%d(c=%d) st=0x%x signalled=%d term=%d\n",
               r, ms, w, c, st, WIFSIGNALED(st), WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    return (ok_sleep && ok_reap) ? 0 : 1;
}
