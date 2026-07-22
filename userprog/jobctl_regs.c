// Job-control regs[0] regression (exercises prep_interrupt_wait_locked skip of
// JobStop). A CPU-bound child loops on write(/dev/null, 1) -- which returns 1
// synchronously and never parks -- so a SIGSTOP lands at the syscall-return drain
// and the child parks in JobStop with regs[0]=1 saved. If a subsequent SIGCONT
// clobbers regs[0] to -EINTR (the bug), the resumed write() "returns" a wrong
// value and the child counts a mismatch. Parent bombards it with STOP/CONT pairs.
#include <unistd.h>
#include <stdio.h>
#include <signal.h>
#include <sys/wait.h>
#include <fcntl.h>

int main(void) {
    int dn = open("/dev/null", O_WRONLY);
    if (dn < 0) { printf("JOBREGS OPEN-FAIL\n"); return 1; }

    pid_t pid = fork();
    if (pid == 0) {
        long bad = 0;
        for (long i = 0; i < 1500000L; ++i) {
            long r = write(dn, "x", 1);
            if (r != 1) { if (++bad > 250) break; }
        }
        _exit(bad == 0 ? 0 : (bad > 200 ? 200 : (int)bad));
    }
    if (pid < 0) { printf("JOBREGS FORK-FAIL\n"); return 1; }

    for (int i = 0; i < 80; ++i) {
        kill(pid, SIGSTOP);
        usleep(1500);
        kill(pid, SIGCONT);
        usleep(1500);
    }
    kill(pid, SIGCONT); // ensure not left stopped before we block on wait

    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
        printf("JOBREGS PASS\n");
    else
        printf("JOBREGS FAIL st=0x%x exited=%d code=%d sig=%d\n",
               st, WIFEXITED(st), WEXITSTATUS(st),
               WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    return 0;
}
