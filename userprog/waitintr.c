// wait4 interruption: a caught non-SA_RESTART SIGALRM must interrupt a
// blocking waitpid() with EINTR (the child is still alive); the zombie is then
// reaped normally after SIGKILL. Guards the RETURN-style park convention
// (wait4 resumes by returning regs[0], no svc replay).
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <sys/wait.h>

static volatile sig_atomic_t g_alarm = 0;
static void on_alrm(int s) { (void)s; g_alarm = 1; }

int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alrm;
    sa.sa_flags = 0; // no SA_RESTART: waitpid must return EINTR
    sigaction(SIGALRM, &sa, 0);

    pid_t c = fork();
    if (c < 0) { printf("WAITINTR FAIL fork\n"); return 1; }
    if (c == 0) { for (;;) pause(); _exit(0); }

    alarm(1);
    int st = 0;
    pid_t w = waitpid(c, &st, 0); // child never exits: blocks until SIGALRM
    int err = errno;

    kill(c, SIGKILL);
    pid_t w2 = waitpid(c, &st, 0);

    if (w == -1 && err == EINTR && g_alarm &&
        w2 == c && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL) {
        printf("WAITINTR PASS (waitpid EINTR on signal, reap after kill OK)\n");
        return 0;
    }
    printf("WAITINTR FAIL w=%d errno=%d handler=%d w2=%d st=0x%x\n",
           (int)w, err, (int)g_alarm, (int)w2, st);
    return 1;
}
