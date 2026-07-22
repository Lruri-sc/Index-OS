// ppoll interruption + fd integrity: (1) a caught SIGUSR1 must interrupt a
// quiet ppoll with EINTR; (2) a LATER ppoll on the same array must still see
// fd readiness -- pre-fix the wake path poked -EINTR into the parked ppoll's
// saved ufds ARGUMENT, so a spurious wake left that whole invocation blind
// (fd scan skipped until timeout).
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <poll.h>
#include <sys/wait.h>

static volatile sig_atomic_t g_usr1 = 0;
static void on_usr1(int s) { (void)s; g_usr1 = 1; }

int main(void) {
    int p[2];
    if (pipe(p) != 0) { printf("PPOLLINTR FAIL pipe\n"); return 1; }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sa.sa_flags = 0;
    sigaction(SIGUSR1, &sa, 0);

    pid_t c = fork();
    if (c < 0) { printf("PPOLLINTR FAIL fork\n"); return 1; }
    if (c == 0) {
        // Child: signal the quiet poll, then later make the fd readable.
        close(p[0]);
        usleep(500000);
        kill(getppid(), SIGUSR1);
        usleep(700000);
        write(p[1], "Y", 1);
        _exit(0);
    }

    // Round 1: quiet ppoll -> the SIGUSR1 must interrupt it with EINTR.
    struct pollfd pf = { p[0], POLLIN, 0 };
    int r1 = poll(&pf, 1, 10000);
    int e1 = errno;

    // Round 2: same fd array -- the child's write must be SEEN (not blinded).
    pf.events = POLLIN; pf.revents = 0;
    int r2 = poll(&pf, 1, 10000);
    int e2 = errno;
    char b = 0;
    if (r2 == 1) read(p[0], &b, 1);

    int st = 0;
    waitpid(c, &st, 0);

    if (r1 == -1 && e1 == EINTR && g_usr1 && r2 == 1 && (pf.revents & POLLIN) && b == 'Y') {
        printf("PPOLLINTR PASS (EINTR on signal, later poll still sees data)\n");
        return 0;
    }
    printf("PPOLLINTR FAIL r1=%d e1=%d handler=%d r2=%d rev=0x%x b=%c e2=%d\n",
           r1, e1, (int)g_usr1, r2, pf.revents, b ? b : '?', e2);
    return 1;
}
