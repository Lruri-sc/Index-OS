// SA_RESTART semantics: a handler WITH SA_RESTART must restart a blocking
// read() transparently -- the signal fires mid-read, the handler runs, and the
// read then completes with the data a peer writes later. Pre-fix the
// prep_interrupt regs[0] clobber turned this into read(-4) = EBADF.
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <time.h>
#include <sys/wait.h>

static volatile sig_atomic_t g_alarm = 0;
static void on_alrm(int s) { (void)s; g_alarm = 1; }

int main(void) {
    int p[2];
    if (pipe(p) != 0) { printf("RESTARTREAD FAIL pipe\n"); return 1; }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alrm;
    sa.sa_flags = SA_RESTART; // read must survive the signal and deliver data
    if (sigaction(SIGALRM, &sa, 0) != 0) { printf("RESTARTREAD FAIL sigaction\n"); return 1; }

    pid_t w = fork();
    if (w < 0) { printf("RESTARTREAD FAIL fork\n"); return 1; }
    if (w == 0) {
        // Writer child: write AFTER the parent's alarm has fired, so the read
        // is provably interrupted-then-restarted, not satisfied early.
        close(p[0]);
        struct timespec ts = { 2, 0 };
        nanosleep(&ts, 0);
        write(p[1], "X", 1);
        _exit(0);
    }
    close(p[1]);

    alarm(1);
    char c = 0;
    ssize_t r = read(p[0], &c, 1);
    int err = errno;
    int st = 0;
    waitpid(w, &st, 0);

    if (r == 1 && c == 'X' && g_alarm) {
        printf("RESTARTREAD PASS (SA_RESTART read survived the signal, got data)\n");
        return 0;
    }
    printf("RESTARTREAD FAIL r=%lld c=%c errno=%d (%s) handler=%d\n",
           (long long)r, c ? c : '?', err, strerror(err), (int)g_alarm);
    return 1;
}
