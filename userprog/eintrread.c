// EINTR semantics: a NON-SA_RESTART handler must interrupt a blocking read()
// with -EINTR. Pre-fix failure modes: (a) prep_interrupt clobbered the parked
// svc's saved x0 (the fd) with -EINTR, so the replayed read saw fd=-4 and
// returned EBADF; (b) without the clobber the replay was a forced SA_RESTART,
// so the read never returned and the alarm timeout idiom hung forever.
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <time.h>

static volatile sig_atomic_t g_alarm = 0;
static void on_alrm(int s) { (void)s; g_alarm = 1; }

int main(void) {
    int p[2];
    if (pipe(p) != 0) { printf("EINTRREAD FAIL pipe\n"); return 1; }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alrm;
    sa.sa_flags = 0; // NO SA_RESTART: read must return -1/EINTR
    if (sigaction(SIGALRM, &sa, 0) != 0) { printf("EINTRREAD FAIL sigaction\n"); return 1; }

    alarm(1);
    char c;
    time_t t0 = time(0);
    ssize_t r = read(p[0], &c, 1); // no writer: blocks until the signal
    int err = errno;
    time_t dt = time(0) - t0;

    if (r == -1 && err == EINTR && g_alarm && dt <= 5) {
        printf("EINTRREAD PASS (read interrupted, EINTR after %llds, handler ran)\n",
               (long long)dt);
        return 0;
    }
    printf("EINTRREAD FAIL r=%lld errno=%d (%s) handler=%d dt=%lld\n",
           (long long)r, err, strerror(err), (int)g_alarm, (long long)dt);
    return 1;
}
