// POSIX real-time signals: sigqueue() delivers a signal carrying a value, and
// multiple sends QUEUE (FIFO per signal number) rather than coalescing. An
// SA_SIGINFO handler must receive each instance with si_code=SI_QUEUE and the
// sender's si_value, in FIFO order. Pre-fix these coalesced into one delivery.
#define _GNU_SOURCE
#include <stdio.h>
#include <signal.h>
#include <unistd.h>

static volatile int vals[8];
static volatile int codes[8];
static volatile int n_got = 0;

static void handler(int sig, siginfo_t *si, void *uc) {
    (void)sig; (void)uc;
    if (n_got < 8) { vals[n_got] = si->si_value.sival_int; codes[n_got] = si->si_code; }
    n_got++;
}

int main(void) {
    const int SIG = SIGRTMIN + 1;
    struct sigaction sa;
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIG, &sa, 0) != 0) { printf("RTSIG FAIL sigaction\n"); return 1; }

    // Block SIG so three sends all queue up before any is delivered.
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIG);
    sigprocmask(SIG_BLOCK, &set, 0);

    const int want[3] = { 0x111, 0x222, 0x333 };
    for (int i = 0; i < 3; ++i) {
        union sigval v; v.sival_int = want[i];
        if (sigqueue(getpid(), SIG, v) != 0) { printf("RTSIG FAIL sigqueue %d\n", i); return 1; }
    }

    // Unblock -> all three must deliver, in FIFO order, each with its own value.
    sigprocmask(SIG_UNBLOCK, &set, 0);
    for (int i = 0; i < 400 && n_got < 3; ++i) usleep(1000);

    if (n_got != 3) {
        printf("RTSIG FAIL got %d deliveries (want 3 -> queuing/coalescing)\n", n_got);
        return 1;
    }
    for (int i = 0; i < 3; ++i) {
        if (vals[i] != want[i] || codes[i] != SI_QUEUE) {
            printf("RTSIG FAIL delivery %d: val=0x%x code=%d (want 0x%x, SI_QUEUE=%d)\n",
                   i, vals[i], codes[i], want[i], SI_QUEUE);
            return 1;
        }
    }
    printf("RTSIG PASS (3 queued sigqueue values FIFO: 0x%x 0x%x 0x%x, SI_QUEUE)\n",
           vals[0], vals[1], vals[2]);
    return 0;
}
