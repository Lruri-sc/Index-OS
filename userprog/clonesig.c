// CLONE_SIGHAND: a thread group must share ONE signal-disposition table.
//
// Pre-fix linux_clone copied sig_handler/sig_flags/sig_restorer/sig_act_mask into
// every child, so sigaction() in a thread was private to that thread. Linux makes
// it process-wide, and real programs rely on that: a worker thread doing
// `signal(SIGPIPE, SIG_IGN)` left every other thread on SIG_DFL, so the next
// write to a dead pipe killed the whole process.
//
// Check 1 (query) runs FIRST and is non-fatal, so the pre-fix behaviour is a
// clean FAIL rather than the process being terminated by the SIG_DFL SIGUSR1 in
// check 2. The worker stays alive throughout, so nothing is explained by thread
// teardown.
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t hit = 0;
static volatile int worker_ready = 0;
static volatile int main_done = 0;

static void on_usr1(int s) { (void)s; hit = 1; }

static void *worker(void *a) {
    (void)a;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, 0);          // Linux: affects the whole thread group
    worker_ready = 1;
    while (!main_done) sched_yield();     // stay alive; no exit-time side effects
    return 0;
}

int main(void) {
    struct sigaction dfl;
    memset(&dfl, 0, sizeof dfl);
    dfl.sa_handler = SIG_DFL;
    if (sigaction(SIGUSR1, &dfl, 0) != 0) { printf("CLONESIG FAIL sigaction dfl\n"); return 1; }

    pthread_t t;
    if (pthread_create(&t, 0, worker, 0) != 0) { printf("CLONESIG FAIL pthread_create\n"); return 1; }
    for (int i = 0; i < 2000000 && !worker_ready; ++i) sched_yield();
    if (!worker_ready) { printf("CLONESIG FAIL worker never ran\n"); return 1; }

    // 1) The disposition the SIBLING installed must be visible here.
    struct sigaction cur;
    memset(&cur, 0, sizeof cur);
    if (sigaction(SIGUSR1, 0, &cur) != 0) {
        printf("CLONESIG FAIL sigaction query\n");
        main_done = 1; pthread_join(t, 0); return 1;
    }
    if (cur.sa_handler != on_usr1) {
        printf("CLONESIG FAIL disposition not shared: handler=%p want=%p\n",
               (void *)(uintptr_t)cur.sa_handler, (void *)(uintptr_t)on_usr1);
        main_done = 1; pthread_join(t, 0); return 1;
    }

    // 2) ... and it must actually be USED when the signal lands on this thread.
    raise(SIGUSR1);
    for (int i = 0; i < 2000000 && !hit; ++i) sched_yield();
    if (!hit) {
        printf("CLONESIG FAIL shared handler never ran\n");
        main_done = 1; pthread_join(t, 0); return 1;
    }

    main_done = 1;
    pthread_join(t, 0);
    printf("CLONESIG PASS\n");
    return 0;
}
