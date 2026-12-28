// CLONE_FILES: threads must SHARE one descriptor table, not each get a copy.
//
// Pre-fix linux_clone copied the parent's 64-entry table into every child and
// bumped each backend's refcount, so for a pthread:
//   * closing a pipe's write end in thread A left the OTHER copies open -- the
//     pipe's write refcount never reached 0, so the reader NEVER saw EOF (this
//     class of hang has bitten this project repeatedly);
//   * an fd opened by thread A did not exist in thread B's table at all.
//
// Both checks run while the worker thread is still ALIVE: letting it exit first
// would release its private copy and mask check 1 behind thread teardown.
// The read end is made non-blocking so the pre-fix behaviour is a clean FAIL
// (EAGAIN, write end still open elsewhere) instead of an indefinite hang.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int pfd[2];
static volatile int shared_fd = -1;
static volatile int worker_ready = 0;
static volatile int main_done = 0;

static void *worker(void *arg) {
    (void)arg;
    close(pfd[1]);                        // the ONLY write end, if the table is shared
    shared_fd = open("/etc/hostname", O_RDONLY);
    worker_ready = 1;
    while (!main_done) sched_yield();      // stay alive so no exit-time release helps
    return 0;
}

int main(void) {
    if (pipe(pfd) != 0) { printf("CLONEFD FAIL pipe\n"); return 1; }
    if (fcntl(pfd[0], F_SETFL, O_NONBLOCK) != 0) { printf("CLONEFD FAIL fcntl\n"); return 1; }

    pthread_t t;
    if (pthread_create(&t, 0, worker, 0) != 0) { printf("CLONEFD FAIL pthread_create\n"); return 1; }
    for (int i = 0; i < 2000000 && !worker_ready; ++i) sched_yield();
    if (!worker_ready) { printf("CLONEFD FAIL worker never ran\n"); return 1; }

    // 1) The sibling's close() must be visible here: read gives EOF (0), not EAGAIN.
    char b[32];
    long r = read(pfd[0], b, sizeof b);
    if (r != 0) {
        printf("CLONEFD FAIL no EOF after sibling closed the write end: read=%ld errno=%d\n",
               r, errno);
        main_done = 1; pthread_join(t, 0);
        return 1;
    }

    // 2) The fd the sibling opened must be usable here, and give the real file.
    if (shared_fd < 0) {
        printf("CLONEFD FAIL sibling open failed\n");
        main_done = 1; pthread_join(t, 0);
        return 1;
    }
    memset(b, 0, sizeof b);
    r = read(shared_fd, b, sizeof b - 1);
    if (r <= 0 || b[0] != 'i') {
        printf("CLONEFD FAIL sibling fd not shared: read=%ld errno=%d first='%c'\n",
               r, errno, r > 0 ? b[0] : '?');
        main_done = 1; pthread_join(t, 0);
        return 1;
    }

    main_done = 1;
    pthread_join(t, 0);
    close(shared_fd);
    close(pfd[0]);
    printf("CLONEFD PASS\n");
    return 0;
}
