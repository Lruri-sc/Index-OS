// A2 regression: SIGSTOP must stop a process that makes NO syscalls (a pure CPU
// loop). Such a process never reaches the syscall-return drain, so pre-fix the
// posted stop was never applied and the loop ran straight through it. Post-fix
// the timer-tick preempt path (esper_preempt) applies the stop.
//
// The child spins incrementing a shared-memory counter (no syscalls in the loop).
// The parent observes the counter to prove: stopped => frozen, continued => moving.
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/mman.h>

int main(void) {
    volatile unsigned long *ctr =
        mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (ctr == MAP_FAILED) { printf("CPUSTOP FAIL mmap\n"); return 1; }
    *ctr = 0;

    pid_t c = fork();
    if (c < 0) { printf("CPUSTOP FAIL fork\n"); return 1; }
    if (c == 0) {
        // Pure CPU loop: the ONLY kernel entry is the involuntary timer IRQ.
        for (;;) { (*ctr)++; }
    }

    // Wait until the child is actually spinning.
    for (int i = 0; i < 300 && *ctr == 0; ++i) usleep(2000);
    if (*ctr == 0) { printf("CPUSTOP FAIL child never spun\n"); kill(c, SIGKILL); waitpid(c, 0, 0); return 1; }

    // Post a SIG_DFL stop to the CPU-bound child.
    kill(c, SIGSTOP);

    // It must report WIFSTOPPED within ~2s (bounded so a pre-fix run FAILs cleanly
    // instead of hanging forever on a child that ignored the stop).
    int stopped = 0, st = 0;
    for (int i = 0; i < 200; ++i) {
        pid_t w = waitpid(c, &st, WUNTRACED | WNOHANG);
        if (w == c && WIFSTOPPED(st)) { stopped = 1; break; }
        usleep(10000);
    }
    if (!stopped) {
        printf("CPUSTOP FAIL not-stopped (CPU loop ran through SIGSTOP)\n");
        kill(c, SIGCONT); kill(c, SIGKILL); waitpid(c, 0, 0);
        return 1;
    }
    if (WSTOPSIG(st) != SIGSTOP) { printf("CPUSTOP FAIL wrong stopsig %d\n", WSTOPSIG(st)); kill(c, SIGKILL); waitpid(c, 0, 0); return 1; }

    // Stopped => the counter must be frozen.
    unsigned long a = *ctr;
    usleep(150000);
    unsigned long b = *ctr;
    if (b != a) { printf("CPUSTOP FAIL counter moved while stopped (%lu -> %lu)\n", a, b); kill(c, SIGKILL); waitpid(c, 0, 0); return 1; }

    // Continue => the counter must advance again.
    kill(c, SIGCONT);
    usleep(150000);
    unsigned long d = *ctr;
    kill(c, SIGKILL);
    waitpid(c, 0, 0);
    if (d <= b) { printf("CPUSTOP FAIL counter did not resume after SIGCONT (%lu -> %lu)\n", b, d); return 1; }

    printf("CPUSTOP PASS (stopped frozen at %lu, resumed to %lu)\n", b, d);
    return 0;
}
