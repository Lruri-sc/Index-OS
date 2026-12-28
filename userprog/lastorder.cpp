// LastOrder: adversarial regression for the Index-ABI wait/kill hand-off.
//
// A victim owns a live child, tells a sibling killer that it is about to wait,
// then enters SYS_wait while the killer terminates it from another CPU.  Before
// the fix, esper_park_and_pick_keep unconditionally changed the already-dead
// victim back to waiting.  Repeating the exchange either hung the grandparent
// in wait or exhausted the Esper table with unreapable ghosts.

#include "usys.h"

namespace {

constexpr long kIterations = 72;
long g_longest = 0; // yields that a pipe was waited for

[[noreturn]] void fail(const char *what, long iter, long value) {
    uputs("LASTORDER FAIL ");
    uputs(what);
    uputs(" iter=");
    uputdec(iter);
    uputs(" value=");
    uputdec(value);
    uputs("\n");
    sys_exit(1);
}

void close_pair(const int fds[2]) {
    sys_close(fds[0]);
    sys_close(fds[1]);
}

bool pipe_after_sweep(int fds[2]) {
    // Fatal-kill cleanup of a still-referenced victim is intentionally deferred
    // until its old CPU drops the hardware-execution reference.  Let at least a
    // timer tick/sweep happen before declaring the fixed 16-slot Aiwass pool
    // exhausted; a resurrected ghost never becomes sweepable, so retries cannot
    // hide the regression.  (There is no clock in this ABI.  On a real CPU a
    // yield with nobody else ready takes 0.13 us: the 4096 that used to be the
    // limit were over after half a millisecond, and the sweep comes with a
    // 10 ms tick.  Now the limit is only there to end the test.)
    for (long attempt = 0; attempt < (1L << 18); ++attempt) {
        if (attempt > g_longest) g_longest = attempt;
        if (sys_pipe(fds) == 0) return true;
        sys_yield();
    }
    return false;
}

} // namespace

extern "C" [[noreturn]] void _start() {
    for (long iter = 0; iter < kIterations; ++iter) {
        int start[2]; // grandparent -> victim
        int ready[2]; // victim -> killer
        int hold[2];  // victim keeps writer; child blocks on reader until kill
        if (!pipe_after_sweep(start) || !pipe_after_sweep(ready) ||
            !pipe_after_sweep(hold)) {
            fail("pipe", iter, -1);
        }

        const long victim = sys_fork();
        if (victim < 0) fail("fork-victim", iter, victim);
        if (victim == 0) {
            sys_close(start[1]);
            sys_close(ready[0]);

            char token = 0;
            if (sys_read(start[0], &token, 1) != 1) sys_exit(91);
            sys_close(start[0]);

            const long child = sys_fork();
            if (child < 0) sys_exit(92);
            if (child == 0) {
                sys_close(ready[1]);
                sys_close(hold[1]);
                char byte = 0;
                // The only remaining writer belongs to the victim.  Fatal-kill
                // fd teardown produces EOF, after which this orphan exits and is
                // auto-reaped by init.
                const long n = sys_read(hold[0], &byte, 1);
                sys_close(hold[0]);
                sys_exit(n == 0 ? 0 : 93);
            }

            sys_close(hold[0]);
            token = 'R';
            if (sys_write(ready[1], &token, 1) != 1) sys_exit(94);
            sys_close(ready[1]);

            // Give the awakened killer enough EL0 time to mark us exited while
            // staying comfortably below a scheduler tick.  Varying the window
            // prevents one fixed TCG interleave from masking the race.
            const long spins = 2048 * ((iter & 7) + 1);
            for (long i = 0; i < spins; ++i) {
                asm volatile("nop" ::: "memory");
            }

            long status = -1;
            const long reaped = sys_wait(&status);
            // A correctly delivered SIGKILL never returns here.
            sys_exit(reaped == child ? 95 : 96);
        }

        const long killer = sys_fork();
        if (killer < 0) fail("fork-killer", iter, killer);
        if (killer == 0) {
            close_pair(start);
            sys_close(ready[1]);
            close_pair(hold);
            char token = 0;
            if (sys_read(ready[0], &token, 1) != 1) sys_exit(81);
            sys_close(ready[0]);
            sys_exit(sys_kill(victim, SIGKILL) == 0 ? 0 : 82);
        }

        sys_close(start[0]);
        close_pair(ready);
        close_pair(hold);
        char token = 'S';
        if (sys_write(start[1], &token, 1) != 1) fail("start", iter, -1);
        sys_close(start[1]);

        bool saw_victim = false;
        bool saw_killer = false;
        for (int n = 0; n < 2; ++n) {
            const long pid = sys_wait(nullptr);
            if (pid == victim) {
                saw_victim = true;
            } else if (pid == killer) {
                saw_killer = true;
            } else {
                fail("wait-pid", iter, pid);
            }
        }
        if (!saw_victim || !saw_killer) fail("missing-child", iter, -1);

        // Let the reparented pipe child observe EOF and leave before the next
        // iteration.  This also exercises slot reuse after every cross-kill.
        for (int i = 0; i < 128; ++i) sys_yield();
    }

    uputs("  the longest wait for a free pipe: ");
    uputdec(g_longest);
    uputs(" yields\n");
    uputs("LASTORDER PASS (72 cross-CPU kill-vs-wait cycles, no ghost Esper)\n");
    sys_exit(0);
}
