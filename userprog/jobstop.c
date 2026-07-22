// SIGSTOP-vs-already-parked-sleep job-control regression
// (fortis931 kill_one_locked -> job_control_park_fields_locked).
//
// A process ALREADY blocked in an interruptible sleep (nanosleep / read) that
// receives a SIG_DFL stop signal used to be pulled out by prep_interrupt_wait
// (state=ready, regs[0]=-EINTR) and resumed straight to userspace via load_ctx,
// bypassing the syscall-return drain where job_control_check_stop runs. The
// posted stop was silently lost: `sleep 100` returned EINTR and EXITED instead
// of stopping, so a following `kill -CONT` found no process. The fix converts
// the just-woken sleeper into an in-place job-control stop inside kill_one_locked.
//
// Two subtests, both: park child -> SIGSTOP -> parent must see WIFSTOPPED with
// the child still alive -> SIGCONT -> child reaches a clean exit.
//   A) child parked in nanosleep(5s)      (elr past svc -> resumes with EINTR)
//   B) child parked in read() on a pipe   (elr rewound  -> read replays on CONT)
// Pre-fix: waitpid(WUNTRACED) returns WIFEXITED (child already exited) -> FAIL.
// Post-fix: WIFSTOPPED(SIGSTOP), child alive, CONT, clean exit -> PASS.
#include <unistd.h>
#include <stdio.h>
#include <signal.h>
#include <sys/wait.h>
#include <time.h>

static void nap_ms(long ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000L * 1000L};
    nanosleep(&ts, 0);
}

// Returns 1 on PASS, 0 on FAIL; prints a per-subtest line. `want` is the exit
// code the child runs to AFTER the stop/cont -- asserting it proves the child
// truly resumed and executed its own post-sleep code, not just "some exit".
static int run_sub(const char *name, int use_pipe, int want) {
    int pfd[2] = {-1, -1};
    if (use_pipe && pipe(pfd) != 0) { printf("%s FAIL pipe()\n", name); return 0; }

    pid_t c = fork();
    if (c < 0) { printf("%s FAIL fork\n", name); return 0; }
    if (c == 0) {
        // Child: park in an interruptible sleep, then exit once released.
        if (use_pipe) {
            close(pfd[1]);
            char b;
            // Blocks until the parent writes (after CONT). A stop-then-cont
            // replays this read, so it must NOT return early with EINTR-exit.
            while (read(pfd[0], &b, 1) < 0) { /* restart on EINTR */ }
            _exit(want);
        } else {
            struct timespec s = {5, 0};
            nanosleep(&s, 0); // interrupted by the stop/cont cycle -> returns EINTR
            _exit(want);
        }
    }

    if (use_pipe) close(pfd[0]);
    nap_ms(300); // let the child reach and park in its sleep

    // Stop the parked sleeper.
    kill(c, SIGSTOP);

    int st = 0;
    pid_t w = waitpid(c, &st, WUNTRACED);
    if (w != c || !WIFSTOPPED(st) || WSTOPSIG(st) != SIGSTOP) {
        printf("%s FAIL not-stopped w=%d st=0x%x stopped=%d exited=%d code=%d\n",
               name, w, st, WIFSTOPPED(st), WIFEXITED(st),
               WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        // Best-effort cleanup so a leaked child can't wedge the next subtest.
        kill(c, SIGCONT); kill(c, SIGKILL); waitpid(c, &st, 0);
        return 0;
    }

    // The child must still exist while stopped. kill(pid,0) is a pure existence
    // probe: it must report "alive" (0) WITHOUT terminating the stopped child.
    if (kill(c, 0) != 0) {
        printf("%s FAIL kill0-probe-failed (errno path)\n", name);
        kill(c, SIGCONT); kill(c, SIGKILL); waitpid(c, &st, 0);
        return 0;
    }

    // Resume it and let it run to its own _exit(want).
    kill(c, SIGCONT);
    if (use_pipe) { char x = 'x'; ssize_t n = write(pfd[1], &x, 1); (void)n; close(pfd[1]); }

    w = waitpid(c, &st, 0);
    if (w != c || !WIFEXITED(st) || WEXITSTATUS(st) != want) {
        printf("%s FAIL bad-exit w=%d st=0x%x exited=%d code=%d(want %d) signalled=%d\n",
               name, w, st, WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1,
               want, WIFSIGNALED(st));
        return 0;
    }

    printf("%s PASS exit=%d\n", name, WEXITSTATUS(st));
    return 1;
}

// Dedicated regression for the kill(pid,0) existence-probe bug (independent of
// job control): kill(pid,0) must report liveness WITHOUT terminating the target.
// Pre-fix, it fell through kill_one_locked's fatal branch and killed the child
// with exit code 128; post-fix the child sleeps and runs to its own _exit(55).
static int run_kill0(void) {
    pid_t c = fork();
    if (c < 0) { printf("JOBSTOP-KILL0 FAIL fork\n"); return 0; }
    if (c == 0) { struct timespec s = {1, 0}; nanosleep(&s, 0); _exit(55); }

    nap_ms(200); // child now parked in its 1s sleep
    int r = kill(c, 0); // pure existence probe -- must not signal/kill
    if (r != 0) {
        printf("JOBSTOP-KILL0 FAIL probe-rc=%d\n", r);
        kill(c, SIGKILL); int st = 0; waitpid(c, &st, 0);
        return 0;
    }
    int st = 0;
    pid_t w = waitpid(c, &st, 0); // child must survive the probe and exit 55 itself
    if (w != c || !WIFEXITED(st) || WEXITSTATUS(st) != 55) {
        printf("JOBSTOP-KILL0 FAIL bad-exit st=0x%x exited=%d code=%d(want 55)\n",
               st, WIFEXITED(st), WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        return 0;
    }
    printf("JOBSTOP-KILL0 PASS exit=%d\n", WEXITSTATUS(st));
    return 1;
}

int main(void) {
    int ok = 1;
    ok &= run_kill0();
    ok &= run_sub("JOBSTOP-NANOSLEEP", /*use_pipe=*/0, /*want=*/42);
    ok &= run_sub("JOBSTOP-READ", /*use_pipe=*/1, /*want=*/43);
    printf("JOBSTOP %s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}
