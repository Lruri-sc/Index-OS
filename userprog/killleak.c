// Cross-process signal-kill must not leak the victim's address space + ELF image.
// Each fork'd child holds its own reality slot (the pool is ~128); if kill() never
// releases the killed child's mm/ELF, the pool exhausts after ~128 kills and fork
// starts failing. Loop far past the pool size: pre-fix fork fails partway; post-fix
// all iterations succeed. Mirrors segvloop.c but via an EXTERNAL SIGKILL rather
// than a self-fault (a different teardown path -- fortis931 kill vs esper fault).
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>

#define ITERS 250

int main(void) {
    for (int i = 0; i < ITERS; ++i) {
        pid_t c = fork();
        if (c < 0) {
            printf("KILLLEAK FAIL fork failed at i=%d (reality/ELF pool exhausted -> kill leaks mm)\n", i);
            return 1;
        }
        if (c == 0) {
            // Child: block forever until the parent kills it. pause() returns only
            // via a signal; SIGKILL is uncatchable so it dies without running code.
            for (;;) pause();
            _exit(0);
        }
        // Let the child reach pause() (parked, off every core) BEFORE we kill it, so
        // the reap-time address-space free is instant. Killing a still-RUNNING child
        // is also correct but makes the SMP off-core barrier spin -- fine in one shot,
        // but 250x of it is pathologically slow under TCG emulation. This validates
        // the leak fix (mm freed at reap) without that emulator artifact.
        usleep(2000);
        if (kill(c, SIGKILL) != 0) { printf("KILLLEAK FAIL kill at i=%d\n", i); return 1; }
        int st = 0;
        if (waitpid(c, &st, 0) != c) { printf("KILLLEAK FAIL waitpid at i=%d\n", i); return 1; }
        if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) {
            printf("KILLLEAK FAIL i=%d not SIGKILLed (st=0x%x)\n", i, st);
            return 1;
        }
    }
    printf("KILLLEAK PASS (%d fork+SIGKILL+wait cycles, no reality/ELF leak)\n", ITERS);
    return 0;
}
