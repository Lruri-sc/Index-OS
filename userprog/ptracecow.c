// ptrace POKETEXT must break copy-on-write. After fork, the tracer and tracee
// share the .text page read-only (CoW, refcount 2). POKETEXT into the tracee's
// .text (a debugger setting a breakpoint) must copy that page PRIVATE for the
// tracee -- otherwise the write lands on the shared physical page and corrupts the
// TRACER's own code. We POKE the tracee, then confirm (a) the tracee got the new
// word and (b) the tracer's own copy of the same .text word is UNCHANGED.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/wait.h>

// The .text word we poke lives in this function; the tracer never calls it after
// poking, so corrupting the tracee's copy is harmless to execution.
__attribute__((noinline, aligned(16))) static int victim(void) { return 0x5a5a; }

int main(void) {
    unsigned long addr = (unsigned long)(void *)&victim;
    uint64_t orig = *(volatile uint64_t *)addr; // tracer's copy of the .text word

    pid_t t = fork();
    if (t < 0) { printf("PTRACECOW FAIL fork\n"); return 1; }
    if (t == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        raise(SIGSTOP);      // stop so the tracer can poke us
        _exit(0);
    }
    int st = 0;
    if (waitpid(t, &st, 0) != t || !WIFSTOPPED(st)) { printf("PTRACECOW FAIL tracee not stopped\n"); return 1; }

    uint64_t poke = orig ^ 0xffffffffULL; // flip low 32 bits (a distinctive word)
    if (ptrace(PTRACE_POKETEXT, t, (void *)addr, (void *)(unsigned long)poke) != 0) {
        printf("PTRACECOW FAIL poketext\n");
        ptrace(PTRACE_KILL, t, 0, 0); waitpid(t, &st, 0); return 1;
    }
    long got = ptrace(PTRACE_PEEKTEXT, t, (void *)addr, 0);
    uint64_t tracer_now = *(volatile uint64_t *)addr; // tracer's OWN copy

    ptrace(PTRACE_KILL, t, 0, 0);
    waitpid(t, &st, 0);

    if ((uint64_t)got != poke) { printf("PTRACECOW FAIL tracee word=0x%lx want=0x%llx\n", got, (unsigned long long)poke); return 1; }
    if (tracer_now != orig) {
        printf("PTRACECOW FAIL tracer .text corrupted: 0x%llx -> 0x%llx (POKETEXT did not break CoW)\n",
               (unsigned long long)orig, (unsigned long long)tracer_now);
        return 1;
    }
    printf("PTRACECOW PASS (POKETEXT breaks CoW: tracee got the poke, tracer's shared .text intact)\n");
    return 0;
}
