// sigaltstack test: install an alt stack, register SIGSEGV with SA_ONSTACK,
// then overflow/crash and verify the handler runs ON the alt stack (the
// canonical use that fails without a working sigaltstack(2)).
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char altstack[SIGSTKSZ < 16384 ? 16384 : SIGSTKSZ];
static volatile int handler_ran = 0;
static volatile int on_alt = 0;

static void handler(int sig) {
    (void)sig;
    int local;                       // an address on the current (signal) stack
    char *p = (char *)&local;
    on_alt = (p >= altstack && p < altstack + sizeof(altstack));
    handler_ran = 1;
    // recover: jump out via longjmp would be cleaner, but a plain return from a
    // SIGSEGV handler re-faults; instead _exit with a verdict code.
    if (handler_ran && on_alt) _exit(42);
    _exit(7);
}

int main(void) {
    stack_t ss;
    ss.ss_sp = altstack;
    ss.ss_size = sizeof(altstack);
    ss.ss_flags = 0;
    if (sigaltstack(&ss, NULL) != 0) { printf("SIGALT_FAIL setup errno\n"); return 1; }

    // read back
    stack_t old;
    if (sigaltstack(NULL, &old) != 0) { printf("SIGALT_FAIL getback\n"); return 1; }
    if (old.ss_sp != altstack || old.ss_size != sizeof(altstack) || old.ss_flags != 0) {
        printf("SIGALT_FAIL readback sp=%p size=%zu flags=%d\n",
               old.ss_sp, old.ss_size, old.ss_flags);
        return 1;
    }
    printf("SIGALT_SETUP_OK size=%zu\n", old.ss_size);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handler;
    sa.sa_flags = SA_ONSTACK;
    sigaction(SIGSEGV, &sa, NULL);

    // trigger SIGSEGV by writing to a NULL pointer
    volatile char *crash = (volatile char *)0;
    *crash = 1;

    printf("SIGALT_FAIL no_crash\n"); // unreachable
    return 1;
}
