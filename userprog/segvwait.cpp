// segvwait: a fatal EL0 fault in a child with NO PersonalReality must be a
// normal fatal-signal death -- the parent's wait() is woken and reports it.
//
// Every Index-ABI Esper lives in the legacy pool and never has an mm, so its
// faults take the kernel's no-mm path (esper_fault_and_pick -> [HeavenCanceller]
// fatal_death_locked). That path used to only flip state=faulted: no exit_code,
// no term_signal and no parent notification. Both orderings are checked here
// against the SAME child action (a write through a null pointer):
//
//   B. the child dies BEFORE the parent calls wait()  (reap-scan path);
//   A. the parent is ALREADY parked in wait()         (wake-the-parent path).
//
// The two orderings are best-effort (the yield loops only bias the scheduler);
// the fixed kernel must report 139 either way, so the test does not depend on
// which one actually happened.
//
// Measured on the pre-fix kernel 6e321e0b (live until 2026-09-24), SMP 1, four
// runs: three printed "B(dead-then-wait): reaped pid=2 code=0" -- a crash
// reported as a clean exit -- and one never returned from wait() at all (the
// parent had parked before the child died). Both are the old behaviour.
//
// The Index ABI's wait status is the raw exit code, so a SIGSEGV death reads
// 128 + 11 = 139. A child that survives the null write exits 42, which the
// parent reports as "did not fault".

#include "usys.h"

namespace {

constexpr long kWantStatus = 128 + 11; // SIGSEGV, Index-ABI raw code

[[noreturn]] void die_by_null_write() {
    volatile long *p = nullptr;
    *p = 0x1DE;      // EL0 data abort -> esper_fault_and_pick(idx, SIGSEGV)
    sys_exit(42);    // only reached if the write did not fault
}

// Returns true iff the child `pid` was reaped with the fatal-signal status.
bool reap_and_check(const char *tag, long pid) {
    long status = -1;
    const long reaped = sys_wait(&status);
    uputs("  "); uputs(tag); uputs(": reaped pid="); uputdec(reaped);
    uputs(" code="); uputdec(status); uputs("\n");
    if (reaped != pid) { uputs("  "); uputs(tag); uputs(": wrong pid\n"); return false; }
    if (status == 42)  { uputs("  "); uputs(tag); uputs(": child did not fault\n"); return false; }
    if (status != kWantStatus) { uputs("  "); uputs(tag); uputs(": wrong status (want 139)\n"); return false; }
    return true;
}

} // namespace

extern "C" [[noreturn]] void _start() {
    uputs("segvwait: start\n");

    // ---- B: the child is already dead when the parent calls wait() ----
    long pid = sys_fork();
    if (pid == 0) die_by_null_write();
    for (int i = 0; i < 200; ++i) sys_yield(); // let the child run and die first
    if (!reap_and_check("B(dead-then-wait)", pid)) {
        uputs("SEGVWAIT FAIL B\n");
        sys_exit(1);
    }

    // ---- A: the parent parks in wait() first, then the child faults ----
    pid = sys_fork();
    if (pid == 0) {
        for (int i = 0; i < 200; ++i) sys_yield(); // let the parent park in wait()
        die_by_null_write();
    }
    if (!reap_and_check("A(wait-then-die)", pid)) {
        uputs("SEGVWAIT FAIL A\n");
        sys_exit(1);
    }

    uputs("SEGVWAIT PASS\n");
    sys_exit(0);
}
