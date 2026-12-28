#pragma once

#include <stdint.h>

namespace index::arch {

inline uint64_t current_el() {
    uint64_t value = 0;
    asm volatile("mrs %0, CurrentEL" : "=r"(value));
    return (value >> 2) & 3;
}

inline void enable_irq() {
    asm volatile("msr daifclr, #2" ::: "memory");
}

inline void disable_irq() {
    asm volatile("msr daifset, #2" ::: "memory");
}

inline void wait_for_interrupt() {
    asm volatile("wfi");
}

// Does an interrupt wait for being let in? (ISR_EL1.I: whether it is masked makes no difference.)
inline bool irq_waits() {
    uint64_t value = 0;
    asm volatile("mrs %0, isr_el1" : "=r"(value));
    return (value & 1u << 7) != 0;
}

// DAIF (interrupt mask) save/restore for irqsave-style critical sections.
inline uint64_t read_daif() {
    uint64_t value = 0;
    asm volatile("mrs %0, daif" : "=r"(value));
    return value;
}

inline void write_daif(uint64_t value) {
    asm volatile("msr daif, %0" ::"r"(value) : "memory");
}

// Barriers in the inner-shareable domain (the domain the page tables and locks
// live in once SMP is up): order memory (dmb), drain it (dsb), flush the
// pipeline so new system-register state takes effect (isb).
inline void dmb_ish() {
    asm volatile("dmb ish" ::: "memory");
}

inline void dsb_ish() {
    asm volatile("dsb ish" ::: "memory");
}

inline void isb() {
    asm volatile("isb" ::: "memory");
}

// The clock everything is timed by: the virtual counter. It is the one the timer's comparator
// compares with (last_order.cpp) and the one programs may read. The physical counter
// (CNTPCT_EL0) must not be mixed in: under a hypervisor the two differ by an offset, and
// every read of that one leaves the guest. The isb: without it the counter may be read ahead
// of what comes before it, and a time taken on another core could seem to lie in the future.
inline uint64_t counter() {
    uint64_t value = 0;
    asm volatile("isb; mrs %0, cntvct_el0" : "=r"(value) :: "memory");
    return value;
}
// The same for the account of who has a CPU (system_scan.cpp): it may be read a few nanoseconds ahead of what comes
// before it. An isb takes seven of the ninety that a system call takes on Apple's cores, and each of them asks twice.
inline uint64_t counter_loosely() {
    uint64_t value = 0;
    asm volatile("mrs %0, cntvct_el0" : "=r"(value) :: "memory");
    return value;
}

// Raw MPIDR_EL1 affinity (Aff0..Aff3), the firmware-visible identity of a core
// and the target PSCI CPU_ON expects. Mask off the RES1/U/MT flag bits.
inline uint64_t read_mpidr() {
    uint64_t value = 0;
    asm volatile("mrs %0, mpidr_el1" : "=r"(value));
    return value & 0xFF00FFFFFFULL;
}

// Per-core scratch register: we stash this core's logical id (0..n-1) here at
// bring-up so any code can ask "which core am I?" in one instruction.
inline void write_tpidr_el1(uint64_t value) {
    asm volatile("msr tpidr_el1, %0" ::"r"(value) : "memory");
}

inline uint64_t read_tpidr_el1() {
    uint64_t value = 0;
    asm volatile("mrs %0, tpidr_el1" : "=r"(value));
    return value;
}

// Is this core's memory cached yet? Exclusive loads and stores are not for memory that is not:
// on Apple's cores a store of that kind never succeeds there.
inline bool mmu_on() {
    uint64_t value = 0;
    asm volatile("mrs %0, sctlr_el1" : "=r"(value));
    return (value & 1) != 0;
}

inline uint32_t this_cpu_id() {
    return static_cast<uint32_t>(read_tpidr_el1());
}

[[noreturn]] inline void halt() {
    while (true) {
        asm volatile("wfe");
    }
}

} // namespace index::arch
