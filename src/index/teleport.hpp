#pragma once

#include <stdint.h>

#include "index/artificial_heaven.hpp"

namespace index {

// Base of the kernel (higher) half of the virtual address space. Must match
// HIGH_BASE in linker.ld. The kernel is linked at kHighHalfBase + load_phys.
constexpr uint64_t kHighHalfBase = 0xFFFFFF8000000000ULL;

// Turn a physical address into its high-half alias (TTBR1 mapping).
inline uint64_t teleport_high_alias(uint64_t phys) {
    return phys | kHighHalfBase;
}

// Teleport (空間移動): Shirai Kuroko's ability to move an object from one set of
// coordinates to another through an internal calculation. Here it is the MMU /
// address translation: a page table that maps virtual coordinates onto physical
// ones: all of memory and the devices once more in the high half, where the kernel is.
struct Teleport {
    bool enabled = false;
    uint32_t va_bits = 0;   // virtual address width (from T0SZ)
    uint32_t pa_bits = 0;   // physical address width (from ID_AA64MMFR0)
    uint32_t blocks = 0;    // 1 GiB blocks mapped, including the device block
    uint64_t mapped_top = 0; // highest mapped physical address (exclusive)
    bool wx_protected = false; // kernel mapped W^X (RO text, NX data)
};

// Build the kernel's map and switch the MMU on; for as long as it takes to get to the high
// half (teleport_go_high, teleport_settle) the same map is in force in the low one, where
// an address is the physical one. Returns the resulting profile.
Teleport teleport_enable(const ArtificialHeaven &heaven);

// Bring a secondary core's MMU online using the boot core's already-built page
// tables and cached register profile. Must run on the secondary itself, with its
// MMU still off. Returns false if the boot core never ran teleport_enable.
bool teleport_enable_secondary();

// Last result, for `status` and other read-only callers.
const Teleport &teleport_status();

// ---- [AIM] AIM拡散力場: whose addresses they are -----------------------------
//
// The field that every esper gives off without knowing, and by which one can be told
// from another. Here it is the number (ASID) that the translations of an address
// space carry in the TLB. Every space has its own, so a core goes from one process to
// the next, or to the kernel and back, and keeps what it knows about all of them.
// (There used to be no numbers: every task switch, every way back to the kernel and
// every round of an idle core told ALL cores to forget ALL they knew.)
//
// 0 is nobody's: an empty table, in force while a core idles. The others are given to an address
// space for as long as it is there (pr2_take_number()). There are teleport_numbers() of them, and
// a space that finds none left cannot be made.
//
// The kernel runs in the high half (TTBR1) and nowhere else, from the moment the MMU
// is on; it has no address in the low half. (The start and the first core's stack used
// to be there, and every process's table had the kernel's own entries among its own:
// EL0 could not use the 1 GiB from 0x40000000.)
//
// What whoever changes a page table has to see to:
//   - an entry of a user's carries kNotGlobal. One without it is everybody's;
//   - an entry that was valid is forgotten by all cores (`tlbi`) right after it has been
//     changed, and BEFORE what it led to is let go. Nothing does it later any more. An
//     entry that was empty needs nothing: empty ones are never remembered;
//   - a space's number is forgotten as a whole (teleport_forget) before its tables are
//     let go, so whoever gets the number next begins with nothing.
constexpr uint64_t kNotGlobal = 1ULL << 11; // in a page's descriptor

// What TTBR0 holds while the space with this table and this number is in force.
inline uint64_t teleport_space(uint64_t table_pa, uint32_t number) {
    return table_pa | static_cast<uint64_t>(number) << 48;
}
// Puts a space in force on this core. (The barrier is for a table that has just been written.)
inline void teleport_enter(uint64_t space) {
    asm volatile("dsb ishst; msr ttbr0_el1, %0; isb" ::"r"(space) : "memory");
}
// Every core forgets all it knows about the space of this number.
inline void teleport_forget(uint32_t number) {
    asm volatile("dsb ishst; tlbi aside1is, %0; dsb ish; isb" ::"r"(static_cast<uint64_t>(number) << 48) : "memory");
}
// 65536, or 256 on a CPU that keeps no more than 8 bits of them.
uint32_t teleport_numbers();
// Nobody's space, as TTBR0 holds it.
uint64_t teleport_nobody();

// Each core once, as soon as it runs in the high half: the identity map it was started
// on is no longer in force here, and nothing of it remembered.
void teleport_settle();

// Goes on at `fn` in the high half, on the same stack, for good. Of the three arguments
// the pointers have to be high already.
extern "C" [[noreturn]] void teleport_go_high(void (*fn)(uint64_t, uint64_t, uint64_t),
                                              uint64_t a, uint64_t b, uint64_t c);

} // namespace index
