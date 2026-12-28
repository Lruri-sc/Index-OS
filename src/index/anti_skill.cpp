#include "index/anti_skill.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/imaginary_number_district.hpp"

namespace index {

void anti_skill_init(AntiSkill &m) {
    m.lock = 0;
}

void anti_skill_lock(AntiSkill &m) {
    uint32_t held = 0;
    uint32_t failed = 0;
    // ldaxr/stxr must stay in one asm block so the exclusive monitor set by the
    // load survives to the store. Whoever finds the lock held sleeps in WFE with that
    // monitor on the lock word: the store that lets go of it is what ends the WFE.
    asm volatile(
        "   b       2f\n"
        "1: wfe\n"                // until somebody writes to the word (or for no reason: it looks again)
        "2: ldaxr   %w0, [%2]\n"
        "   cbnz    %w0, 1b\n"     // held
        "   stxr    %w1, %w3, [%2]\n"
        "   cbnz    %w1, 2b\n"     // somebody else was quicker, or the monitor was lost
        : "=&r"(held), "=&r"(failed)
        : "r"(&m.lock), "r"(1u)
        : "memory");
    // [dbg] record holder for the deadlock watchdog (see _irqsave below).
    m.owner_cpu = static_cast<int32_t>(arch::this_cpu_id());
}

bool anti_skill_mine(const AntiSkill &m) {
    return __atomic_load_n(&m.owner_cpu, __ATOMIC_RELAXED) == static_cast<int32_t>(arch::this_cpu_id());
}

bool anti_skill_trylock(AntiSkill &m) {
    uint32_t held = 0;
    uint32_t failed = 0;
    asm volatile(
        "1: ldaxr   %w0, [%2]\n"
        "   cbnz    %w0, 2f\n"       // held by someone: give up
        "   stxr    %w1, %w3, [%2]\n"
        "   cbnz    %w1, 1b\n"       // lost the store race: look again
        "2:\n"
        : "=&r"(held), "=&r"(failed)
        : "r"(&m.lock), "r"(1u)
        : "memory");
    if (held != 0) return false;
    m.owner_cpu = static_cast<int32_t>(arch::this_cpu_id());
    return true;
}

void anti_skill_unlock(AntiSkill &m) {
    m.owner_cpu = -1; // [dbg] mark free before releasing
    // The store-release publishes what was written under the lock. It also clears the exclusive monitor
    // of each core that waits in anti_skill_lock(), and that is a wake-up event for its WFE (Arm ARM,
    // "WFE wake-up events"). No SEV: it goes to every core there is, for every lock let go of, whether
    // anybody waits or not. In an emulator that wakes one host thread for each idle core each time.
    asm volatile("stlr wzr, [%0]" ::"r"(&m.lock) : "memory");
}

uint64_t anti_skill_lock_irqsave(AntiSkill &m) {
    const uint64_t flags = arch::read_daif();
    arch::disable_irq();
    // [dbg] deadlock watchdog: if the lock stays held implausibly long, the
    // holder probably leaked it (e.g. left the critical section via leave_user
    // without unlocking). Dump who holds it + the acquiring call site so the
    // leaking path is identifiable, then keep trying.
    uint64_t spins = 0;
    while (m.lock != 0) {
        // ~8e8 spins (~hundreds of ms) before flagging: g_fs_lock legitimately
        // holds for a while when a core reads a multi-MB ELF/.so off virtio-blk
        // while sibling cores exec concurrently, so a lower threshold false-
        // positived on parallel exec. A genuine deadlock is permanent and will
        // keep re-flagging past this window.
        if (++spins >= 800000000ull) {
            namespace d = imaginary_number_district;
            d::write("[DEADLOCK lock@"); d::hex(reinterpret_cast<uint64_t>(&m));
            d::write(" held_cpu="); d::dec(static_cast<uint64_t>(static_cast<uint32_t>(m.owner_cpu)));
            d::write(" site="); d::hex(m.owner_site);
            d::write(" spinner="); d::dec(arch::this_cpu_id());
            d::write("]\n");
            spins = 0;
        }
    }
    anti_skill_lock(m);
    m.owner_site = reinterpret_cast<uint64_t>(__builtin_return_address(0));
    return flags;
}

void anti_skill_unlock_irqrestore(AntiSkill &m, uint64_t flags) {
    anti_skill_unlock(m);
    arch::write_daif(flags);
}

} // namespace index
