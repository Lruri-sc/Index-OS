#include "index/orsola.hpp"

#include "arch/aarch64/cpu.hpp"
#include "drivers/underline.hpp"
#include "index/esper.hpp"
#include "index/item.hpp"
#include "index/kazakiri.hpp"
#include "index/perfect_memory.hpp"
#include "index/system_scan.hpp"
#include "index/usermode.hpp"
#include "index/way_out.hpp"

namespace index {

namespace {

// How long it is looked for before one lies down: microseconds. (The disk of a virtual machine answers within 13 to 25 of
// them, and 30 when its host is busy. Whoever lies down for that and gets up again pays 8 more for it. A disk that needs
// longer needs much longer.)
constexpr uint64_t kLingers = 50;

// If nobody else wants this CPU it is not worth lying down for a moment. Has it come? (No lock is held.)
bool lingers(int awaited) {
    const uint64_t begun = arch::counter(), most = scan_frequency() / 1000000 * kLingers;
    for (uint64_t looks = 0;;) {
        const bool stays = esper_no_ready_observed() && !arch::irq_waits() && arch::counter() - begun < most;
        drivers::underline_round(looks); // (what waits may be the disk itself)
        if (folios_news()) folios_tell(); // (others may wait for the same, or for another one that has come)
        if (folios_came(awaited)) return true;
        if (!stays && !folios_call(awaited)) return false; // (until then the disk has not called anybody away from his work)
    }
}

} // namespace

void orsola_begins(const Esper &me) { folios_patient(me.svc.naps < kOrsolaNaps); }
void orsola_ends(bool counts) {
    folios_patient(false);
    kazakiri_settle(counts);
}

bool orsola_waits(Esper &me, uint64_t *frame, int awaited) {
    frame[0] = me.svc.made_with;
    ++me.svc.naps;
    if (lingers(awaited)) return true;
    const Rest until{bell_of(Thing::errand, folios_errand(awaited)), kHearIn, awaited};
    return !ipc_park_unless_ready(static_cast<int>(me.slot), until, frame, folios_came);
}

void orsola_waits_for_page(Esper &me, uint64_t *frame, int awaited) {
    ++me.page_naps;
    if (lingers(awaited)) return;
    const int idx = static_cast<int>(me.slot);
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (!esper_task_alive(me)) {
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        return leave_dead(idx, frame);
    }
    me.ear.alone = false;
    (void)item_hang_locked(me.ear, bell_of(Thing::errand, folios_errand(awaited)), kHearIn);
    item_barrier();
    if (folios_came(awaited)) {
        item_take_down_locked(me.ear);
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        return;
    }
    save_ctx(&me, frame);
    me.ipc_wait_kind = Esper::IpcWaitKind::Thing;
    me.wake_cntpct = 0;
    lies_down(idx, frame, flags);
}

} // namespace index
