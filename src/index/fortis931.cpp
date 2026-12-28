#include "index/fortis931.hpp"
#include "arch/aarch64/cpu.hpp"
#include "index/jikanwari.hpp"
#include "index/last_order.hpp"

#include "index/aiwass.hpp"
#include "index/anti_skill.hpp"
#include "index/capacity_down.hpp"
#include "index/esper.hpp"
#include "index/group.hpp"
#include "index/linux_abi.hpp"
#include "index/usermode.hpp"

namespace index {

namespace {

// ---- Job control: SIGCONT continues a process as a whole, whatever any thread blocks and
// whether there is a handler (that is seen to separately). A stop that has not come into
// effect everywhere is called off. Nothing happens to one that is not stopped.
bool lies_with_process(const Esper &t) { return t.state == EsperState::waiting && t.ipc_wait_kind == Esper::IpcWaitKind::JobStop; }
template <class F> void each_member_locked(const Group &g, F &&fn) {
    for (Esper *t = g.tasks.first, *next; t != nullptr; t = next) {
        next = t->in_group.after;
        if (esper_task_alive(*t)) fn(*t);
    }
}
void continue_process_locked(Group &g) {
    bool stopped = g.all_stopped;
    each_member_locked(g, [&stopped](Esper &t) {
        t.job_pending_stop = 0;
        t.puppet.may_stop = false;
        stopped |= t.job_stopped;
        t.job_stopped = false;
        if (lies_with_process(t)) esper_publish_ready_locked(t); // it goes on where it has stopped
    });
    if (stopped) group_goes_on_locked(g);
    // Only now: one that lies in the stop of the whole process tells its tracer at once that there is none any more.
    each_member_locked(g, [](Esper &t) {
        if (t.tracer != nullptr) mental_out_news_locked(t);
    });
}

// ---- Who takes it. ----
constexpr uint64_t kContinue = signal_bit(18), kStops = signal_bit(19) | signal_bit(20) | signal_bit(21) | signal_bit(22);

// Would it take this signal now (Linux wants_signal())? One that waits in sigtimedwait() for
// it does, although it blocks it.
bool takes_locked(const Esper &t, int sig) {
    if (!esper_task_alive(t) || esper_lies_stopped(t)) return false;
    return (signals_blocked(&t) & ~t.awaits & signal_bit(sig)) == 0;
}

// Who is woken for it: the one it was addressed to, the leader (it stands first), anybody, but rather one
// that has nothing else to see to. (`had`: what was waiting for the process before.) nullptr: it
// waits until somebody unblocks it.
Esper *taker_locked(Esper &p, int sig, bool to_process, uint64_t had) {
    if (!to_process) return takes_locked(p, sig) ? &p : nullptr;
    Esper *any = nullptr;
    const auto idle = [&any, sig, had](Esper &t) {
        if (!takes_locked(t, sig)) return false;
        if (any == nullptr) any = &t;
        return !esper_sleeps_deep(t) &&
               (t.state == EsperState::running || ((t.own.set | had) & ~signals_blocked(&t)) == 0);
    };
    if (idle(p)) return &p;
    for (Esper *t = p.group->tasks.first; t != nullptr; t = t->in_group.after)
        if (idle(*t)) return t;
    return any;
}

// One thread of a process that stops as a whole, whatever it blocks: a sleeper stops where it is, and with SIGCONT
// its call goes on; any other on its way out of the kernel.
void stop_member_locked(Esper &m, int sig) {
    if (lies_with_process(m)) return;
    if (m.job_pending_stop == 0) m.job_pending_stop = static_cast<uint8_t>(sig);
    if (m.tracer != nullptr) { // (it says so to its tracer, and does that outside of a call)
        if (m.puppet.seized) mental_out_news_locked(m);
        else esper_rouse_locked(m);
        return;
    }
    if (m.state != EsperState::waiting || esper_lies_stopped(m) || esper_sleeps_deep(m) || m.hardcap_park) return;
    if (m.ipc_wait_kind == Esper::IpcWaitKind::Signals) return esper_rouse_locked(m); // (nothing that wakes a sigtimedwait() lets it go on)
    if (m.abi != Abi::Linux && m.ipc_wait_kind == Esper::IpcWaitKind::None) m.elr -= 4; // (the only one that would have found its answer there)
    esper_publish_ready_locked(m);
    esper_stops_locked(m, m.job_pending_stop);
}

// ---- Sending. ----
// Its default action writes a core file, so whoever takes it has to do that itself.
bool leaves_core(int sig) {
    constexpr uint64_t kCore = signal_bit(3) | signal_bit(4) | signal_bit(5) | signal_bit(6) | signal_bit(7) | signal_bit(8) | signal_bit(11) |
                               signal_bit(24) | signal_bit(25) | signal_bit(31);
    return (kCore & signal_bit(sig)) != 0;
}

// [CapacityDown] Post, then take: a signal goes into the store of the task or of the process
// (Linux prepare_signal(), __send_signal_locked(), complete_signal()), and one that would take
// it is woken. Everything else is done by that one, on its own CPU, when it comes by: enter the
// handler, tell its tracer, write a core file (capacity_down.cpp). Only what needs no doing by
// anybody happens here: SIGKILL, a default action that just ends or stops the process, and
// continuing it.
// `one_of_many`: others get it, too. The child that this process is just making was meant then: it has been there since
// somebody called clone(), if anybody asks its parent (Linux struct multiprocess_signals).
Sent send_locked(Esper *to, int sig, const SigOrigin *from, bool to_process, SignalEntry *brought = nullptr, bool one_of_many = false) {
    if (to == nullptr || !esper_task_alive(*to)) return Sent::gone;
    if (sig == 0) return Sent::done;
    Esper &p = *to;
    Group &g = *p.group;
    if (g.ending && sig != 9) return Sent::done; // (it is about to end: Linux prepare_signal())
    const uint64_t bit = signal_bit(sig);
    const bool stop = (bit & kStops) != 0, only = sig == 9 || sig == 19;
    // Stopping and continuing cancel each other, whoever blocks or ignores them.
    if (stop) signals_forget_locked(g, kContinue);
    if (sig == 18) {
        signals_forget_locked(g, kStops);
        continue_process_locked(g);
    }
    const bool native = p.abi != Abi::Linux;
    const uint64_t handler = native || only ? 0 : esper_sigh(&p)->sig_handler[sig];
    const bool nothing = handler == 1 || (handler == 0 && signal_idle(sig));
    const bool guarded = signal_guarded(p);
    // Ignored: it is not even kept, unless it is blocked now -- by the time it is not, somebody
    // may want it -- or a tracer wants to see it.
    if (((native ? 0 : signals_blocked(&p)) & bit) == 0 && (p.tracer == nullptr || sig == 9)) {
        const bool forced = from == nullptr || from->code == 0x80 /*SI_KERNEL*/ || from->above;
        if (nothing || (guarded && handler == 0 && (&g == number_root().first || !(only && forced)))) return Sent::done;
    }
    if (one_of_many && g.making != 0) {
        const uint64_t against = sig == 18 ? kStops : stop ? kContinue : 0;
        for (Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after)
            if (t->making_process) t->for_child = (t->for_child & ~against) | bit;
    }
    if (sig == 9) {
        group_die_locked(g, 128 + 9, 9);
        return Sent::done;
    }
    if (native) { // (it has no way to take one)
        if (stop) fortis931_stop_process_locked(g, sig);
        else group_die_locked(g, 128 + sig, sig);
        return Sent::done;
    }
    SignalsWaiting &at = to_process ? g.signals : p.own;
    const uint64_t had = g.signals.set;
    if (!signal_post_locked(&p, to_process, sig, from, brought)) return Sent::full;
    __atomic_thread_fence(__ATOMIC_SEQ_CST); // against signals_block() without the lock: one of the two sees the other
    Esper *t = taker_locked(p, sig, to_process, had);
    if (t != nullptr && handler == 0 && p.tracer == nullptr && t->tracer == nullptr) {
        const bool awaited = (t->awaits & bit) != 0;
        if (guarded && !only && !awaited) {
            signals_drop_locked(at, bit);
            return Sent::done;
        }
        if (stop && !awaited) {
            signals_drop_locked(at, bit);
            if (!group_stop_refused_locked(g, sig)) fortis931_stop_process_locked(g, sig);
            return Sent::done;
        }
        if (!stop && !nothing && !leaves_core(sig) && !(awaited && (t->sig_mask & bit) != 0)) {
            group_die_locked(g, 128 + sig, sig);
            return Sent::done;
        }
    }
    // Who reads the process's signals from a descriptor looks again.
    (void)item_ring_locked(bell_of(Thing::signals, g.identity), kHearIn);
    if (t != nullptr) esper_rouse_locked(*t);
    return Sent::done;
}

} // namespace

void esper_rouse_locked(Esper &t) {
    if (t.state == EsperState::running) return esper_kick_cpus(esper_cpus_of_locked(t));
    if (t.state != EsperState::waiting || esper_lies_stopped(t) || esper_sleeps_deep(t) || t.hardcap_park) return;
    t.svc.struck = true;
    esper_publish_ready_locked(t);
}

void fortis931_stop_process_locked(Group &g, int sig) {
    each_member_locked(g, [sig](Esper &m) { stop_member_locked(m, sig); });
    esper_kick_cpus(esper_cpus_of_locked(g));
}

Sent fortis931_send_process_locked(Group &g, int sig, Esper *preferred, const SigOrigin *origin, SignalEntry *brought, bool one_of_many) {
    if (preferred != nullptr && (preferred->group != &g || !esper_task_alive(*preferred))) preferred = nullptr;
    return send_locked(preferred != nullptr ? preferred : group_member_locked(g), sig, origin, /*to_process=*/true, brought, one_of_many);
}
bool fortis931_kill_process_locked(Group &g, int sig, Esper *preferred, const SigOrigin *origin) {
    return fortis931_send_process_locked(g, sig, preferred, origin) != Sent::gone;
}
Sent fortis931_send_thread_locked(Esper &t, int sig, const SigOrigin *origin, SignalEntry *brought) {
    return send_locked(&t, sig, origin, /*to_process=*/false, brought);
}

int fortis931_kill_pgrp_locked(Number &pgrp, int sig) {
    // (None of them is gone at once: whoever is ended is there until nothing is left of it.)
    int n = 0;
    for (Group *g = pgrp.group.first; g != nullptr; g = g->in_pgrp.after)
        if (fortis931_send_process_locked(*g, sig, nullptr, nullptr, nullptr, /*one_of_many=*/true) != Sent::gone) ++n;
    return n;
}
int fortis931_kill_pgrp(Number *pgrp, int sig) {
    if (pgrp == nullptr) return 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const int n = fortis931_kill_pgrp_locked(*pgrp, sig);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (n != 0) esper_kick_secondaries(); // whom it woke may run elsewhere
    return n;
}

void signals_retarget_locked(Esper *e, uint64_t which) {
    uint64_t left = signals_of_process(e).set & which;
    if (left == 0 || group_member_locked(*e->group, e) == nullptr) return;
    for (; left != 0; left &= left - 1) {
        const int sig = __builtin_ctzll(left) + 1;
        if (Esper *t = taker_locked(*e, sig, true, 0); t != nullptr && t != e) esper_rouse_locked(*t);
    }
}

// CPU 0, whenever it looks for sleepers whose time has come: so do timers that have run out.
// Caller holds g_esper_lock.
void fortis931_itimer_tick_locked() {
    const uint64_t now = arch::counter();
    group_alarms_locked(now);   // setitimer(ITIMER_REAL)
    jikanwari_tick_locked(now); // [Jikanwari] POSIX timers
    scan_limits_locked();       // [SystemScan] and those that count a process's CPU time
}

} // namespace index
