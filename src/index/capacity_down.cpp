#include "index/capacity_down.hpp"

#include "index/anti_skill.hpp"
#include "index/dark_matter.hpp"
#include "index/fortis931.hpp"
#include "index/group.hpp"
#include "index/jikanwari.hpp"
#include "index/ledger.hpp"
#include "index/linux_abi.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/usermode.hpp"

extern "C" void fpsimd_save(void *area);
extern "C" void fpsimd_restore(const void *area);

namespace index {

// ---- the stores -------------------------------------------------------------------------

namespace {
constexpr int32_t kFromKernel = 0x80, kFromTkill = -6; // si_code
// SIGILL, SIGTRAP, SIGBUS, SIGFPE, SIGSEGV, SIGSYS.
constexpr uint64_t kOwnDoing = signal_bit(4) | signal_bit(5) | signal_bit(7) | signal_bit(8) | signal_bit(11) | signal_bit(31);

// The oldest one of them, and who stands before it. *more: it is not the only one.
SignalEntry *oldest(const SignalsWaiting &at, int sig, SignalEntry **before, bool *more) {
    SignalEntry *found = nullptr;
    *more = false;
    for (SignalEntry *q = at.first, *last = nullptr; q != nullptr && !*more; last = q, q = q->next) {
        if (q->signo != sig) continue;
        *more = found != nullptr;
        if (found != nullptr) continue;
        found = q;
        *before = last;
    }
    return found;
}
// It waits no longer. `missed`: what whoever took it was told a timer had missed; -1: nobody took it.
void done_with(SignalsWaiting &at, SignalEntry *q, SignalEntry *before, int64_t missed) {
    (before != nullptr ? before->next : at.first) = q->next;
    if (at.last == q) at.last = before;
    q->next = nullptr;
    q->signo = 0;
    if (q->timer != nullptr) return jikanwari_back_locked(*q, missed);
    if (q->paid) ledger_give(q->payer, Good::signals, 1);
    q->paid = false;
    if (q != &at.at_hand) dark_matter_free(q);
}
SignalsWaiting &store_with(Esper *e, int sig) {
    return (e->own.set & signal_bit(sig)) != 0 ? e->own : signals_of_process(e);
}
} // namespace

int signal_next(const Esper *e, uint64_t blocked) {
    const SignalsWaiting *const stores[2] = {&e->own, &signals_of_process(e)};
    for (const SignalsWaiting *at : stores) {
        const uint64_t set = __atomic_load_n(&at->set, __ATOMIC_ACQUIRE) & ~blocked;
        if (set != 0) return __builtin_ctzll((set & kOwnDoing) != 0 ? set & kOwnDoing : set) + 1;
    }
    return 0;
}

bool signal_take_locked(Esper *e, int sig, SigOrigin *what) {
    if (what != nullptr) *what = {};
    SignalsWaiting &at = store_with(e, sig);
    if ((at.set & signal_bit(sig)) == 0) return false;
    bool more = false;
    SignalEntry *before = nullptr;
    if (SignalEntry *const q = oldest(at, sig, &before, &more); q != nullptr) {
        const uint32_t missed = q->timer == nullptr ? 0 : jikanwari_missed_locked(*q);
        if (q->timer != nullptr) q->what.uid = missed;
        if (what != nullptr) *what = q->what;
        done_with(at, q, before, missed);
    }
    if (!more) __atomic_fetch_and(&at.set, ~signal_bit(sig), __ATOMIC_ACQ_REL);
    if (sig == 14 /*SIGALRM*/ && &at != &e->own) group_alarm_goes_on_locked(*e->group, true);
    return true;
}

bool signal_post_locked(Esper *to, bool to_process, int sig, const SigOrigin *from, SignalEntry *brought) {
    SignalsWaiting &at = to_process ? signals_of_process(to) : to->own;
    if (brought == nullptr && sig < 32 && (at.set & signal_bit(sig)) != 0) return true; // once is enough
    SigOrigin what;
    what.code = kFromKernel;
    if (from != nullptr) what = *from;
    SignalEntry *q = brought;
    if (q == nullptr) {
        const uint64_t most = sig < 32 && what.code >= 0 ? ~0ull : to->group->rlimits[11 /*RLIMIT_SIGPENDING*/].cur;
        const bool paid = ledger_take(to->uid, Good::signals, 1, most);
        if (at.at_hand.signo == 0 && (paid || most == ~0ull)) { // (nobody forbids it: there is no memory)
            q = &at.at_hand;
        } else if (paid) {
            q = static_cast<SignalEntry *>(dark_matter_alloc(sizeof(SignalEntry)));
            if (q != nullptr) *q = SignalEntry{};
            else ledger_give(to->uid, Good::signals, 1);
        }
        if (q != nullptr) q->paid = paid;
    }
    if (q != nullptr) {
        q->what = what;
        q->payer = to->uid;
        q->signo = static_cast<uint8_t>(sig);
        q->next = nullptr;
        (at.last != nullptr ? at.last->next : at.first) = q;
        at.last = q;
    } else if (sig >= 32 && what.code != 0 /*SI_USER*/) {
        return false;
    }
    ++at.published[sig - 1];
    __atomic_fetch_or(&at.set, signal_bit(sig), __ATOMIC_ACQ_REL);
    return true;
}

void signals_drop_locked(SignalsWaiting &at, uint64_t which) {
    if ((at.set & which) == 0) return;
    for (SignalEntry *q = at.first, *before = nullptr, *next; q != nullptr; q = next) {
        next = q->next;
        if ((which & signal_bit(q->signo)) != 0) done_with(at, q, before, -1);
        else before = q;
    }
    __atomic_fetch_and(&at.set, ~which, __ATOMIC_ACQ_REL);
}

void signals_forget_locked(Group &g, uint64_t which) {
    signals_drop_locked(g.signals, which);
    for (Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after) signals_drop_locked(t->own, which);
    if ((which & signal_bit(14 /*SIGALRM*/)) != 0) group_alarm_goes_on_locked(g, false);
}

void signals_clear_locked(SignalsWaiting &at) {
    signals_drop_locked(at, ~0ull); // (`published` only ever grows)
}

// ---- the mask ---------------------------------------------------------------------------

void signals_block_locked(Esper *me, uint64_t blocked) {
    blocked &= ~kNonmaskable;
    const uint64_t more = blocked & ~signals_blocked(me);
    __atomic_store_n(&me->sig_mask, blocked, __ATOMIC_RELEASE);
    if (more != 0) signals_retarget_locked(me, more);
}

void signals_block(Esper *me, uint64_t blocked) {
    if (esper_alone(me)) {
        // Nobody else could take anything. A signal sent at this very moment is seen by us on
        // our way out, or the sender sees the new mask (send_locked()).
        __atomic_store_n(&me->sig_mask, blocked & ~kNonmaskable, __ATOMIC_RELEASE);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        return;
    }
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    signals_block_locked(me, blocked);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

static void poll_mask(Esper *me, bool on) {
    if (me->poll_armed == on) return;
    const uint64_t own = me->sig_mask, its = me->poll_eff_mask, more = on ? its & ~own : own & ~its;
    me->poll_armed = on;
    if ((signals_of_process(me).set & more) == 0 || esper_alone(me)) return;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    signals_retarget_locked(me, more);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}
void signals_poll_begin(Esper *me) { poll_mask(me, true); }
void signals_poll_over(Esper *me) { poll_mask(me, false); }
void signals_poll_ends_locked(Esper *me) {
    __atomic_store_n(&me->sig_mask, signals_blocked(me), __ATOMIC_RELEASE);
    me->poll_armed = false;
}

bool signal_may_send(const Esper &by, const Esper &to, int sig) {
    return by.group == to.group || by.uid == to.uid || by.uid == to.suid || by.euid == to.uid || by.euid == to.suid ||
           ((by.cap_eff >> 5 /*CAP_KILL*/) & 1u) != 0 || (sig == 18 /*SIGCONT*/ && by.group->session == to.group->session);
}
SigOrigin signal_from(const Esper *by, const Esper *to, int32_t code, int64_t value) {
    SigOrigin what;
    what.code = code;
    what.pid = static_cast<int32_t>(number_seen(by->group->number, to));
    what.uid = linux_id_seen(to, by->uid, false);
    what.value = value;
    what.above = what.pid == 0; // (from there nobody can see who it is)
    return what;
}

// ---- what they do -----------------------------------------------------------------------

bool signal_does_nothing_locked(Esper &me, int sig) {
    return esper_sigh(&me)->sig_handler[sig] <= 1 && (signal_ignored(&me, sig) || (signal_guarded(me) && sig != 19) || group_stop_refused_locked(*me.group, sig));
}

Strike signal_strike_locked(Esper &me, int *sig, SigOrigin *what) {
    for (;;) {
        const bool let = me.puppet.given != 0; // by its tracer, who has heard of it
        if (let) {
            *sig = me.puppet.given;
            *what = me.puppet.given_info;
            me.puppet.given = 0;
        } else {
            *sig = signal_next(&me, signals_blocked(&me));
            if (*sig == 0) return Strike::none;
            me.puppet.of_all = (me.own.set & signal_bit(*sig)) == 0;
            (void)signal_take_locked(&me, *sig, what);
            if (me.tracer != nullptr) return Strike::tracer;
        }
        if (esper_sigh(&me)->sig_handler[*sig] > 1) return Strike::handler;
        // (SIGCONT has come since its tracer heard of this one: that would have cancelled it.)
        const bool stops = *sig >= 19 && *sig <= 22;
        if (signal_does_nothing_locked(me, *sig) || (stops && let && !me.puppet.may_stop)) {
            if (let) return Strike::nothing;
            continue;
        }
        if (!stops) return Strike::dies;
        fortis931_stop_process_locked(*me.group, *sig);
        return Strike::stopped;
    }
}

void signal_dies(Esper &me, int sig, uint64_t *frame) { linux_exit_running(me, 128 + sig, sig, frame); }

namespace {

// PSTATE of a handler: EL0t, interrupts on. Of the interrupted one's only the four condition
// flags are its own to give back: rt_sigreturn() reads the frame from memory that the program
// can write, and must not be made to return to EL1 or with interrupts off.
constexpr uint64_t kPstateUser = 0x340, kPstateFlags = 0xF0000000;

constexpr uint64_t kSaOnStack = 0x08000000, kSaRestorer = 0x04000000, kSaNoDefer = 0x40000000, kSaResetHand = 0x80000000;
constexpr uint32_t kSsOnStack = 1, kSsDisable = 2, kSsAutoDisarm = 1u << 31;

// What rt_sigreturn() needs, and what a handler with SA_SIGINFO is shown: siginfo and
// ucontext, as <signal.h> and <ucontext.h> have them for arm64. struct sigcontext and its
// `__reserved` are aligned to 16 bytes, so there is a hole before each.
struct Head {
    int32_t signo, no, code, pad0;     // siginfo: 128 bytes
    int32_t pid;                       // (or si_addr, si_timerid, si_overrun: SigOrigin)
    uint32_t uid;
    int64_t value;
    uint64_t rest[12];
    uint64_t uc_flags, uc_link;        // ucontext
    uint64_t stack, stack_flags, stack_size;
    uint64_t mask, mask_rest[15];
    uint64_t pad1;
    uint64_t fault_address, regs[31], sp, pc, pstate; // struct sigcontext
    uint64_t pad2;
    uint32_t magic, size, fpsr, fpcr;  // struct fpsimd_context, before v0 to v31 (512 bytes)
};
static_assert(__builtin_offsetof(Head, uc_flags) == 128 && __builtin_offsetof(Head, mask) == 128 + 40 &&
              __builtin_offsetof(Head, fault_address) == 128 + 176 && __builtin_offsetof(Head, magic) == 128 + 464);
constexpr uint32_t kFpsimdMagic = 0x46508001, kFpsimdSize = 528;
// Behind the vectors a record of zeros ends the list; at the top of all is a frame record, so
// that whoever walks the stack gets from the handler to what it has interrupted.
constexpr uint64_t kFrameSize = 0x600, kFrameRecord = kFrameSize - 16;
static_assert(sizeof(Head) + 512 + 16 <= kFrameRecord);

bool on_alternate_stack(const Esper *e, uint64_t sp) {
    return e->ss_size != 0 && (e->ss_flags & kSsAutoDisarm) == 0 && sp > e->ss_sp && sp - e->ss_sp <= e->ss_size;
}

} // namespace

Entered signal_enter_locked(Esper &me, int sig, const SigOrigin &from, uint64_t *frame) {
    SighandTable *const actions = esper_sigh(&me);
    const uint64_t handler = actions->sig_handler[sig], flags = actions->sig_flags[sig];
    uint64_t sp, pc, pstate;
    asm volatile("mrs %0, sp_el0" : "=r"(sp));
    asm volatile("mrs %0, elr_el1" : "=r"(pc));
    asm volatile("mrs %0, spsr_el1" : "=r"(pstate));

    // Below where it is, or on the stack it has put aside for this: a program that has run out
    // of its own can say so.
    const bool aside = (flags & kSaOnStack) != 0 && me.ss_size != 0 && !on_alternate_stack(&me, sp);
    const uint64_t top = aside ? me.ss_sp + me.ss_size : sp;
    const uint64_t base = (top - kFrameSize) & ~uint64_t(15);
    const auto once = [&] { if ((flags & kSaResetHand) != 0) actions->sig_handler[sig] = 0; /*SIG_DFL*/ };
    if (top < kFrameSize || !pr2_user_range_writable(&me, base, kFrameSize)) {
        once(); // (that was its time, even so)
        return Entered::no_room;
    }

    Head h = {};
    h.signo = sig;
    h.code = from.code;
    h.pid = from.pid;
    h.uid = from.uid;
    h.value = from.value;
    h.stack = me.ss_sp;
    h.stack_flags = me.ss_flags;
    h.stack_size = me.ss_size;
    h.mask = me.sig_mask;
    h.fault_address = me.fault_address;
    for (uint32_t i = 0; i < 31; ++i) h.regs[i] = frame[i];
    h.sp = sp;
    h.pc = pc;
    h.pstate = pstate & kPstateFlags;
    h.magic = kFpsimdMagic;
    h.size = kFpsimdSize;
    fpsimd_save(me.fpsimd); // (the kernel uses none: they are the program's still)
    h.fpsr = *reinterpret_cast<const uint32_t *>(me.fpsimd + 512);
    h.fpcr = *reinterpret_cast<const uint32_t *>(me.fpsimd + 516);
    const uint64_t end[2] = {}, record[2] = {frame[29], frame[30]};
    if (!pr2_write_user(&me, base, &h, sizeof(h)) || !pr2_write_user(&me, base + sizeof(h), me.fpsimd, 512) ||
        !pr2_write_user(&me, base + sizeof(h) + 512, end, sizeof(end)) ||
        !pr2_write_user(&me, base + kFrameRecord, record, sizeof(record))) return Entered::no_memory;

    // From here on nothing can fail. The registers that have no part in this stay as they are.
    frame[0] = static_cast<uint64_t>(sig);
    frame[1] = base;                                     // siginfo
    frame[2] = base + __builtin_offsetof(Head, uc_flags); // ucontext
    frame[29] = base + kFrameRecord;
    // (glibc and musl give an address to return to; without one the kernel has its own.)
    frame[30] = (flags & kSaRestorer) != 0 ? actions->sig_restorer[sig] : me.mm != nullptr ? me.mm->sigreturn_va : 0;
    asm volatile("msr sp_el0, %0" ::"r"(base));
    user_ret_set_elr(handler);
    user_ret_set_spsr(kPstateUser | (pstate & kPstateFlags));
    once();
    if ((me.ss_flags & kSsAutoDisarm) != 0) { // the handler may leave this stack for good
        me.ss_sp = me.ss_size = 0;
        me.ss_flags = kSsDisable;
    }
    // (While it runs what has counted until now counts, too: that is the mask that a call has brought with it, if there
    // is one, and that is over with this.)
    signals_poll_ends_locked(&me);
    signals_block_locked(&me, me.sig_mask | actions->sig_act_mask[sig] | ((flags & kSaNoDefer) != 0 ? 0 : signal_bit(sig)));
    return Entered::yes;
}

// Linux force_sig_info_to_task(): it cannot be put off, and there is no going on as if nothing had
// happened. Blocked or ignored, it does what it does by default.
bool linux_force_signal(Esper *e, int sig, const SigOrigin &what, bool by_default) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    uint64_t &handler = esper_sigh(e)->sig_handler[sig];
    if (by_default || handler == 1 /*SIG_IGN*/ || (signals_blocked(e) & signal_bit(sig)) != 0) {
        handler = 0; // SIG_DFL
        (e->poll_armed ? e->poll_eff_mask : e->sig_mask) &= ~signal_bit(sig);
    }
    const bool lives = esper_task_alive(*e) && (e->tracer != nullptr || handler > 1);
    // (It goes the way of all signals: what the program has done itself comes before what others have sent.)
    if (lives) (void)signal_post_locked(e, /*to_process=*/false, sig, &what);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return lives;
}

// ---- the system calls -------------------------------------------------------------------

namespace {

constexpr int64_t kPerm = -1, kNobody = -3, kAgain = -11, kNoMemory = -12, kBadAddress = -14, kInvalid = -22;

// What sigqueue() brings with it. Who sends it is what the program says, by its own numbers.
struct Brought {
    int32_t code = 0, pid = 0;
    uint32_t uid = 0;
    int64_t value = 0;
};

// `t` is there: is it to have the signal, and does it get it? A zombie is there, too, and hears
// nothing. Caller holds g_esper_lock.
int64_t send_one(Esper *me, Esper &t, int32_t sig, bool to_process, const Brought *brought, bool one_of_many = false) {
    if (sig < 0 || sig > static_cast<int32_t>(kSignals)) return kInvalid;
    if (!signal_may_send(*me, t, sig)) return kPerm;
    if (sig == 0) return 0; // it was only a question
    SigOrigin from = signal_from(me, &t, brought != nullptr ? brought->code : to_process ? 0 /*SI_USER*/ : kFromTkill);
    if (brought != nullptr) {
        uint32_t uid = 0;
        if (!from.above) from.pid = brought->pid;
        from.uid = me->user_ns == t.user_ns ? brought->uid : linux_id_meant(me, brought->uid, false, &uid) ? linux_id_seen(&t, uid, false) : ~0u;
        from.value = brought->value;
    }
    const Sent sent = to_process ? fortis931_send_process_locked(*t.group, sig, &t, &from, nullptr, one_of_many)
                                 : fortis931_send_thread_locked(t, sig, &from);
    return sent == Sent::full ? kAgain : 0;
}

// kill() and sigqueue(): one process, by the number of any of its threads.
int64_t to_one(Esper *me, int32_t pid, int32_t sig, bool to_process, int32_t tgid, const Brought *brought) {
    Esper *const t = esper_meant_locked(me, pid);
    if (t == nullptr || (tgid > 0 && number_seen(t->group->number, me) != static_cast<uint32_t>(tgid))) return kNobody;
    return send_one(me, *t, sig, to_process, brought);
}

// kill() with 0 or less: a process group, or -1 for everybody but the caller's own process and
// the first one. One that may not be sent to is no error if there is another.
int64_t to_many(Esper *me, int32_t pid, int32_t sig) {
    int64_t r = kNobody;
    if (pid == -1) {
        for (Group *g = group_first_locked(); g != nullptr; g = g->all.after) {
            if (g == me->group || number_seen(g->number, me) <= 1) continue; // (0: nobody the caller knows of)
            const int64_t e = send_one(me, *g->leader, sig, /*to_process=*/true, nullptr, /*one_of_many=*/true);
            if (r == kNobody) r = 0;
            if (e != kPerm) r = e;
        }
        return r;
    }
    const Number *const pgrp = pid == 0 ? me->group->pgrp : pid != INT32_MIN ? number_meant_locked(me, -pid) : nullptr;
    for (Group *g = pgrp != nullptr ? pgrp->group.first : nullptr; g != nullptr; g = g->in_pgrp.after)
        if (const int64_t e = send_one(me, *g->leader, sig, /*to_process=*/true, nullptr, /*one_of_many=*/true); r != 0) r = e;
    return r;
}

int64_t send_call(uint64_t nr, const uint64_t *arg, Esper *me) {
    const auto word = [arg](int i) { return static_cast<int32_t>(arg[i]); };
    Brought brought;
    const bool queue = nr == 138 || nr == 240;
    const int32_t pid = word(nr == 131 || nr == 240 ? 1 : 0), tgid = nr == 131 || nr == 240 ? word(0) : 0;
    const int32_t sig = word(nr == 131 || nr == 240 ? 2 : 1);
    if (queue) {
        struct { int32_t signo, no, code, pad, pid; uint32_t uid; int64_t value; uint64_t rest[12]; } info;
        static_assert(sizeof(info) == 128);
        if (!pr2_copy_from_user(me, arg[nr == 240 ? 3 : 2], &info, sizeof(info))) return kBadAddress;
        brought = {info.code, info.pid, info.uid, info.value};
    }
    if ((nr == 131 || nr == 240) && tgid <= 0) return kInvalid;
    if (nr != 129 && nr != 138 && pid <= 0) return kInvalid;
    // Nobody may pretend to be the kernel, kill() or tkill(), but to itself: what those say of
    // the sender is true.
    if (queue && (brought.code >= 0 || brought.code == kFromTkill) && static_cast<uint32_t>(pid) != number_seen(me->number, me)) return kPerm;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const int64_t r = nr == 129 && pid <= 0 ? to_many(me, pid, sig)
                                            : to_one(me, pid, sig, nr == 129 || nr == 138, tgid, queue ? &brought : nullptr);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    esper_kick_secondaries(); // (whoever was woken may run there)
    return r;
}

// `size` is always that of 64 signals, and the structure always has a place for the restorer,
// whether SA_RESTORER is set or not: glibc does not set it, and leaves there whatever its stack
// held. (Without the bit the mask used to be read from that place.)
int64_t sigaction(Esper *me, int32_t sig, uint64_t act, uint64_t old, uint64_t size) {
    struct Action { uint64_t handler, flags, restorer, mask; } next = {}, was;
    constexpr uint64_t kKnown = 0x1 | 0x2 | 0x4 | 0x800 | kSaRestorer | kSaOnStack | 0x10000000 | kSaNoDefer | kSaResetHand;
    if (size != 8) return kInvalid;
    if (act != 0 && !pr2_copy_from_user(me, act, &next, sizeof(next))) return kBadAddress;
    if (sig < 1 || sig > static_cast<int32_t>(kSignals) || (act != 0 && (signal_bit(sig) & kNonmaskable) != 0)) return kInvalid;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    SighandTable &all = *esper_sigh(me);
    was = {all.sig_handler[sig], all.sig_flags[sig], all.sig_restorer[sig], all.sig_act_mask[sig]};
    if (act != 0) {
        all.sig_handler[sig] = next.handler;
        all.sig_flags[sig] = next.flags & kKnown; // (an unknown one is not there when read back)
        all.sig_restorer[sig] = next.restorer;
        all.sig_act_mask[sig] = next.mask & ~kNonmaskable;
        // POSIX: also what is waiting. (Unless execve() by another thread has just ended this one: that is for the new program.)
        if (signal_ignored(me, sig) && esper_task_alive(*me)) signals_forget_locked(*me->group, signal_bit(sig));
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return old != 0 && !pr2_copy_to_user(me, old, &was, sizeof(was)) ? kBadAddress : 0;
}

// The new one is read before the old one is written: they may be the same place.
int64_t sigprocmask(Esper *me, int32_t how, uint64_t set, uint64_t old, uint64_t size) {
    if (size != 8) return kInvalid;
    const uint64_t was = me->sig_mask;
    if (set != 0) {
        uint64_t next;
        if (!pr2_copy_from_user(me, set, &next, sizeof(next))) return kBadAddress;
        if (how < 0 || how > 2) return kInvalid;
        signals_block(me, how == 0 /*SIG_BLOCK*/ ? was | next : how == 1 /*SIG_UNBLOCK*/ ? was & ~next : next);
    }
    return old != 0 && !pr2_copy_to_user(me, old, &was, sizeof(was)) ? kBadAddress : 0;
}

int64_t sigaltstack(Esper *me, uint64_t next, uint64_t old) {
    struct Stack { uint64_t sp; uint32_t flags, pad; uint64_t size; } want = {};
    uint64_t sp;
    asm volatile("mrs %0, sp_el0" : "=r"(sp));
    if (next != 0 && !pr2_copy_from_user(me, next, &want, sizeof(want))) return kBadAddress;
    const bool on = on_alternate_stack(me, sp);
    const Stack was = {me->ss_sp, (me->ss_size == 0 ? kSsDisable : on ? kSsOnStack : 0) | (me->ss_flags & kSsAutoDisarm), 0, me->ss_size};
    if (next != 0) {
        const uint32_t mode = want.flags & ~kSsAutoDisarm;
        if (on) return kPerm; // not under one's own feet
        if (mode != 0 && mode != kSsOnStack && mode != kSsDisable) return kInvalid;
        if (mode == kSsDisable) want.sp = want.size = 0;
        else if (want.size < 5120 /*MINSIGSTKSZ*/) return kNoMemory;
        me->ss_sp = want.sp;
        me->ss_size = want.size;
        me->ss_flags = want.flags;
    }
    return old != 0 && !pr2_copy_to_user(me, old, &was, sizeof(was)) ? kBadAddress : 0;
}

// Back to where the handler came from, as its frame has it now: a runtime may have changed the
// registers in it, the vectors, the mask or the alternate stack.
void sigreturn(uint64_t *frame, Esper *me) {
    uint64_t sp;
    asm volatile("mrs %0, sp_el0" : "=r"(sp));
    Head h;
    const auto fails = [me, frame](uint64_t at) { // there is nothing to go back to
        const SigOrigin what = fault_origin(pr2_user_phys(me, at) == 0 ? 1 /*SEGV_MAPERR*/ : 2 /*SEGV_ACCERR*/, at);
        frame[0] = 0;
        if (!linux_force_signal(me, 11 /*SIGSEGV*/, what)) signal_dies(*me, 11, frame);
    };
    if ((sp & 15) != 0 || !pr2_copy_from_user(me, sp, &h, sizeof(h))) return fails(sp);
    me->later.nr = 0;     // (what a call that was cut short would have gone on with is gone, wherever it goes)
    me->lent.on = false;
    for (uint32_t i = 0; i < 31; ++i) frame[i] = h.regs[i];
    asm volatile("msr sp_el0, %0" ::"r"(h.sp));
    user_ret_set_elr(h.pc);
    user_ret_set_spsr(kPstateUser | (h.pstate & kPstateFlags));
    if ((h.pstate & 0x3df) != 0) { // M[4:0] and DAIF: not at another level, nor with the interrupts off (Linux valid_user_regs())
        signals_block(me, h.mask);
        return fails(h.sp);
    }
    // (A frame made by hand may have no vectors: then they stay as they are.)
    if (h.magic == kFpsimdMagic && h.size == kFpsimdSize && pr2_copy_from_user(me, sp + sizeof(h), me->fpsimd, 512)) {
        *reinterpret_cast<uint32_t *>(me->fpsimd + 512) = h.fpsr;
        *reinterpret_cast<uint32_t *>(me->fpsimd + 516) = h.fpcr;
        fpsimd_restore(me->fpsimd);
    }
    // Its alternate stack by sigaltstack()'s rules, and never mind if they say no.
    const uint32_t mode = static_cast<uint32_t>(h.stack_flags) & ~kSsAutoDisarm;
    if (!on_alternate_stack(me, h.sp) && (mode == kSsDisable || (mode <= kSsOnStack && h.stack_size >= 5120))) {
        me->ss_sp = mode == kSsDisable ? 0 : h.stack;
        me->ss_size = mode == kSsDisable ? 0 : h.stack_size;
        me->ss_flags = static_cast<uint32_t>(h.stack_flags);
    }
    signals_block(me, h.mask);
}

} // namespace

void signal_call(uint64_t nr, uint64_t *frame, Esper *me) {
    int64_t r = 0;
    switch (nr) {
    case 132: r = sigaltstack(me, frame[0], frame[1]); break;
    case 134: r = sigaction(me, static_cast<int32_t>(frame[0]), frame[1], frame[2], frame[3]); break;
    case 135: r = sigprocmask(me, static_cast<int32_t>(frame[0]), frame[1], frame[2], frame[3]); break;
    case 136: { // rt_sigpending
        const uint64_t set = signals_waiting(me) & me->sig_mask;
        r = frame[1] > 8 ? kInvalid : pr2_copy_to_user(me, frame[0], &set, frame[1]) ? 0 : kBadAddress;
        break;
    }
    case 139: sigreturn(frame, me); return; // x0 is the interrupted one's
    default: r = send_call(nr, frame, me); break;
    }
    // (What this has sent to the caller itself, or let through, it takes on its way out.)
    frame[0] = static_cast<uint64_t>(r);
}

} // namespace index
