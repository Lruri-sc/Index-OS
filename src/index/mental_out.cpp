#include "index/mental_out.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/artificial_heaven.hpp"
#include "index/capacity_down.hpp"
#include "index/esper.hpp"
#include "index/fortis931.hpp"
#include "index/group.hpp"
#include "index/linux_abi.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/usermode.hpp"
#include "index/walking_church.hpp"

namespace index {

using Stop = Puppet::Stop;
using Todo = SystemCall::Todo;

namespace {

constexpr int32_t kTrap = 5, kKill = 9, kStop = 19; // SIGTRAP, SIGKILL, SIGSTOP
constexpr uint64_t kStepBit = 1ull << 21;           // PSTATE.SS

uint64_t program_counter() {
    uint64_t pc;
    asm volatile("mrs %0, elr_el1" : "=r"(pc));
    return pc;
}

// ---- it stops --------------------------------------------------------------------------------

// What a stop that is no signal's says of itself (Linux ptrace_do_notify()): si_code is what a wait() tells, and
// the sender is the task, by its own numbers.
SigOrigin itself(const Esper &t, int32_t code) {
    SigOrigin what;
    what.code = code;
    what.pid = static_cast<int32_t>(number_seen(t.number, &t));
    what.uid = linux_id_seen(&t, t.uid, false);
    return what;
}

// It lies there from now on, and its tracer hears of it.
void lies_there_locked(Esper &t, Stop stop, uint32_t told, const SigOrigin *what) {
    Puppet &p = t.puppet;
    p.stop = stop;
    p.stopped = true;
    p.listens = p.heard = false;
    p.told = told;
    p.trap = false; // (any stop will do for that)
    p.lets = 0;
    p.signo = static_cast<int32_t>(told & 0x7f);
    p.has_info = what != nullptr;
    p.info = what != nullptr ? *what : SigOrigin{};
    t.ipc_wait_kind = Esper::IpcWaitKind::PtraceStop;
    group_tell_tracer_locked(t);
    mental_out_has_come_locked(t);
}
bool stops(Esper &me, Stop stop, uint32_t told, const SigOrigin *what, uint64_t *frame, uint64_t flags) {
    if (stop != Stop::begin && stop != Stop::end && stop != Stop::event) me.puppet.nr = -1; // (it is in no call)
    save_ctx(&me, frame);
    lies_there_locked(me, stop, told, what);
    lies_down(static_cast<int>(me.slot), frame, flags);
    return true;
}
bool stops_at_call(Esper &me, Stop stop, uint64_t *frame, uint64_t flags) {
    Puppet &p = me.puppet;
    p.message = stop == Stop::begin ? 1 : 2; // PTRACE_EVENTMSG_SYSCALL_ENTRY, _EXIT
    p.x7 = frame[7];
    frame[7] = stop == Stop::begin ? 0 : 1;
    const uint32_t told = (p.options & kOptSysgood) != 0 ? kTrap | 0x80 : kTrap;
    const SigOrigin what = itself(me, static_cast<int32_t>(told));
    return stops(me, stop, told, &what, frame, flags);
}

} // namespace

bool mental_out_begin(Esper &me, uint64_t *frame, uint64_t flags) {
    Puppet &p = me.puppet;
    if (me.tracer == nullptr || !(p.calls || p.emulates)) return false;
    p.skips = p.emulates; // (however it goes on)
    return stops_at_call(me, Stop::begin, frame, flags);
}
bool mental_out_end(Esper &me, uint64_t *frame, uint64_t flags) {
    return me.tracer != nullptr && me.puppet.calls && stops_at_call(me, Stop::end, frame, flags);
}

bool mental_out_wants(const Esper &e, uint32_t event) {
    return __atomic_load_n(&e.tracer, __ATOMIC_ACQUIRE) != nullptr && (event == kEventExec || (e.puppet.options >> event & 1u) != 0);
}
bool mental_out_event(Esper &me, uint32_t event, uint64_t message, uint64_t *frame, uint64_t flags) {
    if (me.tracer == nullptr) return false;
    Puppet &p = me.puppet;
    if ((p.options >> event & 1u) == 0) {
        // Whoever has never said what they want to hear of gets a signal when it runs another program: that is
        // how it was once.
        if (event == kEventExec && !p.seized) {
            const SigOrigin what = itself(me, 0 /*SI_USER*/);
            (void)signal_post_locked(&me, /*to_process=*/false, kTrap, &what);
        }
        return false;
    }
    p.message = message;
    const uint32_t told = static_cast<uint32_t>(kTrap) | event << 8;
    const SigOrigin what = itself(me, static_cast<int32_t>(told));
    return stops(me, Stop::event, told, &what, frame, flags);
}

// (Linux do_jobctl_trap().) The signal that stops the process, or has stopped it; SIGTRAP: none has.
static int32_t stopped_by_locked(const Esper &t) {
    if (t.job_pending_stop != 0) return t.job_pending_stop;
    if (t.job_stopped) return t.job_stop_sig;
    return t.group->all_stopped ? t.group->stop_signal : kTrap;
}
bool mental_out_group(Esper &me, uint64_t *frame, uint64_t flags) {
    Puppet &p = me.puppet;
    int32_t sig = stopped_by_locked(me);
    // (It had stopped when it began to be traced, and SIGCONT has come since.)
    if (!p.seized && sig == kTrap) sig = me.job_stop_sig;
    p.news = p.trap = false;
    group_takes_part_locked(me);
    if (!p.seized) return stops(me, Stop::group, static_cast<uint32_t>(sig), nullptr, frame, flags);
    const uint32_t told = static_cast<uint32_t>(sig) | kEventStop << 8;
    const SigOrigin what = itself(me, static_cast<int32_t>(told));
    return stops(me, Stop::group, told, &what, frame, flags);
}

bool mental_out_signal(Esper &me, int sig, const SigOrigin &what, uint64_t *frame, uint64_t flags) {
    me.puppet.may_stop = true;
    return stops(me, Stop::signal, static_cast<uint32_t>(sig), &what, frame, flags);
}

bool mental_out_entered(Esper &me, uint64_t *frame, uint64_t flags) {
    if (me.tracer == nullptr) return false;
    const SigOrigin what = itself(me, kTrap);
    return stops(me, Stop::step, kTrap, &what, frame, flags);
}

// ---- it goes on ------------------------------------------------------------------------------

void mental_out_lets_locked(Esper &t, const Esper &tracer, int32_t sig) {
    Puppet &p = t.puppet;
    p.lets = sig;
    if (p.stop != Stop::signal || sig == 0 || sig == p.signo) return;
    // (The sender is the thread that traces, not its process.)
    p.info = signal_from(&tracer, &t, 0 /*SI_USER*/);
    p.info.pid = static_cast<int32_t>(number_seen(tracer.number, &t));
}

void mental_out_steps(const Esper &me) {
    if (!me.puppet.steps) return;
    uint64_t pstate;
    asm volatile("mrs %0, spsr_el1" : "=r"(pstate));
    user_ret_set_spsr(pstate | kStepBit);
}
// MDSCR_EL1.SS. Written only when it changes: a hypervisor may have something to do with every access.
void mental_out_steps_here(bool on) {
    static bool now[kMaxCpus];
    bool &is = now[arch::this_cpu_id()];
    if (is == on) return;
    is = on;
    uint64_t mdscr;
    asm volatile("mrs %0, mdscr_el1" : "=r"(mdscr));
    asm volatile("msr mdscr_el1, %0" ::"r"(on ? mdscr | 1 : mdscr & ~1ull));
    asm volatile("isb");
}

void mental_out_goes_on_locked(Esper &me, uint64_t *frame) {
    Puppet &p = me.puppet;
    const Stop stop = p.stop;
    const int32_t lets = p.lets;
    p.stop = Stop::none;
    p.lets = 0;
    p.has_info = false;
    p.message = 0;
    switch (stop) {
    case Stop::none: return;
    case Stop::event: return; // (the call is not over)
    case Stop::begin: {
        frame[7] = p.x7;
        if (p.nr == -1 || p.skips) { // it is not made: x0 is what its tracer has put there
            me.out.on = true;
            me.out.told = me.out.restarts = false;
            me.out.result = frame[0];
        } else {
            // It is made from its svc. The number that counts is not the one in x8, and its tracer may have put the
            // PC elsewhere: it goes on there when the call has been made (Linux).
            const uint64_t pc = program_counter();
            Lent &l = me.lent;
            if (frame[8] != static_cast<uint32_t>(p.nr) || pc != me.svc.pc + 4) {
                if (!l.on) l = {true, false, frame[8], pc};
                l.pc = pc;
                frame[8] = static_cast<uint32_t>(p.nr);
            }
            user_ret_set_elr(me.svc.pc);
            me.svc.todo = Todo::first;
        }
        if (lets != 0) (void)fortis931_send_thread_locked(me, lets, nullptr); // one that comes only now
        return;
    }
    case Stop::end:
        frame[7] = p.x7;
        if (p.nr == -1) me.out.restarts = false; // (its tracer says that this has been no call at all)
        p.nr = -1;
        if (lets != 0) (void)fortis931_send_thread_locked(me, lets, nullptr);
        break;
    case Stop::signal:
        // The very one that it has stopped for, or another one instead. If it is blocked by now it waits again, where it
        // has been before.
        if (lets == 0) break;
        if ((signals_blocked(&me) & signal_bit(lets)) != 0) {
            if (p.of_all) (void)fortis931_send_process_locked(*me.group, lets, &me, &p.info);
            else (void)fortis931_send_thread_locked(me, lets, &p.info);
        } else {
            p.given = lets;
            p.given_info = p.info;
        }
        break;
    case Stop::group: case Stop::step: break;
    }
    mental_out_steps(me);
}

void mental_out_news_locked(Esper &t) {
    Puppet &p = t.puppet;
    if (!p.seized || !esper_task_alive(t)) return;
    if (p.listens) { // it is in that very stop, and tells of it once more
        p.news = false;
        const uint32_t told = static_cast<uint32_t>(stopped_by_locked(t)) | kEventStop << 8;
        const SigOrigin what = itself(t, static_cast<int32_t>(told));
        group_takes_part_locked(t);
        lies_there_locked(t, Stop::group, told, &what);
        return;
    }
    __atomic_store_n(&p.news, true, __ATOMIC_RELEASE);
    if (!p.stopped) esper_rouse_locked(t);
}

void mental_out_born_locked(Esper &child, const Esper &maker) {
    Puppet &p = child.puppet;
    p.cap = maker.puppet.cap;
    p.seized = maker.puppet.seized;
    p.options = maker.puppet.options;
    group_trace_locked(child, maker.tracer);
    if (p.seized) {
        p.trap = true;
    } else {
        const SigOrigin nobody; // SI_USER, and no sender
        (void)signal_post_locked(&child, /*to_process=*/false, kStop, &nobody);
    }
}

void mental_out_has_come_locked(Esper &t) {
    if (!t.puppet.comes) return;
    t.puppet.comes = false;
    Esper *const by = t.tracer;
    if (by != nullptr && by->state == EsperState::waiting && by->ipc_wait_kind == Esper::IpcWaitKind::VforkDone && by->svc.todo == Todo::again)
        esper_publish_ready_locked(*by);
}

void mental_out_let_go_locked(Esper &t) {
    Puppet &p = t.puppet;
    p.cap = p.seized = p.calls = p.emulates = p.steps = p.trap = p.news = p.comes = false;
    p.options = 0;
    const bool there = p.stopped;
    p.stopped = p.listens = false;
    if (!esper_task_alive(t)) return;
    // (If the father has heard already that the process has stopped, it only takes its place in that again.)
    if (const int32_t sig = stopped_by_locked(t); sig != kTrap) t.job_pending_stop = static_cast<uint8_t>(sig);
    if (!there) {
        if (t.job_pending_stop != 0) esper_rouse_locked(t);
    } else if (p.stop == Stop::group && t.job_pending_stop != 0) { // it stays where it is
        p.stop = Stop::none;
        esper_stops_locked(t, t.job_pending_stop);
    } else {
        esper_publish_ready_locked(t);
    }
}

// ---- what its tracer asks for ----------------------------------------------------------------

namespace {

constexpr int64_t kPerm = -1, kNobody = -3, kBadIo = -5, kBadAddress = -14, kInvalid = -22, kNoRoom = -28;
constexpr uint32_t kCapSysPtrace = 19;
constexpr uint64_t kPstateFlags = 0xF0000000, kPstateUser = 0x340;
constexpr uint32_t kOptions = 0xff | kOptExitKill; // (there are no filters to suspend: PTRACE_O_SUSPEND_SECCOMP)

enum Request : uint64_t {
    kTraceMe = 0, kPeekText = 1, kPeekData = 2, kPokeText = 4, kPokeData = 5, kCont = 7, kKillIt = 8, kSingleStep = 9,
    kAttach = 16, kDetach = 17, kSyscall = 24, kSysemu = 31, kSysemuStep = 32,
    kSetOptions = 0x4200, kGetEventMsg = 0x4201, kGetSigInfo = 0x4202, kSetSigInfo = 0x4203, kGetRegSet = 0x4204, kSetRegSet = 0x4205,
    kSeize = 0x4206, kInterrupt = 0x4207, kListen = 0x4208, kPeekSigInfo = 0x4209, kGetSigMask = 0x420a, kSetSigMask = 0x420b,
    kGetSyscallInfo = 0x420e,
};
bool has_cap(const Esper &e) { return (e.cap_eff >> kCapSysPtrace & 1u) != 0; }

struct Locked {
    uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    ~Locked() { anti_skill_unlock_irqrestore(g_esper_lock, flags); }
};

void begins_locked(Esper &t, Esper &tracer, bool cap) {
    group_trace_locked(t, &tracer);
    t.puppet.cap = cap;
}

// (Linux ptrace_traceme().) Not twice, and not by a father who may do less than the caller. Who has a father that
// has just ended is traced by nobody.
int64_t trace_me(Esper &me) {
    const Locked l;
    Esper *const father = me.group->father;
    if (me.tracer != nullptr || father == nullptr) return kPerm;
    if (!has_cap(*father) && (me.cap_perm & ~father->cap_perm) != 0) return kPerm;
    if (esper_task_alive(*father) && esper_task_alive(me)) begins_locked(me, *father, has_cap(me));
    return 0;
}

// kFdParked: the caller waits until that one lies there.
int64_t attach_locked(Esper &me, uint32_t pid, bool seize, uint64_t options) {
    // To find it, to ask, and to begin is one step: a moment later the number can be another process's, or that one
    // may have started a set-user-ID program. (Who has been ended by another CPU since this call began gets nobody
    // any more: nothing would tell those that it traces.)
    Esper *const t = esper_task_alive(me) ? esper_meant_locked(&me, static_cast<int32_t>(pid)) : nullptr;
    if (me.svc.begun) return t != nullptr && t->tracer == &me && t->puppet.comes ? kFdParked : 0;
    if (t == nullptr) return kNobody;
    if (t->group == me.group || t->tracer != nullptr || t->abi != Abi::Linux || !esper_task_alive(*t) || !church_may_look(&me, t, /*attach=*/true)) return kPerm;
    begins_locked(*t, me, has_cap(me));
    Puppet &p = t->puppet;
    p.seized = seize;
    p.options = static_cast<uint32_t>(options) * (seize ? 1u : 0u);
    if (!seize) (void)fortis931_send_thread_locked(*t, kStop, nullptr);
    if (t->state == EsperState::waiting && t->ipc_wait_kind == Esper::IpcWaitKind::JobStop) { // it has stopped: for its tracer now
        const uint32_t sig = t->job_stop_sig, told = seize ? sig | kEventStop << 8 : sig;
        if (t->svc.todo != Todo::none) {
            // In the middle of a call, which would have gone on after that as if nothing had been (stops_in_call_locked()).
            // Now somebody looks: it ends the call, as it would have on Linux when the stop came, and stops again on its
            // way out. Only then are its registers what a debugger expects of them.
            t->job_pending_stop = t->job_stop_sig;
            p.trap = p.comes = true;
            esper_publish_ready_locked(*t);
            return kFdParked;
        }
        const SigOrigin what = itself(*t, static_cast<int32_t>(told));
        p.message = 0;
        p.nr = -1; // (it is in no call: that is over)
        lies_there_locked(*t, Stop::group, told, seize ? &what : nullptr);
    }
    return 0;
}
int64_t attach(Esper &me, uint64_t *frame, uint32_t pid, bool seize, uint64_t addr, uint64_t options) {
    if (seize && (addr != 0 || (options & ~uint64_t(kOptions)) != 0)) return kBadIo;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (const int64_t r = attach_locked(me, pid, seize, options); r != kFdParked) {
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        return r;
    }
    sleeps_in_call(me, frame);
    me.ipc_wait_kind = Esper::IpcWaitKind::VforkDone; // (as for vfork(): only SIGKILL ends it before)
    lies_down(static_cast<int>(me.slot), frame, flags);
    return kFdParked;
}

// The caller's tracee `pid`, and as long as this lives it stays that very task, with its memory: a kill -9 may come from
// another CPU at any time. It has to be in a stop, for its registers and its memory mean nothing before, and only
// there can it be made to go on (Linux ptrace_check_attach(); `any`: not for this request).
struct Tracee {
    Esper *t = nullptr;
    Tracee(const Esper &me, uint32_t pid, bool any) {
        const Locked l;
        Esper *const found = esper_meant_locked(&me, static_cast<int32_t>(pid));
        if (found == nullptr || found->tracer != &me) return;
        if (!any && (!esper_task_alive(*found) || !found->puppet.stopped || found->puppet.listens)) return;
        t = found;
        esper_look_locked(*t);
    }
    ~Tracee() { if (t != nullptr) esper_look_away(); }
    Tracee(const Tracee &) = delete;
    Tracee &operator=(const Tracee &) = delete;
};
bool lies_there(const Esper &t) { return esper_task_alive(t) && t.puppet.stopped && !t.puppet.listens; } // (still; under the lock)

// PTRACE_CONT, _SYSCALL, _SYSEMU, _SYSEMU_SINGLESTEP, _SINGLESTEP, _DETACH.
int64_t goes_on(Esper &me, Esper &t, uint64_t how, uint64_t sig) {
    if (sig > kSignals) return kBadIo;
    const Locked l;
    if (!lies_there(t)) return kNobody; // (it has been killed since)
    Puppet &p = t.puppet;
    p.calls = how == kSyscall;
    p.emulates = how == kSysemu || how == kSysemuStep;
    p.steps = how == kSingleStep || how == kSysemuStep;
    if (sig == static_cast<uint64_t>(kKill) && (p.stop == Stop::signal || p.stop == Stop::begin || p.stop == Stop::end)) {
        group_die_locked(*t.group, 128 + kKill, kKill);
        return 0;
    }
    mental_out_lets_locked(t, me, static_cast<int32_t>(sig));
    if (how == kDetach) {
        group_trace_locked(t, nullptr);
        mental_out_let_go_locked(t);
        return 0;
    }
    p.stopped = false; // (and if its process has stopped, it goes on all the same)
    esper_publish_ready_locked(t);
    return 0;
}

int64_t interrupt(Esper &t) {
    const Locked l;
    if (!esper_task_alive(t)) return kNobody;
    Puppet &p = t.puppet;
    if (!p.seized) return kBadIo;
    if (p.listens) {
        mental_out_news_locked(t);
        return 0;
    }
    __atomic_store_n(&p.trap, true, __ATOMIC_RELEASE); // (if it is in a stop, after that)
    if (!p.stopped) esper_rouse_locked(t);
    return 0;
}
int64_t listen(Esper &t) {
    const Locked l;
    if (!lies_there(t)) return kNobody;
    Puppet &p = t.puppet;
    if (!p.seized || p.stop != Stop::group) return kBadIo;
    p.listens = true;
    if (p.news) mental_out_news_locked(t); // something has happened since it stopped
    return 0;
}

// ---- its registers ----
struct Vector { uint64_t base, size; }; // struct iovec
struct General { uint64_t x[31], sp, pc, pstate; }; // struct user_pt_regs
static_assert(sizeof(General) == 34 * 8);

// NT_PRSTATUS, NT_PRFPREG, NT_ARM_TLS, NT_ARM_HW_BREAK, NT_ARM_HW_WATCH, NT_ARM_SYSTEM_CALL.
constexpr uint64_t kGeneral = 1, kFloats = 2, kTls = 0x401, kBreaks = 0x402, kWatches = 0x403, kCallNumber = 0x404;
union Registers {
    General general;
    uint8_t floats[528]; // struct user_fpsimd_state
    uint64_t tls[2];     // TPIDR_EL0, and TPIDR2_EL0, which this CPU has not
    struct { uint32_t what, pad; struct { uint64_t addr; uint32_t ctrl, pad; } at[16]; } debug; // struct user_hwdebug_state
    int32_t call;
};
static_assert(sizeof(Registers) == 528);
// How many bytes there are of that kind, and what they are now; 0: there is no such kind.
uint32_t registers_of(const Esper &t, uint64_t kind, Registers *r) {
    switch (kind) {
    case kGeneral:
        for (uint32_t i = 0; i < 31; ++i) r->general.x[i] = t.regs[i];
        r->general.sp = t.sp_el0;
        r->general.pc = t.elr;
        r->general.pstate = t.spsr & kPstateFlags;
        return sizeof(General);
    case kFloats:
        __builtin_memcpy(r->floats, t.fpsimd, sizeof r->floats);
        __builtin_memset(r->floats + 520, 0, 8);
        return sizeof r->floats;
    case kTls:
        r->tls[0] = t.tpidr;
        r->tls[1] = 0;
        return sizeof(uint64_t);
    // ID_AA64DFR0_EL1's version, and how many a program can have: none, so a debugger does without.
    case kBreaks: case kWatches:
        __builtin_memset(&r->debug, 0, sizeof r->debug);
        r->debug.what = 6 << 8;
        return sizeof r->debug;
    case kCallNumber: r->call = t.puppet.nr; return sizeof r->call;
    default: return 0;
    }
}
int64_t get_registers(Esper &me, const Esper &t, uint64_t kind, uint64_t to) {
    Vector v;
    if (!pr2_copy_from_user(&me, to, &v, sizeof v)) return kBadAddress;
    Registers r;
    const uint32_t size = registers_of(t, kind, &r);
    if (size == 0 || v.size % (kind == kFloats || kind == kCallNumber || kind == kBreaks || kind == kWatches ? 4 : 8) != 0) return kInvalid;
    if (v.size > size) v.size = size;
    if (v.size != 0 && !pr2_copy_to_user(&me, v.base, &r, v.size)) return kBadAddress;
    return pr2_copy_to_user(&me, to + __builtin_offsetof(Vector, size), &v.size, sizeof v.size) ? 0 : kBadAddress;
}
// (What is not given stays as it is. A program can be made to run with other flags, but not at another level or with the
// interrupts off: Linux valid_user_regs().)
int64_t set_registers(Esper &me, Esper &t, uint64_t kind, uint64_t from) {
    Vector v;
    if (!pr2_copy_from_user(&me, from, &v, sizeof v)) return kBadAddress;
    Registers r;
    const uint32_t size = registers_of(t, kind, &r);
    if (size == 0 || v.size % (kind == kFloats || kind == kCallNumber || kind == kBreaks || kind == kWatches ? 4 : 8) != 0) return kInvalid;
    if (v.size > size) v.size = size;
    if (v.size != 0 && !pr2_copy_from_user(&me, v.base, &r, v.size)) return kBadAddress;
    switch (kind) {
    case kGeneral:
        if ((r.general.pstate & 0x3df) != 0) return kInvalid; // (M[4:0] and DAIF)
        for (uint32_t i = 0; i < 31; ++i) t.regs[i] = r.general.x[i];
        t.sp_el0 = r.general.sp;
        t.elr = r.general.pc;
        t.spsr = (t.spsr & kStepBit) | kPstateUser | (r.general.pstate & kPstateFlags);
        break;
    case kFloats: __builtin_memcpy(t.fpsimd, r.floats, 520); break; // (v0 to v31, FPSR, FPCR)
    case kTls: t.tpidr = r.tls[0]; break;
    case kCallNumber: t.puppet.nr = r.call; break;
    default: return v.size <= 8 ? 0 : kNoRoom; // there is no breakpoint to be had
    }
    return 0;
}

// ---- the stop it is in, and what is waiting for it ----
struct Info { // siginfo_t
    int32_t signo, no, code, pad, pid;
    uint32_t uid;
    int64_t value;
    uint64_t rest[12];
};
static_assert(sizeof(Info) == 128);
Info info_of(int32_t sig, const SigOrigin &what) { return {sig, 0, what.code, 0, what.pid, what.uid, what.value, {}}; }

int64_t peek_signals(Esper &me, const Esper &t, uint64_t at, uint64_t to) {
    struct { uint64_t from; uint32_t flags; int32_t count; } ask;
    if (!pr2_copy_from_user(&me, at, &ask, sizeof ask)) return kBadAddress;
    if ((ask.flags & ~1u) != 0 || ask.count < 0) return kInvalid; // (PTRACE_PEEKSIGINFO_SHARED: those of the whole process)
    int32_t n = 0;
    for (; n < ask.count; ++n) {
        Info info = {};
        {
            const Locked l;
            const SignalEntry *q = ((ask.flags & 1u) != 0 ? signals_of_process(&t) : t.own).first;
            for (uint64_t skip = ask.from + static_cast<uint32_t>(n); q != nullptr && skip != 0; --skip) q = q->next;
            if (q == nullptr) break;
            info = info_of(q->signo, q->what);
        }
        if (!pr2_copy_to_user(&me, to + static_cast<uint32_t>(n) * sizeof info, &info, sizeof info)) return n != 0 ? n : kBadAddress;
    }
    return n;
}

int64_t call_info(Esper &me, const Esper &t, uint64_t room, uint64_t to) {
    struct {
        uint8_t op, pad[3];
        uint32_t arch;
        uint64_t pc, sp;
        union {
            struct { uint64_t nr, args[6]; } entry;
            struct { int64_t rval; uint8_t is_error; } exit;
        };
    } s;
    __builtin_memset(&s, 0, sizeof s);
    s.arch = 0xC00000B7; // AUDIT_ARCH_AARCH64
    s.pc = t.elr;
    s.sp = t.sp_el0;
    uint64_t size = 24;
    const bool told = t.puppet.told == (kTrap | 0x80); // (without PTRACE_O_TRACESYSGOOD it is like any other SIGTRAP)
    if (told && t.puppet.stop == Stop::begin) {
        s.op = 1;
        s.entry.nr = static_cast<uint64_t>(static_cast<int64_t>(t.puppet.nr));
        for (uint32_t i = 0; i < 6; ++i) s.entry.args[i] = t.regs[i];
        size = 80;
    } else if (told && t.puppet.stop == Stop::end) {
        s.op = 2;
        s.exit.rval = static_cast<int64_t>(t.regs[0]);
        s.exit.is_error = s.exit.rval < 0 && s.exit.rval >= -4095;
        size = 33;
    }
    return pr2_copy_to_user(&me, to, &s, room < size ? room : size) ? static_cast<int64_t>(size) : kBadAddress;
}

} // namespace

int64_t linux_ptrace(Esper &me, uint64_t *frame) {
    const uint64_t request = frame[0], addr = frame[2], data = frame[3];
    const uint32_t pid = static_cast<uint32_t>(frame[1]);
    if (request == kTraceMe) return trace_me(me);
    if (request == kAttach || request == kSeize) return attach(me, frame, pid, request == kSeize, addr, data);

    const Tracee tracee(me, pid, /*any=*/request == kKillIt || request == kInterrupt);
    if (tracee.t == nullptr) return kNobody;
    Esper &t = *tracee.t;
    Puppet &p = t.puppet;
    switch (request) {
    case kPeekText: case kPeekData: {
        uint64_t word = 0;
        if (!pr2_read_user(&t, addr, &word, sizeof word)) return kBadIo;
        return pr2_copy_to_user(&me, data, &word, sizeof word) ? 0 : kBadAddress;
    }
    case kPokeText: case kPokeData: return pr2_write_user(&t, addr, &data, sizeof data) ? 0 : kBadIo;
    case kCont: case kSyscall: case kSingleStep: case kSysemu: case kSysemuStep: case kDetach: return goes_on(me, t, request, data);
    case kKillIt: {
        const Locked l;
        if (esper_task_alive(t)) group_die_locked(*t.group, 128 + kKill, kKill);
        return 0;
    }
    case kInterrupt: return interrupt(t);
    case kListen: return listen(t);
    case kSetOptions: {
        const Locked l;
        if ((data & ~uint64_t(kOptions)) != 0) return kInvalid;
        p.options = static_cast<uint32_t>(data);
        return 0;
    }
    case kGetEventMsg: return pr2_copy_to_user(&me, data, &p.message, sizeof p.message) ? 0 : kBadAddress;
    case kGetSigInfo: {
        if (!p.has_info) return kInvalid; // (that is how a stop of the whole process is told from a signal)
        const Info info = info_of(p.signo, p.info);
        return pr2_copy_to_user(&me, data, &info, sizeof info) ? 0 : kBadAddress;
    }
    case kSetSigInfo: {
        Info info;
        if (!pr2_copy_from_user(&me, data, &info, sizeof info)) return kBadAddress;
        const Locked l;
        if (!p.has_info) return kInvalid;
        p.signo = info.signo;
        p.info = SigOrigin{info.code, info.pid, info.uid, info.value};
        return 0;
    }
    case kGetRegSet: return get_registers(me, t, addr, data);
    case kSetRegSet: return set_registers(me, t, addr, data);
    case kPeekSigInfo: return peek_signals(me, t, addr, data);
    case kGetSigMask: return addr != sizeof t.sig_mask ? kInvalid : pr2_copy_to_user(&me, data, &t.sig_mask, sizeof t.sig_mask) ? 0 : kBadAddress;
    case kSetSigMask: {
        uint64_t mask;
        if (addr != sizeof mask) return kInvalid;
        if (!pr2_copy_from_user(&me, data, &mask, sizeof mask)) return kBadAddress;
        const Locked l;
        signals_poll_ends_locked(&t); // (a mask that its call has brought with it is over with this)
        signals_block_locked(&t, mask);
        return 0;
    }
    case kGetSyscallInfo: return call_info(me, t, addr, data);
    default: return kBadIo;
    }
}

} // namespace index
