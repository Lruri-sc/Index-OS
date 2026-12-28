#include "index/way_out.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/capacity_down.hpp"
#include "index/esper.hpp"
#include "index/exterior.hpp"
#include "index/group.hpp"
#include "index/hound_dog.hpp"
#include "index/kinuhata.hpp"
#include "index/linux_abi.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/usermode.hpp"

namespace index {

using Todo = SystemCall::Todo;

namespace {

uint64_t program_counter() {
    uint64_t pc;
    asm volatile("mrs %0, elr_el1" : "=r"(pc));
    return pc;
}
int slot_of(const Esper &e) { return static_cast<int>(e.slot); }
bool says_restart(const uint64_t *frame) { return is_restart(static_cast<int64_t>(frame[0])); }
// x8 is what the program has in it.
void x8_back(Esper &me, uint64_t *frame) {
    if (!me.lent.on) return;
    me.lent.on = false;
    frame[8] = me.lent.x8;
}

} // namespace

// ---- a call ----------------------------------------------------------------------------------

bool call_begins(Esper &me, uint64_t *frame) {
    me.puppet.nr = static_cast<int32_t>(frame[8]); // (somebody may begin to trace it before this call is over)
    if (__atomic_load_n(&me.tracer, __ATOMIC_ACQUIRE) == nullptr) return false;
    if (me.puppet.nr == -1) frame[0] = static_cast<uint64_t>(-38); // -ENOSYS, unless its tracer has something else to say
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (esper_task_alive(me) && mental_out_begin(me, frame, flags)) return true;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return false;
}

void call_ends(Esper &me, uint64_t *frame) {
    if (me.svc.todo != Todo::none) return;
    WayOut &o = me.out;
    if (me.lent.on) {
        user_ret_set_elr(me.lent.pc);
        if (!me.lent.shown) x8_back(me, frame);
    }
    if (!o.on) {
        if (__atomic_load_n(&me.tracer, __ATOMIC_ACQUIRE) == nullptr && !says_restart(frame)) return x8_back(me, frame);
        o.on = true;
        o.result = frame[0];
    }
    o.restarts = me.svc.nr != 139 /*rt_sigreturn*/;
    o.told = false;
}

void call_goes_on(Esper &me) {
    user_ret_set_elr(me.svc.pc);
    me.svc.todo = Todo::again;
}

void call_made_again(Esper &me, uint64_t *frame) {
    frame[0] = me.svc.made_with;
    user_ret_set_elr(me.svc.pc);
    me.svc.todo = Todo::first;
}

void call_answers_locked(Esper &e, uint64_t answer) {
    const bool traced = e.tracer != nullptr;
    e.regs[0] = answer;
    e.elr = e.lent.on ? e.lent.pc : e.svc.pc + 4;
    e.svc.todo = Todo::none;
    e.later.nr = 0;
    if (e.lent.on && (!e.lent.shown || !traced)) x8_back(e, e.regs);
    if (traced) {
        e.out.on = e.out.restarts = true;
        e.out.told = false;
        e.out.result = answer;
    }
    esper_publish_ready_locked(e);
}

void call_given_up(Esper &me, uint64_t *frame) {
    me.svc.todo = Todo::none;
    me.later.nr = 0;
    if (frame[8] == me.svc.nr) x8_back(me, frame); // (else somebody has put something else there)
    me.lent.on = false;
    linux_call_over(&me);
    linux_forget_io_vector(&me);
    linux_xfer_end(&me);
    me.io_wait = {};
    me.keeps = {};
    exterior_given_up(me);
    signals_poll_over(&me);
    if (me.awaits == 0 && me.childwait_for == nullptr) return;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const uint64_t awaited = me.awaits;
    me.awaits = 0;
    signals_retarget_locked(&me, awaited);
    number_drop(me.childwait_for);
    me.childwait_for = nullptr;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

// ---- a call that waits -----------------------------------------------------------------------

namespace {
bool tracer_calls(const Esper &me) {
    return me.tracer != nullptr && (me.job_pending_stop != 0 || me.puppet.trap || me.puppet.news);
}
} // namespace

bool called_away_locked(Esper &me) {
    // (Who has been ended leaves what waits to the other threads, or to the program that execve() has begun.)
    if (!esper_task_alive(me) || me.puppet.given != 0 || tracer_calls(me)) return true;
    for (int sig; (sig = signal_next(&me, signals_blocked(&me))) != 0; (void)signal_take_locked(&me, sig))
        if (me.tracer != nullptr || !signal_does_nothing_locked(me, sig)) return true;
    return false;
}
bool called_away(Esper &me) {
    if ((signals_waiting(&me) & ~signals_blocked(&me)) == 0 && me.puppet.given == 0 && !tracer_calls(me)) return false;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const bool yes = called_away_locked(me);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return yes;
}

int64_t call_cut_short(Esper &me, const uint64_t *frame) {
    // What has been sent cannot be taken back, and what has been taken out has to be given: that much it says,
    // whoever has called it away (Linux: pipe_write(), the send and receive loops of the sockets).
    if (const uint64_t moved = linux_xfer_progress(&me); moved != 0) return static_cast<int64_t>(moved);
    switch (frame[8]) {
    case 192: case 193: return kInterrupted;    // semtimedop(), semop()
    case 188: case 189: return kRestartUnheard; // msgrcv(), msgsnd()
    case 57: return 0;                          // close(), with SO_LINGER: it has closed all the same
    default: return me.io_wait.timed_socket ? kInterrupted : kRestart; // (signal(7): not one with SO_RCVTIMEO)
    }
}

void sleeps_in_call(Esper &me, const uint64_t *frame) {
    save_ctx(&me, frame);
    me.elr -= 4;
    if (me.abi != Abi::Linux) return;
    me.svc.todo = Todo::again;
    me.svc.struck = false;
}

bool stops_in_call_locked(Esper &me, uint64_t *frame, uint64_t flags) {
    if (me.job_pending_stop == 0 || me.tracer != nullptr) return false;
    sleeps_in_call(me, frame);
    esper_stops_locked(me, me.job_pending_stop);
    lies_down(slot_of(me), frame, flags);
    return true;
}

namespace {

// Asleep, until then (0: until it is called away).
int64_t asleep_locked(Esper &me, uint64_t *frame, uint64_t flags, Esper::IpcWaitKind kind, uint64_t until) {
    sleeps_in_call(me, frame);
    me.ipc_wait_kind = kind;
    me.wake_cntpct = until;
    esper_deadline_armed_locked(until);
    lies_down(slot_of(me), frame, flags);
    return kFdParked;
}
// Has it been ended by another CPU meanwhile? Then that is all for it, and the lock is gone.
bool gone_locked(Esper &me, uint64_t *frame, uint64_t flags) {
    if (esper_task_alive(me)) return false;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    leave_dead(slot_of(me), frame);
    return true;
}
int64_t answer_locked(uint64_t flags, int64_t r) {
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return r;
}

// Until svc.until, or, if it goes by the clock on the wall, until that shows svc.wall. `rem`: where a sleep of a
// certain length says how much is left of it when it is called away (0: nowhere).
int64_t sleeps(Esper &me, uint64_t *frame, bool absolute, uint64_t rem) {
    SystemCall &c = me.svc;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (gone_locked(me, frame, flags)) return kFdParked;
    if (c.wall.on) c.until = linux_absolute_counter_deadline(&me, 0, c.wall.sec, c.wall.nsec);
    if (arch::counter() >= c.until) return answer_locked(flags, 0);
    if (called_away_locked(me)) {
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        if (absolute) return kRestartUnheard;
        if (rem != 0 && !give_time_left(&me, rem, c.until)) return -14;
        me.later = Later{101, {rem}, c.until, {}};
        return kRestartLater;
    }
    if (stops_in_call_locked(me, frame, flags)) return kFdParked;
    return asleep_locked(me, frame, flags, Esper::IpcWaitKind::Sleep, c.until);
}

int64_t nanosleep(Esper &me, uint64_t *frame, bool with_clock) {
    const int32_t clock = with_clock ? static_cast<int32_t>(frame[0]) : 1;
    const bool absolute = with_clock && (frame[1] & 1 /*TIMER_ABSTIME*/) != 0; // (other flags are not looked at)
    const uint64_t rem = absolute ? 0 : frame[with_clock ? 3 : 1];
    if (!me.svc.begun) {
        // CLOCK_REALTIME, _MONOTONIC and _BOOTTIME can be slept by. (The CPU's, the alarms' and TAI are not taken for one
        // of these: they cannot, here.)
        if (clock != 0 && clock != 1 && clock != 7) return clock >= 2 && clock <= 11 && clock != 3 && clock != 10 ? -95 : -22;
        int64_t ts[2];
        if (!pr2_copy_from_user(&me, frame[with_clock ? 2 : 0], ts, sizeof ts)) return -14;
        if (poll_timespec_invalid(static_cast<uint64_t>(ts[0]), static_cast<uint64_t>(ts[1]))) return -22;
        const uint64_t nsec = static_cast<uint64_t>(ts[1]);
        if (!absolute) me.svc.until = linux_relative_counter_deadline(arch::counter(), static_cast<uint64_t>(ts[0]), nsec);
        else if (clock == 0) me.svc.wall = {true, ts[0], nsec};
        else me.svc.until = linux_absolute_counter_deadline(&me, clock, ts[0], nsec);
    }
    return sleeps(me, frame, absolute, rem);
}

// The mask counts from here on until all that it lets through has been seen to: way_out().
int64_t sigsuspend(Esper &me, uint64_t *frame) {
    if (!me.svc.begun) {
        uint64_t mask;
        if (frame[1] != sizeof mask) return -22;
        if (!pr2_copy_from_user(&me, frame[0], &mask, sizeof mask)) return -14;
        me.poll_eff_mask = mask & ~kNonmaskable;
        signals_poll_begin(&me);
    }
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (gone_locked(me, frame, flags)) return kFdParked;
    if (called_away_locked(me)) return answer_locked(flags, kRestartUnheard);
    if (stops_in_call_locked(me, frame, flags)) return kFdParked;
    return asleep_locked(me, frame, flags, Esper::IpcWaitKind::Sleep, 0);
}

int64_t sigtimedwait(Esper &me, uint64_t *frame) {
    SystemCall &c = me.svc;
    const uint64_t info = frame[1];
    uint64_t set = me.awaits;
    if (!c.begun) {
        uint64_t ts[2];
        if (frame[3] != sizeof set) return -22;
        if (!pr2_copy_from_user(&me, frame[0], &set, sizeof set)) return -14;
        if (frame[2] != 0) {
            if (!pr2_copy_from_user(&me, frame[2], ts, sizeof ts)) return -14;
            if (poll_timespec_invalid(ts[0], ts[1])) return -22;
            c.until = linux_relative_counter_deadline(arch::counter(), ts[0], ts[1]);
        }
        set &= ~kNonmaskable;
    }
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (gone_locked(me, frame, flags)) return kFdParked;
    me.awaits = set; // (whoever sends one of them finds this here, or has sent it before the look)
    int64_t r = signal_next(&me, ~set);
    SigOrigin what;
    if (r != 0) (void)signal_take_locked(&me, static_cast<int>(r), &what);
    else if (c.until != 0 && arch::counter() >= c.until) r = -11;
    // Once it has been woken there is no going back to sleep, whatever that was for, and be it a stop.
    else if (c.struck || me.job_pending_stop != 0 || called_away_locked(me)) r = kInterrupted;
    else return asleep_locked(me, frame, flags, Esper::IpcWaitKind::Signals, c.until);
    me.awaits = 0;
    signals_retarget_locked(&me, set); // (one that this has kept for itself is somebody else's now)
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (r > 0 && info != 0) {
        const struct { int32_t signo, no, code, pad, pid; uint32_t uid; int64_t value; uint64_t rest[12]; } si = {
            static_cast<int32_t>(r), 0, what.code, 0, what.pid, what.uid, what.value, {}};
        static_assert(sizeof si == 128);
        if (!pr2_copy_to_user(&me, info, &si, sizeof si)) return -14; // (and the signal has been taken)
    }
    return r;
}

// What was cut short goes on, to the end of its own time.
int64_t restart_syscall(Esper &me, uint64_t *frame) {
    const Later l = me.later;
    if (l.nr == 0) return kInterrupted; // (nobody but the kernel makes this call)
    if (!me.svc.begun) {
        me.svc.until = l.until;
        me.svc.wall = l.wall;
    }
    const int64_t r = l.nr == 98 ? futex_waits(me, frame, l.args[0], static_cast<uint32_t>(l.args[1]), static_cast<uint32_t>(l.args[2]), static_cast<uint32_t>(l.args[3]))
                                 : sleeps(me, frame, /*absolute=*/false, l.args[0]);
    if (r != kFdParked && r != kRestartLater) me.later.nr = 0;
    return r;
}

} // namespace

int64_t sleep_call(Esper &me, uint64_t *frame) {
    switch (frame[8]) {
    case 101: return nanosleep(me, frame, /*with_clock=*/false);
    case 115: return nanosleep(me, frame, /*with_clock=*/true);
    case 133: return sigsuspend(me, frame);
    case 137: return sigtimedwait(me, frame);
    default: return restart_syscall(me, frame);
    }
}

// ---- and out ---------------------------------------------------------------------------------

namespace {

// Is there anything to be seen to? (Whoever brings something up later, on another CPU, sends an interrupt, and
// it is looked for again on the way out of that.)
bool something(const Esper &me) {
    const Puppet &p = me.puppet;
    const WayOut &o = me.out;
    return o.on || (o.cut != 0 && ((o.cut == kRestartLater && !me.lent.on) || program_counter() != o.restart)) || __atomic_load_n(&me.job_pending_stop, __ATOMIC_ACQUIRE) != 0 || me.begins_late || me.poll_armed ||
           p.stop != Puppet::Stop::none || p.given != 0 || __atomic_load_n(&p.trap, __ATOMIC_ACQUIRE) || __atomic_load_n(&p.news, __ATOMIC_ACQUIRE) ||
           (signals_waiting(&me) & ~signals_blocked(&me)) != 0;
}

// Its call has given an answer, and that is not all. True: it lies down, or has ended: the lock is gone,
// and `frame` is another task's.
bool answers(Esper &me, uint64_t *frame, uint64_t flags) {
    WayOut &o = me.out;
    for (;;) {
        if (const uint32_t event = o.event; event != 0) {
            o.event = 0;
            if (mental_out_event(me, event, o.message, frame, flags)) return true;
        }
        if (!o.vfork) break;
        if (me.vfork_child != nullptr) { // that has no other program yet, and runs in this one's memory
            save_ctx(&me, frame);
            me.ipc_wait_kind = Esper::IpcWaitKind::VforkDone;
            lies_down(slot_of(me), frame, flags);
            return true;
        }
        o.vfork = false;
        o.event = kEventVforkDone;
        o.message = me.tracer != nullptr ? number_seen(me.vfork_number, me.tracer) : 0; // (it may have come only now)
        number_drop(me.vfork_number);
        me.vfork_number = nullptr;
    }
    if (o.dies) {
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        if (o.whole) esper_group_exit(me, o.code, o.signal);
        else esper_exit_task(me, o.code);
        leave_dead(slot_of(me), frame);
        return true;
    }
    if (!o.told) {
        o.told = true;
        frame[0] = o.result;
        if (mental_out_end(me, frame, flags)) return true;
    }
    o.on = false;
    x8_back(me, frame);
    if (o.restarts && says_restart(frame)) {
        // As if it had not been made yet: so its tracer finds it at the stop for the signal, if there is one.
        o.cut = static_cast<int64_t>(frame[0]);
        o.behind = program_counter();
        o.restart = o.behind - 4;
        frame[0] = me.svc.x0;
        user_ret_set_elr(o.restart);
        mental_out_steps(me);
    }
    return false;
}

// It enters its handler for `sig`, on top of where it is.
Entered enters_locked(Esper &me, int sig, const SigOrigin &what, uint64_t *frame) {
    WayOut &o = me.out;
    const uint64_t x0 = frame[0], x8 = frame[8], pc = program_counter();
    if (o.cut != 0 && pc == o.restart) {
        // Behind the handler it is made again after all, or has ended with EINTR.
        if (me.lent.on) frame[8] = me.lent.x8;
        if (o.cut != kRestartAlways && (o.cut != kRestart || (esper_sigh(&me)->sig_flags[sig] & 0x10000000 /*SA_RESTART*/) == 0)) {
            frame[0] = static_cast<uint64_t>(kInterrupted);
            user_ret_set_elr(o.behind);
        }
    }
    const Entered done = signal_enter_locked(me, sig, what, frame);
    if (done != Entered::no_memory) {
        o.cut = 0;
        me.later.nr = 0;
        me.lent.on = false;
        return done;
    }
    frame[0] = x0;
    frame[8] = x8;
    user_ret_set_elr(pc);
    me.puppet.given = sig; // (it comes first the next time)
    me.puppet.given_info = what;
    me.puppet.may_stop = true;
    return done;
}

} // namespace

void way_out(uint64_t *frame) {
    for (;;) {
        (void)skill_out_reap(); // [Lethe] whom this CPU has just ended is gone before it goes on
        Esper *const e = esper_running();
        if (e == nullptr) return;
        Esper &me = *e;
        if (!esper_task_alive(me)) {
            leave_dead(slot_of(me), frame);
            continue;
        }
        const bool linux = me.abi == Abi::Linux; // (nothing but a stop can happen to one of the native ABI)
        if (me.svc.todo != Todo::none && program_counter() != me.svc.pc) call_given_up(me, frame);
        if (me.svc.todo != Todo::none) return mental_out_steps(me);
        if (linux ? !something(me) : me.job_pending_stop == 0) return;
        user_ret_refresh();
        if (program_counter() >= 0x8000000000ull) return; // (ELRGUARD has something to say about that)
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        if (!esper_task_alive(me)) {
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            continue;
        }
        // It has another program, and something is left of a thread of the old one still, on another CPU: it
        // sleeps until nothing is (group_loses_locked()). Here, and not in execve() itself: that holds the
        // program's file, and more.
        if (me.begins_late) {
            save_ctx(&me, frame);
            me.ipc_wait_kind = Esper::IpcWaitKind::VforkDone; // (as for vfork(): only SIGKILL ends it before)
            lies_down(slot_of(me), frame, flags);
            continue;
        }
        if (me.puppet.stop != Puppet::Stop::none) {
            mental_out_goes_on_locked(me, frame);
            // It has seen the call begin, which is made now; or what its tracer has sent it on with has ended it.
            if (me.svc.todo != Todo::none || !esper_task_alive(me)) {
                anti_skill_unlock_irqrestore(g_esper_lock, flags);
                continue;
            }
        }
        if (me.out.on && answers(me, frame, flags)) continue;
        // (What its tracer has just let through comes before that: it was there first.)
        const bool lets = me.puppet.given != 0;
        if (!lets && me.tracer != nullptr) {
            if (tracer_calls(me) && mental_out_group(me, frame, flags)) continue;
        } else if (!lets && me.job_pending_stop != 0) {
            save_ctx(&me, frame);
            esper_stops_locked(me, me.job_pending_stop);
            lies_down(slot_of(me), frame, flags);
            continue;
        }
        if (!linux) {
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            return;
        }
        int sig = 0;
        SigOrigin what;
        switch (signal_strike_locked(me, &sig, &what)) {
        case Strike::none:
            // Nobody has heard of it that this call was cut short. (A tracer sees which one goes on now; if it has sent
            // the program elsewhere, that is in no call any more.)
            if (me.out.cut != 0 && program_counter() != me.out.restart) {
                me.out.cut = 0;
            } else if (me.out.cut == kRestartLater && !me.lent.on) {
                me.lent = {true, true, frame[8], me.out.behind};
                frame[8] = kRestartSyscall;
            }
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            if (!me.poll_armed) return;
            // Now its own mask counts again. What that lets through has nothing to do with the call: behind the
            // handler it is made anew.
            me.out.cut = 0;
            signals_poll_over(&me);
            continue;
        case Strike::tracer:
            (void)mental_out_signal(me, sig, what, frame, flags);
            continue;
        case Strike::nothing: case Strike::stopped: // (it is told so itself, too)
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            continue;
        case Strike::dies:
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            signal_dies(me, sig, frame);
            continue;
        case Strike::handler: {
            // One handler after the other is entered here, each on top of the one before: the last runs
            // first, as on Linux.
            const Entered done = enters_locked(me, sig, what, frame);
            if (done == Entered::yes && me.puppet.steps && mental_out_entered(me, frame, flags)) continue;
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            if (done == Entered::no_memory && !hound_hunts() && esper_task_alive(me)) return; // (it is asked again at the next occasion)
            if (done == Entered::no_room) {
                // It cannot go on where it is, and cannot be told, unless SIGSEGV has a handler that can run -- on a
                // stack of its own, most likely (Linux force_sigsegv()). A tracer hears of that one first. (A signal
                // that could not be delivered used to be kept for later: one process of an ordinary user took a CPU for good.)
                constexpr int kSegv = 11;
                SigOrigin none;
                none.code = 0x80; // SI_KERNEL
                if (!linux_force_signal(&me, kSegv, none, /*by_default=*/sig == kSegv)) signal_dies(me, kSegv, frame);
            }
            continue;
        }
        }
    }
}

} // namespace index
