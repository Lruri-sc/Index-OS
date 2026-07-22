#include "index/fortis931.hpp"

#include "index/aiwass.hpp"
#include "index/anti_skill.hpp"
#include "index/esper.hpp"
#include "index/linux_abi.hpp"
#include "index/usermode.hpp"

namespace index {

namespace {

// If a signal interrupts a syscall that has parked the Esper (nanosleep,
// wait4, console read, futex, ...), POSIX requires the syscall to return
// -EINTR after the handler runs. We can't synthesise that at handler exit
// time (rt_sigreturn restores the saved trap-frame regs, which were saved
// before the syscall finished), so pre-set X0 = -EINTR on the saved context
// before linux_deliver_signal copies it into the sigframe. Caller holds
// g_esper_lock so this state mutation is atomic w.r.t. the picker on
// other CPUs (otherwise a CPU might pick the Esper as ready between the
// state-flip and the wait-predicate clears and observe inconsistent fields).
// Wake an Esper parked in an interruptible syscall sleep (nanosleep/read/wait4/...)
// so a signal can be delivered: flip it ready with regs[0] = -EINTR. Returns true
// iff it actually woke such a sleeper (was `waiting` and not a stop-park) -- the
// SIG_DFL stop path uses that to know it must convert the just-woken sleeper into
// an in-place job-control stop rather than let it escape to userspace.
bool prep_interrupt_wait_locked(Esper *e) {
    if (e->state != EsperState::waiting) return false;
    // Never disturb a process parked in a job-control or ptrace STOP: those aren't
    // interruptible syscall sleeps -- their saved context (including regs[0]) must
    // survive untouched until an explicit SIGCONT / tracer resume. A SIGCONT (or a
    // deliverable SIGALRM) to a stopped process would otherwise clobber regs[0] here
    // to -EINTR and corrupt the interrupted syscall's return value on resume. These
    // wait-kinds are resumed only by their dedicated paths (kill_one_locked's SIGCONT
    // branch / the tracer), so leaving them parked here is correct. Verified: the
    // pre-fix kernel fails userprog/jobctl_regs.c (79 clobbered write() returns).
    if (e->ipc_wait_kind == Esper::IpcWaitKind::JobStop ||
        e->ipc_wait_kind == Esper::IpcWaitKind::PtraceStop) return false;
    // [Fuse=KAZAKIRI] Interruption by park style:
    //  - sigsuspend keeps its return-style contract: resume returns -EINTR
    //    (its own handler/delivery sequencing lives in rt_sigsuspend).
    //  - other RETURN-style sleeps (nanosleep / wait4 / waitid: elr points
    //    after the svc, regs[0] is the return slot) are CONVERTED to a replay
    //    (elr -= 4): the replayed svc hits the syscall-entry signal gate,
    //    which runs the handler FIRST and then returns -EINTR or restarts per
    //    SA_RESTART. The old regs[0]=-EINTR poke returned EINTR *before* the
    //    handler had run (userspace saw the flag unset) -- and nanosleep sits
    //    in the never-restart table, so the gate can't accidentally re-sleep
    //    the full interval.
    //  - REPLAY-style parks (ipc waits / pipe / futex: elr already rewound,
    //    regs[0] is the syscall's FIRST ARG) are left untouched: the old
    //    unconditional poke made the replayed read run read(-4) = EBADF. The
    //    gate delivers for them on replay too.
    // A second prep on the same Esper can't double-rewind: state is `ready`
    // after the first, and the top-of-function waiting check bails.
    if (e->wait_sigsuspend) {
        e->regs[0] = static_cast<uint64_t>(-4); // -EINTR
    } else if (e->ipc_wait_kind == Esper::IpcWaitKind::None &&
               e->wait_pipe_idx < 0 && !e->wait_futex) {
        e->elr -= 4; // return-style sleep -> replay; the entry gate delivers
    }
    e->ipc_wait_kind = Esper::IpcWaitKind::None;
    e->ipc_wait_id = -1;
    e->wait_pipe_idx = -1;
    e->wake_cntpct = 0; // any nanosleep deadline is moot once we EINTR
    e->state = EsperState::ready;
    return true;
}

// One Esper's kill step under g_esper_lock. Returns the post-kill action:
// signal handler delivered (target keeps running, no pipe release needed),
// fatal teardown (parent wake recorded, caller must call release_esper_pipes
// outside the lock), or no-op (already dead / invalid).
//
// [SkillOut] On the fatal branch the victim's mm + ELF images are STRIPPED into
// `strip` under this same lock -- see skill_out_capture_locked -- but ONLY when
// no cpu references the victim (esper_slot_in_use_locked gate; referenced
// victims are left intact for the skill_out sweep). The caller must
// skill_out_release(strip) outside the lock, next to its release_esper_pipes
// pass; without that release a cross-CPU signal-kill leaked the victim's
// PersonalReality + images forever (the killleak pool exhaustion: only the
// VOLUNTARY exit paths ever freed them, and a signal-killed process never runs
// its own exit).
enum class KillAction { Delivered, Killed, Nothing };

KillAction kill_one_locked(Esper *t, int sig, bool woke_sleeper, SkillOut *strip) {
    if (t == nullptr || t->state == EsperState::free ||
        t->state == EsperState::exited || t->state == EsperState::faulted) {
        return KillAction::Nothing;
    }
    // sig 0 is a pure existence/permission probe: deliver nothing. The kill(2)
    // dispatch short-circuits it before here, but killpg / any other caller must
    // never let sig 0 fall through to the fatal branch below (which would set
    // exit_code = 128 + 0 and terminate the target).
    if (sig == 0) return KillAction::Nothing;

    // ---- Job control: SIGCONT resumes a job-stopped process, regardless of any
    // handler (the handler is also delivered below). Also cancels a not-yet-applied
    // pending stop (the SIGSTOP/SIGCONT race).
    if (sig == 18 /*SIGCONT*/) {
        if (t->job_pending_stop != 0) t->job_pending_stop = 0;
        if (t->job_stopped) {
            t->job_stopped = false;
            t->job_stop_reported = false;
            t->job_continued = true;
            t->ipc_wait_kind = Esper::IpcWaitKind::None;
            t->ipc_wait_id = -1;
            t->state = EsperState::ready; // resume from its saved context
            // Report WIFCONTINUED to a WCONTINUED-blocked parent.
            Esper *p = (t->parent >= 0) ? esper_at(static_cast<uint32_t>(t->parent)) : nullptr;
            if (p != nullptr && p->state == EsperState::waiting && p->wait_pipe_idx < 0 &&
                p->ipc_wait_kind == Esper::IpcWaitKind::None && !p->wait_futex &&
                p->wake_cntpct == 0 && (p->wait4_options & 8 /*WCONTINUED*/)) {
                t->job_continued = false;
                p->regs[0] = t->pid;
                p->wait_status_is_cont = true;
                p->has_pending_status = (p->wait_status_ptr != 0);
                p->state = EsperState::ready;
            }
        }
        // fall through to deliver a SIGCONT handler, if one is installed.
    }

    if (t->abi == Abi::Linux && linux_deliver_signal_locked(t, sig, nullptr)) {
        return KillAction::Delivered;
    }

    // SIG_DFL job-control stop signals: post a stop the target applies at its next
    // syscall-return drain (job_control_check_stop), NOT the Fatal path. The caller
    // prep_interrupt_wait'd the target so a blocking syscall wakes -> reaches it.
    if (sig == 19 /*SIGSTOP*/ || sig == 20 /*SIGTSTP*/ ||
        sig == 21 /*SIGTTIN*/ || sig == 22 /*SIGTTOU*/) {
        if (t->job_pending_stop == 0) t->job_pending_stop = static_cast<uint8_t>(sig);
        // If prep_interrupt_wait just pulled the target OUT of an interruptible
        // sleep (nanosleep/read/wait4), it is now `ready` with regs[0] = -EINTR and
        // would resume straight to userspace via load_ctx -- bypassing the syscall-
        // return drain where job_control_check_stop lives. The posted stop would
        // then silently vanish: e.g. `sleep 100` returns EINTR and exits instead of
        // stopping, so a following `kill -CONT` finds no process. Park it as a job-
        // control stop in place NOW, reusing the context the sleep already saved
        // (whose elr encodes the right resume: nanosleep -> return EINTR, a rewound
        // read/wait4 svc -> replay), so it stays stopped until an explicit SIGCONT.
        if (woke_sleeper) {
            t->job_pending_stop = 0; // applied here, not deferred to a drain
            job_control_park_fields_locked(t, sig);
        }
        return KillAction::Delivered;
    }
    if (sig == 18 /*SIGCONT, no handler*/) return KillAction::Delivered; // default-ignore

    // Fatal: record exit, wake a wait4-blocked parent, leave pipe cleanup
    // for the caller to do outside the lock (pipe-side wake takes the lock
    // itself and we mustn't re-enter).
    t->exit_code = 128 + sig;
    t->term_signal = sig; // killed by signal -> WIFSIGNALED in the parent's wait
    t->state = EsperState::exited;
    t->wait_pipe_idx = -1;

    // [SkillOut] Strip the victim's mm + images NOW, under the lock -- but ONLY
    // if NO cpu references the slot (no scheduler claim, no hardware-execution
    // truth). A referenced victim may be mid-EL1-syscall dereferencing its own
    // e->mm (execve's unlocked mm swap!), ghost-executing at EL0 until its
    // core's next tick, or inside a claim-to-resume window whose load_ctx is
    // about to touch e->mm -- stripping any of those is a null-deref/UAF. Such
    // victims keep their fields; the skill_out sweep reclaims them within a
    // few ticks once the dead-cur cure drains their references. This gate also
    // subsumes the self-kill case (the killer's own core references itself).
    // An UNREFERENCED victim (parked/ready -- the killleak fork+pause() case)
    // is stripped immediately: capture must precede the parent notification
    // below, which may auto-reap the slot (state=free) for a concurrent
    // esper_create to recycle the moment the lock drops.
    if (strip != nullptr && !esper_slot_in_use_locked(esper_index(t))) {
        skill_out_capture_locked(t, strip);
    }

    // Reparent the victim's children to init + reap its unreaped zombie
    // children, exactly like every voluntary/fault death path. Without this a
    // killed forking parent left children with a dangling parent index
    // (misdirected wait4/SIGCHLD once the slot recycles) and leaked each
    // zombie child's slot forever.
    esper_reparent_children_locked(esper_index(t));

    // Notify the parent via the ONE canonical path (esper.cpp). It wakes only a
    // genuine wait4 waiter (matching wait4's pid arg), else delivers SIGCHLD so a
    // ppoll-parked reaper like sshd learns of the death -- and never touches a
    // parent parked in nanosleep/futex/IPC/sigsuspend or a ptrace stop. The old
    // inline block here used a looser predicate (only excluded PtraceStop), so it
    // clobbered such a blocker's regs[0] with the child pid and reaped the child
    // with no real wait(); it also skipped SIGCHLD delivery entirely. Verified:
    // pre-fix, userprog/jobreap.c fails (nanosleep returns child pid, waitpid ECHILD).
    esper_notify_parent_of_exit_locked(*t);
    return KillAction::Killed;
}

} // namespace

int fortis931_kill_pgrp(uint32_t pgrp, int sig) {
    if (pgrp == 0) return 0;
    int n = 0;
    // Hold g_esper_lock across the whole pgrp scan so the kill of each
    // member is atomic w.r.t. SMP scheduling decisions. release_esper_pipes
    // calls wake_pipe_* which also takes the lock; we defer the pipe
    // cleanup to a second pass with the lock released. The targets are
    // already state=exited by then, so no other CPU runs them and the fd
    // writes can't race.
    Esper *to_release[kMaxEspers] = {};
    SkillOut to_strip[kMaxEspers] = {};
    uint32_t to_release_n = 0;
    {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        for (uint32_t i = 0; i < kMaxEspers; ++i) {
            Esper *e = esper_at(i);
            if (e == nullptr || e->pgrp != pgrp) continue;
            if (e->state == EsperState::free ||
                e->state == EsperState::exited ||
                e->state == EsperState::faulted) {
                continue;
            }
            const bool woke = prep_interrupt_wait_locked(e);
            // [SkillOut] This pgrp path runs from PL011 RX IRQ context
            // (Ctrl-C/Ctrl-Z), but the strip gate makes that safe: only an
            // UNREFERENCED victim is captured (a parked `sleep 100`), so the
            // release below never spins the off-core barrier -- and page frees
            // from EL1 IRQ-masked context match the OOM-kill precedent. A
            // victim running on some core (including the fg process this very
            // IRQ interrupted) is deferred to the skill_out sweep. Pre-fix,
            // Ctrl-C on a handler-less fg process leaked its whole space.
            const KillAction act = kill_one_locked(e, sig, woke, &to_strip[to_release_n]);
            if (act == KillAction::Delivered || act == KillAction::Killed) {
                ++n;
            }
            if (act == KillAction::Killed) {
                to_release[to_release_n++] = e;
                esper_detach_tracees_locked(static_cast<int>(i)); // dying tracer -> don't orphan tracees
            }
        }
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
    for (uint32_t i = 0; i < to_release_n; ++i) {
        release_esper_pipes(to_release[i]);
        skill_out_release(to_strip[i]);
    }
    return n;
}

bool fortis931_kill(int target_slot, int sig) {
    if (target_slot < 0) return false;
    Esper *t = esper_at(static_cast<uint32_t>(target_slot));
    if (t == nullptr) return false;

    KillAction act;
    SkillOut strip; // [SkillOut] fatal-kill capture (filled under the lock)
    {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        // Wake a parked target so a CAUGHT signal actually interrupts its blocking
        // syscall (nanosleep/wait4/read): kill_one_locked only QUEUES a handler
        // signal (frame==null), and previously only kill_pgrp (Ctrl-C) woke the
        // target -- so a plain kill(pid, SIGUSR1) to a sleeping process never
        // interrupted it. With the wake, the target re-runs and delivers the
        // handler (nanosleep_park's signal-check). SIG_DFL signals are terminated
        // by kill_one_locked regardless, so the wake is harmless for those.
        const bool woke = prep_interrupt_wait_locked(t);
        act = kill_one_locked(t, sig, woke, &strip);
        if (act == KillAction::Killed) {
            esper_detach_tracees_locked(target_slot); // dying tracer -> don't orphan tracees
        }
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
    if (act == KillAction::Killed) {
        release_esper_pipes(t); // safe outside lock: target is exited
        // [SkillOut] Free the captured mm + images (the cross-kill leak). May
        // spin up to one tick if a core is still ghost-executing the victim --
        // the esper_preempt dead-cur cure guarantees that core leaves the mm at
        // its next 100 Hz tick, so the barrier always terminates promptly.
        skill_out_release(strip);
    }
    return act != KillAction::Nothing;
}

// Driven by the cpu-0 100 Hz wake_sleepers (caller holds g_esper_lock): raise
// SIGALRM on every Esper whose setitimer(ITIMER_REAL) deadline has passed, then
// re-arm (interval) or disarm (one-shot). Mark sig_pending + (when SIGALRM is
// unmasked) prep_interrupt_wait_locked to wake a parked target -- the SAME async
// path kill uses; nanosleep_park's signal-check then builds the handler frame. Not
// kill_one_locked (its SIG_DFL-terminate branch needs post-lock pipe cleanup we
// can't do here -- so an uncaught SIGALRM stays pending; alarm()-without-handler
// termination is a documented partial, callers normally install a handler).
void fortis931_itimer_tick_locked() {
    uint64_t now = 0;
    asm volatile("mrs %0, cntpct_el0" : "=r"(now));
    const uint64_t alrm_bit = 1ULL << (14 - 1); // SIGALRM
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        Esper *e = esper_at(i);
        if (e == nullptr || e->itimer_real_deadline == 0) continue;
        if (e->state == EsperState::free || e->state == EsperState::exited ||
            e->state == EsperState::faulted) {
            e->itimer_real_deadline = 0; // dead process -> disarm
            continue;
        }
        if (now < e->itimer_real_deadline) continue;
        if (e->itimer_real_interval != 0) {
            const uint64_t missed = (now - e->itimer_real_deadline) / e->itimer_real_interval + 1;
            e->itimer_real_deadline += missed * e->itimer_real_interval;
        } else {
            e->itimer_real_deadline = 0;
        }
        e->sig_pending |= alrm_bit; // pending even if masked (delivers on unblock)
        if (!(e->sig_mask & alrm_bit)) {
            prep_interrupt_wait_locked(e); // deliverable -> wake a parked target
        }
    }
    // Tick-based CPU accounting: credit each running process one 100Hz tick of
    // CPU time. This tick is cpu0-gated, so every per-CPU runner is counted once
    // per tick. Feeds top/htop %CPU, getrusage, times, /proc/<pid>/stat. The
    // user/sys split isn't tracked here (all reported as utime) -- enough for %CPU.
    for (uint32_t c = 0; c < 8 /*kMaxCpus*/; ++c) {
        const int r = esper_running_on(c); // bounds-checks cpu internally
        if (r < 0) continue;
        Esper *re = esper_at(static_cast<uint32_t>(r));
        if (re != nullptr) re->cpu_ticks++;
    }
}

} // namespace index
