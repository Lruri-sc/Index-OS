#include "index/group.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/capacity_down.hpp"
#include "index/cgroup.hpp"
#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/fortis931.hpp"
#include "index/jikanwari.hpp"
#include "index/linux_abi.hpp"
#include "index/mental_out.hpp"

namespace index {

namespace {

Row<Group> g_all, g_measured;
Calendar g_alarms;
Group &whose(Date &alarm) { return *reinterpret_cast<Group *>(reinterpret_cast<uint8_t *>(&alarm) - __builtin_offsetof(Group, alarm)); }

void lives_locked(Group &g, uint32_t living) { __atomic_store_n(&g.living, living, __ATOMIC_RELEASE); }

// Its number, and that of every namespace around it: each counts the processes in it that are not over.
template <typename Do> void spaces_of(const Group &g, Do what) {
    for (uint32_t i = 0; i <= g.number->level; ++i) what(*g.number->at[i].space);
}
bool number_one(const Group &g) { return esper_space(*g.leader).first == &g; }

// Nothing is left of its threads but the leader. (What a tracer has not asked for yet is nothing any more.)
bool alone_locked(const Group &g) {
    for (const Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after)
        if (t != g.leader && t->remains != Esper::Remains::none) return false;
    return true;
}
void tell_locked(Esper &to, int sig, bool end, const Esper &t, int32_t code, int32_t status);
constexpr int32_t kExited = 1, kKilled = 2, kDumped = 3, kTrapped = 4, kStopped = 5, kContinued = 6; // CLD_*

// It has another father from now on (nullptr: none).
void goes_to_locked(Group &g, Esper *father) {
    if (g.father != nullptr) row_drop<&Group::sibling>(g.father->children, g);
    g.father = father;
    if (father != nullptr) row_add<&Group::sibling>(father->children, g);
}

// All children of `from` go to `to`, before anybody hears of anything: a signal may end the very one that takes them in, and
// they have to go on from there with its own then. The first of those that have gone: `handed` leads from one to the next.
Group *all_go_locked(Esper &from, Esper *to) {
    Group *first = nullptr, **end = &first;
    while (Group *const c = from.children.first) {
        goes_to_locked(*c, to);
        c->handed = nullptr;
        *end = c;
        end = &c->handed;
    }
    return first;
}

// The thread that has made `g` has ended, whoever takes the process in: every thread of it that has
// asked for a signal at that has it sent to the process (Linux forget_original_parent()).
void bereave_locked(Group &g, const Esper &father) {
    for (Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after) {
        if (t->pdeath_signal == 0 || !esper_task_alive(*t)) continue;
        if (!signal_may_send(father, *t, t->pdeath_signal)) continue; // (by then it may be somebody else's)
        const SigOrigin from = signal_from(&father, t, 0 /*SI_USER*/);
        (void)fortis931_kill_process_locked(g, t->pdeath_signal, t, &from);
    }
}

// Whoever sleeps in a wait() of this process asks again.
void waiters_look_locked(const Group &g) {
    for (Esper *w = g.tasks.first; w != nullptr; w = w->in_group.after)
        if (w->state == EsperState::waiting && w->ipc_wait_kind == Esper::IpcWaitKind::ChildWait) esper_publish_ready_locked(*w);
}

// So does whoever waits for a thread of this one that it traces, by its number or by its process group.
void tracers_look_locked(const Group &g) {
    for (const Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after)
        if (t->tracer != nullptr) waiters_look_locked(*t->tracer->group);
}

// A thread has ended. Its children belong to the process: while another thread of that lives, it
// simply has them now, those included that are over, and there is no signal. (One that waits only
// for its own has more of them now.) Else they stay with the leader until the process is over.
void children_go_locked(Esper &t) {
    Esper *const heir = group_member_locked(*t.group);
    if (heir == nullptr && t.group->leader == &t) return;
    if (heir != nullptr && t.children.first != nullptr) waiters_look_locked(*t.group);
    Group *const handed = all_go_locked(t, heir != nullptr ? heir : t.group->leader);
    if (heir == nullptr) return;
    for (Group *c = handed; c != nullptr; c = c->handed) bereave_locked(*c, t);
}

// The first process of a pid namespace has ended: so do all others in there, and nobody comes in
// any more (Linux zap_pid_ns_processes()).
void empties_locked(Group &g) {
    NumberSpace &space = esper_space(*g.leader);
    if (group_alive(g) || space.level == 0 || !number_one(g) || space.closed) return;
    space.closed = true;
    uint32_t n = 0;
    for (const Number *m; (m = number_next_locked(space, n, &n)) != nullptr; ++n)
        if (m->process != nullptr && m->process != &g) group_die_locked(*m->process, 128 + 9, 9);
}

// Who takes in the children of a process that is over (Linux find_new_reaper()): the nearest above
// it that has asked for them, in the same pid namespace; else the first one there. `init`: that is
// the machine's, which has not made them and will not ask for them. nullptr: there is nobody.
Esper *reaper_locked(const Group &g, bool *init) {
    *init = false;
    const NumberSpace &space = esper_space(*g.leader);
    for (const Esper *up = g.father; up != nullptr; up = up->group->father) {
        const Group &a = *up->group;
        if (&esper_space(*a.leader) != &space || (space.level == 0 && number_one(a))) break;
        if (Esper *const t = a.reaper ? group_member_locked(a) : nullptr; t != nullptr) return t;
    }
    Esper *const one = space.first != nullptr ? group_member_locked(*space.first) : nullptr;
    *init = one == nullptr || space.level == 0;
    return one;
}

// `m` has ended, or its father has: if that leaves its process group orphaned, and something is
// stopped there, all of it is told, and continued (Linux kill_orphaned_pgrp()).
void orphans_locked(const Group &m, const Group &father) {
    if (father.pgrp == m.pgrp || father.session != m.session || !group_orphaned_locked(*m.pgrp)) return;
    Number &pgrp = *m.pgrp;
    for (const Group *g = pgrp.group.first; g != nullptr; g = g->in_pgrp.after) {
        if (!g->all_stopped || !group_alive(*g)) continue;
        (void)fortis931_kill_pgrp_locked(pgrp, 1 /*SIGHUP*/);
        (void)fortis931_kill_pgrp_locked(pgrp, 18 /*SIGCONT*/);
        return;
    }
}

// Nothing is left of `t` but how it has ended, and its tracer hears of that before anybody else (Linux exit_notify()).
void over_for_tracer_locked(Esper &t) {
    t.puppet.over = true;
    row_drop<&Esper::traced>(t.tracer->tracees, t); // (in front of those that are not: group_untrace_locked())
    row_add_first<&Esper::traced>(t.tracer->tracees, t);
    const int32_t how = static_cast<int32_t>(group_ended_how_locked(t)), sig = how & 0x7f;
    tell_locked(*t.tracer, 17, true, t, sig == 0 ? kExited : (how & 0x80) != 0 ? kDumped : kKilled, sig == 0 ? how >> 8 : sig);
}

// The process is over when all its threads are dead and nothing is left of what they had (Linux
// do_exit() from disassociate_ctty() on, and exit_notify()).
void over_locked(Group &g) {
    if (g.left != 0 || g.over) return;
    if (esper_space(*g.leader).level != 0 && number_one(g) && esper_space(*g.leader).processes != 1) return; // (not before the others in there are)
    Esper &leader = *g.leader;
    if (g.father != nullptr && !g.adopted) esper_inherits_locked(*g.father, leader); // [MeasureHeart]
    g.over = true;
    for (IntervalTimer &t : g.itimers) t = {};
    g_alarms.drop(g.alarm);
    group_measured_locked(g);
    jikanwari_drop_process_locked(g);
    signals_clear_locked(g.signals);
    if (g.session == g.number) linux_session_over_locked(g);
    // Its children go to somebody else. What init gets nobody asks about: it is gone when it is
    // over. Anybody else has asked for them, and is told of those that are over. (Of one that has
    // stopped there is no signal, but a wait() that is on finds it: on Linux only the next one does.)
    bool init = false;
    Esper *const heir = reaper_locked(g, &init);
    if (heir != nullptr && !init && leader.children.first != nullptr) waiters_look_locked(*heir->group);
    Group *const handed = all_go_locked(leader, heir);
    for (Group *c = handed; c != nullptr; c = c->handed) {
        c->adopted = init;
        c->exit_signal = 17;
    }
    for (Group *c = handed; c != nullptr; c = c->handed)
        if (!c->over) orphans_locked(*c, g);
    for (Group *c = handed, *next; c != nullptr; c = next) {
        next = c->handed; // (it may be gone after that)
        bereave_locked(*c, leader);
        if (c->over && !c->leader->puppet.over) group_tell_father_locked(*c, ChildEvent::exit);
    }
    if (g.father != nullptr) orphans_locked(g, *g.father->group);
    // The first of a namespace may have waited for this one, the last one there.
    NumberSpace *around[kSpacesDeep + 1];
    uint32_t n = 0;
    spaces_of(g, [&](NumberSpace &s) {
        --s.processes;
        if (s.closed && s.first != nullptr && s.first != &g) {
            number_space_hold(s);
            around[n++] = &s;
        }
    });
    if (group_traced_by_stranger(g)) over_for_tracer_locked(leader);
    else group_tell_father_locked(g, ChildEvent::exit); // (it may be gone after that)
    while (n > 0) {
        NumberSpace *const s = around[--n];
        if (s->first != nullptr) over_locked(*s->first);
        number_space_drop(s);
    }
}

} // namespace

Group *group_first_locked() { return g_all.first; }
Esper *group_member_locked(const Group &g, const Esper *except) {
    for (Esper *t = g.living != 0 ? g.tasks.first : nullptr; t != nullptr; t = t->in_group.after)
        if (t != except && esper_task_alive(*t)) return t;
    return nullptr;
}

// ---- its beginning ---------------------------------------------------------------------------
void group_joins_locked(Esper &e, Esper *parent, uint64_t flags) {
    Group &g = *e.group;
    row_add<&Esper::in_group>(g.tasks, e);
    lives_locked(g, g.living + 1);
    if ((flags & kCloneThread) != 0) {
        // Into a process that is stopping, or has stopped but for a thread that its tracer has let go on: it stops, too
        // (Linux task_join_group_stop()).
        for (const Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after)
            if (esper_task_alive(*t) && t->job_pending_stop != 0) e.job_pending_stop = t->job_pending_stop;
        if (g.all_stopped) e.job_pending_stop = g.stop_signal;
    } else {
        g.left = 1;
        g.leader = &e;
        g.number = number_hold(e.number);
        e.number->process = &g;
        row_add<&Group::all>(g_all, g);
        spaces_of(g, [](NumberSpace &s) { ++s.processes; });
        if (NumberSpace &space = esper_space(e); space.first == nullptr && e.number->at[e.number->level].n == 1) space.first = &g;
        if (parent == nullptr) {
            group_moves_locked(g, *g.number, *g.number);
        } else {
            const Group &from = *parent->group;
            group_moves_locked(g, *from.pgrp, *from.session);
            g.cgroup = from.cgroup;
            g.oom_adj = from.oom_adj;
            g.no_terminal = from.no_terminal;
            const bool sibling = (flags & kCloneParent) != 0;
            g.exit_signal = sibling ? from.exit_signal : static_cast<int32_t>(flags & 0xff);
            g.adopted = sibling && from.adopted;
            goes_to_locked(g, sibling ? from.father : parent);
            group_measured_locked(g); // (it has the limits of its parent)
        }
    }
    if (e.counts_in != g.cgroup) { // (the parent has been moved to another one since the task was begun)
        cgroup_task_goes_locked(e);
        (void)cgroup_task_comes_locked(e, g.cgroup, true);
    }
}

void group_moves_locked(Group &g, Number &pgrp, Number &session) {
    if (g.pgrp != &pgrp) {
        Number *const was = g.pgrp;
        if (was != nullptr) row_drop<&Group::in_pgrp>(was->group, g);
        g.pgrp = number_hold(&pgrp);
        row_add<&Group::in_pgrp>(pgrp.group, g);
        if (was != nullptr) number_left_locked(*was);
        number_drop(was);
        if (was != nullptr) { // (somebody may wait for this group)
            if (g.father != nullptr) waiters_look_locked(*g.father->group);
            tracers_look_locked(g);
        }
    }
    if (g.session != &session) {
        Number *const was = g.session;
        if (was != nullptr) row_drop<&Group::in_session>(was->session, g);
        g.session = number_hold(&session);
        row_add<&Group::in_session>(session.session, g);
        if (was != nullptr) number_left_locked(*was);
        number_drop(was);
    }
}
bool group_session_lives_locked(const Number *session) {
    return session != nullptr && session->process != nullptr && session->process->session == session && group_alive(*session->process);
}

// ---- its end ---------------------------------------------------------------------------------
void group_die_locked(Group &g, int32_t code, int32_t term_signal) {
    if (!group_alive(g)) return;
    if (!g.ending) {
        g.exit_code = code;
        g.term_signal = term_signal;
    }
    // All of them at once, so that nothing below takes one for a survivor (a child would be handed
    // to it). The CPUs keep the ones that they execute, this one included, until they leave them.
    for (Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after)
        if (esper_task_alive(*t)) esper_bury_locked(*t);
    lives_locked(g, 0);
    esper_kick_cpus(esper_cpus_of_locked(g));
    // What follows from that can end other processes, and that others again: those that it has traced, the others
    // of its pid namespace. As many as somebody likes to have: so it is done one after the other, and
    // not one inside the other.
    static Group *first, **end = &first;
    static bool busy;
    g.fallen = nullptr;
    *end = &g;
    end = &g.fallen;
    if (busy) return;
    busy = true;
    while (Group *const f = first) {
        for (Esper *t = f->tasks.first; t != nullptr; t = t->in_group.after) {
            group_untrace_locked(*t);
            children_go_locked(*t);
        }
        empties_locked(*f);
        first = f->fallen;
        if (first == nullptr) end = &first;
    }
    busy = false;
}

// The other threads of the running task's process end.
static void others_end_locked(Esper &me) {
    Group &g = *me.group;
    if (g.living != 1) {
        for (Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after)
            if (t != &me && esper_task_alive(*t)) esper_bury_locked(*t);
        lives_locked(g, 1);
        for (Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after)
            if (t != &me) group_untrace_locked(*t);
        esper_kick_cpus(esper_cpus_of_locked(g)); // (nothing for this one)
    }
    if (g.tasks.first != g.tasks.last)
        for (Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after)
            if (t != &me) children_go_locked(*t); // to `me`, also those that a leader has kept which ended long ago
    if (!g.all_stopped) me.job_stopped = false; // (the process has not stopped, and does not any more: Linux zap_other_threads())
}
void group_ends_locked(Esper &me, int32_t code, int32_t term_signal) {
    Group &g = *me.group;
    g.exit_code = code;
    g.term_signal = term_signal;
    g.ending = true;
    others_end_locked(me);
}

bool group_exec_locked(Esper &me) {
    Group &g = *me.group;
    Esper &was = *g.leader;
    others_end_locked(me);
    if (!esper_task_alive(me)) return false; // (one of them had traced the first process of its pid namespace, with PTRACE_O_EXITKILL: that has ended all in there)
    if (&was != &me) {
        // The process keeps its number: the two change theirs.
        Number *const n = me.number;
        me.number = was.number;
        was.number = n;
        const uint32_t pid = me.pid;
        me.pid = was.pid;
        was.pid = pid;
        me.number->task = &me;
        if (was.number->task != nullptr) was.number->task = &was;
        me.start_tick = was.start_tick; // (it goes on being as old as it was)
        g.leader = &me;
        tracers_look_locked(g);
        if (was.tracer != nullptr) group_trace_locked(was, nullptr); // (who has traced that one hears nothing more of it)
        if (was.remains == Esper::Remains::none) { // a thread that has ended, and nothing is left of it
            scan_thread_over_locked(was); // (but what it has used)
            row_drop<&Esper::in_group>(g.tasks, was);
            esper_vanish_locked(was);
        }
    }
    if (g.exit_signal != 17) { // Linux de_thread(): "we have changed execution domain"
        g.exit_signal = 17;
        if (g.father != nullptr) waiters_look_locked(*g.father->group); // (one that did not want to know of it does now)
    }
    me.begins_late = !alone_locked(g);
    return true;
}
// Nothing is left of one of its threads. If that was the last one of an old program, the new one begins.
static void begins_locked(Group &g) {
    Esper &me = *g.leader;
    if (!me.begins_late || !alone_locked(g)) return;
    me.begins_late = false;
    jikanwari_drop_process_locked(g); // (one that they have made since)
    if (me.state == EsperState::waiting && me.ipc_wait_kind == Esper::IpcWaitKind::VforkDone) esper_publish_ready_locked(me);
}

void group_loses_locked(Esper &e) {
    Group &g = *e.group;
    const bool begun = g.leader != nullptr, leads = g.leader == &e;
    if (begun && !leads) begins_locked(g);
    if (begun && !leads && e.tracer != nullptr) return over_for_tracer_locked(e); // it stays until that has asked
    if (e.born) {
        scan_thread_over_locked(e);
        if (!leads) {
            esper_inherits_locked(*g.leader, e); // [MeasureHeart]
            row_drop<&Esper::in_group>(g.tasks, e);
        }
    }
    if (!leads) esper_vanish_locked(e);
    if (!begun) { // it was not to be, and neither was its process
        dark_matter_free(&g);
        return;
    }
    --g.left;
    over_locked(g);
}

void group_reap_locked(Group &g, Group *by) {
    Esper &leader = *g.leader;
    if (by != nullptr) {
        by->waited.add(scan_process_locked(g));
        by->waited.add(g.waited);
    }
    goes_to_locked(g, nullptr);
    row_drop<&Group::all>(g_all, g);
    if (NumberSpace &space = esper_space(leader); space.first == &g) space.first = nullptr;
    g.number->process = nullptr;
    row_drop<&Group::in_pgrp>(g.pgrp->group, g);
    row_drop<&Group::in_session>(g.session->session, g);
    if (g.pgrp != g.number) number_left_locked(*g.pgrp);
    if (g.session != g.number && g.session != g.pgrp) number_left_locked(*g.session);
    number_drop(g.pgrp);
    number_drop(g.session);
    number_drop(g.hung_group);
    number_drop(g.number); // (its digits go with the leader)
    esper_vanish_locked(leader);
    dark_matter_free(&g);
}

void esper_exit_task(Esper &me, int32_t code) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    // (Its process may have been ended while it was on its way here: then all has been seen to.)
    if (esper_task_alive(me)) {
        Group &g = *me.group;
        me.puppet.status = (static_cast<uint32_t>(code) & 0xff) << 8;
        esper_bury_locked(me);
        lives_locked(g, g.living - 1);
        g.exit_code = code; // (what the last one says stays: Linux synchronize_group_exit())
        if (group_alive(g)) {
            // What it would have taken of what is waiting for the process is somebody else's now.
            signals_retarget_locked(&me, ~0ULL);
            group_stopped_locked(g);
        }
        group_untrace_locked(me);
        children_go_locked(me);
        empties_locked(g);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}
void esper_group_exit(Esper &me, int32_t code, int32_t term_sig) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (esper_task_alive(me)) group_die_locked(*me.group, code, term_sig);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}
void esper_fault_current(Esper &e, int32_t term_sig) {
    esper_group_exit(e, 128 + term_sig, term_sig);
    esper_left(e);
}

// ---- its father ------------------------------------------------------------------------------
namespace {
// Something has happened to `t`, a task that `to` waits for or traces: whoever sleeps in a wait() of that
// process asks again, and it has a SIGCHLD, or whatever signal the end of this child is to bring.
// (Whether that waits, or has been taken, says nothing about the child, and the other way round. A
// wait() may also have to hear of it that there is nobody left to wait for.)
void tell_locked(Esper &to, int sig, bool end, const Esper &t, int32_t code, int32_t status) {
    Group &g = *to.group;
    waiters_look_locked(g);
    const SighandTable &actions = *esper_sigh(&to);
    if (sig <= 0 || sig > static_cast<int>(kSignals)) return;
    if (sig == 17 && (actions.sig_handler[17] == 1 /*SIG_IGN*/ || (!end && (actions.sig_flags[17] & 1 /*SA_NOCLDSTOP*/) != 0))) return;
    // Which child, whose it was, by the receiver's numbers, and what has happened to it.
    SigOrigin what;
    what.code = code;
    what.pid = static_cast<int32_t>(number_seen(t.number, &to));
    what.uid = linux_id_seen(&to, t.uid, false);
    what.value = status;
    (void)fortis931_kill_process_locked(g, sig, &to, &what); // (it may well end the father, if it is not SIGCHLD)
}
} // namespace

void group_tell_father_locked(Group &g, ChildEvent event) {
    const bool end = event == ChildEvent::exit;
    Esper *const father = g.father;
    if (g.adopted) { // (init knows nothing of it, and would take it for one of its own)
        if (end) group_reap_locked(g, nullptr);
        return;
    }
    if (father == nullptr || !group_alive(*father->group)) return; // (who has it after him will hear of it)
    if (father->abi != Abi::Linux) {
        if (!end) return;
        if (esper_waiting_for_child(*father)) {
            father->regs[0] = number_seen(g.number, father);
            father->pending_status = g.exit_code;
            father->has_pending_status = true;
            esper_publish_ready_locked(*father);
            group_reap_locked(g, father->group);
        }
        return;
    }
    if (event == ChildEvent::stop) return tell_locked(*father, 17, false, *g.leader, kStopped, g.stop_signal);
    if (event == ChildEvent::go_on) return tell_locked(*father, 17, false, *g.leader, kContinued, 18 /*SIGCONT*/);
    // Whoever does not want to know of children that end is not asked to wait for them. (Of one
    // that is traced the tracer has to hear first, and only a SIGCHLD can be done without.)
    const SighandTable &actions = *esper_sigh(father);
    const bool unasked = g.exit_signal == 17 && g.leader->tracer == nullptr &&
                         (actions.sig_handler[17] == 1 /*SIG_IGN*/ || (actions.sig_flags[17] & 2 /*SA_NOCLDWAIT*/) != 0);
    tell_locked(*father, g.exit_signal, true, *g.leader, (g.term_signal & 0x80) != 0 ? kDumped : g.term_signal != 0 ? kKilled : kExited,
                g.term_signal != 0 ? g.term_signal & 0x7f : g.exit_code & 0xff);
    if (unasked) group_reap_locked(g, nullptr);
}

// ---- it stops as a whole ---------------------------------------------------------------------
void group_takes_part_locked(Esper &t) {
    if (t.job_pending_stop == 0) return;
    t.job_stop_sig = t.job_pending_stop;
    t.job_pending_stop = 0;
    t.job_stopped = true;
    t.io_wait.my_turn = false; // a read of its terminal asks again whose turn it is
    group_stopped_locked(*t.group);
}
void esper_stops_locked(Esper &t, int sig) {
    t.job_pending_stop = static_cast<uint8_t>(sig);
    t.ipc_wait_kind = Esper::IpcWaitKind::JobStop;
    t.wake_cntpct = 0;
    esper_publish_waiting_locked(t);
    group_takes_part_locked(t);
}

// A thread of the father's process traces it: that hears of everything already, and his wait() tells of the
// child what it tells of one that is traced (Linux wait_consider_task()).
static bool traced_at_home(const Group &g) {
    const Esper *const tracer = g.leader->tracer;
    return tracer != nullptr && g.father != nullptr && !g.adopted && tracer->group == g.father->group;
}
bool group_traced_by_stranger(const Group &g) { return g.leader->tracer != nullptr && !traced_at_home(g); }

// (Linux task_participate_group_stop().) It used to be told when the leader had stopped: a
// thread on another CPU went on for a moment, and a SIGTERM that came just then found it
// running, and ended a process that was known to have stopped.
void group_stopped_locked(Group &g) {
    if (g.all_stopped) return;
    uint8_t sig = 0;
    for (const Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after) {
        if (!esper_task_alive(*t)) continue;
        if (!t->job_stopped) return;
        sig = t->job_stop_sig;
    }
    if (sig == 0) return; // (nobody is left)
    g.all_stopped = true;
    g.stop_signal = sig;
    g.stop_reported = g.continued = false; // (that it had gone on is not true any more)
    if (!traced_at_home(g)) group_tell_father_locked(g, ChildEvent::stop);
}
void group_goes_on_locked(Group &g) {
    const bool all = g.all_stopped;
    g.all_stopped = g.stop_reported = false;
    g.continued = true;
    // (If some were still on their way into it, what its father hears of is the stop that he has
    // not been told: Linux prepare_signal().)
    group_tell_father_locked(g, all ? ChildEvent::go_on : ChildEvent::stop);
    if (group_traced_by_stranger(g)) tell_locked(*g.leader->tracer, 17, false, *g.leader, all ? kContinued : kStopped, all ? 18 : g.stop_signal);
}

// ---- its threads' tracers [Mental Out] ---------------------------------------------------------
void group_trace_locked(Esper &t, Esper *tracer) {
    if (t.tracer != nullptr) {
        row_drop<&Esper::traced>(t.tracer->tracees, t);
        waiters_look_locked(*t.tracer->group); // (it may have been the only one that a thread of that waited for)
    }
    t.tracer = tracer;
    if (tracer != nullptr) row_add<&Esper::traced>(tracer->tracees, t);
}
void group_tell_tracer_locked(Esper &t) {
    if (t.tracer == nullptr) return;
    if (t.puppet.stop == Puppet::Stop::group) // (0: it has only been asked to stop)
        tell_locked(*t.tracer, 17, false, t, kStopped, t.job_stopped ? t.job_stop_sig : t.group->all_stopped ? t.group->stop_signal : 0);
    else
        tell_locked(*t.tracer, 17, false, t, kTrapped, static_cast<int32_t>(t.puppet.told & 0x7f));
}
uint32_t group_ended_how_locked(const Esper &t) {
    const Group &g = *t.group;
    if (group_alive(g) && !g.ending) return t.puppet.status; // it alone (execve() by another thread: 0)
    return g.term_signal != 0 ? static_cast<uint32_t>(g.term_signal) & 0xff : (static_cast<uint32_t>(g.exit_code) & 0xff) << 8;
}
void group_tracer_has_asked_locked(Esper &t) {
    t.puppet.over = false;
    group_trace_locked(t, nullptr);
    if (t.group->leader == &t) group_tell_father_locked(*t.group, ChildEvent::exit);
    else group_loses_locked(t);
}
// (Linux exit_ptrace().) Those that are over it has until nothing is left of itself, either: with that a process may be gone
// at once, and whoever ends the tracer may be on the way from one process to the next.
void group_untrace_locked(Esper &tracer) {
    for (Esper *t; (t = tracer.tracees.last) != nullptr && !t->puppet.over;) {
        Puppet &p = t->puppet;
        // Nobody has heard of this signal, and so nobody has kept it back.
        if (p.stopped && p.stop == Puppet::Stop::signal && !p.heard) mental_out_lets_locked(*t, tracer, static_cast<int32_t>(p.told & 0x7f));
        const bool kills = (p.options & kOptExitKill) != 0;
        group_trace_locked(*t, nullptr);
        mental_out_let_go_locked(*t);
        if (kills) group_die_locked(*t->group, 128 + 9, 9);
    }
}

// ---- process groups --------------------------------------------------------------------------
bool group_orphaned_locked(const Number &pgrp) {
    for (const Group *g = pgrp.group.first; g != nullptr; g = g->in_pgrp.after) {
        if (g->over || g->father == nullptr || g->adopted) continue;
        const Group &up = *g->father->group;
        if (&up == number_root().first) continue; // init does no job control
        if (up.pgrp != &pgrp && up.session == g->session) return false;
    }
    return true;
}
bool group_stop_refused_locked(const Group &g, int sig) {
    return sig >= 20 && sig <= 22 && g.leader->abi == Abi::Linux && group_orphaned_locked(*g.pgrp);
}

// ---- its timers and limits -------------------------------------------------------------------
void group_alarm_set_locked(Group &g) {
    g_alarms.drop(g.alarm);
    if (g.itimers[0].at == 0) return;
    g_alarms.add(g.alarm, g.itimers[0].at);
    esper_deadline_armed_locked(g.itimers[0].at);
}
// It has rested since it ran out last, and goes on at the next of its times that is still to come.
// When nobody has taken the signal, because it is ignored, that is a beat from now at the earliest.
void group_alarm_goes_on_locked(Group &g, bool taken) {
    IntervalTimer &t = g.itimers[0];
    if (g.alarm.at != 0 || t.at == 0 || !group_alive(g)) return;
    const uint64_t from = arch::counter() + (taken ? 0 : scan_frequency() / 100);
    if (t.at <= from) t.at += ((from - t.at) / t.every + 1) * t.every;
    group_alarm_set_locked(g);
}
void group_alarms_locked(uint64_t now) {
    for (Date *d; (d = g_alarms.first()) != nullptr && d->at <= now;) {
        Group &g = whose(*d);
        g_alarms.drop(*d);
        if (g.itimers[0].every == 0) g.itimers[0].at = 0;
        const SigOrigin kernel = {0x80 /*SI_KERNEL*/, 0, 0, 0};
        (void)fortis931_kill_process_locked(g, 14 /*SIGALRM*/, nullptr, &kernel);
        if ((g.signals.set & signal_bit(14)) == 0) group_alarm_goes_on_locked(g, false);
    }
}
uint64_t group_alarm_due_locked() { return g_alarms.first_at(); }

void group_measured_locked(Group &g) {
    const bool is = !g.over && (g.rlimits[0 /*RLIMIT_CPU*/].cur != ~0ull || g.itimers[1].at != 0 || g.itimers[2].at != 0);
    if (is == g.is_measured) return;
    g.is_measured = is;
    if (is) row_add<&Group::measured>(g_measured, g);
    else row_drop<&Group::measured>(g_measured, g);
}
Group *group_first_measured_locked() { return g_measured.first; }

} // namespace index
