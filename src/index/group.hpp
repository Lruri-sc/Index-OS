#pragma once

#include <stdint.h>

#include "index/calendar.hpp"
#include "index/row.hpp"
#include "index/serial_number.hpp"
#include "index/signals_waiting.hpp"
#include "index/system_scan.hpp"

namespace index {

// [Group] (グループ: the dark-side unit whose espers act as one.) A process: what all its threads
// have in common, but for their memory, their descriptors and what they do about signals, which
// others can share as well (esper.hpp).
//
// Only clone(CLONE_THREAD) makes a task that belongs to the process of the one that calls it;
// whatever else the two may have in common, any other one begins a process of its own. It is the
// first thread there, the `leader`, and the process goes by its number. When another thread
// calls execve() all the others end, and that one is the leader from then on, with the number.
//
// The process has ended when all its threads are dead and have let go of what they had [Lethe].
// Until then nobody hears of it; from then on it is `over`: nothing but what its father wants to
// know, and when he has asked it is gone (Linux: a zombie). A leader that ends before the other
// threads stays for just as long. Any other thread is gone as soon as nothing is left of it.
//
// All of this is g_esper_lock's. A task that runs may look at its own process without it, at
// what only the process itself changes; the limits may be changed by others, a word at a time.

struct Esper;
struct JikanwariBook;

struct Rlim {
    uint64_t cur, max;
};
constexpr uint32_t kRlimits = 16; // RLIMIT_NLIMITS

struct Group {
    uint64_t identity = 0; // that no other one ever has had, or will: Thing::signals

    // Who it is, and to whom it belongs. (It holds them, and stands in the line of each.)
    Number *number = nullptr, *pgrp = nullptr, *session = nullptr;
    Beside<Group> all, in_pgrp, in_session;

    // Its threads: all of which something is left, the leader always.
    Esper *leader = nullptr;
    Row<Esper> tasks;
    uint32_t living = 0; // how many of them live (atomic),
    uint32_t left = 0;   // and how many have something: those that live, and the dead that have not let go of it yet

    // Whose child it is: that of the thread that has made it, or has taken it in. nullptr: nobody's.
    Esper *father = nullptr;
    Beside<Group> sibling;     // (Esper::children)
    Group *handed = nullptr;   // the next one of those that go to somebody else with it (only while they do)
    int32_t exit_signal = 17;  // what he gets when it is over; 0: nothing. (The low byte of clone()'s
                               // flags. If it is not SIGCHLD only wait() with __WCLONE or __WALL finds it.)
    bool adopted = false;      // by init, who has not asked for it: it is gone when it is over
    bool reaper = false;       // PR_SET_CHILD_SUBREAPER: orphans further down go to it. No child inherits that

    // Its end. Whoever ends all of it at once says how it has ended (exit_group(), a deadly signal);
    // else that is what the last thread has said.
    bool over = false;
    int32_t exit_code = 0;
    int32_t term_signal = 0;   // 0: it has ended by itself. (0x80: and has left a core file)
    bool ending = false;       // that is settled, although one thread lives still: its tracer hears of its end first

    // Its limits (prlimit()), and what it has used: the threads that have ended, and the children
    // that it has waited for, with theirs.
    Rlim rlimits[kRlimits] = {};
    Usage gone, waited;
    // setitimer(): ITIMER_REAL [0] goes by the counter, ITIMER_VIRTUAL [1] by what the process has used in
    // user mode, ITIMER_PROF [2] by all that it has used. `alarm` is when the first one runs out. It
    // rests while its last signal waits to be taken (alarm_goes_on_locked()).
    IntervalTimer itimers[3];
    Date alarm;
    // It has a limit or a timer that goes by the CPU time it uses (scan_limits_locked()).
    Beside<Group> measured;
    bool is_measured = false;
    JikanwariBook *timers = nullptr; // timer_create()

    SignalsWaiting signals; // [CapacityDown]

    // Job control. A stop signal stops one thread after the other; the process has stopped when
    // the last one has, and only then does its father hear of it.
    bool all_stopped = false;
    uint8_t stop_signal = 0;
    bool stop_reported = false; // some wait() has told him
    bool continued = false;     // SIGCONT has continued it, and no wait() has told him yet

    bool no_terminal = false;   // it has got up from its session's terminal (TIOCNOTTY); setsid() ends that
    bool has_run = false;       // it has started a program: its father may not move it to another process group any more
    // Of the leader of a session whose terminal was hung up: the group that was in the foreground
    // there. It hears of it when the leader ends (Linux tty_old_pgrp). Held.
    Number *hung_group = nullptr;
    int16_t oom_adj = 0;        // /proc/<pid>/oom_score_adj (hound_points_locked())
    int cgroup = -1;            // cgroup.hpp; -1: none
    Group *fallen = nullptr;    // (the next one that has been ended, while what follows from that is still to be done)
    // How many of its threads are making another process just now. What is sent to its process
    // group meanwhile the new one is to have, too (Esper::for_child).
    uint32_t making = 0;
};

// Every process there is, in the order in which they have begun: the first one, and `all.after`.
Group *group_first_locked();
// A new task: one thread more for its process, or a process (esper_born_locked()).
void group_joins_locked(Esper &e, Esper *parent, uint64_t flags);
// A thread of it that lives, rather the leader, but not `except`. nullptr: there is none.
Esper *group_member_locked(const Group &g, const Esper *except = nullptr);
inline bool group_alive(const Group &g) { return __atomic_load_n(&g.living, __ATOMIC_ACQUIRE) != 0; }

// ---- its end
// All its threads end, now, with this for the father. (Nothing happens to one that has ended.)
void group_die_locked(Group &g, int32_t code, int32_t term_signal);
// The same, but for the running task, which ends as soon as its tracer has heard of that (PTRACE_EVENT_EXIT).
void group_ends_locked(Esper &me, int32_t code, int32_t term_signal);
// The task `me` has another program from now on, and is the whole process. The other threads end
// without anybody hearing of it. One of them may be in a system call just then, on another CPU, and
// finishes that: a write() of many megabytes, a timer_create(), a chdir(). The new program does not
// begin before nothing is left of any of them (Esper::begins_late; Linux de_thread()): what they do
// there still is done to the old one, and what they had, a lock, a name, their numbers, can be had again.
// false: the end of the others has ended the caller, too.
bool group_exec_locked(Esper &me);
// Nothing is left of what one of its threads had (esper_settle_locked()). With the last one the process is over.
void group_loses_locked(Esper &e);
// Somebody has asked how it has ended (`by`: whose process gets what it had used), or nobody ever
// will: it is gone, with its leader.
void group_reap_locked(Group &g, Group *by);

// ---- its father
enum class ChildEvent : uint8_t { exit, stop, go_on };
void group_tell_father_locked(Group &g, ChildEvent event);

// ---- it stops as a whole
// The thread takes part in the stop of its process, if there is one that it has not taken part in yet
// (job_pending_stop). It need not lie down for that: its tracer may have something else in mind.
void group_takes_part_locked(Esper &t);
// It takes part in that, because of this signal, and lies there until SIGCONT comes. (It is not traced.)
void esper_stops_locked(Esper &t, int sig);
// One of its threads has stopped, or ended: was it the last that the process as a whole waited for?
void group_stopped_locked(Group &g);
// SIGCONT has come, and it had stopped, or some of its threads had.
void group_goes_on_locked(Group &g);

// ---- its threads' tracers
// Somebody traces it from now on. nullptr: nobody any more.
void group_trace_locked(Esper &t, Esper *tracer);
// The tracer of `t` hears that it has stopped.
void group_tell_tracer_locked(Esper &t);
// The tracer has ended: nobody traces these any more whom it did. Those that have stopped for it go on.
void group_untrace_locked(Esper &tracer);
// How a task has ended that is there for its tracer still (Puppet::over): what a wait() tells. And: that has asked.
uint32_t group_ended_how_locked(const Esper &t);
void group_tracer_has_asked_locked(Esper &t);
// Does somebody of another process than its father's trace its leader? Then that one hears first how it has ended.
bool group_traced_by_stranger(const Group &g);

// ---- process groups and sessions
// Nobody does job control for this process group: none of its members has a father in another
// group of the same session. What is stopped there would stay so for good. (Linux
// will_become_orphaned_pgrp())
bool group_orphaned_locked(const Number &pgrp);
// So the default action of a stop signal is left out for its members, but for SIGSTOP.
bool group_stop_refused_locked(const Group &g, int sig);
void group_moves_locked(Group &g, Number &pgrp, Number &session);
// Does the process live that has begun this session? As long as it does the session has its terminal.
bool group_session_lives_locked(const Number *session);

// ---- its timers and limits
// ITIMER_REAL has been set; or its signal, which has kept it waiting, has been taken or thrown away.
void group_alarm_set_locked(Group &g);
void group_alarm_goes_on_locked(Group &g, bool taken);
void group_alarms_locked(uint64_t now); // CPU 0: those that have run out
uint64_t group_alarm_due_locked();      // when the next one will; 0: none
// A limit or a timer on its CPU time has come or gone.
void group_measured_locked(Group &g);
Group *group_first_measured_locked(); // and `measured.after`

} // namespace index
