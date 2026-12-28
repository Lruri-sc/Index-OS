#pragma once

#include <stdint.h>

#include "index/signals_waiting.hpp"

namespace index {

// MentalOut (心理掌握, メンタルアウト: Shokuhou Misaki's power over other people's minds: she reads them,
// has them do what she likes, and lets them go on as if nothing had been). Here: ptrace(). One task,
// the tracer, hears of all that happens to another one, has it stop, looks at its registers and its
// memory and changes them, and says how it goes on.
//
// A tracee stops only by itself, on its own CPU, on its way out of the kernel (way_out()), and
// lies there until its tracer lets it go; its registers are then what Linux shows at that point.
// What the tracer wants of it is written down, and the tracee sees to it when it goes on. (The one
// exception: a task that has stopped with its process already is a tracee that has stopped as soon as
// somebody traces it.)

struct Esper;

// PTRACE_O_*, and the PTRACE_EVENT_* that go with them.
constexpr uint32_t kOptSysgood = 1, kOptExitKill = 1u << 20;
constexpr uint32_t kEventFork = 1, kEventVfork = 2, kEventClone = 3, kEventExec = 4, kEventVforkDone = 5, kEventExit = 6, kEventStop = 128;

// What there is between a task and its tracer, on the side of the tracee. (Esper::puppet)
struct Puppet {
    bool cap = false;      // whoever began to trace it had CAP_SYS_PTRACE: a set-id program keeps its rights
    bool seized = false;   // PTRACE_SEIZE: no SIGSTOP at the beginning, and it says of a group stop that it is one
    uint32_t options = 0;  // PTRACE_O_*
    // How it goes on: it stops at the begin and the end of every call (PTRACE_SYSCALL); at the begin, and
    // the call is not made (PTRACE_SYSEMU); after one instruction.
    bool calls = false, emulates = false, steps = false;
    // It is to stop: its tracer has asked for that (PTRACE_INTERRUPT), any stop will do; or something has
    // happened to the process as a whole that a stop of its own tells of.
    bool trap = false, news = false;
    bool comes = false;    // it is on its way to its first stop, and its tracer waits for that: ptrace(PTRACE_ATTACH)

    // The stop it is in. `none` when it has seen to what comes after it.
    enum class Stop : uint8_t {
        none,
        begin,  // of a call
        end,
        event,  // PTRACE_EVENT_FORK to _EXIT: in the middle of one
        signal, // that has come for it, and has not done anything yet
        group,  // PTRACE_EVENT_STOP, or, if it has not been seized, simply the signal that has stopped the process
        step,   // it has entered a handler, and that was the one step
    };
    Stop stop = Stop::none;
    bool stopped = false;  // and it lies there: its tracer can ask for things
    bool listens = false;  // ... but as far as its tracer is concerned it goes on (PTRACE_LISTEN)
    bool heard = false;    // a wait() has told of it
    bool skips = false;    // the call that it has begun is not made
    bool may_stop = false; // no SIGCONT has come since: a stop signal that it goes on with counts
    uint32_t told = 0;     // what a wait() tells: the signal, and the event << 8
    bool has_info = false; // PTRACE_GETSIGINFO has something to say
    int32_t signo = 0;
    SigOrigin info;
    bool of_all = false;   // it was sent to the process, not to this thread
    uint64_t message = 0;  // PTRACE_GETEVENTMSG
    int32_t nr = -1;       // the system call it is in: NT_ARM_SYSTEM_CALL
    uint64_t x7 = 0;       // at both ends of a call the register says which one it is
    int32_t lets = 0;      // with which signal it goes on

    // A signal that its tracer has let through, or that could not be delivered just now. It has left the
    // store, and comes before anything else.
    int32_t given = 0;
    SigOrigin given_info;

    // It has ended, and is there for its tracer only, who has not asked about it yet: `status` is what a
    // wait() tells.
    bool over = false;
    uint32_t status = 0;
};

// ---- for way_out() and the like: g_esper_lock is held, and `flags` are what it was taken with --------
// The running task stops for its tracer, if that is still there and wants to hear of it. True: it lies
// there, the lock is gone, and `frame` is another task's.
bool mental_out_begin(Esper &me, uint64_t *frame, uint64_t flags); // of a call
bool mental_out_end(Esper &me, uint64_t *frame, uint64_t flags);
bool mental_out_event(Esper &me, uint32_t event, uint64_t message, uint64_t *frame, uint64_t flags);
bool mental_out_group(Esper &me, uint64_t *frame, uint64_t flags); // with its process, or because it has been asked to
bool mental_out_signal(Esper &me, int sig, const SigOrigin &what, uint64_t *frame, uint64_t flags);
bool mental_out_entered(Esper &me, uint64_t *frame, uint64_t flags); // a handler, step by step
// It has just left one, and its registers are in `frame`: what its tracer has said takes effect.
void mental_out_goes_on_locked(Esper &me, uint64_t *frame);
// Is somebody waiting for this event of it? (Then whoever brings it about writes it down in Esper::out.)
bool mental_out_wants(const Esper &e, uint32_t event);
// The next instruction that the running task executes is the one step, if it is to make one. (The CPU
// does not count one that it has not executed yet; and an svc that is made again is to be counted once.)
void mental_out_steps(const Esper &me);
void mental_out_steps_here(bool on); // this CPU's part in that: for each task that it takes up

// ---- for whoever has to do with tasks: the same lock ----------------------------------------------
// A new task that a traced one makes: it is traced from the beginning, by the same one.
void mental_out_born_locked(Esper &child, const Esper &maker);
// Something has happened to the process of `t`, whose tracer has seized it: that is a stop of its own.
void mental_out_news_locked(Esper &t);
// `t` lies there, and is to go on with this signal (0: with none). The one that it has stopped for comes with all that
// is known of it; any other one is its tracer's own.
void mental_out_lets_locked(Esper &t, const Esper &tracer, int32_t sig);
// `t` is not traced any more: Esper::tracer is nullptr. Whatever it lay down for, it goes on; or, if its process
// has stopped, it stops with that.
void mental_out_let_go_locked(Esper &t);

// It has come to its first stop, or never will: whoever waits for that goes on.
void mental_out_has_come_locked(Esper &t);

// ptrace(2), by the running task: the answer, or kFdParked (way_out.hpp).
int64_t linux_ptrace(Esper &me, uint64_t *frame);

} // namespace index
