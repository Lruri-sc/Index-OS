#pragma once

#include <stdint.h>

namespace index {

// The way out of the kernel, for a program with Linux's system calls (Linux: el0_svc_common() from
// invoke_syscall() on, exit_to_user_mode_loop(), do_signal()).
//
// A system call only gives an answer. What else there is to do -- a tracer that wants to hear of
// it, a signal, a stop, the call that begins again -- the task does afterwards, on its own CPU, in one
// place: way_out() goes round until there is nothing left. It may lie down at any point of that,
// and goes on with it when it gets up, from the top: whatever is still to be done is written in the
// task, and nothing on the kernel stack.
//
// A call that waits and is called away from that says so with one of these, which no program ever
// sees (Linux include/linux/errno.h). A tracer does: they are what the call ends with for it.
constexpr int64_t kRestart = -512;        // -ERESTARTSYS: it is made again, unless a handler without SA_RESTART runs
constexpr int64_t kRestartAlways = -513;  // -ERESTARTNOINTR
constexpr int64_t kRestartUnheard = -514; // -ERESTARTNOHAND: unless any handler runs
constexpr int64_t kRestartLater = -516;   // -ERESTART_RESTARTBLOCK: likewise, and it goes on where it was: Esper::later
constexpr int64_t kInterrupted = -4;      // -EINTR: never
constexpr bool is_restart(int64_t r) { return r >= kRestartLater && r <= kRestart && r != -515; }
constexpr uint64_t kRestartSyscall = 128; // restart_syscall()
// What the kernel's own functions say instead of an answer: `frame` is another task's by now (the one that
// made the call sleeps, or has ended), or says already what the call returns. The caller touches nothing.
constexpr int64_t kFdParked = -1000;

struct Esper;

// Some waits go by the clock on the wall, until a time that it shows: if somebody sets it they end
// sooner or later than they would have.
struct WallTime {
    bool on = false;
    int64_t sec = 0;
    uint64_t nsec = 0;
};

// The system call that a task is in, or was in last. (Esper::svc)
struct SystemCall {
    // What the next svc at `pc` is. Nothing comes between that and this: as long as the program counter is
    // there no signal, no stop and no tracer gets hold of the task, for a call that waits looks for
    // them by itself.
    enum class Todo : uint8_t {
        none,  // a call like any other
        first, // this one, which has not been made yet: its tracer has seen it begin
        again, // this one, which has slept, or has not got to its end in one go
    };
    Todo todo = Todo::none;
    bool begun = false;  // it goes on: what it was given has been read
    bool struck = false; // it has been woken since, but not by what it waits for
    uint64_t pc = 0;     // where its svc is
    uint64_t nr = 0;     // x8 and x0 when it began,
    uint64_t x0 = 0;
    uint64_t made_with = 0; // and x0 when it was made: its tracer may have had something to say
    // When its time is up, on the counter (CNTVCT). 0: it has not been given any.
    uint64_t until = 0;
    WallTime wall;
    uint32_t naps = 0; // so often it has waited for the disk without getting any further (orsola.hpp)
};

// What is still to be done of a call that has given its answer. (Esper::out)
struct WayOut {
    bool on = false;
    // In the middle of the call, in this order: its tracer hears of this PTRACE_EVENT_*, with this
    // number; the child of a vfork() gets to its end, or to another program; it ends itself, with
    // its whole process or alone, by exit() or of a signal.
    uint32_t event = 0;
    uint64_t message = 0;
    bool vfork = false;
    bool dies = false, whole = false;
    int32_t code = 0, signal = 0;
    // Its answer; whether that may be one of those above (what x0 is after rt_sigreturn() is no
    // answer); and whether its tracer has heard of the end.
    uint64_t result = 0;
    bool restarts = false;
    bool told = false;
    // It is made again: until the svc runs, or a handler, x0 is what it was before the call, and the PC
    // `restart`. `behind` is where it was. 0: it is not.
    int64_t cut = 0;
    uint64_t restart = 0, behind = 0;
};

// What a call goes on with that was cut short, and no handler has heard of it: a sleep, or a futex wait
// with a timeout (Linux struct restart_block). restart_syscall() makes it. (Esper::later)
struct Later {
    uint64_t nr = 0; // 0: there is none
    uint64_t args[6] = {};
    uint64_t until = 0;
    WallTime wall;
};

// What x8 and the PC are to be when the call is over: another one is made than the program has asked for,
// because its tracer wants that, or because it is restart_syscall()'s turn. (Esper::lent)
struct Lent {
    bool on = false;
    bool shown = false; // at the end of the call its tracer still sees what x8 was meanwhile, as on Linux
    uint64_t x8 = 0, pc = 0;
};

// ---- a call ----------------------------------------------------------------------------------
// The running task has come in with an svc. True: its tracer hears of it first, and `frame` is another
// task's.
bool call_begins(Esper &me, uint64_t *frame);
// It has given its answer, which is in x0; if it is to go on, or to be made again, nothing happens.
void call_ends(Esper &me, uint64_t *frame);
// It has done a part of its work, and goes on from its svc: whoever waits for this CPU has a chance to get it
// meanwhile. (The caller leaves the registers alone, and says kFdParked if it has to say something.)
void call_goes_on(Esper &me);
// It has failed, and nothing has changed: it is made once more, from the beginning.
void call_made_again(Esper &me, uint64_t *frame);
// A sleeper's call is over, and this is its answer: it is ready. (The lock is held.)
void call_answers_locked(Esper &e, uint64_t answer);
// The call that the running task has slept in does not go on: what it has left is seen to. (No lock is held.)
void call_given_up(Esper &me, uint64_t *frame);

// ---- a call that waits -----------------------------------------------------------------------
// Is there something that the running task sees to only outside of a call: a signal, or its tracer?
// Then a wait that has found nothing ends, with call_cut_short(). (Under g_esper_lock, so that what comes later
// finds the task asleep. The other one takes the lock if there may be something.) A signal that does nothing is
// taken, and forgotten.
bool called_away_locked(Esper &me);
bool called_away(Esper &me);
// What it says then: how far it has got, if it has; else one of the numbers above.
int64_t call_cut_short(Esper &me, const uint64_t *frame);
// Is its process to stop? Then the task does it here, in the middle of the call, which goes on
// when SIGCONT comes, with all that it had and to the same end of its time: a stop ends no call. (On
// Linux it does, and some never begin again: epoll_wait(), semop(), a read with a timeout say EINTR to a
// program that has no handler at all.) Not one that is traced: its tracer hears of it as on Linux. True: the
// lock is gone, and `frame` is another task's.
bool stops_in_call_locked(Esper &me, uint64_t *frame, uint64_t flags);
// The context of the running task is kept in such a way that the call goes on when it gets up.
void sleeps_in_call(Esper &me, const uint64_t *frame);

// nanosleep(), clock_nanosleep(), rt_sigsuspend(), rt_sigtimedwait(), restart_syscall(): the answer, or kFdParked.
int64_t sleep_call(Esper &me, uint64_t *frame);

// ---- and out ---------------------------------------------------------------------------------
// The last step before the registers of the task that this CPU has in its hands are restored; it may
// be another one afterwards. Its address space, SP, PC and PSTATE are those of the program already.
void way_out(uint64_t *frame);

} // namespace index
