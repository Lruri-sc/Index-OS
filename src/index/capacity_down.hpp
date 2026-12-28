#pragma once

#include <stdint.h>

#include "index/esper.hpp"

namespace index {

// CapacityDown (キャパシティダウン: a sound that Skill-Out and MAR play to espers; whoever hears
// it cannot go on with what they are calculating). Here: the signals that wait for a task, and
// how it takes them.
//
// Whoever sends one only puts it into a store, the task's own or that of its process
// (SignalsWaiting, esper.hpp), and wakes a thread that would take it (fortis931.cpp). The rest
// is up to the taker, on its own CPU, whenever it goes back to its program: signal_strike_locked()
// takes the next one and says what that does to it (way_out()). Nobody else touches its registers,
// its stack or its mask.
//
// A signal for a process that all of its threads block waits in the process's store until one
// of them unblocks it, or asks for it with sigtimedwait() or a signalfd. (It used to be put on
// one of the threads: another that unblocked it never got it.)

constexpr uint64_t signal_bit(int sig) { return 1ULL << (sig - 1); }
constexpr uint64_t kNonmaskable = signal_bit(9 /*SIGKILL*/) | signal_bit(19 /*SIGSTOP*/);
// SIGCHLD, SIGCONT, SIGURG, SIGWINCH do nothing by default.
constexpr bool signal_idle(int sig) { return sig == 17 || sig == 18 || sig == 23 || sig == 28; }
inline bool signal_ignored(Esper *e, int sig) {
    const uint64_t h = esper_sigh(e)->sig_handler[sig];
    return (signal_bit(sig) & kNonmaskable) == 0 && (h == 1 /*SIG_IGN*/ || (h == 0 /*SIG_DFL*/ && signal_idle(sig)));
}
// The first process of the machine or of a pid namespace does not do what it is told by
// default: a signal it has no handler for is nothing to it. Only from outside its namespace,
// or by the kernel, can it be killed or stopped, and the machine's own not at all.
inline bool signal_guarded(const Esper &e) { return esper_space(e).first == e.group; }

// ---- the stores. All but signal_next() under g_esper_lock. ----
// The next signal for `e` that is not in `blocked`, 0: none. Its own come before the
// process's; first what an instruction of its own has brought about, then by number.
int signal_next(const Esper *e, uint64_t blocked);
// Takes one, the oldest, and says what came with it. false: it is gone -- another thread was
// quicker, or it has been cancelled.
bool signal_take_locked(Esper *e, int sig, SigOrigin *what = nullptr);
// For the task `to`, or for all of its process. `from` nullptr: the kernel's own. false: a
// real-time signal, and no room for it. There is always room for one in every store; the others
// count for the user of the one they are sent to (RLIMIT_SIGPENDING), whoever sends them. A
// signal that comes from the kernel or has to do with a fault is not counted against that. What
// cannot be kept for want of room or memory is only what is known of the sender, unless that is
// the point of it (Linux __send_signal_locked()). `brought`: a timer's own one, which is kept
// whatever else is waiting.
bool signal_post_locked(Esper *to, bool to_process, int sig, const SigOrigin *from, SignalEntry *brought = nullptr);
void signals_drop_locked(SignalsWaiting &at, uint64_t which);
void signals_forget_locked(Group &g, uint64_t which); // wherever in the process they wait
void signals_clear_locked(SignalsWaiting &at);        // as good as new

// ---- the mask ----
void signals_block(Esper *me, uint64_t blocked); // the caller's, from now on
void signals_block_locked(Esper *me, uint64_t blocked);
// While `poll_armed`, the mask that a poll has brought with it (poll_eff_mask) counts instead.
void signals_poll_begin(Esper *me);
void signals_poll_over(Esper *me);
// The same, but what has counted until now goes on to count: it is the task's own mask from here on.
void signals_poll_ends_locked(Esper *me);
// `e` will not take these any more (it blocks them now, or has ended): if any is waiting for
// its process, another thread that would take it is woken. (fortis931.cpp)
void signals_retarget_locked(Esper *e, uint64_t which);

// What `to` learns of a signal that `by` sends it: the sender's numbers as they are known
// where the receiver is.
SigOrigin signal_from(const Esper *by, const Esper *to, int32_t code, int64_t value = 0);
// (Linux check_kill_permission().) To its own process anybody may send; else its real or effective user must be the other
// one's real or saved user, or it has CAP_KILL; and SIGCONT goes to all of the session.
bool signal_may_send(const Esper &by, const Esper &to, int sig);

// ---- what they do to the running task ----
enum class Strike : uint8_t {
    none,    // nothing is waiting that it does not block
    nothing, // what its tracer has let through does nothing: whatever has come since is next, and that may be a stop
    handler, // *sig has one: signal_enter_locked()
    tracer,  // its tracer hears of it first: mental_out_signal()
    stopped, // the process stops: job_pending_stop
    dies,    // of *sig: unlock, then signal_dies()
};
// (Linux get_signal().) Takes the next one, with *what is known of it. Those that do nothing are forgotten on
// the way. What its tracer has let through comes before all others.
Strike signal_strike_locked(Esper &me, int *sig, SigOrigin *what);
// It has no handler, and is one that is ignored, or would only stop a process that nobody can continue.
bool signal_does_nothing_locked(Esper &me, int sig);
// The running task enters its handler for `sig`: where it is now -- `frame` and the system registers -- is
// kept on its stack for rt_sigreturn(), and its own mask, not the one that a call has brought with it.
enum class Entered : uint8_t {
    yes,
    no_room,   // on its stack, for that: nothing has changed, and it cannot go on where it is (linux_force_signal())
    no_memory, // just now: nothing has changed
};
Entered signal_enter_locked(Esper &me, int sig, const SigOrigin &from, uint64_t *frame);
void signal_dies(Esper &me, int sig, uint64_t *frame);
// [SpellIntercept] The running task's own instruction has brought this signal about: it is the next thing that
// it sees to. false: it dies of it, now. `by_default`: its own handler for that has just failed.
bool linux_force_signal(Esper *e, int sig, const SigOrigin &what, bool by_default = false);

// kill, tkill, tgkill, rt_sigqueueinfo, rt_tgsigqueueinfo, rt_sigaction, rt_sigprocmask,
// rt_sigpending, rt_sigreturn, sigaltstack.
void signal_call(uint64_t nr, uint64_t *frame, Esper *me);

} // namespace index
