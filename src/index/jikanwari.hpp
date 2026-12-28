#pragma once

// [Jikanwari] POSIX timers: timer_create / timer_settime / timer_gettime /
// timer_getoverrun / timer_delete.
//
// A timer belongs to a PROCESS (Group::timers) and is named by a number, one more
// for every timer the process makes. It counts time on the machine's counter (CNTVCT)
// whatever clock it was created on -- the system-call layer converts -- and when it runs
// out it notifies as it was told at creation:
//   signal      a signal for the process (one thread that does not block it takes it), or
//               for one named thread (SIGEV_THREAD_ID -- what libc builds SIGEV_THREAD on);
//   none        nothing: timer_gettime is the only way to see it.
// The signal says it came from a timer (SI_TIMER), which one, and carries the value given
// at creation.
//
// A timer has one signal, which it has brought along (SignalEntry): that it runs out can
// never be lost for want of room. While that waits to be taken the timer rests. When it is
// taken the timer goes on at the next of its times that is still to come, and how many have
// gone by meanwhile is told with the signal: that is si_overrun, and what timer_getoverrun()
// says until the next one is taken. (So a timer whose signal is blocked costs nothing, and
// one that runs out every nanosecond keeps nobody busy but the program that asked for it.)
// Who ignores the signal is not asked: then it goes on at once, a tick later at the earliest.
//
// A timer may count what a process or one thread uses of the CPUs instead (CpuClock).
// Nobody can say when that will have run out: it is looked at with every tick.
//
// CPU 0 looks for what is due, alongside setitimer's timers. Both the idle loop and a busy
// CPU 0 arrange to be woken for the earliest.
//
// There are as many as RLIMIT_SIGPENDING allows the user, whose signals that wait count for
// the same limit. A process's timers go when it execs or ends; a child does not inherit them.
//
// Everything here runs under g_esper_lock (the *_locked functions expect the caller to hold
// it; the others take it).

#include <stdint.h>

#include "index/system_scan.hpp"

namespace index {

struct Esper;
struct Group;
struct SignalEntry;

enum class JikanwariNotify : uint8_t { Signal = 0, None = 1, Thread = 4 };

// Make a timer for the process of `me`. `target`: the thread to signal for Thread, by the number
// that the caller knows it by. `value_is_id`: the value to carry is the timer's own number (no
// sigevent was given). Returns the number, or -11 (-EAGAIN): the user has too many, or there
// is no memory; -22 (-EINVAL): that is no thread of the process.
int64_t jikanwari_create(const Esper *me, uint8_t clock, JikanwariNotify notify, int signo, int32_t target,
                         int64_t value, bool value_is_id, const CpuClock *cpu = nullptr);

// The clock a timer was created on (for converting absolute times); -22 if
// the process has no such timer.
int64_t jikanwari_clock(const Group &g, int id);

// Arm (deadline != 0: a CNTVCT value; interval: CNTVCT ticks, 0 = one shot) or
// disarm (deadline == 0). For one that counts CPU time `deadline` is a value of
// that clock, or (`ahead`) how far away from its present one. The previous setting comes back through the out
// pointers (time left and interval, in ticks) when they are given.
// 0, or -22 (-EINVAL): no such timer.
int64_t jikanwari_settime(Group &g, int id, uint64_t now, uint64_t deadline, uint64_t interval,
                          uint64_t *old_left, uint64_t *old_interval, bool ahead = false);
int64_t jikanwari_gettime(const Group &g, int id, uint64_t now, uint64_t *left, uint64_t *interval);
// How many times the timer had run out unnoticed when its signal was taken last. -22: no such timer.
int64_t jikanwari_overrun(const Group &g, int id);
int64_t jikanwari_delete(Group &g, int id);

// ---- its signal ----
// How many times it has run out since the one that this signal is for.
uint32_t jikanwari_missed_locked(const SignalEntry &q);
// The signal waits no longer: it has been taken by somebody who was told that so many were
// missed, or (-1) thrown away. The timer goes on.
void jikanwari_back_locked(SignalEntry &q, int64_t missed);

// exec(), and the end of the process: it has no timers any more.
void jikanwari_drop_process_locked(Group &g);
// The tick: whatever has run out.
void jikanwari_tick_locked(uint64_t now);
// When the next one will (0: none), on the counter. It may have gone by.
uint64_t jikanwari_next_due_locked();
uint32_t jikanwari_live();

} // namespace index
