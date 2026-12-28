#pragma once

#include <stdint.h>

namespace index {

// Fortis931 (Stiyl Magnus's name as a magician): he names his target and burns it from a
// distance. Here it is the sending of signals: name a task, a process, a process group or a
// terminal's foreground, and the signal goes there. What becomes of it is the business of
// whoever takes it: capacity_down.hpp.
struct Esper;
struct Group;
struct Number;
struct SigOrigin; // signals_waiting.hpp: what a signal says about its sender
struct SignalEntry;

constexpr int kSigInt = 2;
constexpr int kSigKill = 9;
constexpr int kSigTerm = 15;
constexpr int kSigChld = 17;

// gone: there is no such task or process (any more). full: a real-time signal that finds no
// room to wait in (-EAGAIN), and nothing has happened.
enum class Sent : uint8_t { gone, done, full };

// To this process: whichever thread does not block the signal takes it, first of all
// `preferred` (one of its threads, or nullptr). SIGCONT continues all its threads, a stop signal
// nobody catches stops all, a deadly one ends all. `origin`: what the receiver learns of the
// sender; without one the signal is the kernel's own (SI_KERNEL). `brought`: what a timer has for
// its signal; it waits afterwards if there is anybody who may want it. `one_of_many`: others get it
// as well (a process group, everybody), and so shall the child that this process is just making.
bool fortis931_kill_process_locked(Group &g, int sig, Esper *preferred = nullptr, const SigOrigin *origin = nullptr);
Sent fortis931_send_process_locked(Group &g, int sig, Esper *preferred, const SigOrigin *origin,
                                   SignalEntry *brought = nullptr, bool one_of_many = false);

// To this one thread (tkill(), and what a task has done itself). It is the only one to take the
// signal; what the signal does to a process, it does to all of it all the same.
Sent fortis931_send_thread_locked(Esper &t, int sig, const SigOrigin *origin, SignalEntry *brought = nullptr);

// Once to every process of the group, from the kernel (a terminal's keys, a session that
// ends). How many there were. (The first one takes the lock; the caller holds the number. nullptr: nobody.)
int fortis931_kill_pgrp(Number *pgrp, int sig);
int fortis931_kill_pgrp_locked(Number &pgrp, int sig);

// Every thread of the process stops: a sleeper where it is, the others on their way out of the
// kernel. Caller holds g_esper_lock, and that nobody catches the signal is known.
void fortis931_stop_process_locked(Group &g, int sig);

// Something has come for `t` that it sees to by itself, on its way out of the kernel: a CPU that runs it is
// called, and if it sleeps it gets up, unless nothing but what it waits for ends that sleep, or it lies
// stopped. (Its call is made again, and finds out whether it goes on: way_out.hpp.)
void esper_rouse_locked(Esper &t);

// CPU 0: timers that have run out, and limits on CPU time. Call from wake_sleepers
// with g_esper_lock held.
void fortis931_itimer_tick_locked();

} // namespace index
