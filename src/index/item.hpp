#pragma once

#include <stdint.h>

namespace index {

// ITEM (アイテム: one of the organisations in the dark of Academy City. Its four stay at home
// until the telephone rings, and it rings for them alone.) Here: who waits for what, and
// who is woken when something happens.
//
// Everything one can wait for has a bell: a kind of thing and its number. Whoever waits hangs an
// ear on it, or, in a poll, one for each of the things it asks for. Whoever has changed something
// rings the bell, and those that hear it are woken: they and nobody else.
//
//   Who waits:  hang the ear, item_barrier(), look whether there is something to wait for, sleep.
//   Who rings:  change it, then item_ring().
//
// In that order one of the two always sees the other: the sleeper what has been changed, or the
// one who rings the ear. A change without a ring is an error: nobody looks from time to time
// whether something has happened after all.
//
// (It used to be that every event woke everybody who was in a poll, whatever they asked for, and the
// timer all of them once more a hundred times a second.)
//
// All of this is under g_esper_lock. item_ring() takes it, and only if somebody is there; it may
// not be called under any lock that comes behind that one.

enum class Thing : uint8_t {
    none,
    antenna,      // a socket of the Internet
    keeper,       // one of netlink
    channel,      // a unix socket
    channel_room, // the queue in front of it: whoever sends to it, or connects, waits for a place there
    pipe,
    eventfd,
    timerfd,
    inotify,
    epoll,
    signals,      // those that wait for a process, for who reads them from a signalfd (Group::identity)
    master,       // the two sides of a terminal
    slave,
    lock,         // the locks on a file (Collar)
    keys,         // /dev/input/event0
    link,         // a task's own: semop(), msgsnd(), msgrcv() (Exterior)
    disk,         // what has been written is on the disk, or there is room for more (JohannsPen)
    errand,       // something is being read from it (PerfectMemory)
    futex,
};
constexpr uint64_t bell_of(Thing kind, uint64_t number) {
    return static_cast<uint64_t>(kind) << 56 | (number & 0x00FFFFFFFFFFFFFFull);
}
constexpr Thing thing_of(uint64_t bell) { return static_cast<Thing>(bell >> 56); }
// Whoever sleeps for one of these is not called away from it (Linux TASK_UNINTERRUPTIBLE).
constexpr bool thing_is_deep(Thing t) { return t == Thing::disk || t == Thing::errand; }

// What a ring is about, and what an ear is open for, in the bits of poll().
constexpr uint32_t kHearIn = 0x41;       // IN, RDNORM: something has come
constexpr uint32_t kHearPri = 0x2;
constexpr uint32_t kHearOut = 0x304;     // OUT, WRNORM, WRBAND: there is room
constexpr uint32_t kHearEnd = 0x2018;    // ERR, HUP, RDHUP: the other side has gone
constexpr uint32_t kHearOpen = 0x10000;  // ... has come (a FIFO)
constexpr uint32_t kHearLeft = 0x20000;  // for who sleeps in epoll_wait(): something has been left
constexpr uint32_t kHearAll = 0x1235F;

// Between the ear and the look, between the change and the ring: neither may overtake the other.
inline void item_barrier() { __atomic_thread_fence(__ATOMIC_SEQ_CST); }

struct Esper;
struct Tripwire;
struct Voice;
struct Ear {
    Ear *next = nullptr, *prev = nullptr; // all that hear the same bell, in a circle
    Ear *down = nullptr, *up = nullptr;   // of the first of them: the other bells of its line
    uint64_t bell = 0;                    // 0: it hangs nowhere
    Esper *who = nullptr;                 // a task, or
    Tripwire *wire = nullptr;             // something that an epoll watches (frenda.hpp), or
    Voice *voice = nullptr;               // an open file that tells by a signal (voice.hpp)
    uint32_t what = 0;
    bool first = false;
    bool alone = false;                   // of those that have this only one is woken at a time
    uint8_t urgency = 0;                  // that of the task when it began to wait
};

// What a task lies down for: one thing, or (bell 0) what it has hung with item_hear(). And how
// its probe is asked once more before it sleeps.
struct Rest {
    uint64_t bell = 0;
    uint32_t what = 0;
    int id = -1;        // the probe's argument
    bool alone = false;
};
constexpr Rest rest_for(Thing kind, int number, uint32_t what) {
    return {bell_of(kind, static_cast<uint32_t>(number)), what, number, false};
}

// ---- under g_esper_lock ----
// False: its task is dead, and does not wait any more.
bool item_hang_locked(Ear &ear, uint64_t bell, uint32_t what);
void item_take_down_locked(Ear &ear);
// It has no ears any more; and what it was called for, alone, somebody else is called for now.
void item_deaf_locked(Esper &e);
void item_pass_on_locked(Esper &e); // (the second half of that)
// How many are ready now that were not. Whoever calls this wakes the other CPUs.
int item_ring_locked(uint64_t bell, uint32_t what);
Ear *item_first_locked(uint64_t bell); // who is there, in the order in which they have come
Ear *item_next_locked(const Ear &ear);

// ---- without it ----
bool item_heard(uint64_t bell); // may there be somebody? After item_barrier() false is certain
int item_ring(uint64_t bell, uint32_t what);
inline int item_ring(Thing kind, int number, uint32_t what) { return item_ring(bell_of(kind, static_cast<uint32_t>(number)), what); }

// To wait for several things at once. item_begin(): the ears that the task has are taken down,
// and there will be room for `most` (false: there is no memory). Then, for each, the ear is
// hung and the thing looked at. item_rung(): has any of them rung since? It is asked before
// the task sleeps. item_quiet(): over.
bool item_begin(Esper *me, uint32_t most);
void item_hear_locked(Esper *me, uint64_t bell, uint32_t what);
bool item_rung(int slot);
void item_quiet(Esper *me);

} // namespace index
