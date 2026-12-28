#pragma once

#include <stdint.h>

#include "index/item.hpp"
#include "index/kinuhata.hpp"

namespace index {

// Frenda (フレンダ=セイヴェルン, the one in ITEM who works with explosives: she lays her tape
// where somebody will have to come by, and then she waits.) Here: epoll.
//
// For everything it watches an epoll lays a trip wire: an ear on the bell of what the descriptor
// leads to. When that rings, the wire goes to the end of the line of those that have been
// tripped, and somebody who sleeps in epoll_wait() is woken. epoll_wait() looks at that line and
// at nothing else: what it costs depends on what has happened and not on how much is watched.
//
//   Without EPOLLET a wire goes back to the end of the line as long as the look finds something.
//   With it, it comes back with the next ring. A ring is not yet an event: what counts is that
//   something has been published since it was told last (PollStamp), so nothing is told twice.
//   With EPOLLONESHOT it is dead after one time, until epoll_ctl(EPOLL_CTL_MOD).
//
// A wire is tied to the open file and to the number under which it was named; it does not hold
// the file. When that ends, so do its wires (frenda_forget()), and what it leads to is let go of
// only after that. So whoever looks at a wire under g_esper_lock, where all of this lies, needs
// no reference to anything.

struct Esper;
struct Genten;

constexpr uint32_t kMaxFrendas = 16384; // as many as there can be open files
int frenda_new(uint32_t uid);           // its number; -ENFILE, -ENOMEM
void frenda_hold(int n);
void frenda_drop(int n);
void frenda_forget(uint64_t identity);  // this open file is no more
uint64_t frenda_most_wires();           // that one user may have: /proc/sys/fs/epoll/max_user_watches

// epoll_ctl(2): `op` 1 add, 2 remove, 3 change. `of`: what the descriptor `fd` is, held by the caller.
int frenda_lay(Esper *me, int n, uint32_t op, int fd, const Genten &of, uint32_t events, uint64_t data);

// epoll_wait(2) but for the waiting: puts what has happened to `to`, at most `most` events.
// How many; -EFAULT if there was something and not even one could be put there.
int64_t frenda_sweep(Esper *me, int n, uint64_t to, uint32_t most);

// For /proc: what is watched, at most `most` wires from the `from`th on. How many there were.
struct WireSeen {
    int fd;
    uint32_t events;
    uint64_t data;
};
uint32_t frenda_tell(int n, uint32_t from, WireSeen *to, uint32_t most);

// ---- under g_esper_lock ----
bool frenda_tripped(int n); // is there anything to look at?
uint32_t frenda_look_locked(Esper *me, int n, PollStamp *stamp); // poll() of an epoll: is there an event in it?
// The bell on which `w` has its ear rings, for the `pass`th time that any does. The bell of its
// epoll, if that is news for those who listen there: each epoll passes a ring on once, by however
// many ways it comes. Else 0.
uint64_t frenda_trip_locked(Tripwire &w, uint64_t pass);

} // namespace index
