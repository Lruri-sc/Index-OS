#pragma once

#include <stdint.h>

namespace index {

struct Esper;

// [Orsola] オルソラ: somebody waits for the disk, and goes on where the conversation was before.
//
// (Orsola Aquinas has all the patience in the world, and answers what was said some time ago as if nothing had been
// said since.) A system call, or a page of a program, needs something that is still to be read. There is one kernel
// stack for each CPU, and the lock of the file system is held: nobody can lie down in the middle of that. He used to wait
// where he was, with interrupts off, some fifty to a hundred microseconds for every piece; nothing else ran on that
// CPU, and no other one got at a file. Now what is missing is sent for, and what comes of the attempt is void
// (perfect_memory.hpp: patience). The task sleeps until the disk has brought it. Then the call is made again,
// from its beginning, and the program knows nothing of that, nor does its tracer. On the way through a cold directory
// tree that happens several times: only what is in one says which is next.
//
// It is the way of a call that found no memory (hound_dog.hpp), and has the same condition: one that has failed must not
// have changed anything. What it changes on the disk is an operation, and none is kept, nor begun, once something was
// missing (johanns_pen.hpp). With the first that is kept the patience is over.
enum class Orsola : uint8_t {
    never, // what it does cannot be taken back, or it does not wait for the disk
    does,  // what it does it does as its last step: if it has failed when something was missing, that is void
    asks,  // it changes nothing: when something was missing it is void, whatever it says
};

// An attempt begins. (After so many that have got nowhere -- memory is so short that what has come is gone again -- it is
// made on the spot, as of old.) And it is over: `counts`, or it is void. What it has told those who watch files goes with it.
constexpr uint32_t kOrsolaNaps = 1000;
void orsola_begins(const Esper &me);
void orsola_ends(bool counts);

// `awaited` was missing (folios_awaited()). The call sleeps for that, false: or it has come already, true: once more.
bool orsola_waits(Esper &me, uint64_t *frame, int awaited);
// The same for an instruction that has come upon a page: it is executed again in any case. (`frame` may be another task's.)
void orsola_waits_for_page(Esper &me, uint64_t *frame, int awaited);

} // namespace index
