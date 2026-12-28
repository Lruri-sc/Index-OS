#pragma once

#include <stdint.h>

namespace index {

// JohannsPen 自動書記: the mode in which Index writes on her own, all that has happened, in one go.
//
// What an operation changes on the volume it changes in memory (perfect_memory.hpp), and many operations
// after one another make up a transaction. When it is closed -- somebody asks for that with fsync(), it has
// become large, or five seconds have passed -- the disk gets all of it, in the background:
//
//   1. the contents of files, where they belong, and in the journal a list of the blocks of metadata and what
//      each of them says; then the disk is told to keep that (a flush)
//   2. the header, "committed", and a flush: from here on it counts
//   3. the blocks of metadata, each where it belongs
//
// So whenever the power goes, the volume says after the next start what it did at the end of one of the
// operations, and nothing that was before the last fsync() or sync() is missing. The contents of a file that
// is written over in its place may be newer than that. What is new in a file is on the disk before anything
// says that it belongs to the file, so nobody ever finds there what was another's.
//
// The volume is plain ext2. The journal is an ordinary file, /.journal, of 1024 blocks, in two halves: the
// transactions take turns with them. (So the one before has all it needs until the next one counts, and its
// blocks need no flush of their own.) With /.nojournal, or no room for the file, step 1 has no journal and
// step 2 is left out.
//
// Everything in here wants the lock of the file system, but for what says something else.

constexpr uint32_t kPenSeconds = 5;  // nothing waits longer for its transaction to be closed (ext4: commit=5)
constexpr uint32_t kPenSoon = 10;    // per cent of the memory that could be had: so much that the disk has not got is
                                     // on its way at once (Linux: vm.dirty_background_ratio)
constexpr uint32_t kPenCrowded = 20; // and with so much whoever writes more has to wait (vm.dirty_ratio)

constexpr uint32_t kPenRoom = 160;   // blocks that one operation may change
constexpr uint32_t kPenOwn = 32;     // so many when all the memory is taken: for these it is kept from the beginning on

// What a block of metadata is that an operation changes.
enum class PenBlock : uint8_t {
    edit,   // some of it changes
    bitmap, // of blocks: what was given up in it can be given out only when that counts
    fresh,  // it was nobody's, and all of it is written now
    data,   // the contents of a file, for once (the end of a block that is cut off)
};

void pen_opens(uint32_t block_bytes, uint32_t blocks);   // a volume has been mounted; without a journal yet
// Its journal: which block of the volume each of the file's `n` blocks is. What had been committed when the
// power went is put where it belongs. False: that is no journal of this kind, or cannot be read.
// `*seq`: the number of the last transaction in it.
bool pen_attach(const uint32_t *map, uint32_t n, uint64_t *seq);
bool pen_attached();

// ---- an operation ----------------------------------------------------------------------
// (Of somebody patient (perfect_memory.hpp) none is begun if something has been missing before, and none is kept in which
// something is. With the first one that is kept his patience is over: from now on it cannot all be done again.)
bool pen_begin(); // false: the disk has failed, and nothing is changed any more
enum class PenEnd : uint8_t {
    done,
    undone, // everything is as before
    broken, // the same, because the disk could not be read
    short_of_memory,
    again,  // the same, but it would work now
};
PenEnd pen_end(bool good);
// (An operation may change kPenRoom blocks in any case, if there is memory for that. When there is none left it can
// count on kPenOwn.)
bool pen_enough();  // what can be done in parts should come to an end with this one
// Whatever the operation says of itself, all of it is undone:
void pen_fails();     // something cannot be known: the disk does not deliver it
void pen_no_memory(); // for something. It is done once more, when nobody else is in the transaction

// The bytes of a block of metadata, to be changed now. nullptr: it cannot be, and the operation will be undone.
uint8_t *pen_change(uint32_t block, PenBlock what);
// Those of a block of a file's contents; `whole`: all of them will be written.
uint8_t *pen_data(uint32_t block, bool whole);
void pen_give_up(uint32_t block); // it is nobody's as soon as this operation is done
// What the bitmap `block` has said before this operation, and before the open transaction (nullptr: the same as
// now). A block that is taken in one of these cannot be given out: the operation may be undone, and the power may go
// before the transaction counts, but contents are written over at once. (What the closed one has given up can be
// given out: nothing of the open one goes to the disk before that one counts.)
struct PenBefore {
    const uint8_t *now, *open;
};
PenBefore pen_before(uint32_t block);
void pen_no_block(); // there is none to be given out: if some are only held back, the operation is done again

// ---- when it is on the disk ------------------------------------------------------------
using PenTicket = uint32_t;
PenTicket pen_now();                // that of the operation that is going on, or of the last one
void pen_wants(PenTicket t, bool in_place);  // it is to be on the disk soon
bool pen_counts(PenTicket t);       // it is: whatever happens (no lock)
bool pen_settled(PenTicket t);      // and all is in its place, so that nothing needs the journal (no lock)
bool pen_failed();                  // it will never be: the volume can only be read any more (no lock)
bool pen_lost(PenTicket t);         // or some of what was written to files then is not (no lock)
void pen_wait(PenTicket t, bool in_place); // on this CPU, with the lock

// Whoever is to change something, and can sleep, waits first until the disk has caught up (no lock).
bool pen_crowded();
void pen_room();                    // whoever cannot waits for that on this CPU, with the lock

// Who sleeps for one of these has an ear on the bell of Thing::disk: kHearIn for what is to be on the disk, kHearOut
// for room. None of the locks that come before the file system's may be held for:
bool pen_stirs();           // is there something to be done now? (pen_beat() does it)
uint64_t pen_next_due();    // else at this time; 0: never
void pen_beat();
bool pen_news();            // (of that only: may somebody have got what they wait for? Or what is read for them: Thing::errand)
void pen_tells();
bool pen_relieves();        // memory has run out: was there something in it that the disk had not got? It has now

// ---- for the tests: prctl 'IDJP' -------------------------------------------------------
int64_t pen_ctl(uint64_t op, uint64_t arg);

} // namespace index
