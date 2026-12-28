#pragma once

#include <stdint.h>

#include "index/anti_skill.hpp"

namespace index {

// PerfectMemory 完全記憶能力: whatever Index has looked at once she never forgets, 103 000 books of it. Here:
// what has been read from the disk, or is to be written to it. It may have all the memory that nobody needs,
// and gives it back when somebody does.
//
// A folio is 4 KiB of the disk: one block of the volume or several small ones, and what is known of them is
// known of each. What it says changes only while the file system's lock is held. Whoever has that lock and looks at a
// folio has it until kFolioLooks others have been looked at: a pointer to its bytes is not for keeping. (One that is
// part of a transaction stays.)
//
// Below the lock of the file system, and that of JohannsPen; `g_shelf` is taken wherever memory runs out,
// whatever else is held: nothing at all may be asked for under it.
constexpr uint32_t kFolioBytes = 4096;
constexpr uint32_t kFolioLooks = 64;

struct Folio {
    Folio *next = nullptr;                    // under the same head of the register
    Folio *newer = nullptr;                   // in the order in which they have come
    Folio *next_wet = nullptr, *next_due = nullptr, *next_left = nullptr;
    Folio **wet_at = nullptr;                 // what points to it in the list of the wet ones
    uint8_t *bytes = nullptr;
    uint32_t number = 0; // which 4 KiB
    uint32_t look = 0;   // when it was needed last: they are counted
    uint16_t word[4] = {}; // JohannsPen's: its place in the open transaction, plus one

    // A bit for each block:
    uint8_t has = 0;    // what is here is what it says
    uint8_t coming = 0; // the disk is bringing it
    uint8_t wet = 0;    // a file's contents that the disk has not got: the next transaction takes it along (it is in that list)
    uint8_t due = 0;    // the one that has been closed has still to send it to the disk
    uint8_t under = 0;  // and has sent it
    uint8_t kept = 0;   // metadata of the closed one that the disk has not got where it belongs
    uint8_t ink = 0;    // metadata that the open one has changed
    uint8_t left = 0;   // given up by the operation that is going on
    uint8_t failed = 0; // the disk was asked for it, and did not deliver

    bool in_left = false; // it is in that list
    bool used = false;    // more than once

    bool busy() const { return (coming | wet | due | under | kept | ink) != 0 || in_left; }
};

extern AntiSkill g_shelf;
struct Shelf { // `with it` the bits of a folio are changed
    uint64_t flags = anti_skill_lock_irqsave(g_shelf);
    Shelf() = default;
    ~Shelf() { anti_skill_unlock_irqrestore(g_shelf, flags); }
    Shelf(const Shelf &) = delete;
    Shelf &operator=(const Shelf &) = delete;
};

// A volume is there, `blocks` of `block_bytes` (1, 2 or 4 KiB) each. False: there is no memory for it.
bool folios_open(uint32_t block_bytes, uint32_t blocks);

uint8_t folio_bit(uint32_t block);
uint8_t *folio_bytes(const Folio &l, uint32_t block);

// The folio with `block`. `read`: with what it says; otherwise it is about to be written, all of it. nullptr: there
// is no memory, or the disk has not delivered it.
Folio *folio_of(uint32_t block, bool read);
const uint8_t *folio_look(uint32_t block);
Folio *folio_if_here(uint32_t block); // nullptr: it is not
// `n` blocks from `first` on, which are all in one folio, if what every one of them says is here. Nothing is fetched.
const uint8_t *folio_here(uint32_t first, uint32_t n);
bool folio_comes(uint32_t block);     // is what the block says here, or on its way?

// Those of `n` blocks from `first` on that are missing are fetched, with the rest of the folios that they are in: all that
// has been wanted is here after folios_here(). (Whether the disk has delivered them folio_look() tells.) True: some were.
bool folios_want(uint32_t first, uint32_t n);
void folios_here();
// The same, but nobody waits: they will probably be wanted soon.
void folios_ahead(uint32_t first, uint32_t n);

// ---- patience ------------------------------------------------------------------------------
//
// Whoever comes for something that is not here waits for it on the spot: with the lock of the file system, without
// interrupts, and nothing else runs on that CPU. That is how it is for everybody who has not said that he is patient. For
// one who is, what is missing is sent for, and that is all: folio_of() says that it is not here, and whatever he
// was at fails as if the disk could not be read. So what comes of it is void. Nothing has been changed on the volume: an
// operation in which something is missing, or before which something was, is undone (johanns_pen.hpp). He lies down
// until the disk has brought it, and begins again.
//
// It is this CPU's, from the time he says so until the end of the attempt, or until he goes to sleep.
void folios_patient(bool on);
bool folios_are_patient();
bool folios_missed();             // has something been missing since?
int folios_awaited();             // which errand brings the last of that. 0: nothing was missing
bool folios_came(int awaited);    // it is back, whatever it has brought (no lock)
uint32_t folios_errand(int awaited); // the number of its bell (Thing::errand)
bool folios_call(int awaited);    // somebody is about to lie down for it: the bell is to ring then. True: look once more first
// In here one waits on the spot all the same: there is nobody who could be told that it has not been done.
class FoliosOnTheSpot {
    const bool was_, minded_;
    const int at_;

public:
    FoliosOnTheSpot();
    ~FoliosOnTheSpot();
    FoliosOnTheSpot(const FoliosOnTheSpot &) = delete;
    FoliosOnTheSpot &operator=(const FoliosOnTheSpot &) = delete;
};
// And in here nobody waits, nor minds if something is missing.
class FoliosNoMatter {
    const bool was_, minded_;
    const int at_;

public:
    FoliosNoMatter();
    ~FoliosNoMatter();
    FoliosNoMatter(const FoliosNoMatter &) = delete;
    FoliosNoMatter &operator=(const FoliosNoMatter &) = delete;
};
// Whoever sleeps for an errand has an ear on the bell of Thing::errand. It is rung where none of the locks is held that come
// before the file system's:
bool folios_news();
void folios_tell();

// `n` pages back, or as many as can be had: of what has not been used for longest, and the disk has, too.
// Whatever is locked. A megabyte stays, from the beginning on: when programs have taken all the memory there is, files
// can still be read and written. folios_lend() takes some of that, too, for what must not fail.
uint32_t folios_give_back(uint32_t n);
uint32_t folios_lend(uint32_t n);
void folios_forget(); // all that the disk has, too (nobody may be looking at anything)
// For the tests: from now on the `n`th time that a patient one looks at a block it is said to be missing, although it is here (0:
// never more). How often has he looked since the last time this was said?
uint64_t folios_trial(uint64_t n);

struct FoliosState {
    uint64_t pages;          // that they have
    uint64_t wet, on_way;    // bytes: changed; and of those that a transaction is writing
};
FoliosState folios_state();
uint64_t folios_memory_left(); // pages that are nobody's, or a folio's that could be had at once
extern uint32_t g_wet_blocks, g_way_blocks, g_ink_blocks, g_kept_blocks; // (with g_shelf)

} // namespace index
