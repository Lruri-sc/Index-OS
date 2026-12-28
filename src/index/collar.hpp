#pragma once

// [Collar] Advisory file locks: flock(), fcntl() record locks, and
// open-file-description (OFD) locks.
//
// A lock is on a FILE or a directory (a LateranHandle: file system and number), held by an
// OWNER, over a byte range, shared or exclusive:
//
//   kind    owner                              range        conflicts with
//   Flock   the open file description          whole file   other Flock owners
//   Posix   the process (Esper::tgid)          bytes        other Posix / Ofd owners
//   Ofd     the open file description          bytes        other Posix / Ofd owners
//
// flock() locks and fcntl() locks do not see each other (Linux, local
// filesystems). A Posix lock and an Ofd lock always have different owners,
// even inside one process.
//
// Who lets go, besides an explicit unlock:
//   Flock / Ofd  the description dying (its last descriptor closed anywhere):
//                collar_drop_description, from genten_drop().
//   Posix        the owning process closing ANY descriptor of the file
//                (collar_drop_posix, from the places that take a descriptor
//                out of a table), and the process ending -- found lazily: a
//                Posix lock in somebody's way is checked against the living
//                before it is allowed to refuse anyone.
//
// Waiting (flock without LOCK_NB, F_SETLKW) is done by the system-call layer:
// it sleeps at the bell of the file, with collar_changed_since as its second look, and every
// lock that goes away bumps the generation and rings the bell of its file.
//
// There can be as many as there is memory for (as on Linux). They are kept file by file.
//
// Nothing here may be called with g_esper_lock held (a release wakes sleepers,
// the lazy check walks the task table).

#include <stdint.h>

#include "index/item.hpp"
#include "index/lateran.hpp"

namespace index {

struct Esper;
struct Group;

enum class CollarKind : uint8_t { Flock = 0, Posix = 1, Ofd = 2 };

constexpr uint64_t kCollarToEnd = ~0ULL; // "to the end of the file and beyond"

struct CollarConflict {
    CollarKind kind = CollarKind::Posix;
    bool exclusive = false;
    uint64_t start = 0;
    uint64_t end = 0;  // inclusive; kCollarToEnd = unbounded
    uint32_t pid = 0;  // the holder's process when it took the lock (Esper::tgid)
};

// Take, change or drop a lock of (kind, owner) on [start, end] of the file.
// type: 0 shared, 1 exclusive, 2 unlock. For Flock the range is the whole file.
//   0    done;
//  -11  (-EAGAIN) another owner's lock is in the way. Nothing was changed --
//        except that a flock() CONVERSION has already let its old lock go, as
//        on Linux (that is what keeps two upgraders from waiting on each other).
//        *holder: the process that has it, 0 if it belongs to a description;
//  -37  (-ENOLCK) there is no memory. (To unlock takes some if a hole is made in a lock.)
int64_t collar_set(const LateranHandle &on, CollarKind kind, uint64_t owner, uint32_t pid, int type, uint64_t start,
                   uint64_t end, uint32_t *holder = nullptr);

// The lock that would stop (kind, owner) from taking this one. false = none.
bool collar_test(const LateranHandle &on, CollarKind kind, uint64_t owner, bool exclusive, uint64_t start, uint64_t end,
                 CollarConflict *out);

// The open file description `owner` of this file is gone: its Flock and Ofd locks go.
void collar_drop_description(const LateranHandle &on, uint64_t owner);
// Process `tgid` took a descriptor of this file out of its table: its Posix
// locks on the file go (all of them, whichever descriptor they were set through).
void collar_drop_posix(const LateranHandle &on, uint32_t tgid);

// Changes whenever a lock goes away. A waiter notes it before it tries, and
// sleeps only while it is unchanged (collar_changed_since is the ready probe).
uint32_t collar_generation();
bool collar_changed_since(int seen);
constexpr uint64_t collar_bell(const LateranHandle &on) { return bell_of(Thing::lock, static_cast<uint64_t>(on.fs) << 32 | on.id); }

// `me` is about to wait for a Posix lock on this file that process `holder` has; `seen`: the
// generation from before it tried. true: it would wait for ever, because that process, or
// the one that that one waits for, and so on, waits for the process of `me` (-EDEADLK; ten steps
// are looked at, as on Linux). Else it is noted whom it waits for, until it wakes
// (Esper::lock_wait).
bool collar_circle(Esper *me, const LateranHandle &on, uint32_t seen, uint32_t holder);

// How many there are.
uint32_t collar_live();
// A task of this process has ended: if it was the last one, its record locks go, and who
// waits for them is told.
void collar_process_over(const Group &g);

// The locks there are, as /proc/locks has them: with `before` in front of every line. With a
// file (`on`) only those on it that belong to this description or to that process: what
// /proc/<pid>/fdinfo/<n> says. The numbers are those by which `reader` knows the processes, and
// what one has that it cannot see is not told.
class Report;
void collar_text(Report &r, const Esper *reader, const char *before, const LateranHandle &on = {}, uint64_t description = 0, uint32_t tgid = 0);

} // namespace index
