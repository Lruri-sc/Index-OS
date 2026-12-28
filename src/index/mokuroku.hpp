#pragma once

#include <stdint.h>

#include "index/anti_skill.hpp"
#include "index/genten.hpp"

namespace index {

// [Mokuroku] 目録: the catalogue. What a process has open: a number, the open file that it names
// (genten.hpp), and whether the number is given up when another program is run (FD_CLOEXEC).
// The threads of a process share one, and so does whoever was made with CLONE_FILES.
//
// It has room for 64 to begin with, and grows by sheets of 512 to as many as RLIMIT_NOFILE
// allows, 1048576 at the most. The lowest number that is free is the next one to be taken.
//
// Its lock comes after g_esper_lock and before whatever a look at an open file takes. An entry
// that is seen under it is alive: a file is taken out under the lock and let go of outside.
// The task's own `files` may be used without g_esper_lock, that of another one only with it.
constexpr uint32_t kFilesMost = 1u << 20; // /proc/sys/fs/nr_open
struct Mokuroku;

Mokuroku *mokuroku_new();                        // empty, with one user. nullptr: no memory
void mokuroku_hold(Mokuroku *t);                 // one more has it
void mokuroku_drop(Mokuroku *t);                 // the last one lets go of all that is in it. No lock is held. (nullptr is nothing)
Mokuroku *mokuroku_copy(Mokuroku &t);            // another one, in which the same numbers name the same files
bool mokuroku_shared(const Mokuroku &t);

// The file with this number, and a reference on it. nullptr: there is none.
Genten *mokuroku_get(Mokuroku &t, uint32_t fd);
// A number for a file that is not there yet: the lowest from `from` on, which must be below
// `below`. To everybody else it is closed. -24 (-EMFILE), -12. It is given back, or leads to
// a file at last, whose reference goes along.
int mokuroku_reserve(Mokuroku &t, uint32_t from, uint32_t below);
void mokuroku_give_back(Mokuroku &t, uint32_t fd);
void mokuroku_lead(Mokuroku &t, uint32_t fd, Genten *f, bool shut);
// dup2(): this number names `f` from now on. *was: what it named before, which is the caller's to let go
// of. -16 (-EBUSY): another thread is just about to get that number. -12.
int mokuroku_replace(Mokuroku &t, uint32_t fd, Genten *f, bool shut, Genten **was);
Genten *mokuroku_take(Mokuroku &t, uint32_t fd); // close(): it is the caller's to let go of. nullptr: there is none
int mokuroku_shut(Mokuroku &t, uint32_t fd);     // FD_CLOEXEC: 0, 1, or -9 (-EBADF)
int mokuroku_set_shut(Mokuroku &t, uint32_t fd, bool on);
uint32_t mokuroku_room(Mokuroku &t);             // how many numbers there is room for as it is

// To look at several, or at one without a reference: what at() gives is there as long as this is.
class MokurokuLook {
    Mokuroku *t_;
    uint64_t flags_ = 0;

public:
    explicit MokurokuLook(Mokuroku *t);          // (nullptr: there is nothing in it)
    ~MokurokuLook();
    MokurokuLook(const MokurokuLook &) = delete;
    MokurokuLook &operator=(const MokurokuLook &) = delete;
    Genten *at(uint32_t fd, bool *shut = nullptr) const;
    int64_t next(uint32_t from) const;           // the first number from there on that is open; -1: none
};

} // namespace index
