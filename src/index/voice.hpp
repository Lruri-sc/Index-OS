#pragma once

#include <stdint.h>

#include "index/item.hpp"          // Ear
#include "index/kinuhata.hpp"      // Sight
#include "index/serial_number.hpp" // NumberRef

namespace index {

// VoiceOnThePhone (電話の声: whoever tells ITEM and the others in the dark of Academy City what
// there is to do. Nobody has ever seen them. The telephone rings, wherever one is just then.)
// Here: SIGIO. A program does not wait for a file, and is told by a signal that there is
// something for it: fcntl(F_SETOWN, F_SETSIG, O_ASYNC).
//
// An open file has at most one of these, from the first of these commands on. While O_ASYNC is
// set its ear hangs on the bell of what is behind the file, beside those of the tasks that wait
// there and of the epolls.
//
// (Before that all of these commands were said to be done, and nobody ever got a signal.)

struct Esper;
struct Genten;

struct Voice {
    enum Whom : uint8_t { thread, process, group }; // (struct f_owner_ex)
    NumberRef owner;            // nobody: then nobody is told
    Whom whom = thread;
    uint8_t signo = 0;          // F_SETSIG. 0: a plain SIGIO, which says nothing of the file
    Sight sight;                // what is behind the file
    int32_t fd = -1;            // the descriptor by which O_ASYNC was set
    uint32_t uid = 0, euid = 0; // who has said whom it is to tell
    Ear ear;
    // One ring calls all together before it tells the first (item_ring_locked()).
    Voice *next = nullptr;
    uint32_t heard = 0;
    bool called = false;
};

// F_SETOWN 8, F_GETOWN 9, F_SETSIG 10, F_GETSIG 11, F_SETOWN_EX 15, F_GETOWN_EX 16.
int64_t voice_call(Esper *me, Genten &f, uint32_t cmd, uint64_t arg);
// O_ASYNC, set or cleared by the descriptor `fd`: 0, or -12. -25 (-ENOTTY): of such a file there is never
// anything to tell, and nothing has changed. (FIOASYNC says so, F_SETFL does not.)
int64_t voice_listens(Esper *me, Genten &f, uint32_t fd, bool on);
void voice_ends(Genten &f); // the open file ends, and has one of these
// Its ear has heard something (`heard`), and all who wait for the same have been woken: signals can end anybody.
void voice_tells_locked(Voice &v);

} // namespace index
