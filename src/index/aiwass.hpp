#pragma once

#include <stdint.h>

#include "index/anti_skill.hpp"
#include "index/lateran.hpp" // LateranHandle
#include "index/spool.hpp"

namespace index {

struct PollStamp;

// Aiwass: Aleister Crowley's holy guardian, his single private conduit, the one voice he could send messages
// through. Here: the kernel's pipe, bytes one way from whoever has its write end to whoever has its read end.
// It lives as long as somebody has one of them. Without readers a write is refused, without writers a reader
// comes to the end.

constexpr uint32_t kMostPipes = 16384;          // as many as open files
constexpr uint32_t kPipeRoom = 65536;           // what a new one takes (Linux: 16 pages)
constexpr uint32_t kPipeMostRoom = 1u << 20;    // /proc/sys/fs/pipe-max-size: for whoever may not have more than others
constexpr uint32_t kPipeUserPages = 16384;      // pipe-user-pages-soft: past that the new ones of a user have two pages
// POSIX PIPE_BUF: a write of so much, or less, arrives whole or waits. (sshd's log and monitor messages rely on it.)
constexpr uint32_t kAiwassPipeBuf = 4096;

struct Aiwass {
    bool live = false;
    // [Windowless] The pipe of a FIFO: its ends begin closed and can be opened again after they were closed. It goes
    // when the FIFO's table lets it go, not with the last end.
    bool named = false;
    uint32_t uid = 0, gid = 0;     // who made it: what fstat() says, and who may open it again at /proc/<pid>/fd/<N>
    uint32_t payer = 0, paid = 0;  // on whose account its room is, in pages
    uint32_t room = kPipeRoom;     // so many bytes it takes
    uint32_t head = 0;             // the next byte to be read
    uint32_t avail = 0;            // so many are there
    PipeSpool bytes;
    // How often something has come, and how often there was room again (EPOLLET).
    uint64_t arrivals = 0, space = 0;
    uint32_t read_refs = 0, write_refs = 0; // open ends
    // Whoever closes the last end of a side has to wake who waits on the other, and until then its number must not
    // become another pipe's: so many are at it. The last of them lets it go.
    uint32_t closing = 0;
    // How often each side has been opened (Linux r_counter, w_counter). A reader who came before any writer tells
    // "none yet" from "gone again" by it, and an open() that waits for its partner waits for it to move.
    uint32_t r_opens = 0, w_opens = 0;
    LateranHandle file; // [Windowless] of the FIFO,
    int next = -1;      // and the next pipe on the same line of its table
    // Around the copy, for either side has as many who use it as there are copies of its descriptor. A leaf, but for
    // memory; never held while somebody sleeps or is woken.
    AntiSkill lock{};
};

// "It has to wait", and "the other side is gone".
constexpr int64_t kAiwassWouldBlock = -2;
constexpr int64_t kAiwassBrokenPipe = -1;

struct PipeMaker {
    uint32_t uid = 0, gid = 0;  // of the pipe
    uint32_t payer = 0;         // the user that it counts for,
    bool privileged = true;     // unless these limits are not for them (CAP_SYS_RESOURCE, CAP_SYS_ADMIN)
};
// A new pipe with one reference to each end, or -ENFILE; as a FIFO's with none, or -ENOMEM.
int aiwass_create(const PipeMaker &by);
int aiwass_create_named(const PipeMaker &by);
Aiwass *aiwass_at(int idx); // nullptr: there is none

bool aiwass_is_named(int idx);
void aiwass_open(int idx, bool read_end, bool write_end); // a reference to each, and one more opening
// [Windowless] For the table of the FIFOs, under its lock. No end of this one is open and nobody is at closing one, if it
// is a FIFO's at all by now: it is gone, and this is what it was.
bool aiwass_named_gone(int idx, LateranHandle *file, int *next);

uint32_t aiwass_refs(int idx, bool write_end);
uint32_t aiwass_opens(int idx, bool write_end);
void aiwass_inc_read(int idx);
void aiwass_inc_write(int idx);
// True only for the last end of that side: then the caller wakes who waits on the other, and says when that is done.
bool aiwass_close(int idx, bool write_end);
void aiwass_closed(int idx);

// How many bytes went through, one of the two above, or -ENOMEM (for a write: there is no memory for all that there is
// room for, and nothing of it can be seen; with `part` that is only so if there is none for a single byte, or if it has to
// arrive whole). A read of 0: the end.
int64_t aiwass_read(int idx, char *dst, uint64_t len);
int64_t aiwass_write(int idx, const char *src, uint64_t len, bool part = false);

// Would that read, or a write of `len` bytes, return at once? The second look of who is about to sleep, and exactly
// what the call itself goes by. (Not for poll(), which asks something else of a writer: is there room for PIPE_BUF?)
bool aiwass_readable(int idx);
bool aiwass_write_ready(int idx, uint64_t len);
// How many bytes are in there? (Only a reader makes them fewer.)
uint32_t aiwass_waiting(int idx);
// The bits of poll() for one end. `seen`: so many openings by writers are nothing new to this descriptor.
uint32_t aiwass_poll(int idx, bool write_end, uint32_t seen = 0, PollStamp *stamp = nullptr);

uint32_t aiwass_room(int idx);
// F_SETPIPE_SZ: what it takes from now on, or -errno. `resource`: CAP_SYS_RESOURCE; `privileged`: that or CAP_SYS_ADMIN.
int64_t aiwass_set_room(int idx, uint32_t asked, bool resource, bool privileged);

// Every pipe, for the watchdog and /proc/index_resources.
void aiwass_report();
uint32_t aiwass_live();

} // namespace index
