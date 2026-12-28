#pragma once

#include <stdint.h>

namespace index {

// Kinuhata (絹旗最愛, of ITEM as well: she holds the air around her, on all sides at once.)
// Here: to wait for many things at the same time. ppoll, pselect6, and the system calls of
// epoll. What they look at and what they listen to is the same for all of them, and it is here.

struct Esper;
struct Genten;
enum class FdKind : uint8_t;

// Is something there, and is that new? Both are looked up together. Each direction by itself:
// who takes a part of what has come has not made anything new.
struct PollStamp {
    uint64_t input = 0;
    uint64_t output = 0;
};

// As much of a descriptor as a look at it takes.
struct Sight {
    FdKind kind{};
    int number = -1;
    uint32_t seen = 0; // Genten::pipe_seen
    uint32_t era = 0;  // Genten::era
    bool both = false; // Genten::pipe_both
};
Sight sight_of(const Genten &f);

// ---- under g_esper_lock, as long as the descriptor is there ----
uint32_t look_locked(Esper *me, const Sight &s, PollStamp *stamp = nullptr); // the bits of poll()
uint64_t bell_locked(const Esper *me, const Sight &s); // which rings when they change (item.hpp). 0: they never do

// The same for one that the call has (without that lock).
uint32_t linux_file_revents(Esper *me, const Genten &f);

bool poll_timespec_invalid(uint64_t sec, uint64_t nsec); // Linux poll_select_set_timeout(): EINVAL
// What is left until `until` (on the counter), as a timespec at `va`.
bool give_time_left(Esper *me, uint64_t va, uint64_t until);

// ppoll 73, pselect6 72, epoll_create1 20, epoll_ctl 21, epoll_pwait 22, epoll_pwait2 441.
void poll_call(Esper *me, uint64_t *frame);

} // namespace index
