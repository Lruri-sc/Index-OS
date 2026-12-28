#pragma once

#include <stdint.h>

namespace index {

// What each user has of those things that one alone could use up for everybody.
enum class Good : uint8_t {
    watches,     // of epolls
    pipe_pages,
    watchers,    // inotify
    watched,     // by them
    signals,     // that wait, and POSIX timers
    flying,      // descriptors in messages that nobody has read
    tasks,       // until nobody can ask about them any more
    kinds
};

// `n` more for `uid`: false, if that made more than `most` (or there is no memory to write it down).
bool ledger_take(uint32_t uid, Good what, uint64_t n, uint64_t most);
void ledger_give(uint32_t uid, Good what, uint64_t n);
uint64_t ledger_has(uint32_t uid, Good what);
uint32_t ledger_accounts(); // there are now, with the empty ones that are kept

} // namespace index
