#pragma once

#include <stdint.h>

#include "index/calendar.hpp"
#include "index/kinuhata.hpp" // PollStamp

namespace index {

// eventfd, timerfd and signalfd: what the descriptors lead to. Who waits for them, and who is told
// when something happens to them: item.hpp. As many as there are open file descriptions, made when
// they are asked for (there used to be sixteen of each, for everybody).
constexpr uint32_t kMostEventFds = 16384, kMostTimerFds = 16384, kMostSignalFds = 16384;

struct EventFd {
    uint32_t refs = 0;
    bool semaphore = false; // EFD_SEMAPHORE: read consumes 1, not the whole count
    uint64_t counter = 0;
    uint64_t writes = 0, reads = 0;
};
int eventfd_alloc(uint32_t initval, bool semaphore); // its number, -23 (they are all taken) or -12
void eventfd_close(int idx);
void eventfd_inc_ref(int idx);
bool eventfd_look(int idx, EventFd *out);
bool eventfd_read_value(int idx, uint64_t *value);
// Accept one entire increment or leave the counter and both stamps alone.
int eventfd_try_add(int idx, uint64_t value);
bool eventfd_has_room(int idx, uint64_t value);
bool eventfd_is_readable(int idx);
uint32_t eventfd_poll(int idx, PollStamp *stamp);

// Retain nanoseconds, including periods shorter than a counter tick.
// Relative timers run on the counter even for CLOCK_REALTIME. Absolute
// wall timers follow the same clock as clock_gettime, including steps.
struct TimerFdSpec {
    uint64_t value = 0;
    uint64_t interval = 0;
};
struct TimerFd {
    uint32_t refs = 0;
    int number = -1;
    int clock = 0;
    bool armed = false, wall = false;
    bool cancel_on_set = false, canceled = false;
    bool expired = false; // a notification awaiting read or gettime
    bool stepped = false; // the clock was set, and whoever waits for it is still to be told
    uint64_t generation = 0;
    uint64_t expiry = 0, interval = 0, pending = 0;
    Date due; // when that is, on the counter, as long as nobody has been told
};
int timerfd_alloc(int clock); // like eventfd_alloc()
void timerfd_close(int idx);
void timerfd_inc_ref(int idx);
int timerfd_set_value(int idx, uint32_t flags, const TimerFdSpec &next,
                      int64_t namespace_sec, bool can_alarm, TimerFdSpec &old);
bool timerfd_get_value(int idx, TimerFdSpec &out, TimerFd *all = nullptr);
int timerfd_read_value(int idx, uint64_t *expirations);
bool timerfd_is_expired(int idx, PollStamp *stamp = nullptr);
void timerfd_set_wall_offset(int64_t &offset, int64_t seconds);
// CPU 0, when it looks for what is due (under g_esper_lock): those that have run out ring.
// When the next one does; 0: there is none.
uint64_t timerfd_beat_locked(uint64_t now);
uint64_t timerfd_next_due();
// Lock-free clock read supplied by the ABI layer, usable under the leaf lock.
uint64_t linux_timerfd_now_ns(bool wall);

// signalfd: a descriptor that reports those of the signals waiting for whoever asks that are in
// `mask`. The stores of [CapacityDown] say which those are.
int signalfd_alloc(uint64_t mask); // like eventfd_alloc()
void signalfd_close(int idx);
void signalfd_inc_ref(int idx);
bool signalfd_get_mask(int idx, uint64_t *mask);
bool signalfd_set_mask(int idx, uint64_t mask);

} // namespace index
