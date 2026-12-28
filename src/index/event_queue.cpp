#include "index/event_queue.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/cabinet.hpp"
#include "index/esper.hpp"
#include "index/item.hpp"
#include "index/linux_abi.hpp"

namespace index {

namespace {

struct SignalFd {
    uint32_t refs = 0;
    uint64_t mask = 0; // signals (bit n-1 = signal n) this one reports
};
Cabinet<EventFd, kMostEventFds> g_eventfds;
Cabinet<TimerFd, kMostTimerFds> g_timerfds;
Cabinet<SignalFd, kMostSignalFds> g_signalfds;
Calendar g_dues; // of the timers
// Nothing but the heap is asked under this one, and nobody is woken.
// Callers may hold g_esper_lock.
AntiSkill g_event_queue_lock{};

struct Queues {
    const uint64_t flags = anti_skill_lock_irqsave(g_event_queue_lock);
    Queues() = default;
    Queues(const Queues &) = delete;
    ~Queues() { anti_skill_unlock_irqrestore(g_event_queue_lock, flags); }
};

// What goes by the number, if somebody has it.
template <typename T, uint32_t kMost> T *held(const Cabinet<T, kMost> &all, int idx) {
    T *const t = all.at(idx);
    return t != nullptr && t->refs != 0 ? t : nullptr;
}
template <typename T, uint32_t kMost> void hold(const Cabinet<T, kMost> &all, int idx) {
    const Queues lock;
    if (T *const t = held(all, idx); t != nullptr) ++t->refs;
}

} // namespace

// --- eventfd ---------------------------------------------------------------
int eventfd_alloc(uint32_t initval, bool semaphore) {
    const Queues lock;
    const int n = g_eventfds.take();
    if (n < 0) return n;
    EventFd &e = *g_eventfds.at(n);
    e.refs = 1;
    e.counter = initval;
    e.semaphore = semaphore;
    return n;
}

void eventfd_inc_ref(int idx) { hold(g_eventfds, idx); }
void eventfd_close(int idx) {
    const Queues lock;
    if (EventFd *const e = held(g_eventfds, idx); e != nullptr && --e->refs == 0) g_eventfds.leave(idx);
}

bool eventfd_look(int idx, EventFd *out) {
    const Queues lock;
    const EventFd *const e = held(g_eventfds, idx);
    if (e != nullptr) *out = *e;
    return e != nullptr;
}

bool eventfd_read_value(int idx, uint64_t *value) {
    const Queues lock;
    EventFd *const e = held(g_eventfds, idx);
    if (e == nullptr) return false;
    if (e->counter == 0) {
        *value = 0;
    } else {
        *value = e->semaphore ? 1ULL : e->counter;
        e->counter -= *value;
        ++e->reads;
    }
    return true;
}

static constexpr uint64_t kEventfdLimit = UINT64_MAX - 1;

static bool can_add(const EventFd &e, uint64_t value) {
    return value <= kEventfdLimit - e.counter;
}

int eventfd_try_add(int idx, uint64_t value) {
    if (value == UINT64_MAX) return -22;
    const Queues lock;
    EventFd *const e = held(g_eventfds, idx);
    if (e == nullptr) return -9;
    if (!can_add(*e, value)) return -11;
    e->counter += value;
    // A zero increment is still a successful write notification.
    // With a zero counter POLLIN remains false, so there is no edge.
    ++e->writes;
    return 8;
}

bool eventfd_has_room(int idx, uint64_t value) {
    const Queues lock;
    const EventFd *const e = held(g_eventfds, idx);
    return e == nullptr || can_add(*e, value);
}

uint32_t eventfd_poll(int idx, PollStamp *stamp) {
    const Queues lock;
    const EventFd *const e = held(g_eventfds, idx);
    if (e == nullptr) return 0;
    if (stamp != nullptr) *stamp = {e->writes, e->reads};
    return (e->counter != 0 ? 1u : 0u) | (can_add(*e, 1) ? 4u : 0u);
}

bool eventfd_is_readable(int idx) {
    return (eventfd_poll(idx, nullptr) & 1u) != 0;
}

// --- timerfd ---------------------------------------------------------------
int timerfd_alloc(int clock) {
    const Queues lock;
    const int n = g_timerfds.take();
    if (n < 0) return n;
    TimerFd &t = *g_timerfds.at(n);
    t.refs = 1;
    t.number = n;
    t.clock = clock;
    return n;
}

void timerfd_inc_ref(int idx) { hold(g_timerfds, idx); }
void timerfd_close(int idx) {
    const Queues lock;
    TimerFd *const t = held(g_timerfds, idx);
    if (t == nullptr || --t->refs != 0) return;
    g_dues.drop(t->due);
    g_timerfds.leave(idx);
}

namespace {
uint64_t add_time(uint64_t base, uint64_t delta) {
    return delta >= static_cast<uint64_t>(INT64_MAX) - base ? INT64_MAX : base + delta;
}
// Translate the setter's absolute monotonic/boottime clock just once.
// A different process using the same open file may be in another time namespace.
uint64_t timerfd_to_host(uint64_t ns, int64_t offset) {
    const uint64_t sec = offset < 0 ? 0 - static_cast<uint64_t>(offset)
                                    : static_cast<uint64_t>(offset);
    const uint64_t shift = sec > INT64_MAX / 1000000000ULL ? INT64_MAX : sec * 1000000000ULL;
    if (offset < 0) return add_time(ns, shift);
    return ns > shift ? ns - shift : 0;
}
// Poll samples the first expiration without repeatedly reporting the same
// input edge. Defer periodic catch-up until read, gettime or replacement.
void timerfd_notice(TimerFd &t, uint64_t now) {
    if (t.armed && !t.expired && now >= t.expiry) {
        t.expired = true;
        ++t.generation;
    }
}
void timerfd_collect(TimerFd &t, uint64_t now) {
    timerfd_notice(t, now);
    if (!t.expired) return;
    t.expired = false;
    if (!t.interval) {
        t.armed = false;
        ++t.pending;
        return;
    }
    const uint64_t elapsed = now > t.expiry ? now - t.expiry : 0;
    t.pending += 1 + elapsed / t.interval;
    const uint64_t base = now > t.expiry ? now : t.expiry;
    t.expiry = add_time(base, t.interval - elapsed % t.interval);
    if (t.expiry <= now) t.armed = false;
}
// When it runs out, on the counter: then somebody has to be told. (Once. Until it is read, or
// asked for, or set anew, there is nothing more to tell, as with Linux.) 0: never.
uint64_t timerfd_arrange(TimerFd &t) {
    g_dues.drop(t.due);
    if (!t.armed || t.expired) return 0;
    const uint64_t is = linux_timerfd_now_ns(t.wall), left = t.expiry > is ? t.expiry - is : 0, now = arch::counter();
    const uint64_t at = linux_relative_counter_deadline(now, left / 1000000000ULL, left % 1000000000ULL);
    g_dues.add(t.due, at > now ? at : now + 1);
    return t.due.at;
}
TimerFdSpec timerfd_setting(TimerFd &t) {
    const uint64_t now = linux_timerfd_now_ns(t.wall);
    timerfd_collect(t, now);
    return {t.armed && t.expiry > now ? t.expiry - now : 0, t.interval};
}
} // namespace

int timerfd_set_value(int idx, uint32_t flags, const TimerFdSpec &next,
                      int64_t namespace_sec, bool can_alarm, TimerFdSpec &old) {
    bool report_cancel;
    uint64_t due;
    {
        const Queues lock;
        TimerFd *const t = held(g_timerfds, idx);
        if (t == nullptr) return -9;
        if ((t->clock == 8 || t->clock == 9) && !can_alarm) return -1;
        old = timerfd_setting(*t);
        const bool absolute = (flags & 1u) != 0;
        t->wall = absolute && (t->clock == 0 || t->clock == 8);
        t->cancel_on_set = t->wall && (flags & 2u);
        report_cancel = t->cancel_on_set && t->canceled && next.value;
        t->canceled = t->expired = false;
        t->pending = 0;
        t->armed = next.value != 0;
        t->interval = next.interval; // visible even when disarmed
        t->expiry = next.value;
        if (t->armed && !absolute)
            t->expiry = add_time(linux_timerfd_now_ns(false), next.value);
        else if (t->armed && !t->wall)
            t->expiry = timerfd_to_host(next.value, namespace_sec);
        due = timerfd_arrange(*t);
    }
    esper_deadline_armed(due);
    return report_cancel ? -125 : 0; // rearmed even when reporting ECANCELED
}

bool timerfd_get_value(int idx, TimerFdSpec &out, TimerFd *all) {
    uint64_t due;
    {
        const Queues lock;
        TimerFd *const t = held(g_timerfds, idx);
        if (t == nullptr) return false;
        out = timerfd_setting(*t);
        if (all != nullptr) *all = *t;
        due = timerfd_arrange(*t);
    }
    esper_deadline_armed(due);
    return true;
}

int timerfd_read_value(int idx, uint64_t *expirations) {
    int result;
    uint64_t due = 0;
    {
        const Queues lock;
        TimerFd *const t = held(g_timerfds, idx);
        if (t == nullptr) return -9;
        if (t->canceled) {
            // Drop any notification from an expiry crossed by the step.
            // A future absolute timer remains scheduled.
            timerfd_notice(*t, linux_timerfd_now_ns(t->wall));
            if (t->expired) t->armed = false;
            t->canceled = false;
            t->pending = 0;
            t->expired = false;
            result = -125;
        } else {
            timerfd_collect(*t, linux_timerfd_now_ns(t->wall));
            *expirations = t->pending;
            t->pending = 0;
            result = *expirations ? 8 : -11;
        }
        if (result != -11) due = timerfd_arrange(*t);
    }
    esper_deadline_armed(due);
    return result;
}

bool timerfd_is_expired(int idx, PollStamp *stamp) {
    const Queues lock;
    TimerFd *const t = held(g_timerfds, idx);
    if (t == nullptr) return false;
    timerfd_notice(*t, linux_timerfd_now_ns(t->wall));
    if (stamp != nullptr) stamp->input = t->generation;
    return t->expired || t->pending != 0 || t->canceled;
}

// The clock is set: `offset` is `seconds` from now on. Those that go by it run out at another time,
// and some want to know of it (TFD_TIMER_CANCEL_ON_SET).
void timerfd_set_wall_offset(int64_t &offset, int64_t seconds) {
    uint64_t due = 0;
    {
        const Queues lock;
        if (seconds == __atomic_load_n(&offset, __ATOMIC_RELAXED)) return;
        const uint64_t old_time = linux_timerfd_now_ns(true);
        for (int n = g_timerfds.next(0); n >= 0; n = g_timerfds.next(n + 1)) {
            TimerFd &t = *g_timerfds.at(n);
            if (!t.wall) continue;
            timerfd_notice(t, old_time);
            if (t.cancel_on_set) {
                t.canceled = true;
                ++t.generation;
            }
            t.stepped = t.expired || t.canceled;
        }
        __atomic_store_n(&offset, seconds, __ATOMIC_RELEASE);
        for (int n = g_timerfds.next(0); n >= 0; n = g_timerfds.next(n + 1))
            if (TimerFd &t = *g_timerfds.at(n); t.wall) (void)timerfd_arrange(t);
        if (g_dues.first() != nullptr) due = g_dues.first()->at;
    }
    // Whoever waits for one of these hears of it: some at a time, without the lock.
    for (int at = 0; at >= 0;) {
        int some[32];
        uint32_t n = 0;
        {
            const Queues lock;
            for (at = g_timerfds.next(at); at >= 0 && n < 32; at = g_timerfds.next(at + 1)) {
                TimerFd &t = *g_timerfds.at(at);
                if (t.stepped) some[n++] = at;
                t.stepped = false;
            }
        }
        while (n > 0) (void)item_ring(Thing::timerfd, some[--n], kHearIn);
    }
    esper_deadline_armed(due);
}

uint64_t timerfd_next_due() {
    const Queues lock;
    return g_dues.first_at();
}

uint64_t timerfd_beat_locked(uint64_t now) {
    for (;;) {
        int over[16];
        uint32_t n = 0;
        uint64_t next;
        {
            const Queues lock;
            while (n < 16 && g_dues.first() != nullptr && g_dues.first()->at <= now) {
                TimerFd &t = *reinterpret_cast<TimerFd *>(reinterpret_cast<uint8_t *>(g_dues.first()) - __builtin_offsetof(TimerFd, due));
                g_dues.drop(t.due);
                timerfd_notice(t, linux_timerfd_now_ns(t.wall));
                if (t.expired) over[n++] = t.number; // (also if somebody has seen it before)
                else (void)timerfd_arrange(t);
            }
            next = g_dues.first_at();
        }
        for (uint32_t i = 0; i < n; ++i)
            (void)item_ring_locked(bell_of(Thing::timerfd, static_cast<uint32_t>(over[i])), kHearIn);
        if (n < 16) return next;
    }
}

// --- signalfd --------------------------------------------------------------
int signalfd_alloc(uint64_t mask) {
    const Queues lock;
    const int n = g_signalfds.take();
    if (n >= 0) *g_signalfds.at(n) = {1, mask};
    return n;
}

void signalfd_inc_ref(int idx) { hold(g_signalfds, idx); }
void signalfd_close(int idx) {
    const Queues lock;
    if (SignalFd *const s = held(g_signalfds, idx); s != nullptr && --s->refs == 0) g_signalfds.leave(idx);
}

bool signalfd_get_mask(int idx, uint64_t *mask) {
    const Queues lock;
    const SignalFd *const s = held(g_signalfds, idx);
    if (s != nullptr) *mask = s->mask;
    return s != nullptr;
}

bool signalfd_set_mask(int idx, uint64_t mask) {
    const Queues lock;
    SignalFd *const s = held(g_signalfds, idx);
    if (s != nullptr) s->mask = mask;
    return s != nullptr;
}

} // namespace index
