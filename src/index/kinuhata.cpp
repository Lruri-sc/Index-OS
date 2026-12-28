#include "index/kinuhata.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/aiwass.hpp"
#include "index/antenna.hpp"
#include "index/anti_skill.hpp"
#include "index/capacity_down.hpp"
#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/event_queue.hpp"
#include "index/frenda.hpp"
#include "index/goalkeeper.hpp"
#include "index/imaginary_number_channel.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/item.hpp"
#include "index/kazakiri.hpp"
#include "index/linux_abi.hpp"
#include "index/metamorphose.hpp"
#include "index/mokuroku.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/sister_relay.hpp"
#include "index/usermode.hpp"

namespace index {

namespace {

constexpr uint32_t kIn = 0x1, kPri = 0x2, kOut = 0x4, kErr = 0x8, kHup = 0x10, kNval = 0x20;
constexpr uint32_t kRdNorm = 0x40, kWrNorm = 0x100, kWrBand = 0x200;
constexpr uint32_t kAlways = kErr | kHup; // told whether they were asked for or not

uint64_t counter_frequency() {
    uint64_t f;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(f));
    return f;
}

// A descriptor that can be used, nullptr: there is none. (O_PATH: that is a name, and no open file.)
const Genten *usable(const MokurokuLook &open, uint32_t fd) {
    const Genten *const f = open.at(fd);
    return f != nullptr && !f->name_only() ? f : nullptr;
}

} // namespace

Sight sight_of(const Genten &f) {
    const bool pipe = f.kind == FdKind::pipe_read || f.kind == FdKind::pipe_write;
    return {f.kind, pipe ? f.pipe_idx : f.sock_idx, f.pipe_seen, f.era, f.pipe_both};
}

uint32_t look_locked(Esper *me, const Sight &s, PollStamp *stamp) {
    uint32_t is = 0;
    switch (s.kind) {
    case FdKind::closed: return kNval;
    case FdKind::socket: return antenna_poll(s.number, stamp);
    case FdKind::netlink: return keeper_poll(s.number, stamp);
    case FdKind::epoll: return frenda_look_locked(me, s.number, stamp);
    case FdKind::eventfd: return eventfd_poll(s.number, stamp);
    case FdKind::timerfd: return timerfd_is_expired(s.number, stamp) ? kIn : 0;
    case FdKind::signalfd: { // (what waits for the one who asks, whoever has made it)
        uint64_t mask = 0;
        (void)signalfd_get_mask(s.number, &mask);
        for (uint64_t bits = stamp != nullptr ? mask : 0; bits != 0; bits &= bits - 1) {
            const int i = __builtin_ctzll(bits);
            stamp->input += me->own.published[i] + signals_of_process(me).published[i];
        }
        return (signals_waiting(me) & mask) != 0 ? kIn : 0;
    }
    case FdKind::unix_sock:
        is = inc_poll(s.number, stamp);
        if ((is & kOut) != 0) is |= kWrBand;
        break;
    case FdKind::inotify: is = kazakiri_has(s.number, stamp) ? kIn : 0; break;
    // One opened for both, a FIFO, is both ends at once.
    case FdKind::pipe_read:
        is = aiwass_poll(s.number, /*write_end=*/false, s.seen, stamp) | (s.both ? aiwass_poll(s.number, /*write_end=*/true, 0, stamp) : 0u);
        break;
    case FdKind::pipe_write: is = aiwass_poll(s.number, /*write_end=*/true, 0, stamp); break;
    case FdKind::pty_master: is = sr_poll_master(s.number, stamp); break;
    case FdKind::pty_slave:
        is = sr_poll_slave(s.number, stamp);
        // (Everybody has been sent away from it since then: it leads nowhere.)
        if (s.era != 0 && s.era != sr_era(s.number)) is = kIn | kOut | kErr | kHup;
        break;
    case FdKind::evdev: is = imaginary_number_district::evdev_poll(stamp) ? kIn : 0; break;
    default: is = kIn | kOut; break; // files and devices: always
    }
    return is | ((is & kIn) != 0 ? kRdNorm : 0) | ((is & kOut) != 0 ? kWrNorm : 0);
}

uint64_t bell_locked(const Esper *me, const Sight &s) {
    const auto bell = [&](Thing kind) { return bell_of(kind, static_cast<uint32_t>(s.number)); };
    switch (s.kind) {
    case FdKind::socket: return bell(Thing::antenna);
    case FdKind::netlink: return bell(Thing::keeper);
    case FdKind::unix_sock: return bell(Thing::channel);
    case FdKind::pipe_read: case FdKind::pipe_write: return bell(Thing::pipe);
    case FdKind::eventfd: return bell(Thing::eventfd);
    case FdKind::timerfd: return bell(Thing::timerfd);
    case FdKind::inotify: return bell(Thing::inotify);
    case FdKind::epoll: return bell(Thing::epoll);
    case FdKind::pty_master: return bell(Thing::master);
    case FdKind::pty_slave: return bell(Thing::slave);
    case FdKind::signalfd: return bell_of(Thing::signals, me->group->identity);
    case FdKind::evdev: return bell_of(Thing::keys, 0);
    default: return 0;
    }
}

uint32_t linux_file_revents(Esper *me, const Genten &f) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const uint32_t is = look_locked(me, sight_of(f));
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return is;
}

bool poll_timespec_invalid(uint64_t sec, uint64_t nsec) { return static_cast<int64_t>(sec) < 0 || nsec >= 1000000000u; }

bool give_time_left(Esper *me, uint64_t va, uint64_t until) {
    const uint64_t now = arch::counter(), left = until > now ? until - now : 0, f = counter_frequency();
    const uint64_t ts[2] = {left / f, left % f * 1000000000u / f};
    return pr2_copy_to_user(me, va, ts, sizeof ts);
}

namespace {

// ---- the time and the mask that a call brings with it ------------------------------------
// They are read once, when it begins. It may sleep many times after that, and is made again
// from the top whenever it wakes (SystemCall::begun); the time that it had to begin with goes
// on. (A mask that was read again each time once made sshd lose a SIGCHLD.)

// The end of the time from now on. Never 0, which stands for: no end.
uint64_t until_when(uint64_t sec, uint64_t nsec) {
    const uint64_t now = arch::counter(), at = (sec | nsec) == 0 ? now : linux_relative_counter_deadline(now, sec, nsec);
    return at != 0 ? at : 1;
}
bool time_is_up(const Esper *me) { return me->svc.until != 0 && arch::counter() >= me->svc.until; }

struct MaskArg {
    uint64_t address, size;
};
int64_t take_mask(Esper *me, MaskArg arg) {
    uint64_t mask = me->sig_mask;
    if (arg.address != 0) {
        if (arg.size != sizeof(mask)) return -22;
        if (!pr2_copy_from_user(me, arg.address, &mask, sizeof(mask))) return -14;
        mask &= ~kNonmaskable;
    }
    me->poll_eff_mask = mask;
    signals_poll_begin(me);
    return 0;
}
// `*timeout`: where the caller has it. 0 afterwards, if nothing is to be written there: a call
// that was given no time at all does not say how much is left of it.
int64_t take_time(Esper *me, uint64_t *timeout) {
    uint64_t until = 0;
    if (*timeout != 0) {
        uint64_t ts[2];
        if (!pr2_copy_from_user(me, *timeout, ts, sizeof ts)) return -14;
        if (poll_timespec_invalid(ts[0], ts[1])) return -22;
        until = until_when(ts[0], ts[1]);
        if ((ts[0] | ts[1]) == 0) *timeout = 0;
    }
    me->svc.until = until;
    return 0;
}

// The call is over, with `r`. (Linux poll_select_finish(): what is left of the time comes
// last. If it cannot be written, `r` stands all the same.)
int64_t over(Esper *me, uint64_t timeout, int64_t r) {
    signals_poll_over(me);
    item_quiet(me);
    if (timeout != 0 && (me->persona & kStickyTimeouts) == 0) (void)give_time_left(me, timeout, me->svc.until);
    return r;
}
// It is called away from its wait. The mask that it has brought with it counts until that has been seen
// to (way_out()). It may be made again then, with the time that is left; so if that cannot be written
// it is not.
int64_t cut(Esper *me, uint64_t timeout, int64_t r) {
    item_quiet(me);
    if (timeout != 0 && (me->persona & kStickyTimeouts) != 0) return kInterrupted;
    return timeout == 0 || give_time_left(me, timeout, me->svc.until) ? r : kInterrupted;
}

// To sleep, until one of the ears that have been hung hears something. false: one has already.
bool sleep_with_ears(Esper *me, uint64_t *frame) {
    const int idx = static_cast<int>(me->slot);
    Rest ears;
    ears.id = idx;
    return ipc_park_unless_ready(idx, ears, frame, item_rung);
}

// ---- looking at many ---------------------------------------------------------------------

struct Asked { // struct pollfd
    int32_t fd;
    uint16_t events, is;
};
static_assert(sizeof(Asked) == 8);
constexpr uint32_t kAtOnce = 32; // for each time that the lock is held

// How many of them have something to say. As long as `*hang`, an ear is hung for each before it
// is looked at; when there is something to say already, nobody will wait.
uint32_t look_at(Esper *me, Asked *of, uint32_t n, bool *hang) {
    uint32_t count = 0;
    for (; n != 0; ) {
        const uint32_t some = n < kAtOnce ? n : kAtOnce;
        Sight sights[kAtOnce];
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        {
            const MokurokuLook open(me->files); // (what they lead to is there as long as this is)
            for (uint32_t i = 0; i < some; ++i) {
                if (of[i].fd < 0) continue;
                if (const Genten *const f = usable(open, static_cast<uint32_t>(of[i].fd)); f != nullptr) sights[i] = sight_of(*f);
                if (*hang) item_hear_locked(me, bell_locked(me, sights[i]), (of[i].events & kHearAll) | kHearEnd);
            }
            if (*hang) item_barrier();
            for (uint32_t i = 0; i < some; ++i) {
                of[i].is = 0;
                if (of[i].fd < 0) continue;
                of[i].is = static_cast<uint16_t>(look_locked(me, sights[i]) & (of[i].events | kAlways | kNval));
                if (of[i].is != 0) ++count;
            }
        }
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        if (count != 0) *hang = false;
        of += some;
        n -= some;
    }
    return count;
}
// What had been typed when the terminal had no room for it goes on now, if there is some. (Not
// under g_esper_lock.)
void before_looking() {
    if (imaginary_number_district::typed_waits()) imaginary_number_district::take_typed();
}

// ---- ppoll(2) ----------------------------------------------------------------------------

// The caller's list at `at`, all of it once. How many have something to say, -errno. `last`:
// the time is up, nobody will wait. What it has found is written there if this is the end of
// the call, also if that is called away.
int64_t go_through(Esper *me, uint64_t at, uint32_t n, bool last, bool *away) {
    constexpr uint32_t kFew = 32;
    Asked few[kFew];
    Asked *const all = n <= kFew ? few : static_cast<Asked *>(dark_matter_alloc(uint64_t(n) * sizeof(Asked)));
    if (all == nullptr) return -12;
    int64_t r = -14;
    if (!item_begin(me, last ? 0 : n)) {
        r = -12;
    } else if (n == 0 || pr2_copy_from_user(me, at, all, uint64_t(n) * sizeof(Asked))) {
        before_looking();
        bool hang = !last;
        r = look_at(me, all, n, &hang);
        *away = r == 0 && called_away(*me);
        // (Only what is the kernel's to write: somebody may be changing the rest.)
        if (r != 0 || *away || last)
            for (uint32_t i = 0; i < n && r >= 0; ++i)
                if (!pr2_copy_to_user(me, at + uint64_t(i) * sizeof(Asked) + __builtin_offsetof(Asked, is), &all[i].is, sizeof(all[i].is))) r = -14;
    }
    if (all != few) dark_matter_free(all);
    return r;
}

int64_t poll_many(Esper *me, uint64_t *frame) {
    const uint64_t at = frame[0];
    const uint32_t n = static_cast<uint32_t>(frame[1]);
    uint64_t timeout = frame[2];
    if (!me->svc.begun) {
        int64_t no = take_time(me, &timeout);
        if (no == 0) no = take_mask(me, {frame[3], frame[4]});
        if (no != 0) return no;
    }
    if (n > me->group->rlimits[7 /*RLIMIT_NOFILE*/].cur) return over(me, timeout, -22);
    for (;;) {
        const bool last = time_is_up(me);
        bool away = false;
        const int64_t r = go_through(me, at, n, last, &away);
        // What is there comes first, then a signal, then the time.
        if (r == 0 && away) return cut(me, timeout, kRestartUnheard);
        if (r != 0 || last) return over(me, timeout, r);
        if (sleep_with_ears(me, frame)) return kFdParked;
    }
}

// ---- pselect6(2) -------------------------------------------------------------------------

// Linux fs/select.c, POLLIN_SET, POLLOUT_SET, POLLEX_SET. One that was closed while the call
// was waiting counts as ready.
constexpr uint32_t kSetAsks[3] = {kIn | kRdNorm | 0x80, kOut | kWrNorm | kWrBand, kPri};
constexpr uint32_t kSetTells[3] = {kSetAsks[0] | kHup | kErr | kNval, kSetAsks[1] | kErr | kNval, kPri | kNval};
// The three sets the caller has given, and the three it gets back.
struct Sets {
    static constexpr uint32_t kFew = 16; // words: 1024 descriptors, what FD_SETSIZE says
    uint64_t few[6 * kFew] = {};
    uint64_t *all = few;
    uint32_t words;
    explicit Sets(uint32_t w) : words(w) {
        if (w <= kFew) return;
        all = static_cast<uint64_t *>(dark_matter_alloc(uint64_t(w) * 6 * 8));
        if (all != nullptr) __builtin_memset(all, 0, uint64_t(w) * 6 * 8);
    }
    ~Sets() {
        if (all != few) dark_matter_free(all);
    }
    Sets(const Sets &) = delete;
    Sets &operator=(const Sets &) = delete;
    uint64_t *asked(int s) const { return all + s * words; }
    uint64_t *told(int s) const { return all + (3 + s) * words; }
};

int64_t select_many(Esper *me, uint64_t *frame) {
    const uint64_t arg0 = frame[0];
    uint64_t timeout = frame[4];
    bool begun = me->svc.begun;
    if (!begun) {
        MaskArg arg = {}; // (both words are read, also if the first is 0)
        if (frame[5] != 0 && !pr2_copy_from_user(me, frame[5], &arg, sizeof arg)) return -14;
        int64_t no = take_time(me, &timeout);
        if (no == 0) no = take_mask(me, arg);
        if (no != 0) return no;
    }
    if (static_cast<int32_t>(arg0) < 0) return over(me, timeout, -22);
    // (There are no descriptors beyond the table.)
    const uint32_t room = me->files != nullptr ? mokuroku_room(*me->files) : 0;
    const uint32_t n = static_cast<uint32_t>(arg0) < room ? static_cast<uint32_t>(arg0) : room, words = (n + 63) / 64;
    const uint64_t at[3] = {frame[1], frame[2], frame[3]};
    const Sets sets(words);
    if (sets.all == nullptr) return over(me, timeout, -12);
    uint64_t *const asked[3] = {sets.asked(0), sets.asked(1), sets.asked(2)}, *const told[3] = {sets.told(0), sets.told(1), sets.told(2)};
    for (int s = 0; s < 3; ++s)
        if (at[s] != 0 && n != 0 && !pr2_copy_from_user(me, at[s], asked[s], words * 8)) return over(me, timeout, -14);
    uint32_t many = 0; // that are asked about
    for (uint32_t w = 0; w < words; ++w) many += static_cast<uint32_t>(__builtin_popcountll(asked[0][w] | asked[1][w] | asked[2][w]));
    for (;; begun = true) {
        const bool last = time_is_up(me);
        if (!item_begin(me, last ? 0 : many)) return over(me, timeout, -12);
        before_looking();
        __builtin_memset(told[0], 0, uint64_t(words) * 3 * 8);
        int64_t r = 0;
        bool hang = !last, closed = false;
        for (uint32_t w = 0; w < words; ++w) {
            const uint64_t there = n - w * 64 < 64 ? (1ull << (n - w * 64)) - 1 : ~0ull;
            Asked some[64];
            uint32_t count = 0;
            for (uint64_t bits = (asked[0][w] | asked[1][w] | asked[2][w]) & there; bits != 0; bits &= bits - 1) {
                const uint32_t b = static_cast<uint32_t>(__builtin_ctzll(bits));
                some[count] = {static_cast<int32_t>(w * 64 + b), 0, 0};
                for (int s = 0; s < 3; ++s)
                    if ((asked[s][w] >> b & 1u) != 0) some[count].events |= static_cast<uint16_t>(kSetAsks[s]);
                ++count;
            }
            (void)look_at(me, some, count, &hang);
            for (uint32_t i = 0; i < count; ++i) {
                const uint64_t bit = 1ull << (some[i].fd & 63);
                if ((some[i].is & kNval) != 0) closed = true;
                for (int s = 0; s < 3; ++s)
                    if ((asked[s][w] & bit) != 0 && (some[i].is & kSetTells[s]) != 0) {
                        told[s][w] |= bit;
                        ++r;
                    }
            }
        }
        if (closed && !begun) return over(me, timeout, -9);
        if (r == 0 && called_away(*me)) return cut(me, timeout, kRestartUnheard); // (the sets stay as they were)
        if (r != 0 || last) {
            for (int s = 0; s < 3; ++s)
                if (at[s] != 0 && n != 0 && !pr2_copy_to_user(me, at[s], told[s], words * 8)) r = -14;
            return over(me, timeout, r);
        }
        if (sleep_with_ears(me, frame)) return kFdParked;
    }
}

// ---- epoll(7), but for what is in frenda.cpp ---------------------------------------------

int64_t epoll_make(Esper *me, uint32_t flags) {
    if ((flags & ~0x80000u) != 0) return -22;
    const int n = frenda_new(me->uid);
    if (n < 0) return n;
    Genten f;
    f.kind = FdKind::epoll;
    f.sock_idx = n;
    return linux_install_fd(me, f, flags != 0);
}

int64_t epoll_change(Esper *me, uint32_t epfd, uint32_t op, uint32_t fd, uint64_t from) {
    constexpr uint32_t kExclusive = 1u << 28, kGoesWithIt = kIn | kOut | kErr | kHup | 1u << 29 | 1u << 31 | kExclusive;
    struct {
        uint32_t events, nothing;
        uint64_t data;
    } event = {};
    if (op != 2 && !pr2_copy_from_user(me, from, &event, sizeof event)) return -14;
    ScopedFdLease epoll, file;
    if (!epoll.acquire(me, epfd) || !file.acquire(me, fd)) return -9;
    Genten &f = *file.file;
    if (epoll.file->name_only() || f.name_only()) return -9;
    switch (f.kind) {
    case FdKind::file:
    case FdKind::devnull: case FdKind::devzero: case FdKind::devfull: case FdKind::devfb: case FdKind::nsfd: return -1; // -EPERM: these cannot be polled
    default: break;
    }
    if (epoll.file->kind != FdKind::epoll || epoll.file == file.file) return -22;
    if ((event.events & kExclusive) != 0 && (op == 3 || f.kind == FdKind::epoll || (event.events & ~kGoesWithIt) != 0)) return -22;
    const int r = frenda_lay(me, epoll.file->sock_idx, op, static_cast<int>(fd), f, event.events, event.data);
    if (r == 0 && op == 1) __atomic_store_n(&f.watched, true, __ATOMIC_RELEASE);
    return r;
}

int64_t epoll_wait(Esper *me, uint64_t *frame) {
    const uint32_t epfd = static_cast<uint32_t>(frame[0]);
    const uint64_t to = frame[1];
    const int32_t most = static_cast<int32_t>(frame[2]);
    if (!me->svc.begun) {
        int64_t no = 0;
        if (frame[8] == 441) {
            uint64_t timeout = frame[3];
            no = take_time(me, &timeout);
        } else {
            const int32_t ms = static_cast<int32_t>(frame[3]);
            me->svc.until = ms < 0 ? 0 : until_when(static_cast<uint64_t>(ms) / 1000, static_cast<uint64_t>(ms) % 1000 * 1000000u);
        }
        if (no == 0) no = take_mask(me, {frame[4], frame[5]});
        if (no != 0) return no;
    }
    constexpr uint64_t kUserEnd = 0x8000000000ull, kEvent = 16;
    if (most <= 0 || static_cast<uint32_t>(most) > 0x7FFFFFFFu / kEvent) return over(me, 0, -22);
    if (to >= kUserEnd || static_cast<uint64_t>(most) * kEvent > kUserEnd - to) return over(me, 0, -14);
    const Genten *const file = linux_file(me, epfd);
    if (file == nullptr || file->name_only()) return over(me, 0, -9);
    if (file->kind != FdKind::epoll) return over(me, 0, -22);
    const int n = file->sock_idx;
    for (;;) {
        const bool last = time_is_up(me);
        before_looking();
        const int64_t r = frenda_sweep(me, n, to, static_cast<uint32_t>(most));
        // What is there comes first, then the time, then a signal.
        if (r != 0 || last) return over(me, 0, r);
        if (called_away(*me)) return cut(me, 0, kInterrupted);
        Rest rest = rest_for(Thing::epoll, n, kHearIn | kHearLeft);
        rest.alone = true;
        if (ipc_park_unless_ready(static_cast<int>(me->slot), rest, frame, frenda_tripped)) return kFdParked;
    }
}

} // namespace

void poll_call(Esper *me, uint64_t *frame) {
    int64_t r = -14;
    switch (frame[8]) {
    case 20: r = epoll_make(me, static_cast<uint32_t>(frame[0])); break;
    case 21: r = epoll_change(me, static_cast<uint32_t>(frame[0]), static_cast<uint32_t>(frame[1]), static_cast<uint32_t>(frame[2]), frame[3]); break;
    case 22: case 441: r = epoll_wait(me, frame); break;
    case 72: r = select_many(me, frame); break;
    case 73: r = poll_many(me, frame); break;
    }
    if (r != kFdParked) frame[0] = static_cast<uint64_t>(r);
}

} // namespace index
