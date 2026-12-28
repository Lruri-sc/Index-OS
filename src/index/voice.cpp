#include "index/voice.hpp"

#include "index/anti_skill.hpp"
#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/fortis931.hpp"
#include "index/genten.hpp"
#include "index/group.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/signals_waiting.hpp"
#include "index/sister_relay.hpp"

namespace index {

namespace {

constexpr int kSigIo = 29;
constexpr int32_t kIn = 1, kOut = 2, kErr = 4, kHup = 6; // si_code: POLL_IN and so on

bool is_pipe(FdKind k) { return k == FdKind::pipe_read || k == FdKind::pipe_write; }
bool is_terminal(FdKind k) { return k == FdKind::pty_master || k == FdKind::pty_slave; }

// What there is to hear of such a file. 0: nothing, ever. (Linux: those that have no fasync().)
uint32_t hears(const Genten &f) {
    switch (f.kind) {
    case FdKind::pipe_read: return kHearIn | (f.pipe_both ? kHearOut : 0u) | kHearEnd;
    case FdKind::pipe_write: return kHearOut | kHearEnd;
    case FdKind::socket: case FdKind::unix_sock: case FdKind::netlink: return kHearIn | kHearOut | kHearPri | kHearEnd;
    case FdKind::pty_master: case FdKind::pty_slave: return kHearIn | kHearOut;
    case FdKind::inotify: case FdKind::evdev: case FdKind::devrandom: return kHearIn; // (/dev/random is always ready, and has no bell)
    default: return 0;
    }
}

// The one of this file, made now if it has none yet. nullptr: there is no memory for it.
Voice *voice_of(Genten &f) {
    if (Voice *const v = __atomic_load_n(&f.voice, __ATOMIC_ACQUIRE); v != nullptr) return v;
    auto *const v = static_cast<Voice *>(dark_matter_alloc(sizeof(Voice)));
    if (v == nullptr) return nullptr;
    __builtin_memset(static_cast<void *>(v), 0, sizeof(Voice)); // (it holds nobody yet)
    *v = Voice{};
    v->sight = sight_of(f);
    v->ear.voice = v;
    Voice *was = nullptr;
    if (__atomic_compare_exchange_n(&f.voice, &was, v, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return v;
    dark_matter_free(v); // (another thread has made one)
    return was;
}

void send_locked(const Voice &v, Esper &t, const SigOrigin &what) {
    // (Linux sigio_perm(): whoever has named that one could have sent it a signal by himself.)
    if (v.euid != 0 && v.euid != t.suid && v.euid != t.uid && v.uid != t.suid && v.uid != t.uid) return;
    const auto send = [&](int sig, const SigOrigin *from) {
        return v.whom == Voice::thread ? fortis931_send_thread_locked(t, sig, from)
                                       : fortis931_send_process_locked(*t.group, sig, &t, from, nullptr, v.whom == Voice::group);
    };
    // (Too many of a real-time signal wait already: it has to hear at least that it has missed some.)
    if (v.signo == 0 || send(v.signo, &what) == Sent::full) (void)send(kSigIo, nullptr);
}

void tell_locked(const Voice &v, int32_t code) {
    // The file and what there is of it: si_band and si_fd lie where others have si_pid, si_uid and si_value. A
    // signal with si_codes of its own says SI_SIGIO, so that nobody takes this for one of those.
    SigOrigin what;
    what.code = signal_has_codes(v.signo) ? kSiSigIo : code;
    what.pid = code == kIn ? 0x41 : code == kOut ? 0x304 : code == kErr ? 0x8 : 0x18; // (Linux band_table)
    what.value = v.fd;
    const Number *const to = v.owner.get();
    if (v.whom != Voice::group) {
        if (to->task != nullptr) send_locked(v, *to->task, what);
        return;
    }
    // (None of them is gone at once: whoever is ended is there until nothing is left of it.)
    for (Group *g = to->group.first; g != nullptr; g = g->in_pgrp.after) send_locked(v, *g->leader, what);
}

} // namespace

void voice_tells_locked(Voice &v) {
    v.called = false;
    if (!v.owner) return;
    const uint32_t heard = v.heard;
    const FdKind kind = v.sight.kind;
    if (is_pipe(kind)) {
        // Who reads hears that there may be something to read, who writes that there may be room, also when the other
        // side has gone. That it has come nobody is told.
        const bool reads = (v.ear.what & kHearIn) != 0, writes = (v.ear.what & kHearOut) != 0, end = (heard & kHearEnd) != 0;
        if ((heard & kHearOpen) != 0) return;
        if (reads && (end || (heard & kHearIn) != 0)) tell_locked(v, kIn);
        if (writes && (end || (heard & kHearOut) != 0)) tell_locked(v, kOut);
    } else if (is_terminal(kind)) {
        if ((heard & kHearEnd) != 0) return; // hung up: SIGHUP says so to those who sat there
        tell_locked(v, (heard & kHearIn) != 0 ? kIn : kOut);
    } else if (kind == FdKind::inotify || kind == FdKind::evdev) {
        tell_locked(v, kIn);
    } else { // a socket, whose bell rings for several things at once
        const uint32_t is = look_locked(nullptr, v.sight);
        const bool end = (heard & kHearEnd) != 0;
        if (end && (is & 0x8 /*POLLERR*/) != 0) return tell_locked(v, kErr);
        if (end && (is & 0x10 /*POLLHUP*/) != 0) return tell_locked(v, kHup);
        if ((heard & kHearOut) != 0 && (is & 0x4 /*POLLOUT*/) != 0 && (!end || kind == FdKind::socket)) tell_locked(v, kOut);
        if ((heard & (kHearIn | kHearEnd)) != 0 && (is & 0x2001 /*POLLIN, POLLRDHUP*/) != 0) tell_locked(v, kIn);
    }
}

int64_t voice_call(Esper *me, Genten &f, uint32_t cmd, uint64_t arg) {
    const int32_t n = static_cast<int32_t>(arg);
    struct { int32_t whom, pid; } who = {Voice::process, n};
    switch (cmd) {
    case 8: // F_SETOWN: a process; below 0 a process group
        if (n == INT32_MIN) return -22;
        if (n < 0) who = {Voice::group, -n};
        break;
    case 10: // F_SETSIG
        if (n < 0 || n > 64) return -22;
        break;
    case 15: // F_SETOWN_EX
        if (!pr2_copy_from_user(me, arg, &who, sizeof who)) return -14;
        if (who.whom < Voice::thread || who.whom > Voice::group) return -22;
        break;
    default: break;
    }
    const bool sets = cmd == 8 || cmd == 10 || cmd == 15;
    Voice *const v = sets ? voice_of(f) : __atomic_load_n(&f.voice, __ATOMIC_ACQUIRE);
    if (v == nullptr && sets) return -12;
    if (cmd == 11) return v != nullptr ? __atomic_load_n(&v->signo, __ATOMIC_RELAXED) : 0; // F_GETSIG
    int64_t r = 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (cmd == 10) {
        __atomic_store_n(&v->signo, static_cast<uint8_t>(n), __ATOMIC_RELAXED);
    } else if (sets) {
        Number *const to = who.pid != 0 ? number_meant_locked(me, who.pid) : nullptr;
        if (who.pid != 0 && to == nullptr) {
            r = -3;
        } else {
            v->owner = NumberRef(to);
            v->whom = static_cast<Voice::Whom>(who.whom);
            v->uid = me->uid;
            v->euid = me->euid;
        }
    } else { // F_GETOWN, F_GETOWN_EX: 0 when nobody goes by that number any more
        const Number *const to = v != nullptr ? v->owner.get() : nullptr;
        who = {v != nullptr ? v->whom : Voice::thread, 0};
        const bool there = to != nullptr && (who.whom == Voice::group     ? to->group.first != nullptr
                                             : who.whom == Voice::process ? to->process != nullptr
                                                                          : to->task != nullptr);
        if (there) who.pid = static_cast<int32_t>(number_seen(to, me));
        r = who.whom == Voice::group ? -who.pid : who.pid;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return cmd != 16 ? r : pr2_copy_to_user(me, arg, &who, sizeof who) ? 0 : -14;
}

int64_t voice_listens(Esper *me, Genten &f, uint32_t fd, bool on) {
    const auto set = [&f] { return (__atomic_load_n(&f.flags, __ATOMIC_RELAXED) & kOpenAsync) != 0; };
    if (set() == on) return 0; // (open() can set it, too, and that alone does nothing: so it is on Linux)
    const uint32_t what = hears(f);
    if (what == 0) return -25;
    Voice *const v = on ? voice_of(f) : __atomic_load_n(&f.voice, __ATOMIC_ACQUIRE);
    if (on && v == nullptr) return -12;
    // Of a terminal those in its foreground are told, unless somebody has said otherwise.
    const bool terminal = is_terminal(f.kind);
    RelaySeat seat;
    if (on && terminal) (void)sr_seat(f.sock_idx, &seat);
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (set() != on) {
        genten_set_flags(f, on ? kOpenAsync : 0, kOpenAsync);
        if (on) {
            v->fd = static_cast<int32_t>(fd);
            if (terminal && !v->owner) {
                v->owner = seat.front ? seat.front : NumberRef(me->group->number);
                v->whom = seat.front ? Voice::group : Voice::process;
                v->uid = me->uid;
                v->euid = me->euid;
            }
            if (const uint64_t bell = bell_locked(me, v->sight); bell != 0) (void)item_hang_locked(v->ear, bell, what);
        } else if (v != nullptr) {
            item_take_down_locked(v->ear);
        }
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return 0;
}

void voice_ends(Genten &f) {
    Voice *const v = f.voice;
    f.voice = nullptr;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    item_take_down_locked(v->ear);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    v->~Voice();
    dark_matter_free(v);
}

} // namespace index
