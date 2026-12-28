#include "index/collar.hpp"

#include "index/anti_skill.hpp"
#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/report.hpp"

// [Collar] See collar.hpp. The ranges of one owner on one file never overlap, and those of the
// same type that touch are one, so a conflicting lock reported by F_GETLK is exactly what its
// holder asked for.

namespace index {

namespace {

struct Collar {
    Collar *next = nullptr; // on the same file, in the order they were put on
    CollarKind kind = CollarKind::Posix;
    bool exclusive = false;
    uint32_t pid = 0;
    uint64_t owner = 0;
    uint64_t start = 0;
    uint64_t end = 0; // inclusive
};
// A file that wears at least one.
struct Neck {
    Neck *chain = nullptr;
    LateranHandle file;
    uint32_t changed = 0; // the generation in which one was last taken off, or the first put on
    Collar *first = nullptr;
};

constexpr uint32_t kLines = 256;
Neck *g_necks[kLines];
AntiSkill g_collar_lock{}; // (nothing but the heap is asked under it; it may be taken with g_esper_lock held)
uint32_t g_collar_gen = 1;
uint32_t g_collar_live = 0; // (read without the lock, to do nothing quickly when there is none)
inline void more_or_less(int by) { __atomic_fetch_add(&g_collar_live, static_cast<uint32_t>(by), __ATOMIC_RELEASE); }

Neck **place_of(const LateranHandle &on) {
    Neck **at = &g_necks[(on.id * 0x9E3779B1u ^ on.fs) >> 24];
    while (*at != nullptr && !((*at)->file == on)) at = &(*at)->chain;
    return at;
}
static_assert(kLines == 1u << (32 - 24));

inline bool is_range_kind(CollarKind k) { return k != CollarKind::Flock; }
inline bool same_owner(const Collar &c, CollarKind kind, uint64_t owner) {
    return c.kind == kind && c.owner == owner;
}
inline bool overlaps(const Collar &c, uint64_t start, uint64_t end) {
    return c.start <= end && start <= c.end;
}
// Do a held lock and a wanted one exclude each other at all? (Same family,
// different owner, and at least one of them exclusive.)
inline bool excludes(const Collar &held, CollarKind kind, uint64_t owner, bool exclusive) {
    if (is_range_kind(held.kind) != is_range_kind(kind)) return false; // flock vs fcntl: apart
    if (same_owner(held, kind, owner)) return false;
    return held.exclusive || exclusive;
}

Collar *make() {
    auto *const c = static_cast<Collar *>(dark_matter_alloc(sizeof(Collar)));
    if (c != nullptr) *c = Collar{};
    return c;
}
// All of them on this file for which `which` says so go. A file without any is forgotten.
template <class F> bool take_off_locked(Neck **at, F &&which) {
    Neck *const n = *at;
    bool any = false;
    for (Collar **p = &n->first; Collar *const c = *p;) {
        if (!which(*c)) {
            p = &c->next;
            continue;
        }
        *p = c->next;
        dark_matter_free(c);
        more_or_less(-1);
        any = true;
    }
    return any;
}
void tidy_locked(Neck **at) {
    Neck *const n = *at;
    if (n == nullptr || n->first != nullptr) return;
    *at = n->chain;
    dark_matter_free(n);
}
// (Still under the lock: whoever looks from now on whether anybody waits here for something
// that is gone sees that it is.)
void changed_locked(Neck *n) { n->changed = __atomic_add_fetch(&g_collar_gen, 1, __ATOMIC_ACQ_REL); }

// First lock in the way of (kind, owner) on [start, end]; nullptr = none.
const Collar *conflict_locked(const Neck *n, CollarKind kind, uint64_t owner, bool exclusive, uint64_t start, uint64_t end) {
    const Collar *c = n != nullptr ? n->first : nullptr;
    while (c != nullptr && !(excludes(*c, kind, owner, exclusive) && overlaps(*c, start, end))) c = c->next;
    return c;
}

// The process with these digits, if anybody of it lives.
const Group *living_locked(uint32_t tgid) {
    const Number *const n = number_find_locked(number_root(), tgid);
    return n != nullptr && n->process != nullptr && group_alive(*n->process) ? n->process : nullptr;
}
bool process_alive(uint32_t tgid) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const bool alive = living_locked(tgid) != nullptr;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return alive;
}

// Something on this file went away: who sleeps there looks again. (Outside the table
// lock: a ring takes the scheduler lock.)
void released(const LateranHandle &on) { (void)item_ring(collar_bell(on), kHearIn); }

// Drop every Posix lock of a process that no longer exists, one file after the other.
void purge_process(uint32_t tgid) {
    for (uint32_t line = 0; line < kLines;) {
        LateranHandle on;
        const uint64_t flags = anti_skill_lock_irqsave(g_collar_lock);
        for (Neck **at = &g_necks[line]; Neck *const n = *at; at = &n->chain) {
            if (!take_off_locked(at, [tgid](const Collar &c) { return c.kind == CollarKind::Posix && c.owner == tgid; })) continue;
            on = n->file;
            changed_locked(n);
            tidy_locked(at);
            break;
        }
        anti_skill_unlock_irqrestore(g_collar_lock, flags);
        if (on.fs != 0) released(on);
        else ++line;
    }
}

// The lock in the way, as a copy -- after the dead have been cleared out of
// it. A Posix lock belongs to a process, and one that is ending may not have
// come to collar_process_over() yet: its locks refuse nobody any more.
bool live_conflict(const LateranHandle &on, CollarKind kind, uint64_t owner, bool exclusive, uint64_t start, uint64_t end,
                   Collar *out) {
    for (;;) {
        const uint64_t flags = anti_skill_lock_irqsave(g_collar_lock);
        const Collar *const c = conflict_locked(*place_of(on), kind, owner, exclusive, start, end);
        if (c != nullptr) *out = *c;
        anti_skill_unlock_irqrestore(g_collar_lock, flags);
        if (c == nullptr) return false;
        if (out->kind != CollarKind::Posix || process_alive(static_cast<uint32_t>(out->owner))) return true;
        purge_process(static_cast<uint32_t>(out->owner));
    }
}

} // namespace

int64_t collar_set(const LateranHandle &on, CollarKind kind, uint64_t owner, uint32_t pid, int type, uint64_t start,
                   uint64_t end, uint32_t *holder) {
    if (on.fs == 0 || type < 0 || type > 2 || start > end) return -22;
    const bool unlock = type == 2;
    const bool exclusive = type == 1;
    if (kind == CollarKind::Flock) { start = 0; end = kCollarToEnd; }
    const auto own = [kind, owner](const Collar &c) { return same_owner(c, kind, owner); };
    bool let_go = false;

    if (kind == CollarKind::Flock && !unlock) {
        // A conversion drops the old lock first (Linux flock_lock_inode): two
        // holders of a shared lock who both want it exclusive would otherwise
        // wait for each other for ever.
        const uint64_t flags = anti_skill_lock_irqsave(g_collar_lock);
        Neck **const at = place_of(on);
        const Collar *c = *at != nullptr ? (*at)->first : nullptr;
        while (c != nullptr && !own(*c)) c = c->next;
        const bool same = c != nullptr && c->exclusive == exclusive; // it already holds exactly this
        if (c != nullptr && !same) {
            let_go = take_off_locked(at, own);
            changed_locked(*at);
            tidy_locked(at);
        }
        anti_skill_unlock_irqrestore(g_collar_lock, flags);
        if (same) return 0;
    }

    int64_t result = 0;
    for (;;) {
        Collar blocker;
        if (!unlock && live_conflict(on, kind, owner, exclusive, start, end, &blocker)) {
            if (holder != nullptr) *holder = blocker.kind == CollarKind::Posix ? static_cast<uint32_t>(blocker.owner) : 0;
            result = -11; // -EAGAIN
            break;
        }
        const uint64_t flags = anti_skill_lock_irqsave(g_collar_lock);
        Neck **const at = place_of(on);
        // The check above ran without the table lock (it may have had to ask
        // the scheduler who is alive): look once more now that it is held.
        if (!unlock && conflict_locked(*at, kind, owner, exclusive, start, end) != nullptr) {
            anti_skill_unlock_irqrestore(g_collar_lock, flags);
            continue;
        }
        // Everything that will be needed first: from then on nothing can fail. One of its own that
        // goes beyond this one on both sides becomes two.
        bool split = false;
        for (const Collar *c = *at != nullptr ? (*at)->first : nullptr; c != nullptr; c = c->next)
            split |= own(*c) && c->start < start && c->end > end;
        Collar *const rest = split ? make() : nullptr, *const fresh = unlock ? nullptr : make();
        if (!unlock && *at == nullptr) {
            auto *const n = static_cast<Neck *>(dark_matter_alloc(sizeof(Neck)));
            if (n != nullptr) {
                *n = Neck{};
                n->file = on;
                n->changed = g_collar_gen;
                *at = n;
            }
        }
        if ((split && rest == nullptr) || (!unlock && (fresh == nullptr || *at == nullptr))) {
            dark_matter_free(rest);
            dark_matter_free(fresh);
            tidy_locked(at);
            anti_skill_unlock_irqrestore(g_collar_lock, flags);
            result = -37; // -ENOLCK
            break;
        }
        Neck *const n = *at;
        if (n == nullptr) { // there is nothing to unlock
            anti_skill_unlock_irqrestore(g_collar_lock, flags);
            break;
        }
        // [start, end] is taken out of its own locks on the file ...
        bool weaker = false; // is there anything now that somebody else may have who might not before?
        const auto mine = [&](const Collar &c) {
            if (!own(c) || !overlaps(c, start, end)) return false;
            weaker |= unlock || (c.exclusive && !exclusive);
            return true;
        };
        (void)take_off_locked(at, [&](const Collar &c) { return mine(c) && c.start >= start && c.end <= end; });
        for (Collar *c = n->first; c != nullptr; c = c->next) {
            if (!mine(*c)) continue;
            if (split) { // (then there is no other)
                *rest = *c;
                rest->start = end + 1;
                c->next = rest;
                c->end = start - 1;
                more_or_less(1);
                break;
            }
            if (c->start < start) c->end = start - 1;
            else c->start = end + 1;
        }
        // ... and the new one is put in, together with those of the same type that touch it.
        if (!unlock) {
            fresh->kind = kind;
            fresh->exclusive = exclusive;
            fresh->owner = owner;
            fresh->pid = pid;
            fresh->start = start;
            fresh->end = end;
            (void)take_off_locked(at, [&](const Collar &c) {
                if (!own(c) || c.exclusive != exclusive) return false;
                const bool below = c.end != kCollarToEnd && c.end + 1 == start, above = end != kCollarToEnd && end + 1 == c.start;
                if (below) fresh->start = c.start;
                if (above) fresh->end = c.end;
                return below || above;
            });
            Collar **last = &n->first;
            while (*last != nullptr) last = &(*last)->next;
            *last = fresh;
            more_or_less(1);
        }
        if (weaker) changed_locked(n);
        tidy_locked(at);
        anti_skill_unlock_irqrestore(g_collar_lock, flags);
        let_go |= weaker;
        break;
    }
    // Anything let go -- an unlock, a range replaced by a weaker one, a flock
    // conversion -- may be what a sleeper is waiting for.
    if (let_go) released(on);
    return result;
}

bool collar_test(const LateranHandle &on, CollarKind kind, uint64_t owner, bool exclusive, uint64_t start, uint64_t end,
                 CollarConflict *out) {
    Collar c;
    if (on.fs == 0 || start > end || !live_conflict(on, kind, owner, exclusive, start, end, &c)) return false;
    *out = {c.kind, c.exclusive, c.start, c.end, c.pid};
    return true;
}

// All of this owner's on one file.
static void drop(const LateranHandle &on, bool posix, uint64_t owner) {
    if (on.fs == 0 || __atomic_load_n(&g_collar_live, __ATOMIC_ACQUIRE) == 0) return;
    bool any = false;
    const uint64_t flags = anti_skill_lock_irqsave(g_collar_lock);
    if (Neck **const at = place_of(on); *at != nullptr) {
        any = take_off_locked(at, [posix, owner](const Collar &c) { return (c.kind == CollarKind::Posix) == posix && c.owner == owner; });
        if (any) changed_locked(*at);
        tidy_locked(at);
    }
    anti_skill_unlock_irqrestore(g_collar_lock, flags);
    if (any) released(on);
}
void collar_drop_description(const LateranHandle &on, uint64_t owner) { drop(on, false, owner); }
void collar_drop_posix(const LateranHandle &on, uint32_t tgid) { drop(on, true, tgid); }

void collar_process_over(const Group &g) {
    if (collar_live() != 0 && !group_alive(g)) purge_process(g.leader->tgid);
}

uint32_t collar_generation() { return __atomic_load_n(&g_collar_gen, __ATOMIC_ACQUIRE); }

bool collar_changed_since(int seen) {
    return static_cast<int>(collar_generation() & 0x7fffffffu) != seen;
}

bool collar_circle(Esper *me, const LateranHandle &on, uint32_t seen, uint32_t holder) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    // First noted, then looked: of two that begin to wait for each other at the same time one sees the other.
    me->lock_wait = {on, seen, holder};
    anti_skill_lock(g_collar_lock);
    uint32_t next = holder;
    for (uint32_t step = 0; next != 0 && next != me->tgid && step < 10; ++step) {
        const Group *const g = living_locked(next);
        next = 0;
        for (const Esper *t = g != nullptr ? g->tasks.first : nullptr; t != nullptr && next == 0; t = t->in_group.after) {
            if (t->lock_wait.holder == 0 || !esper_task_alive(*t)) continue;
            // It waits, as long as nothing has been let go there since it looked.
            const Neck *const n = *place_of(t->lock_wait.on);
            if (n != nullptr && static_cast<int32_t>(n->changed - t->lock_wait.seen) <= 0) next = t->lock_wait.holder;
        }
    }
    anti_skill_unlock(g_collar_lock);
    const bool circle = next == me->tgid;
    if (circle) me->lock_wait = {};
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return circle;
}

uint32_t collar_live() { return __atomic_load_n(&g_collar_live, __ATOMIC_ACQUIRE); }

void collar_text(Report &r, const Esper *reader, const char *before, const LateranHandle &on, uint64_t description, uint32_t tgid) {
    struct Seen {
        Collar c;
        LateranHandle file;
    } some[16];
    uint32_t told = 0;
    for (uint32_t at = 0, n = 16; n == 16; at += n) {
        n = 0;
        uint32_t pass = at;
        const uint64_t flags = anti_skill_lock_irqsave(g_collar_lock);
        const auto look = [&](const Neck *neck) {
            for (const Collar *c = neck->first; c != nullptr && n < 16; c = c->next)
                if (pass != 0) --pass;
                else some[n++] = {*c, neck->file};
        };
        if (on.fs == 0) {
            for (uint32_t line = 0; line < kLines && n < 16; ++line)
                for (const Neck *neck = g_necks[line]; neck != nullptr && n < 16; neck = neck->chain) look(neck);
        } else if (const Neck *const neck = *place_of(on); neck != nullptr) {
            look(neck);
        }
        anti_skill_unlock_irqrestore(g_collar_lock, flags);
        for (uint32_t i = 0; i < n; ++i) {
            const Collar &c = some[i].c;
            const bool posix = c.kind == CollarKind::Posix;
            if (on.fs != 0 && c.owner != (posix ? tgid : description)) continue;
            // (Whoever is over has none: collar_process_over().)
            const uint32_t pid = c.kind == CollarKind::Ofd ? 0 : esper_seen(c.pid, reader);
            LateranEntry st;
            if ((pid == 0 && c.kind != CollarKind::Ofd) || !lateran_handle_stat(some[i].file, &st)) continue;
            r.say("%s%u: %s  ADVISORY  %s ", before, ++told, posix ? "POSIX" : c.kind == CollarKind::Ofd ? "OFDLCK" : "FLOCK", c.exclusive ? "WRITE" : "READ ");
            // (One that belongs to an open file is nobody's in particular.)
            c.kind == CollarKind::Ofd ? r.put("-1") : r.say("%u", pid);
            r.say(" %02x:%02x:%u %lu ", dev_major(st.dev), dev_minor(st.dev), st.ino, c.start);
            c.end == ~0ull || c.kind == CollarKind::Flock ? r.put("EOF\n") : r.say("%lu\n", c.end);
        }
    }
}

} // namespace index
