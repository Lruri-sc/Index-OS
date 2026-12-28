#include "index/frenda.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/cabinet.hpp"
#include "index/esper.hpp"
#include "index/genten.hpp"
#include "index/ledger.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/tree_diagram.hpp"

namespace index {

namespace {
constexpr uint32_t kEdge = 1u << 31, kOneShot = 1u << 30, kExclusive = 1u << 28;
constexpr uint32_t kAlways = 0x18; // ERR and HUP are told whether they were asked for or not
constexpr uint32_t kLevels = 5;    // so many epolls may stand one above the other (epoll_ctl(2): ELOOP)
constexpr uint32_t kAtOnce = 32;   // wires, for each time that the lock is held

struct Epoll {
    uint32_t refs = 0;
    int number = -1;
    uint32_t uid = 0;          // who has made it
    Tripwire *wires = nullptr; // those that lead to other epolls stand before the others
    Tripwire *end = nullptr;
    Tripwire *first = nullptr; // the line of those that have been tripped
    Tripwire *last = nullptr;
    uint64_t turns = 0;        // how many have ever stood in it
    uint64_t news = 0;         // rings that it has passed on
    uint64_t pass = 0;         // ... the last of them
    uint64_t walk = 0;         // reach()
    uint32_t height = 0;
};
// An open file that somebody watches.
struct Watched {
    Watched *chain = nullptr;
    uint64_t identity = 0;
    Tripwire *wires = nullptr;
};

} // namespace

struct Tripwire {
    Tripwire *chain = nullptr;                      // by epoll, file and number
    Tripwire *left = nullptr, *right = nullptr;     // all that its epoll has laid
    Tripwire *above = nullptr, *below = nullptr;    // all to this file
    Tripwire *ahead = nullptr, *behind = nullptr;   // the line
    uint64_t turn = 0;      // its place there, 0: it does not stand in it
    Epoll *epoll = nullptr;
    Watched *file = nullptr;
    int fd = -1;
    uint32_t events = 0;
    uint64_t data = 0;
    uint64_t version = 0;   // of what epoll_ctl() has said
    Sight sight;
    Ear ear;
    bool off = false;       // EPOLLONESHOT, and that was it
    uint32_t seen = 0;      // what was told last,
    PollStamp told;         // and what had been published by then
};

namespace {

Cabinet<Epoll, kMaxFrendas> g_epolls;
constexpr uint32_t kNameBits = 12, kFileBits = 10;
Tripwire *g_names[1u << kNameBits];
Watched *g_files[1u << kFileBits];
uint64_t g_versions = 0;

Tripwire *&name_line(const Epoll &e, uint64_t identity, int fd) {
    const uint64_t x = (identity * 0x9E3779B97F4A7C15ull ^ static_cast<uint32_t>(fd)) * 0xD6E8FEB86659FD93ull ^ static_cast<uint32_t>(e.number);
    return g_names[(x * 0x9E3779B97F4A7C15ull) >> (64 - kNameBits)];
}
Watched **file_line(uint64_t identity) { return &g_files[(identity * 0x9E3779B97F4A7C15ull) >> (64 - kFileBits)]; }

template <typename T> T *new_one() {
    T *const t = static_cast<T *>(dark_matter_alloc(sizeof(T)));
    if (t != nullptr) *t = T{};
    return t;
}

Tripwire *find_locked(const Epoll &e, uint64_t identity, int fd) {
    Tripwire *w = name_line(e, identity, fd);
    while (w != nullptr && (w->epoll != &e || w->fd != fd || w->file->identity != identity)) w = w->chain;
    return w;
}

// ---- the line ----
void line_up(Tripwire &w, bool front = false) {
    if (w.turn != 0) return;
    Epoll &e = *w.epoll;
    if (front && e.first != nullptr) {
        w.turn = e.first->turn;
        w.behind = e.first;
        e.first = e.first->ahead = &w;
        return;
    }
    w.turn = ++e.turns;
    w.ahead = e.last;
    (e.last != nullptr ? e.last->behind : e.first) = &w;
    e.last = &w;
}
void step_out(Tripwire &w) {
    if (w.turn == 0) return;
    Epoll &e = *w.epoll;
    (w.ahead != nullptr ? w.ahead->behind : e.first) = w.behind;
    (w.behind != nullptr ? w.behind->ahead : e.last) = w.ahead;
    w.ahead = w.behind = nullptr;
    w.turn = 0;
}

// ---- laying and taking up ----
int lay_locked(const Esper *me, Epoll &e, const Genten &of, int fd, const Sight &sight, uint32_t events, uint64_t data) {
    if (!ledger_take(e.uid, Good::watches, 1, frenda_most_wires())) return -28; // -ENOSPC
    Watched **const line = file_line(of.identity);
    Watched *file = *line;
    while (file != nullptr && file->identity != of.identity) file = file->chain;
    Tripwire *const w = new_one<Tripwire>();
    if (w != nullptr && file == nullptr && (file = new_one<Watched>()) != nullptr) {
        file->identity = of.identity;
        file->chain = *line;
        *line = file;
    }
    if (w == nullptr || file == nullptr) {
        dark_matter_free(w);
        ledger_give(e.uid, Good::watches, 1);
        return -12;
    }
    w->epoll = &e;
    w->file = file;
    w->fd = fd;
    w->sight = sight;
    w->below = file->wires;
    if (w->below != nullptr) w->below->above = w;
    file->wires = w;
    if (sight.kind == FdKind::epoll) {
        w->right = e.wires;
        (w->right != nullptr ? w->right->left : e.end) = w;
        e.wires = w;
    } else {
        w->left = e.end;
        (w->left != nullptr ? w->left->right : e.wires) = w;
        e.end = w;
    }
    Tripwire *&name = name_line(e, of.identity, fd);
    w->chain = name;
    name = w;
    w->events = events;
    w->data = data;
    w->version = ++g_versions;
    w->ear.wire = w;
    w->ear.alone = (events & kExclusive) != 0;
    if (const uint64_t bell = bell_locked(me, sight); bell != 0) (void)item_hang_locked(w->ear, bell, (events & kHearAll) | kHearEnd);
    return 0;
}
void take_up_locked(Tripwire &w) {
    Epoll &e = *w.epoll;
    item_take_down_locked(w.ear);
    step_out(w);
    (w.left != nullptr ? w.left->right : e.wires) = w.right;
    (w.right != nullptr ? w.right->left : e.end) = w.left;
    Tripwire **at = &name_line(e, w.file->identity, w.fd);
    while (*at != &w) at = &(*at)->chain;
    *at = w.chain;
    (w.above != nullptr ? w.above->below : w.file->wires) = w.below;
    if (w.below != nullptr) w.below->above = w.above;
    if (w.file->wires == nullptr) {
        Watched **line = file_line(w.file->identity);
        while (*line != w.file) line = &(*line)->chain;
        *line = w.file->chain;
        dark_matter_free(w.file);
    }
    ledger_give(e.uid, Good::watches, 1);
    dark_matter_free(&w);
}

// How many epolls stand one below the other from `e` on (or `up`: above it), itself included.
// Never more than kLevels, but if `no` is among them. Each is looked at once.
uint64_t g_walks = 0;
uint32_t reach(Epoll &e, bool up, const Epoll *no) {
    if (&e == no) return kLevels + 1;
    if (e.walk == g_walks) return e.height;
    uint32_t most = 0;
    auto step = [&](Epoll &next) {
        const uint32_t n = reach(next, up, no);
        if (n > most) most = n;
    };
    if (up) {
        for (Ear *ear = item_first_locked(bell_of(Thing::epoll, static_cast<uint32_t>(e.number))); ear != nullptr; ear = item_next_locked(*ear))
            if (ear->wire != nullptr) step(*ear->wire->epoll);
    } else {
        for (Tripwire *w = e.wires; w != nullptr && w->sight.kind == FdKind::epoll; w = w->right) step(*g_epolls.at(w->sight.number));
    }
    e.walk = g_walks;
    e.height = most + 1;
    return e.height;
}
bool too_deep_locked(Epoll &above, Epoll &below) {
    ++g_walks;
    const uint32_t down = reach(below, false, &above);
    ++g_walks;
    return down + reach(above, true, nullptr) > kLevels;
}

// ---- looking ----
// What `w` has to tell now. 0: nothing, or nothing new.
uint32_t news_of(Esper *me, Tripwire &w, PollStamp *now) {
    constexpr uint32_t kComes = 0x204B, kGoes = 0x30C; // which of the two numbers a bit goes by (an error, by both)
    *now = {};
    const uint32_t ready = look_locked(me, w.sight, now) & (w.events | kAlways);
    if ((w.events & kEdge) == 0) return ready;
    if ((ready & ~w.seen) != 0 || ((ready & kComes) != 0 && now->input != w.told.input) ||
        ((ready & kGoes) != 0 && now->output != w.told.output)) return ready;
    w.seen &= ready; // (what has gone in the meantime is new when it comes back)
    return 0;
}

} // namespace

uint64_t frenda_most_wires() {
    return tree_diagram_total_pages() / 25 * kTreeDiagramPageSize / sizeof(Tripwire); // (Linux: 4 % of the memory)
}

int frenda_new(uint32_t uid) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const int n = g_epolls.take();
    if (n >= 0) {
        Epoll &e = *g_epolls.at(n);
        e.refs = 1;
        e.number = n;
        e.uid = uid;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return n;
}

void frenda_hold(int n) { __atomic_add_fetch(&g_epolls.at(n)->refs, 1, __ATOMIC_RELAXED); }

void frenda_drop(int n) {
    Epoll &e = *g_epolls.at(n);
    if (__atomic_sub_fetch(&e.refs, 1, __ATOMIC_ACQ_REL) != 0) return;
    for (bool more = true; more;) {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        for (uint32_t i = 0; i < kAtOnce && e.wires != nullptr; ++i) take_up_locked(*e.wires);
        more = e.wires != nullptr;
        if (!more) g_epolls.leave(n);
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
}

void frenda_forget(uint64_t identity) {
    for (bool more = true; more;) {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        Watched *file = *file_line(identity);
        while (file != nullptr && file->identity != identity) file = file->chain;
        more = false;
        for (uint32_t i = 0; file != nullptr; ++i) {
            if (i == kAtOnce) {
                more = true;
                break;
            }
            const bool last = file->wires->below == nullptr;
            take_up_locked(*file->wires);
            if (last) break; // (and with it `file` has gone)
        }
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
}

int frenda_lay(Esper *me, int n, uint32_t op, int fd, const Genten &of, uint32_t events, uint64_t data) {
    const Sight sight = sight_of(of);
    int err = 0, woken = 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Epoll &e = *g_epolls.at(n);
    Tripwire *w = find_locked(e, of.identity, fd);
    switch (op) {
    case 1:
        if (sight.kind == FdKind::epoll && too_deep_locked(e, *g_epolls.at(sight.number))) err = -40; // -ELOOP
        else if (w != nullptr) err = -17;
        else if ((err = lay_locked(me, e, of, fd, sight, events, data)) == 0) w = find_locked(e, of.identity, fd);
        break;
    case 2:
        if (w == nullptr) err = -2;
        else take_up_locked(*w);
        w = nullptr;
        break;
    case 3:
        if (w == nullptr) {
            err = -2;
        } else if ((w->events & kExclusive) != 0) {
            err = -22;
        } else {
            w->events = events;
            w->data = data;
            w->version = ++g_versions;
            w->off = false;
            w->seen = 0;
            w->told = {};
            w->ear.what = (events & kHearAll) | kHearEnd;
        }
        break;
    default: err = -22;
    }
    // What is there already counts as well.
    item_barrier();
    if (PollStamp now; err == 0 && w != nullptr && news_of(me, *w, &now) != 0) {
        line_up(*w);
        ++e.news;
        woken = item_ring_locked(bell_of(Thing::epoll, static_cast<uint32_t>(n)), kHearIn);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (woken > 0) esper_kick_secondaries();
    return err;
}

int64_t frenda_sweep(Esper *me, int n, uint64_t to, uint32_t most) {
    struct Event { // (Linux arm64: epoll_event has the alignment of its data)
        uint32_t events, nothing;
        uint64_t data;
    };
    struct Before { // as the wire was, in case that it cannot be told
        uint64_t identity, version;
        int fd;
        uint32_t seen;
        PollStamp told;
    };
    static Event g_told[kMaxCpus][kAtOnce];
    static Before g_before[kMaxCpus][kAtOnce] = {};
    Event *const events = g_told[arch::this_cpu_id()];
    Before *const before = g_before[arch::this_cpu_id()];
    const uint64_t bell = bell_of(Thing::epoll, static_cast<uint32_t>(n));
    Epoll &e = *g_epolls.at(n);
    uint32_t told = 0;
    uint64_t end = 0; // the last who stood in the line when this began: those that go back to it are for the next time
    for (bool over = false; !over;) {
        const uint32_t room = most - told < kAtOnce ? most - told : kAtOnce;
        uint32_t got = 0;
        int woken = 0;
        uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        if (end == 0) end = e.turns;
        while (got < room && e.first != nullptr && e.first->turn <= end) {
            Tripwire &w = *e.first;
            step_out(w);
            PollStamp now;
            const uint32_t ready = news_of(me, w, &now);
            if (ready == 0) continue; // the next ring brings it back
            before[got] = {w.file->identity, w.version, w.fd, w.seen, w.told};
            events[got++] = {ready, 0, w.data};
            w.seen = ready;
            w.told = now;
            if ((w.events & kOneShot) != 0) w.off = true;
            else if ((w.events & kEdge) == 0) line_up(w);
        }
        over = got < room || told + got == most;
        if (over) {
            me->owes_bell = 0; // whoever was called has looked
            if (e.first != nullptr) woken = item_ring_locked(bell, kHearLeft);
        }
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        if (woken > 0) esper_kick_secondaries();
        if (got == 0) break;
        uint32_t good = got;
        if (!pr2_copy_to_user(me, to + uint64_t(told) * sizeof(Event), events, uint64_t(got) * sizeof(Event)))
            for (good = 0; good < got && pr2_copy_to_user(me, to + uint64_t(told + good) * sizeof(Event), &events[good], sizeof(Event));) ++good;
        told += good;
        if (good == got) continue;
        // The others go back to where they were, for whoever can take them.
        flags = anti_skill_lock_irqsave(g_esper_lock);
        for (uint32_t i = got; i-- > good;) {
            Tripwire *const w = find_locked(e, before[i].identity, before[i].fd);
            if (w == nullptr || w->version != before[i].version) continue;
            w->off = false;
            w->seen = before[i].seen;
            w->told = before[i].told;
            step_out(*w);
            line_up(*w, /*front=*/true);
        }
        me->owes_bell = 0;
        woken = e.first != nullptr ? item_ring_locked(bell, kHearLeft) : 0;
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        if (woken > 0) esper_kick_secondaries();
        return told != 0 ? static_cast<int64_t>(told) : -14;
    }
    return told;
}

uint32_t frenda_tell(int n, uint32_t from, WireSeen *to, uint32_t most) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Epoll *const e = g_epolls.at(n);
    const Tripwire *w = e != nullptr ? e->wires : nullptr;
    while (w != nullptr && from-- != 0) w = w->right;
    uint32_t count = 0;
    for (; w != nullptr && count < most; w = w->right) to[count++] = {w->fd, w->events | kAlways, w->data};
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return count;
}

bool frenda_tripped(int n) { return g_epolls.at(n)->first != nullptr; }

uint32_t frenda_look_locked(Esper *me, int n, PollStamp *stamp) {
    Epoll &e = *g_epolls.at(n);
    if (stamp != nullptr) stamp->input = e.news;
    while (e.first != nullptr) {
        PollStamp now;
        if (news_of(me, *e.first, &now) != 0) return 0x41; // IN | RDNORM; and it stays where it is
        step_out(*e.first);
    }
    return 0;
}

uint64_t frenda_trip_locked(Tripwire &w, uint64_t pass) {
    if (w.off) return 0;
    Epoll &e = *w.epoll;
    line_up(w);
    if (e.pass == pass) return 0;
    e.pass = pass;
    ++e.news;
    return bell_of(Thing::epoll, static_cast<uint32_t>(e.number));
}

} // namespace index
