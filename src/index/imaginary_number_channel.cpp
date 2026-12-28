#include "index/imaginary_number_channel.hpp"

#include "index/anti_skill.hpp"
#include "index/cabinet.hpp"
#include "index/dark_matter.hpp"
#include "index/event_queue.hpp" // linux_timerfd_now_ns
#include "index/genten.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/kinuhata.hpp"    // PollStamp
#include "index/ledger.hpp"
#include "index/pilgrimage.hpp"  // mount_use
#include "index/teleport.hpp"
#include "index/tree_diagram.hpp"

namespace index {

namespace district = index::imaginary_number_district;

// One message, or a piece of what was written into a stream: this, and then its bytes, or, if there are
// many, the addresses of the pages that they are in.
struct Parcel {
    Parcel *next = nullptr;
    INChannel *from = nullptr;    // who has sent it, held: that is where it counts, and whose name is told
    uint32_t len = 0, taken = 0;  // so much of it has been read already (a stream's)
    uint32_t cost = 0;            // what it counts for
    uint16_t pages = 0;
    uint16_t nfds = 0;
    bool carries = false;         // among its descriptors is a unix socket
    bool told = false;            // `cred` is for the receiver to know. (Else it is only who has sent it.)
    bool looked = false;          // (an empty one) somebody has peeked at it
    uint32_t payer = 0;           // whose descriptors in flight these are
    Genten **fds = nullptr;
    ChannelCred cred;
    uint64_t when = 0;
    Parcel *carry_next = nullptr, **carry_link = nullptr; // the others in this queue that carry one

    uint8_t *inside() { return reinterpret_cast<uint8_t *>(this + 1); }
    uint64_t *page() { return reinterpret_cast<uint64_t *>(this + 1); }
};

namespace {

enum class Kind : uint8_t { none, stream = 1, dgram = 2, packet = 5 };
enum class State : uint8_t { closed, listening, connected }; // (a datagram socket is always `closed`)
constexpr uint8_t kShutIn = 1, kShutOut = 2;                 // it receives, it sends nothing any more
constexpr uint64_t kPassCred = 1ull << 16, kPassSec = 1ull << 34; // (in Body::on)

struct Body {
    Kind kind = Kind::none; // none: the number belongs to nobody
    State state = State::closed;
    uint8_t shut = 0;
    bool dead = false;      // it has been closed
    bool opened = false;    // it is somebody's: not one that waits to be accepted
    uint8_t error = 0;      // for the next call, which takes it
    int net_ns = 0;         // where its abstract name counts
    uint32_t mode = 0777;   // of the file that bind() makes

    // Its name, once it has one, stays: path_len is written last.
    uint32_t path_len = 0;
    char path[kChannelPathCap] = {};
    bool bound = false;     // it is found by it. (An accepted end only goes by its listener's.)
    uint16_t mount = 0;     // the mount that the file is in, in use, and
    LateranHandle file;     // the file, held; fs 0: the name is abstract
    INChannel *name_next = nullptr;

    // A connection's other end, or where a datagram socket sends to and whom alone it hears; held.
    // (Of a connection it stays until this end is closed.)
    INChannel *to = nullptr;
    PeerCred peer;

    // What has come: parcels, or, at a listener, ends that wait to be accepted.
    Parcel *first = nullptr, *last = nullptr;
    INChannel *wait_first = nullptr, *wait_last = nullptr, *wait_next = nullptr;
    uint32_t count = 0;     // how many, and
    uint32_t most = kChannelQueue; // one more than this is as many as there may be
    uint32_t fds = 0;       // descriptors that they carry
    uint64_t bytes = 0;
    uint64_t came = 0, went = 0; // PollStamp: something has come, there was room again

    // What its own parcels count for, wherever they lie, and when it has to wait (SO_SNDBUF).
    uint32_t used = 0, room = kChannelRoom;

    // Datagram sockets that are connected to this one and have asked, in vain, whether they can send: they
    // are told when there is a place. Each is in one such list at the most, that of its `to`; the lock of the
    // one whose list it is counts, and to get into it, its own as well.
    INChannel *askers = nullptr, *asks = nullptr, *ask_next = nullptr, *ask_prev = nullptr;
    uint32_t asking = 0;

    // Under g_graph_lock: in how many parcels it lies itself, as a descriptor for `flown`, and which of the
    // parcels in its queue carry others. And for a walk through these.
    uint32_t flying = 0;
    Genten *flown = nullptr;
    Parcel *carried = nullptr;
    uint64_t walk = 0;
    uint32_t inside = 0;
    bool lives = false;
    INChannel *walk_next = nullptr, *live_next = nullptr;

    // Options. `on`: those that are on or off, each by its number.
    uint64_t on = 0;
    uint32_t in_room = kChannelRoom, priority = 0, mark = 0;
    int32_t low_water = 1, linger = 0;
    int32_t peek_at = -1; // SO_PEEK_OFF, under `reading`
    uint8_t stamps = 0;   // see inc_wants_when()
};

} // namespace

struct INChannel : Body {
    // These outlive whoever has the number: others may still be at them.
    AntiSkill lock;    // all of the above, if nothing else is said there
    AntiSkill reading; // one reader at a time: what it reads from stays there. (Linux u->iolock)
    int number = -1;
    uint32_t serial = 0;
    uint32_t holds = 0; // (atomic)
};

namespace {

// The order: `reading` -> g_esper_lock -> the file systems' -> g_name_lock -> g_graph_lock -> a socket's
// `lock`, or two (Pair) -> ledger, heap, pages, g_places_lock. Bells are rung and descriptors let go of with
// none of those from g_name_lock on.
Cabinet<INChannel, kMostChannels> g_channels;
AntiSkill g_places_lock; // which numbers are taken
AntiSkill g_name_lock;   // who is found by which name
AntiSkill g_graph_lock;  // which sockets lie in whose queues
INChannel *g_called[256];

struct Guard {
    AntiSkill *lock;
    uint64_t flags = 0;
    explicit Guard(AntiSkill &l) : Guard(&l) {}
    explicit Guard(AntiSkill *l) : lock(l) { if (l != nullptr) flags = anti_skill_lock_irqsave(*l); } // (null: none)
    ~Guard() { release(); }
    void release() {
        if (lock != nullptr) anti_skill_unlock_irqrestore(*lock, flags);
        lock = nullptr;
    }
    Guard(const Guard &) = delete;
    Guard &operator=(const Guard &) = delete;
};
struct Pair { // (it may be the same one twice)
    INChannel &a, &b;
    uint64_t flags;
    Pair(INChannel &x, INChannel &y) : a(x.number < y.number ? x : y), b(x.number < y.number ? y : x), flags(anti_skill_lock_irqsave(a.lock)) {
        if (&a != &b) anti_skill_lock(b.lock);
    }
    ~Pair() {
        if (&a != &b) anti_skill_unlock(b.lock);
        anti_skill_unlock_irqrestore(a.lock, flags);
    }
};

INChannel &channel(int idx) { return *g_channels.at(idx); } // (whoever asks has it open)
bool connects(Kind k) { return k == Kind::stream || k == Kind::packet; }
template <typename T> T look(const T &v) { return __atomic_load_n(&v, __ATOMIC_ACQUIRE); }
State state_of(const INChannel &c) { return static_cast<State>(look(reinterpret_cast<const uint8_t &>(c.state))); }
void becomes(INChannel &c, State s) { __atomic_store_n(reinterpret_cast<uint8_t *>(&c.state), static_cast<uint8_t>(s), __ATOMIC_RELEASE); }
uint64_t now() { return linux_timerfd_now_ns(true); }

INChannel *hold(INChannel *c) {
    __atomic_add_fetch(&c->holds, 1, __ATOMIC_RELAXED);
    return c;
}
void let_go(INChannel *c) {
    if (c == nullptr || __atomic_sub_fetch(&c->holds, 1, __ATOMIC_ACQ_REL) != 0) return;
    {
        const Guard lock(c->lock);
        static_cast<Body &>(*c) = Body{};
    }
    const Guard places(g_places_lock);
    g_channels.vacate(c->number);
}
INChannel *make(Kind kind, int net_ns, int *no) {
    INChannel *c;
    {
        const Guard places(g_places_lock);
        *no = g_channels.count() < 2ull * genten_most() ? g_channels.take() : -23; // -ENFILE
        if (*no < 0) return nullptr;
        c = g_channels.at(*no);
        c->number = *no;
    }
    const Guard lock(c->lock);
    ++c->serial;
    c->kind = kind;
    c->net_ns = net_ns;
    __atomic_store_n(&c->holds, 1u, __ATOMIC_RELAXED);
    return c;
}

// ---- names ----------------------------------------------------------------------------------------

uint32_t line_of(const void *what, uint32_t n, uint32_t h) {
    for (const auto *p = static_cast<const uint8_t *>(what); n != 0; --n) h = (h ^ *p++) * 16777619u;
    return (h ^ h >> 15) & 255;
}
uint32_t line_of(const LateranHandle &file) { return line_of(&file.id, sizeof file.id, file.fs); }
uint32_t line_of(const INChannel &c) {
    return c.file.fs != 0 ? line_of(c.file) : line_of(c.path, c.path_len, 2166136261u + static_cast<uint32_t>(c.net_ns));
}
uint32_t name_of(const INChannel &c, char *out) {
    const uint32_t n = look(c.path_len);
    __builtin_memcpy(out, c.path, n);
    return n;
}
// Whose abstract name is that? (Under g_name_lock.)
INChannel *called(int net_ns, Kind kind, const char *name, uint32_t len) {
    INChannel *c = g_called[line_of(name, len, 2166136261u + static_cast<uint32_t>(net_ns))];
    for (; c != nullptr; c = c->name_next) {
        if (c->kind != kind || c->file.fs != 0 || c->net_ns != net_ns || c->path_len != len) continue;
        uint32_t i = 0;
        while (i < len && c->path[i] == name[i]) ++i;
        if (i == len) return c;
    }
    return nullptr;
}
void name_it(INChannel &c, const char *name, uint32_t len) {
    __builtin_memcpy(c.path, name, len);
    __atomic_store_n(&c.path_len, len, __ATOMIC_RELEASE);
    c.bound = true;
    INChannel *&line = g_called[line_of(c)];
    c.name_next = line;
    line = &c;
}
void unname(INChannel &c) {
    const Guard names(g_name_lock);
    if (!c.bound) return;
    INChannel **at = &g_called[line_of(c)];
    while (*at != &c) at = &(*at)->name_next;
    *at = c.name_next;
    c.bound = false;
}

// ---- who waits for what ------------------------------------------------------------------------------

bool full(const INChannel &c) { return look(c.count) > look(c.most); }
// May poll() say that it can send? (Linux unix_writable(). One that has to wait does so until this is true.)
bool roomy(uint32_t used, uint32_t room) { return 4 * (static_cast<uint64_t>(used) + 1) <= room; }

void paid(INChannel &c, uint32_t cost) {
    const uint32_t left = __atomic_sub_fetch(&c.used, cost, __ATOMIC_ACQ_REL), room = look(c.room);
    if (!roomy(left, room) || roomy(left + cost, room)) return;
    __atomic_add_fetch(&c.went, 1, __ATOMIC_RELEASE);
    (void)item_ring(Thing::channel, c.number, kHearOut);
}

void ask_locked(INChannel &r, INChannel &c) {
    if (c.asks != nullptr) return;
    c.asks = &r;
    c.ask_prev = nullptr;
    c.ask_next = r.askers;
    if (r.askers != nullptr) r.askers->ask_prev = &c;
    r.askers = &c;
    __atomic_store_n(&r.asking, r.asking + 1, __ATOMIC_RELEASE);
}
void unask_locked(INChannel &r, INChannel &c) {
    if (c.asks != &r) return;
    (c.ask_prev != nullptr ? c.ask_prev->ask_next : r.askers) = c.ask_next;
    if (c.ask_next != nullptr) c.ask_next->ask_prev = c.ask_prev;
    c.asks = c.ask_next = c.ask_prev = nullptr;
    __atomic_store_n(&r.asking, r.asking - 1, __ATOMIC_RELEASE);
}
// Does `c`, which is connected to `r`, have to wait for a place there? Then it is told when there is one.
bool must_ask_locked(INChannel &r, INChannel &c) {
    if (c.to != &r || &r == &c || r.to == &c || r.dead || (r.shut & kShutIn) != 0 || !full(r)) return false;
    ask_locked(r, c);
    return true;
}
// There is a place in front of `c` again, or (kHearEnd) there never will be.
void tell_senders(INChannel &c, uint32_t what) {
    (void)item_ring(Thing::channel_room, c.number, what);
    for (uint32_t n = look(c.asking); n != 0; --n) { // (they may ask again meanwhile)
        int who;
        {
            const Guard lock(c.lock);
            INChannel *const a = c.askers;
            if (a == nullptr) return;
            unask_locked(c, *a);
            __atomic_add_fetch(&a->went, 1, __ATOMIC_RELEASE);
            who = a->number;
        }
        (void)item_ring(Thing::channel, who, what);
    }
}

void fail_locked(INChannel &c, uint8_t error) {
    c.error = error;
    ++c.came;
}
// The error that nobody has been told yet, as a system call returns it; 0: there is none.
int64_t error_locked(INChannel &c) {
    const int64_t e = c.error;
    c.error = 0;
    return -e;
}

// ---- parcels --------------------------------------------------------------------------------------------

constexpr uint32_t kPage = kTreeDiagramPageSize;
constexpr uint32_t kInside = 2048;             // up to this a parcel is one piece of the heap
constexpr uint32_t kLinear = 3776, kPiece = kLinear + 32768; // the longest piece of a stream (SKB_MAX_HEAD(0), UNIX_SKB_FRAGS_SZ)
constexpr uint32_t kLinearMessage = 16064, kMostPaged = 17 * kPage; // (SKB_MAX_ALLOC, MAX_SKB_FRAGS)
constexpr uint64_t kMostLinear = 4u << 20;     // KMALLOC_MAX_SIZE

// What Linux takes for it: what programs know of the room in a socket comes from there. 0: it would find none.
uint32_t cost_of(uint64_t len, bool stream) {
    const auto up = [](uint64_t n, uint64_t to) { return (n + to - 1) / to * to; };
    uint64_t paged = 0;
    if (const uint64_t most = stream ? kLinear : kLinearMessage; len > most) {
        paged = up(len - most < kMostPaged ? len - most : kMostPaged, kPage);
        if (paged > len) paged = len;
    }
    const uint64_t head = up(len - paged, 64) + 320; // (struct skb_shared_info)
    if (head > kMostLinear) return 0;
    uint64_t piece = 640;
    if (head > piece) for (piece = 1024; piece < head;) piece *= 2;
    return static_cast<uint32_t>(piece + 256 /* struct sk_buff */ + up(paged, kPage));
}

// `n` of its bytes from `at` on, as far as they lie behind each other: f(where, how many), as long as it says true.
template <typename F> bool each_part(Parcel &p, uint32_t at, uint32_t n, F &&f) {
    if (p.pages == 0) return f(p.inside() + at, n);
    while (n != 0) {
        const uint32_t in = at % kPage, k = kPage - in < n ? kPage - in : n;
        if (!f(reinterpret_cast<uint8_t *>(teleport_high_alias(p.page()[at / kPage])) + in, k)) return false;
        at += k;
        n -= k;
    }
    return true;
}
bool move(Parcel &p, uint32_t at, uint32_t n, const ChannelHand &hand) {
    return hand.reach(hand.with, n) && each_part(p, at, n, [&](uint8_t *here, uint32_t k) { return hand.move(hand.with, here, k); });
}

// The bytes, and what it counts for. (It has no descriptors any more.)
void discard(Parcel *p) {
    for (uint32_t i = 0; i < p->pages; ++i) tree_diagram_free_page(p->page()[i]);
    INChannel *const from = p->from;
    const uint32_t cost = p->cost;
    p->~Parcel();
    dark_matter_free(p);
    paid(*from, cost);
    let_go(from);
}
// This one and all behind it, without a lock.
void throw_away(Parcel *p) {
    while (p != nullptr) {
        Parcel *const next = p->next;
        if (p->nfds != 0) {
            ledger_give(p->payer, Good::flying, p->nfds);
            for (uint32_t i = 0; i < p->nfds; ++i) genten_drop(p->fds[i]);
            dark_matter_free(p->fds);
        }
        discard(p);
        p = next;
    }
}

// The next `len` bytes of `c`'s program and what goes along. It has been charged for them already.
Parcel *wrap(INChannel &c, uint32_t len, uint32_t cost, const ChannelHand &hand, ChannelLoad &load, int64_t *no) {
    const uint64_t inside = sizeof(Parcel) + static_cast<uint64_t>(len);
    const uint32_t pages = inside <= kInside ? 0 : (len + kPage - 1) / kPage;
    Parcel *p = nullptr;
    if (load.nfds != 0 && ledger_has(load.payer, Good::flying) > load.may) *no = -109; // -ETOOMANYREFS
    else if ((p = static_cast<Parcel *>(dark_matter_alloc(pages == 0 ? inside : sizeof(Parcel) + pages * sizeof(uint64_t)))) == nullptr) *no = -105; // -ENOBUFS
    if (p == nullptr) {
        paid(c, cost);
        return nullptr;
    }
    __builtin_memset(static_cast<void *>(p), 0, sizeof(Parcel)); // (it holds nobody yet)
    *p = Parcel{};
    p->from = hold(&c);
    p->len = len;
    p->cost = cost;
    p->told = load.told;
    p->cred = load.told ? load.cred : load.self;
    *no = 0;
    for (; p->pages < pages && *no == 0; ) {
        const uint64_t pa = tree_diagram_alloc_page();
        if (pa == 0) *no = -105;
        else p->page()[p->pages++] = pa;
    }
    if (*no == 0 && !move(*p, 0, len, hand)) *no = -14;
    if (*no == 0 && load.nfds != 0 && !ledger_take(load.payer, Good::flying, load.nfds, ~0ull)) *no = -12;
    if (*no != 0) {
        discard(p);
        return nullptr;
    }
    p->payer = load.payer;
    p->fds = load.fds;
    p->nfds = static_cast<uint16_t>(load.nfds);
    for (uint32_t i = 0; i < load.nfds; ++i) p->carries = p->carries || load.fds[i]->kind == FdKind::unix_sock;
    load.fds = nullptr;
    load.nfds = 0;
    return p;
}

// ---- sockets in the queues of sockets ----------------------------------------------------------------------
// A socket that lies in its own queue, or two that lie in each other's, keep their descriptions alive for
// ever, even if no process has a descriptor for any of them any more. So for each it is known in how many
// parcels it lies. If that is all the references that there are to its open file, and nobody from outside can
// get at the queues that it lies in, these are emptied. When that has come about, the last reference from
// outside has just gone: that is when it is looked at (inc_one_less()), or when it is put there and was not
// anywhere else any more. Nobody gets a new reference to one that has none from outside but by taking it, or
// a copy of it, out of a queue, and that is done under g_graph_lock, too. (Linux net/unix/garbage.c)

INChannel *socket_in(const Genten *f) { return f->kind == FdKind::unix_sock ? g_channels.at(f->sock_idx) : nullptr; }
uint32_t references(const Genten *f) { return __atomic_load_n(&f->refs, __ATOMIC_SEQ_CST); }

void fly_locked(INChannel &r, Parcel &p) {
    for (uint32_t i = 0; i < p.nfds; ++i)
        if (INChannel *const c = socket_in(p.fds[i]); c != nullptr) {
            __atomic_add_fetch(&c->flying, 1, __ATOMIC_SEQ_CST);
            c->flown = p.fds[i];
        }
    p.carry_next = r.carried;
    p.carry_link = &r.carried;
    if (r.carried != nullptr) r.carried->carry_link = &p.carry_next;
    r.carried = &p;
}
void land_locked(Parcel &p) {
    if (!p.carries) return;
    for (uint32_t i = 0; i < p.nfds; ++i)
        if (INChannel *const c = socket_in(p.fds[i]); c != nullptr) __atomic_sub_fetch(&c->flying, 1, __ATOMIC_SEQ_CST);
    *p.carry_link = nullptr; // (it is the first in its queue: all the others in this list have come later, and stand in front)
    p.carries = false;
}
// f(socket) for each that lies in the queue of `c`. (What waits to be accepted there is a part of it.)
template <typename F> void each_carried(INChannel &c, F &&f) {
    const auto all = [&](const INChannel &in) {
        for (const Parcel *p = in.carried; p != nullptr; p = p->carry_next)
            for (uint32_t i = 0; i < p->nfds; ++i) if (INChannel *const x = socket_in(p->fds[i]); x != nullptr) f(*x);
    };
    all(c);
    const Guard lock(c.lock);
    for (const INChannel *w = c.wait_first; w != nullptr; w = w->wait_next) all(*w);
}
// All that lies there, and then `rest`. (With `carried` it takes g_graph_lock.)
Parcel *whole_queue_locked(INChannel &c, Parcel *rest) {
    for (Parcel *p = c.first; p != nullptr; p = p->next) land_locked(*p);
    if (c.last != nullptr) {
        c.last->next = rest;
        rest = c.first;
    }
    c.first = c.last = nullptr;
    c.fds = 0;
    c.bytes = 0;
    if (c.state != State::listening) __atomic_store_n(&c.count, 0u, __ATOMIC_RELEASE);
    return rest;
}

// Nobody has a descriptor for `start`. Can somebody still get at it? If not, what lies in the queues of all that
// are out of reach is returned, to be thrown away, and then `rest`.
Parcel *out_of_reach_locked(INChannel &start, Parcel *rest) {
    static uint64_t walks;
    const uint64_t walk = ++walks;
    INChannel *last = &start;
    const auto begin = [&](INChannel &c) {
        c.walk = walk;
        c.inside = 0;
        c.lives = false;
        c.walk_next = nullptr;
        last->walk_next = &c == last ? nullptr : &c;
        last = &c;
    };
    begin(start);
    for (INChannel *c = &start; c != nullptr; c = c->walk_next)
        each_carried(*c, [&](INChannel &x) {
            if (x.walk != walk) begin(x);
            ++x.inside;
        });
    if (start.inside == 0) return rest; // nothing leads back to it: it is not what keeps itself alive
    INChannel *alive = nullptr;
    const auto lives = [&](INChannel &c) {
        if (c.lives) return;
        c.lives = true;
        c.live_next = alive;
        alive = &c;
    };
    for (INChannel *c = &start; c != nullptr; c = c->walk_next) if (references(c->flown) > c->inside) lives(*c);
    while (alive != nullptr) {
        INChannel &c = *alive;
        alive = c.live_next;
        each_carried(c, lives);
    }
    for (INChannel *c = &start; c != nullptr; c = c->walk_next) {
        if (c->lives) continue;
        INChannel *w;
        {
            const Guard lock(c->lock);
            rest = whole_queue_locked(*c, rest);
            w = c->wait_first;
        }
        // (Nobody can accept() these, and it is not closed as long as what has been taken off is there.)
        while (w != nullptr) {
            {
                const Guard lock(w->lock);
                rest = whole_queue_locked(*w, rest);
            }
            const Guard lock(c->lock);
            w = w->wait_next;
        }
    }
    return rest;
}

// ---- queues ------------------------------------------------------------------------------------------------

// `p` goes to the end of the queue of `to`, unless `may()`, which is asked under its lock, says why not.
template <typename May> int64_t put(INChannel &from, INChannel &to, Parcel *p, May &&may) {
    Parcel *lost = nullptr;
    {
        const bool carries = p->carries;
        const Guard graph(carries ? &g_graph_lock : nullptr);
        {
            const Guard lock(to.lock);
            if (const int64_t no = may(); no != 0) return no;
            if (((look(from.on) | to.on) & kPassCred) != 0 || !to.opened) p->told = true;
            if (to.stamps != 0 && to.kind != Kind::stream) p->when = now();
            p->next = nullptr;
            (to.last != nullptr ? to.last->next : to.first) = p;
            to.last = p;
            __atomic_store_n(&to.count, to.count + 1, __ATOMIC_RELEASE);
            to.bytes += p->len;
            to.fds += p->nfds;
            ++to.came;
            if (carries) fly_locked(to, *p);
        }
        if (carries) { // Is it out of everybody's reach by now? (It is still there: who takes it needs the graph.)
            item_barrier();
            for (uint32_t i = 0; i < p->nfds; ++i)
                if (INChannel *const c = socket_in(p->fds[i]); c != nullptr && c->flying != 0 && references(p->fds[i]) == c->flying) lost = out_of_reach_locked(*c, lost);
        }
    }
    (void)item_ring(Thing::channel, to.number, kHearIn);
    throw_away(lost);
    return 0;
}

// The first one leaves the queue. True: there was no place, and now there is one.
bool unlink_locked(INChannel &c) {
    Parcel *const p = c.first;
    c.first = p->next;
    if (c.first == nullptr) c.last = nullptr;
    p->next = nullptr;
    const bool was = full(c);
    __atomic_store_n(&c.count, c.count - 1, __ATOMIC_RELEASE);
    return was && !full(c);
}

// Is there room to say which descriptors `p` has, if they stay where they are?
bool can_show(const Parcel &p, ChannelTake *take) {
    if (take->peek && p.nfds != 0 && take->fds == nullptr) take->fds = static_cast<Genten **>(dark_matter_alloc(p.nfds * sizeof(Genten *)));
    return !take->peek || p.nfds == 0 || take->fds != nullptr;
}
void show_nothing(ChannelTake *take) {
    if (!take->peek) return;
    dark_matter_free(take->fds);
    take->fds = nullptr;
}
// The descriptors of `p` go to the caller, for good or, to look at, once more (can_show()).
void hand_over(INChannel &c, Parcel &p, ChannelTake *take) {
    if (p.nfds == 0) return;
    const Guard graph(p.carries ? &g_graph_lock : nullptr);
    if (take->peek) {
        for (uint32_t i = 0; i < p.nfds; ++i) take->fds[i] = genten_hold(p.fds[i]);
        take->nfds = p.nfds;
        return;
    }
    land_locked(p);
    ledger_give(p.payer, Good::flying, p.nfds);
    take->fds = p.fds;
    take->nfds = p.nfds;
    p.fds = nullptr;
    p.nfds = 0;
    const Guard lock(c.lock);
    c.fds -= take->nfds;
}

// What is read has been looked at before, as far as SO_PEEK_OFF goes. (Under `reading`.)
void looked_at(INChannel &c, int64_t n) {
    if (c.peek_at < 0) return;
    const int64_t at = c.peek_at + n;
    __atomic_store_n(&c.peek_at, at < 0 ? 0 : at > INT32_MAX ? INT32_MAX : static_cast<int32_t>(at), __ATOMIC_RELAXED);
}
// Which message does MSG_PEEK see, and from where on? (Linux __skb_try_recv_from_queue())
Parcel *peeked(const INChannel &c, uint32_t *skip) {
    const int32_t at = __atomic_load_n(&c.peek_at, __ATOMIC_RELAXED);
    uint32_t left = at < 0 ? 0 : static_cast<uint32_t>(at);
    Parcel *p = c.first;
    while (p != nullptr && at >= 0 && left >= p->len && (left != 0 || look(p->looked))) {
        left -= p->len;
        p = p->next;
    }
    *skip = p != nullptr ? left : 0;
    return p;
}

// ---- connected to somebody else, or closed ---------------------------------------------------------------------

// `c`, a datagram socket, is not connected to `old` any more (whose hold comes along). What it has from there it
// does not want to hear; if that one still hears only this one, it is told that something was lost.
void left(INChannel &c, INChannel *old) {
    {
        const Guard lock(old->lock);
        unask_locked(*old, c);
    }
    Parcel *rest;
    {
        const Guard one(c.reading);
        const Guard graph(g_graph_lock);
        const Guard lock(c.lock);
        rest = whole_queue_locked(c, nullptr);
    }
    if (rest != nullptr) {
        tell_senders(c, kHearOut);
        bool told = false;
        {
            const Guard lock(old->lock);
            told = !old->dead && old->to == &c;
            if (told) fail_locked(*old, 104); // -ECONNRESET
        }
        if (told) (void)item_ring(Thing::channel, old->number, kHearIn | kHearEnd);
        throw_away(rest);
    }
    __atomic_add_fetch(&c.went, 1, __ATOMIC_RELEASE);
    (void)item_ring(Thing::channel, c.number, kHearOut); // (there may be room where it sends to now)
    let_go(old);
}

// Nobody has it open any more. `unheard`: nobody ever had, it has been waiting for accept().
void end(INChannel &c, bool unheard) {
    unname(c); // who looks for it finds it alive, or not at all
    Parcel *rest = nullptr;
    INChannel *waiting, *to;
    bool carries;
    {
        const Guard lock(c.lock);
        __atomic_store_n(&c.dead, true, __ATOMIC_RELEASE);
        c.shut = kShutIn | kShutOut;
        becomes(c, State::closed);
        waiting = c.wait_first;
        c.wait_first = c.wait_last = nullptr;
        to = c.to;
        c.to = nullptr;
        carries = c.carried != nullptr; // (no more will come, now that it is dead)
        if (!carries) rest = whole_queue_locked(c, nullptr);
    }
    if (carries) {
        const Guard graph(g_graph_lock);
        const Guard lock(c.lock);
        rest = whole_queue_locked(c, nullptr);
    }
    if (to != nullptr) {
        bool told = false;
        {
            const Guard lock(to->lock);
            unask_locked(*to, c);
            told = connects(c.kind) && !to->dead;
            if (told) {
                to->shut = kShutIn | kShutOut;
                if (rest != nullptr || unheard) to->error = 104; // what it had sent is lost
                ++to->came;
            }
        }
        if (told) (void)item_ring(Thing::channel, to->number, kHearIn | kHearOut | kHearEnd);
    }
    tell_senders(c, kHearOut | kHearEnd);
    throw_away(rest);
    while (waiting != nullptr) {
        INChannel *const w = waiting;
        waiting = w->wait_next;
        end(*w, true); // (one of these has none itself)
        let_go(w);
    }
    if (c.file.fs != 0) { // its name stays, if nobody has removed it
        LateranSection section;
        lateran_handle_close(c.file);
        mount_use(c.mount, false, false);
        c.file = {};
    }
    let_go(to);
}

} // namespace

void ChannelHold::release() {
    let_go(c_);
    c_ = nullptr;
}
ChannelWho ChannelHold::who() const { return c_ != nullptr ? ChannelWho{c_->number, c_->serial} : ChannelWho{}; }

// ---- making one, and its name ---------------------------------------------------------------------------------

int inc_socket(uint8_t type, int net_ns) {
    int no;
    INChannel *const c = make(static_cast<Kind>(type), net_ns, &no);
    if (c != nullptr) c->opened = true;
    return no;
}
int inc_socketpair(int out[2], uint8_t type, int net_ns, const PeerCred &self) {
    INChannel *c[2];
    for (uint32_t i = 0; i < 2; ++i) {
        c[i] = make(static_cast<Kind>(type), net_ns, &out[i]);
        if (c[i] != nullptr) continue;
        if (i != 0) let_go(c[0]);
        return out[i];
    }
    for (uint32_t i = 0; i < 2; ++i) {
        c[i]->opened = true;
        c[i]->to = hold(c[1 - i]);
        c[i]->peer = self;
        if (connects(c[i]->kind)) becomes(*c[i], State::connected);
    }
    return 0;
}
void inc_close(int idx) {
    INChannel &c = channel(idx);
    end(c, false);
    let_go(&c);
}
uint8_t inc_type(int idx) { return static_cast<uint8_t>(channel(idx).kind); }
void inc_set_mode(int idx, uint32_t mode) { __atomic_store_n(&channel(idx).mode, mode & 07777u, __ATOMIC_RELAXED); }
uint32_t inc_mode(int idx) { return look(channel(idx).mode); }

int64_t inc_bind(int idx, const char *name, uint32_t len, const LateranHandle *file, uint16_t mount) {
    if (len == 0 || len > kChannelPathCap) return -22;
    INChannel &c = channel(idx);
    const Guard names(g_name_lock);
    if (c.path_len != 0) return -22;
    if (file == nullptr) {
        if (called(c.net_ns, c.kind, name, len) != nullptr) return -98;
    } else {
        if (!lateran_handle_dup(*file)) return -12;
        mount_use(mount, false, true);
        c.file = *file;
        c.mount = mount;
    }
    name_it(c, name, len);
    return 0;
}
int64_t inc_autobind(int idx, bool asked) {
    static uint32_t last; // (under g_name_lock)
    INChannel &c = channel(idx);
    if (asked && (look(c.on) & kPassCred) == 0) return 0;
    const Guard names(g_name_lock);
    if (c.path_len != 0) return 0;
    for (uint32_t tries = 0; tries < 1u << 20; ++tries) {
        const uint32_t n = ++last;
        char name[6]; // NUL and five hexadecimal digits
        name[0] = 0;
        for (uint32_t i = 0; i < 5; ++i) name[5 - i] = "0123456789abcdef"[n >> (4 * i) & 15];
        if (called(c.net_ns, c.kind, name, sizeof name) != nullptr) continue;
        name_it(c, name, sizeof name);
        return 0;
    }
    return -28;
}
bool inc_named(int idx) { return look(channel(idx).path_len) != 0; }

int64_t inc_find_file(int asker, const LateranHandle &file, ChannelHold *who) {
    if (file.fs == 0) return -111;
    const Guard names(g_name_lock);
    for (INChannel *c = g_called[line_of(file)]; c != nullptr; c = c->name_next) {
        if (!(c->file == file)) continue;
        if (c->kind != channel(asker).kind) return -91; // -EPROTOTYPE
        who->take(hold(c));
        return 0;
    }
    return -111; // -ECONNREFUSED
}
int64_t inc_find_name(int asker, const char *name, uint32_t len, ChannelHold *who) {
    const Guard names(g_name_lock);
    INChannel *const c = called(channel(asker).net_ns, channel(asker).kind, name, len);
    if (c == nullptr) return -111;
    who->take(hold(c));
    return 0;
}
int64_t inc_name(int idx, bool peer, char out[kChannelPathCap], uint32_t *len) {
    const INChannel &c = channel(idx);
    *len = 0;
    if (!peer) {
        *len = name_of(c, out);
        return 0;
    }
    const Guard lock(channel(idx).lock);
    if (c.to == nullptr) return -107;
    *len = name_of(*c.to, out); // (also of one that has been closed)
    return 0;
}

// ---- connections ----------------------------------------------------------------------------------------------

int64_t inc_listen(int idx, uint32_t backlog, const PeerCred &self) {
    INChannel &c = channel(idx);
    if (!connects(c.kind)) return -95;
    if (!inc_named(idx)) return -22;
    bool more;
    {
        const Guard lock(c.lock);
        if (c.state == State::connected) return -22;
        const uint32_t most = backlog < kChannelMostListen ? backlog : kChannelMostListen, was = c.most;
        becomes(c, State::listening);
        c.peer = self;
        __atomic_store_n(&c.most, most, __ATOMIC_RELEASE);
        more = most > was;
    }
    if (more) (void)item_ring(Thing::channel_room, idx, kHearOut); // connect() may wait for a place
    return 0;
}
bool inc_listening(int idx) { return state_of(channel(idx)) == State::listening; }

int inc_try_accept(int idx, bool waits) {
    INChannel &c = channel(idx);
    INChannel *end;
    uint64_t on;
    bool room;
    {
        const Guard lock(c.lock);
        if (c.state != State::listening) return -22;
        if (c.error != 0) return static_cast<int>(error_locked(c));
        end = c.wait_first;
        if (end == nullptr) return waits && (c.shut & kShutIn) != 0 ? -22 : -11;
        c.wait_first = end->wait_next;
        if (c.wait_first == nullptr) c.wait_last = nullptr;
        end->wait_next = nullptr;
        const bool was = full(c);
        __atomic_store_n(&c.count, c.count - 1, __ATOMIC_RELEASE);
        room = was && !full(c);
        on = c.on & (kPassCred | kPassSec);
    }
    {
        const Guard lock(end->lock);
        end->opened = true;
        __atomic_store_n(&end->on, end->on | on, __ATOMIC_RELEASE);
    }
    if (room) (void)item_ring(Thing::channel_room, idx, kHearOut);
    return end->number;
}
bool inc_accept_ready(int idx) {
    INChannel &c = channel(idx);
    const Guard lock(c.lock);
    return c.state != State::listening || c.wait_first != nullptr || c.error != 0 || (c.shut & kShutIn) != 0;
}

int64_t inc_connect(int idx, const ChannelHold &who, const PeerCred &self) {
    INChannel &c = channel(idx), &other = *who.get();
    if (c.kind == Kind::dgram) {
        INChannel *old;
        {
            const Pair both(c, other);
            if (other.dead) return kChannelGone;
            if (other.to != nullptr && other.to != &c) return -1; // -EPERM: it would not hear this one
            old = c.to;
            if (old != &other) c.to = hold(&other);
        }
        if (old != nullptr && old != &other) left(c, old);
        return 0;
    }
    int no;
    INChannel *const end = make(c.kind, c.net_ns, &no);
    if (end == nullptr) return no;
    int64_t result = 0;
    {
        const Pair both(c, other);
        if (other.dead) result = kChannelGone;
        else if (other.state != State::listening || (other.shut & kShutIn) != 0) result = -111;
        else if (full(other)) result = -11;
        else if (c.state != State::closed) result = c.state == State::connected ? -106 : -22;
        if (result == 0) {
            end->path_len = name_of(other, end->path); // the accepted end goes by its listener's name
            end->peer = self;                          // it sees who has connected,
            c.peer = other.peer;                       // and that one who had called listen()
            end->to = hold(&c);
            c.to = hold(end);
            becomes(*end, State::connected);
            becomes(c, State::connected);
            (other.wait_last != nullptr ? other.wait_last->wait_next : other.wait_first) = end;
            other.wait_last = end;
            __atomic_store_n(&other.count, other.count + 1, __ATOMIC_RELEASE);
            ++other.came;
        }
    }
    if (result != 0) {
        let_go(end);
        return result;
    }
    (void)item_ring(Thing::channel, other.number, kHearIn);
    return 0;
}
bool inc_room_ready(const ChannelWho &who) {
    INChannel *const r = g_channels.at(who.idx);
    if (r == nullptr) return true;
    const Guard lock(r->lock);
    return r->serial != who.serial || r->kind == Kind::none || r->dead || (r->shut & kShutIn) != 0 || !full(*r);
}
void inc_disconnect(int idx) {
    INChannel &c = channel(idx), *old = nullptr;
    if (c.kind == Kind::dgram) {
        const Guard lock(c.lock);
        old = c.to;
        c.to = nullptr;
    }
    if (old != nullptr) left(c, old);
}
bool inc_connected(int idx) { return state_of(channel(idx)) == State::connected; }
PeerCred inc_peer_cred(int idx) {
    const Guard lock(channel(idx).lock);
    return channel(idx).peer;
}

// Linux unix_shutdown: what one end stops doing, the other end is told.
int64_t inc_shutdown(int idx, int how) {
    if (how < 0 || how > 2) return -22;
    const auto mine = static_cast<uint8_t>(how + 1), theirs = static_cast<uint8_t>((mine & kShutIn) << 1 | mine >> 1);
    INChannel &c = channel(idx), *to = nullptr;
    {
        const Guard lock(c.lock);
        c.shut |= mine;
        ++c.came;
        if (connects(c.kind)) to = c.to;
    }
    (void)item_ring(Thing::channel, idx, kHearIn | kHearOut | kHearEnd);
    if (to != nullptr) { // (it stays as long as this end does)
        {
            const Guard lock(to->lock);
            to->shut |= theirs;
            ++to->came;
        }
        (void)item_ring(Thing::channel, to->number, kHearIn | kHearOut | kHearEnd);
    }
    if ((mine & kShutIn) != 0) tell_senders(c, kHearOut | kHearEnd);
    return 0;
}

// ---- sending ------------------------------------------------------------------------------------------------------

void inc_unload(ChannelLoad &load) {
    for (uint32_t i = 0; i < load.nfds; ++i) genten_drop(load.fds[i]);
    dark_matter_free(load.fds);
    load.fds = nullptr;
    load.nfds = 0;
}

// Something of `cost` more, or why not now. (Linux sock_alloc_send_pskb(): whoever has any room left may
// take as much as it likes for one more.)
static int64_t charge_locked(INChannel &c, uint32_t cost, bool behind = false) {
    if (c.error != 0) return behind ? -static_cast<int64_t>(c.error) : error_locked(c);
    if ((c.shut & kShutOut) != 0) return -32;
    if (look(c.used) >= c.room) return -11;
    if (cost == 0) return -105;
    __atomic_add_fetch(&c.used, cost, __ATOMIC_ACQ_REL);
    return 0;
}

int64_t inc_stream_send(int idx, uint64_t len, const ChannelHand &from, ChannelLoad &load, Stretch so_far) {
    INChannel &c = channel(idx), *to;
    uint32_t n, cost;
    {
        const Guard lock(c.lock);
        if (so_far == Stretch::first) {
            if (c.state != State::connected) return -107;
            if ((c.shut & kShutOut) != 0) return -32;
        }
        if (len == 0) return 0;
        const uint32_t most = c.room / 2 - 64 < kPiece ? c.room / 2 - 64 : kPiece;
        n = len < most ? static_cast<uint32_t>(len) : most;
        cost = cost_of(n, true);
        if (const int64_t no = charge_locked(c, cost, so_far == Stretch::behind); no != 0) return no;
        to = c.to;
    }
    int64_t no = 0;
    Parcel *const p = wrap(c, n, cost, from, load, &no);
    if (p == nullptr) return no;
    no = put(c, *to, p, [&]() -> int64_t { return to->dead || (to->shut & kShutIn) != 0 ? -32 : 0; });
    if (no != 0) {
        throw_away(p);
        return no;
    }
    return n;
}
bool inc_send_ready(int idx) {
    INChannel &c = channel(idx);
    const Guard lock(c.lock);
    return c.error != 0 || (c.shut & kShutOut) != 0 || look(c.used) < c.room;
}

int64_t inc_message_begin(int idx) {
    INChannel &c = channel(idx);
    if (c.kind != Kind::packet) return 0;
    const Guard lock(c.lock);
    if (c.error != 0) return error_locked(c);
    return c.state == State::connected ? 0 : -107;
}
Parcel *inc_message_make(int idx, bool named, uint64_t len, const ChannelHand &from, ChannelLoad &load, int64_t *no) {
    INChannel &c = channel(idx);
    const uint32_t cost = cost_of(len, false);
    {
        const Guard lock(c.lock);
        *no = !named && c.to == nullptr ? -107 : len > c.room - 32 ? -90 : charge_locked(c, cost);
    }
    return *no == 0 ? wrap(c, static_cast<uint32_t>(len), cost, from, load, no) : nullptr;
}
void inc_message_drop(Parcel *p) { throw_away(p); }

int64_t inc_message_send(int idx, const ChannelHold *dst, Parcel *p, bool waits, ChannelWho *who) {
    INChannel &c = channel(idx), *to;
    {
        const Guard lock(c.lock);
        to = dst != nullptr && c.kind != Kind::packet ? dst->get() : c.to;
        if (to == nullptr) return -104; // (another thread has turned it to nobody)
        (void)hold(to);
    }
    const int64_t len = p->len; // (it is somebody else's as soon as it is there)
    int64_t no;
    for (;;) {
        no = put(c, *to, p, [&]() -> int64_t {
            if (to->to != nullptr && to->to != &c) return -1; // it hears only another one
            if (to->dead) return kChannelGone;
            if ((to->shut & kShutIn) != 0) return -32;
            return to != &c && to->to != &c && full(*to) ? -11 : 0;
        });
        if (no != -11) break;
        *who = {to->number, to->serial};
        const Pair both(c, *to);
        if (waits || c.to != to || must_ask_locked(*to, c)) break;
    }
    if (no == kChannelGone) {
        bool mine;
        {
            const Guard lock(c.lock);
            mine = c.to == to;
            if (mine && c.kind == Kind::dgram) c.to = nullptr;
        }
        if (c.kind == Kind::packet) no = -32;
        else if (mine) no = -111;
        else if (dst == nullptr) no = -104;
        if (no == -111) left(c, to); // (with the hold that c.to was)
    }
    let_go(to);
    return no == 0 ? len : no;
}

// ---- receiving ----------------------------------------------------------------------------------------------------------

int64_t inc_stream_recv(int idx, uint64_t cap, const ChannelHand &to, ChannelTake *take) {
    INChannel &c = channel(idx);
    const Guard one(c.reading); // what lies there stays, whoever looks at it
    uint64_t done = 0;
    uint32_t skip = take->peek && c.peek_at > 0 ? static_cast<uint32_t>(c.peek_at) : 0;
    const Parcel *seen = nullptr;
    do {
        Parcel *p;
        {
            const Guard lock(c.lock);
            if (c.state != State::connected) return -22;
            p = seen != nullptr ? seen->next : c.first;
            for (; p != nullptr && skip >= p->len - p->taken; p = p->next) skip -= p->len - p->taken;
            if (p == nullptr) {
                if (done != 0) break;
                if (c.error != 0 && !take->behind) return error_locked(c);
                take->last = c.error != 0;
                take->ended = c.error == 0 && (c.shut & kShutIn) != 0;
                return take->last || take->ended ? 0 : -11;
            }
        }
        if ((look(c.on) & kPassCred) != 0) {
            const ChannelCred cred = p->told ? p->cred : ChannelCred{};
            take->last = take->knows && !(cred == take->cred);
            if (take->last) break;
            take->knows = true;
            take->cred = cred;
        }
        const bool shows = can_show(*p, take);
        if (take->from_len == 0) take->from_len = name_of(*p->from, take->from);
        const uint32_t there = p->len - p->taken - skip, n = cap - done < there ? static_cast<uint32_t>(cap - done) : there;
        if (!shows || !move(*p, p->taken + skip, n, to)) {
            show_nothing(take);
            if (done == 0) return shows ? -14 : -12;
            take->last = true;
            break;
        }
        done += n;
        take->last = p->nfds != 0;
        hand_over(c, *p, take);
        looked_at(c, take->peek ? static_cast<int64_t>(n) : -static_cast<int64_t>(n));
        if (take->peek) {
            seen = p;
            skip = 0;
            continue;
        }
        bool over;
        {
            const Guard lock(c.lock);
            p->taken += n;
            c.bytes -= n;
            over = p->taken == p->len;
            if (over) (void)unlink_locked(c);
        }
        if (over) discard(p);
    } while (!take->last && done < cap);
    return static_cast<int64_t>(done);
}

int64_t inc_message_recv(int idx, uint64_t cap, const ChannelHand &to, ChannelTake *take) {
    INChannel &c = channel(idx);
    Guard one(c.reading);
    Parcel *p;
    uint32_t skip = 0;
    {
        const Guard lock(c.lock);
        if (c.kind == Kind::packet && c.state != State::connected) return -107;
        if (c.error != 0) return error_locked(c);
        p = take->peek ? peeked(c, &skip) : c.first;
        if (p == nullptr) {
            take->ended = (c.shut & kShutIn) != 0;
            return -11;
        }
    }
    if (!can_show(*p, take)) return -12;
    if (take->peek) {
        __atomic_store_n(&p->looked, true, __ATOMIC_RELEASE);
    } else {
        hand_over(c, *p, take);
        looked_at(c, -static_cast<int64_t>(p->len));
        bool room;
        {
            const Guard lock(c.lock);
            c.bytes -= p->len;
            room = unlink_locked(c);
        }
        one.release();
        if (room) tell_senders(c, kHearOut);
    }
    take->from_len = name_of(*p->from, take->from);
    take->length = p->len - skip;
    const uint32_t n = cap < take->length ? static_cast<uint32_t>(cap) : static_cast<uint32_t>(take->length);
    const bool good = move(*p, skip, n, to);
    if (good) {
        if (look(c.stamps) != 0) take->when = p->when != 0 ? p->when : now();
        take->knows = true;
        if (p->told) take->cred = p->cred;
        if (take->peek) {
            hand_over(c, *p, take);
            looked_at(c, n);
        }
    }
    if (take->peek) {
        if (!good) show_nothing(take);
        return good ? n : static_cast<int64_t>(-14);
    }
    discard(p);
    if (good) return n;
    for (uint32_t i = 0; i < take->nfds; ++i) genten_drop(take->fds[i]);
    dark_matter_free(take->fds);
    take->fds = nullptr;
    take->nfds = 0;
    return -14;
}

static bool recv_ready(INChannel &c, bool peek) {
    const Guard lock(c.lock);
    if (c.error != 0 || (c.shut & kShutIn) != 0 || (connects(c.kind) && c.state != State::connected)) return true;
    if (!peek) return c.count != 0;
    if (c.kind == Kind::stream) {
        const int32_t at = look(c.peek_at);
        return c.bytes > static_cast<uint64_t>(at < 0 ? 0 : at);
    }
    uint32_t skip;
    return peeked(c, &skip) != nullptr;
}
bool inc_recv_ready(int idx) { return recv_ready(channel(idx), false); }
bool inc_peek_ready(int idx) { return recv_ready(channel(idx), true); }
uint32_t inc_low_water(int idx) { return static_cast<uint32_t>(look(channel(idx).low_water)); }

// ---- the rest ------------------------------------------------------------------------------------------------------------

// (Linux unix_poll(), unix_dgram_poll())
uint32_t inc_poll(int idx, PollStamp *stamp) {
    INChannel &c = channel(idx), *crowded = nullptr;
    uint32_t re = 0;
    {
        const Guard lock(c.lock);
        if (c.count != 0 || (c.shut & kShutIn) != 0) re |= 0x1;
        if ((c.shut & kShutIn) != 0) re |= 0x2000; // POLLRDHUP
        if (c.error != 0) re |= 0x8;
        if (c.shut == (kShutIn | kShutOut) || (connects(c.kind) && c.state == State::closed)) re |= 0x10;
        if (c.state != State::listening && roomy(look(c.used), c.room)) {
            re |= 0x4;
            if (c.kind == Kind::dgram && c.to != nullptr && full(*c.to)) crowded = hold(c.to);
        }
        if (stamp != nullptr) *stamp = {c.came, look(c.went)};
    }
    if (crowded != nullptr) {
        {
            const Pair both(c, *crowded);
            if (must_ask_locked(*crowded, c)) re &= ~0x4u;
        }
        let_go(crowded);
    }
    return re;
}
int64_t inc_queued(int idx) {
    INChannel &c = channel(idx);
    const Guard lock(c.lock);
    if (c.state == State::listening) return -22;
    if (c.kind == Kind::dgram) return c.first != nullptr ? c.first->len : 0;
    return static_cast<int64_t>(c.bytes);
}
uint32_t inc_outstanding(int idx) { return look(channel(idx).used); }
int32_t inc_take_error(int idx) {
    const Guard lock(channel(idx).lock);
    return static_cast<int32_t>(-error_locked(channel(idx)));
}
void inc_fail(int idx, uint8_t error) {
    const Guard lock(channel(idx).lock);
    channel(idx).error = error;
}
bool inc_wants_cred(int idx) { return (look(channel(idx).on) & kPassCred) != 0; }
uint8_t inc_wants_when(int idx) { return look(channel(idx).stamps); }

void inc_one_less(int idx, uint32_t left) {
    INChannel *const c = g_channels.at(idx);
    item_barrier(); // (put() counts it first and looks at the references then)
    if (c == nullptr || left == 0 || __atomic_load_n(&c->flying, __ATOMIC_SEQ_CST) != left) return;
    Parcel *lost = nullptr;
    {
        const Guard graph(g_graph_lock);
        if (c->flying != 0 && references(c->flown) == c->flying) lost = out_of_reach_locked(*c, nullptr);
    }
    throw_away(lost);
}

// (Linux sk_setsockopt(). What is only kept and told has no effect on a unix socket there either.)
int64_t inc_set(int idx, int level, int name, const uint8_t *value, uint32_t len, uint32_t rights) {
    if (level != 1 /* SOL_SOCKET */) return -95;
    if (len < 4) return -22;
    INChannel &c = channel(idx);
    int32_t v, more = 0;
    __builtin_memcpy(&v, value, 4);
    if (len >= 8) __builtin_memcpy(&more, value + 4, 4);
    if (name == 42) { // SO_PEEK_OFF
        const Guard one(c.reading);
        __atomic_store_n(&c.peek_at, v, __ATOMIC_RELAXED);
        return 0;
    }
    bool room = false;
    {
        const Guard lock(c.lock);
        const auto flag = [&]() { __atomic_store_n(&c.on, v != 0 ? c.on | 1ull << name : c.on & ~(1ull << name), __ATOMIC_RELEASE); };
        switch (name) {
        case 1: // SO_DEBUG
            if (v != 0 && (rights & 1) == 0) return -13;
            flag();
            break;
        case 13: // SO_LINGER
            if (len < 8) return -22;
            if (v != 0) c.linger = more < 0 ? INT32_MAX / 1000 : more;
            flag();
            break;
        // SO_REUSEADDR, DONTROUTE, BROADCAST, KEEPALIVE, OOBINLINE, NO_CHECK, REUSEPORT, PASSCRED, PASSSEC, RXQ_OVFL, NOFCS
        case 2: case 5: case 6: case 9: case 10: case 11: case 15: case 16: case 34: case 40: case 43: flag(); break;
        case 7: case 8: case 32: case 33: { // SO_SNDBUF, SO_RCVBUF, and by force
            if (name >= 32 && (rights & 1) == 0) return -1;
            uint32_t n = static_cast<uint32_t>(v);
            if (name >= 32) n = v < 0 ? 0 : n < INT32_MAX / 2 ? n : INT32_MAX / 2;
            else if (n > kChannelMostRoom) n = kChannelMostRoom;
            const bool out = name == 7 || name == 32;
            const uint32_t least = out ? 4608 : 2304;
            __atomic_store_n(out ? &c.room : &c.in_room, 2 * n > least ? 2 * n : least, __ATOMIC_RELEASE);
            room = out && roomy(look(c.used), c.room);
            if (room) __atomic_add_fetch(&c.went, 1, __ATOMIC_RELEASE);
            break;
        }
        case 12: // SO_PRIORITY
            if ((v < 0 || v > 6) && (rights & 3) == 0) return -1;
            c.priority = static_cast<uint32_t>(v);
            break;
        case 14: break; // SO_BSDCOMPAT
        case 18: __atomic_store_n(&c.low_water, v < 0 ? INT32_MAX : v == 0 ? 1 : v, __ATOMIC_RELEASE); break;
        case 29: case 35: case 63: case 64: __atomic_store_n(&c.stamps, static_cast<uint8_t>(v != 0 ? name : 0), __ATOMIC_RELEASE); break;
        case 36: // SO_MARK
            if ((rights & 3) == 0) return -1;
            c.mark = static_cast<uint32_t>(v);
            break;
        case 60: return -95; // SO_ZEROCOPY
        default: return -92;
        }
    }
    if (room) (void)item_ring(Thing::channel, idx, kHearOut);
    return 0;
}
int64_t inc_get(int idx, int level, int name, uint8_t *value, uint32_t len) {
    if (level != 1) return -95;
    INChannel &c = channel(idx);
    const Guard lock(c.lock);
    int32_t v[2] = {0, 0};
    uint32_t n = 4;
    switch (name) {
    case 1: case 2: case 5: case 6: case 9: case 10: case 11: case 15: case 16: case 34: case 40: case 43: v[0] = static_cast<int32_t>(c.on >> name & 1); break;
    case 7: v[0] = static_cast<int32_t>(c.room); break;
    case 8: v[0] = static_cast<int32_t>(c.in_room); break;
    case 12: v[0] = static_cast<int32_t>(c.priority); break;
    case 13:
        v[0] = static_cast<int32_t>(c.on >> name & 1);
        v[1] = c.linger;
        n = 8;
        break;
    case 14: break;
    case 18: v[0] = c.low_water; break;
    case 19: v[0] = 1; break; // SO_SNDLOWAT
    case 29: case 35: case 63: case 64: v[0] = c.stamps == name; break;
    case 36: v[0] = static_cast<int32_t>(c.mark); break;
    case 42: v[0] = look(c.peek_at); break;
    case 57: { // SO_COOKIE
        if (len < 8) return -22;
        const uint64_t cookie = static_cast<uint64_t>(c.serial) << 18 | static_cast<uint32_t>(c.number);
        __builtin_memcpy(v, &cookie, 8);
        n = 8;
        break;
    }
    case 60: return -95;
    default: return -92;
    }
    if (n > len) n = len;
    __builtin_memcpy(value, v, n);
    return n;
}

int inc_next(int from) {
    const Guard places(g_places_lock);
    return g_channels.next(from);
}
bool inc_look(int idx, int net_ns, ChannelSeen *s) {
    INChannel *const c = g_channels.at(idx);
    if (c == nullptr) return false;
    const Guard lock(c->lock);
    if (c->kind == Kind::none || c->dead || (net_ns >= 0 && c->net_ns != net_ns)) return false;
    *s = {};
    s->holds = look(c->holds);
    s->fds = c->fds;
    for (const INChannel *w = c->wait_first; w != nullptr; w = w->wait_next) s->fds += w->fds;
    s->listening = c->state == State::listening;
    s->connected = c->to != nullptr;
    s->opened = c->opened;
    s->type = static_cast<uint8_t>(c->kind);
    s->path_len = name_of(*c, s->path);
    return true;
}
void inc_report() {
    district::writeln("Imaginary Number Channels:");
    bool any = false;
    ChannelSeen s;
    for (int i = inc_next(0); i >= 0; i = inc_next(i + 1)) {
        if (!inc_look(i, -1, &s)) continue;
        any = true;
        district::write("  [");
        district::dec(static_cast<uint64_t>(i));
        district::write(s.type == 1 ? "] stream " : s.type == 5 ? "] seqpacket " : "] dgram ");
        district::write(s.listening ? "LISTEN" : s.connected ? "CONNECTED" : s.path_len != 0 ? "BOUND" : "CLOSED");
        district::write(" holds=");
        district::dec(s.holds);
        if (s.path_len != 0) district::write(" path=");
        for (uint32_t k = 0; k < s.path_len; ++k) district::putc(s.path[k] != 0 ? s.path[k] : '@');
        district::writeln("");
    }
    if (!any) district::writeln("  (none)");
}

} // namespace index
