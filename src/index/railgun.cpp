#include "index/railgun.hpp"

#include "arch/aarch64/cpu.hpp"
#include "drivers/misaka_mail.hpp"
#include "index/aim_stalker.hpp"
#include "index/antenna.hpp"
#include "index/anti_skill.hpp"
#include "index/book_of_the_law.hpp"
#include "index/dark_matter.hpp"
#include "index/dhcp.hpp"
#include "index/esper.hpp"
#include "index/goalkeeper.hpp"
#include "index/linux_abi.hpp"
#include "index/queens_fleet.hpp"
#include "index/teleport.hpp"
#include "index/tree_diagram.hpp"
#include "index/item.hpp"
#include "index/spool.hpp"

namespace index {

Link *g_links = nullptr;
Link *g_card = nullptr;
LinkAddr *g_link_addrs = nullptr;
NetRoute *g_routes = nullptr;
uint32_t g_ways_version = 1;
NetCounts g_net_counts;
Addr g_name_server = kAny4;

namespace {

AntiSkill g_net_lock;
uint64_t g_hz = 1000000; // the counter's

// ---- the marks and the clock ----------------------------------------------------

constexpr uint64_t kNever = UINT64_MAX;

Due **g_dues = nullptr; // a heap: none is due before the one above it
uint32_t g_due_count = 0, g_due_room = 0, g_due_owners = 0;
uint64_t g_due_next = kNever, g_due_told = kNever;

Antenna *g_todo = nullptr, **g_todo_end = &g_todo;
Antenna *g_news = nullptr, **g_news_end = &g_news;
Antenna *g_gone = nullptr;
uint64_t g_keeper_news[64], g_keeper_words = 0; // for each a bit, and for each word of those with one

void due_first() { __atomic_store_n(&g_due_next, g_due_count != 0 ? g_dues[0]->when : kNever, __ATOMIC_RELEASE); }

// `d` goes to `at`, or as far up or down from there as it has to.
void due_settle(uint32_t at, Due *d) {
    const auto lie = [](uint32_t i, Due *x) { g_dues[i] = x; x->place = i + 1; };
    for (; at != 0 && g_dues[(at - 1) / 2]->when > d->when; at = (at - 1) / 2) lie(at, g_dues[(at - 1) / 2]);
    for (;;) {
        uint32_t child = 2 * at + 1;
        if (child + 1 < g_due_count && g_dues[child + 1]->when < g_dues[child]->when) ++child;
        if (child >= g_due_count || g_dues[child]->when >= d->when) break;
        lie(at, g_dues[child]);
        at = child;
    }
    lie(at, d);
}

// What was marked, until nothing is or it is time to let others have the lock: true.
bool work_off() {
    while (g_todo != nullptr) {
        if (g_net_fund.moved > kNetBreath) return true;
        Antenna *a = g_todo;
        g_todo = a->todo_next;
        if (g_todo == nullptr) g_todo_end = &g_todo;
        a->todo = false;
        if (!a->gone) queens_output(*a);
    }
    return false;
}

} // namespace

bool net_due_room() {
    if (g_due_owners == g_due_room) {
        const uint32_t room = g_due_room != 0 ? 2 * g_due_room : 256;
        auto **more = static_cast<Due **>(dark_matter_alloc(room * sizeof(Due *)));
        if (more == nullptr) return false;
        __builtin_memcpy(more, g_dues, g_due_count * sizeof(Due *));
        dark_matter_free(g_dues);
        g_dues = more;
        g_due_room = room;
    }
    ++g_due_owners;
    return true;
}
void net_due_gone(Due &d) {
    net_not_due(d);
    --g_due_owners;
}
void net_due(Due &d, uint64_t when) {
    if (d.place != 0 && d.when <= when) return;
    d.when = when;
    due_settle(d.place != 0 ? d.place - 1 : g_due_count++, &d);
    due_first();
}
void net_not_due(Due &d) {
    if (d.place == 0) return;
    const uint32_t at = d.place - 1;
    Due *last = g_dues[--g_due_count];
    d.place = 0;
    if (last != &d) due_settle(at, last);
    due_first();
}
uint64_t net_next_due() { return __atomic_load_n(&g_due_next, __ATOMIC_ACQUIRE); }

void net_todo(Antenna &a) {
    if (a.todo || a.gone) return;
    a.todo = true;
    a.todo_next = nullptr;
    *g_todo_end = &a;
    g_todo_end = &a.todo_next;
}
void net_news(Antenna &a, uint8_t what) {
    if ((what & (kNewsIn | kNewsAccept)) != 0) ++a.in_events;
    if ((what & kNewsOut) != 0) ++a.out_events;
    if (a.news == 0) {
        a.news_next = nullptr;
        *g_news_end = &a;
        g_news_end = &a.news_next;
    }
    a.news |= what;
}
void net_keeper_news(int number) {
    const uint32_t word = static_cast<uint32_t>(number) / 64 % 64;
    g_keeper_news[word] |= 1ull << (number % 64);
    g_keeper_words |= 1ull << word;
}
void net_free(Antenna &a) {
    a.gone_next = g_gone;
    g_gone = &a;
}

uint64_t net_now() { return arch::counter(); }
uint64_t net_span(uint64_t ms) { return g_hz * ms / 1000; }
uint64_t net_us(uint64_t counts) { return counts / g_hz * 1000000 + counts % g_hz * 1000000 / g_hz; }

uint64_t net_secret(const uint64_t *words, uint32_t n) {
    static uint64_t key[2];
    static bool ready = false;
    if (!__atomic_load_n(&ready, __ATOMIC_ACQUIRE)) { // (at boot: railgun_begin())
        law_random(key, sizeof key);
        __atomic_store_n(&ready, true, __ATOMIC_RELEASE);
    }
    uint64_t v0 = key[0] ^ 0x736f6d6570736575ull, v1 = key[1] ^ 0x646f72616e646f6dull,
             v2 = key[0] ^ 0x6c7967656e657261ull, v3 = key[1] ^ 0x7465646279746573ull;
    const auto turn = [](uint64_t x, int by) { return x << by | x >> (64 - by); };
    const auto rounds = [&](int times) {
        for (; times != 0; --times) {
            v0 += v1; v1 = turn(v1, 13) ^ v0; v0 = turn(v0, 32);
            v2 += v3; v3 = turn(v3, 16) ^ v2;
            v0 += v3; v3 = turn(v3, 21) ^ v0;
            v2 += v1; v1 = turn(v1, 17) ^ v2; v2 = turn(v2, 32);
        }
    };
    for (uint32_t i = 0; i <= n; ++i) {
        const uint64_t m = i < n ? words[i] : static_cast<uint64_t>(n) << 59; // (its length in bytes is the top one)
        v3 ^= m;
        rounds(2);
        v0 ^= m;
    }
    v2 ^= 0xff;
    rounds(4);
    return v0 ^ v1 ^ v2 ^ v3;
}
uint32_t net_random() {
    static uint64_t count = 0;
    const uint64_t word = __atomic_add_fetch(&count, 1, __ATOMIC_RELAXED), r = net_secret(&word, 1);
    return static_cast<uint32_t>(r ^ r >> 32);
}

NetSection::NetSection() : daif_(anti_skill_lock_irqsave(g_net_lock)) { g_net_fund.moved = 0; }

void NetSection::leave() {
    if (!in_) return;
    in_ = false;
    for (bool more = true; more;) {
        more = work_off();
        drivers::misaka_mail_ring();
        struct { int number; uint8_t what; } news[32];
        uint32_t n = 0;
        while (n < 32 && g_news != nullptr) {
            Antenna *a = g_news;
            g_news = a->news_next;
            if (g_news == nullptr) g_news_end = &g_news;
            if (!a->gone && a->number >= 0) news[n++] = {a->number, a->news};
            a->news = 0;
        }
        more = more || g_news != nullptr;
        while (!more && g_gone != nullptr) { // nothing has a mark any more
            Antenna *a = g_gone;
            g_gone = a->gone_next;
            half_page_free(a);
        }
        int keepers[16];
        uint32_t kept = 0;
        while (kept < 16 && g_keeper_words != 0) {
            const int word = __builtin_ctzll(g_keeper_words);
            uint64_t &bits = g_keeper_news[word];
            keepers[kept++] = word * 64 + __builtin_ctzll(bits);
            bits &= bits - 1;
            if (bits == 0) g_keeper_words &= g_keeper_words - 1;
        }
        more = more || g_keeper_words != 0;
        const uint64_t due = net_next_due();
        const bool tell = due < g_due_told;
        g_due_told = due;
        anti_skill_unlock(g_net_lock);
        const auto antenna = [&](uint32_t i) { return bell_of(Thing::antenna, static_cast<uint32_t>(news[i].number)); };
        const auto keeper = [&](uint32_t i) { return bell_of(Thing::keeper, static_cast<uint32_t>(keepers[i])); };
        item_barrier();
        bool heard = tell;
        for (uint32_t i = 0; i < n && !heard; ++i) heard = item_heard(antenna(i));
        for (uint32_t i = 0; i < kept && !heard; ++i) heard = item_heard(keeper(i));
        if (heard) {
            int woken = 0;
            anti_skill_lock(g_esper_lock);
            for (uint32_t i = 0; i < n; ++i) {
                const uint8_t is = news[i].what;
                const bool end = (is & kNewsEnd) != 0 || (is & (kNewsIn | kNewsOut)) == (kNewsIn | kNewsOut);
                woken += item_ring_locked(antenna(i), ((is & (kNewsIn | kNewsAccept)) != 0 ? kHearIn : 0u) |
                                                          ((is & kNewsOut) != 0 ? kHearOut : 0u) | (end ? kHearEnd | kHearPri : 0u));
            }
            for (uint32_t i = 0; i < kept; ++i) woken += item_ring_locked(keeper(i), kHearIn | kHearEnd);
            if (tell) esper_deadline_armed_locked(due);
            anti_skill_unlock(g_esper_lock);
            if (woken != 0) esper_kick_secondaries();
        }
        if (more) {
            anti_skill_lock(g_net_lock);
            g_net_fund.moved = 0;
        }
    }
    arch::write_daif(daif_);
}

NetLook::NetLook() : daif_(anti_skill_lock_irqsave(g_net_lock)) {}
NetLook::~NetLook() { anti_skill_unlock_irqrestore(g_net_lock, daif_); }

void net_beat() {
    for (uint32_t round = 0; round < 16; ++round) {
        if (net_now() < net_next_due() && !drivers::misaka_mail_stirs()) break;
        NetSection section;
        Letter *l;
        for (uint32_t n = 0; n < 64 && (l = drivers::misaka_mail_take()) != nullptr; ++n) railgun_wire(g_card, l);
        const uint64_t now = net_now();
        for (uint32_t n = 0; n < 64 && g_due_count != 0 && g_dues[0]->when <= now; ++n) {
            Due *d = g_dues[0];
            net_not_due(*d);
            d->run(d);
        }
    }
    dhcp_tell();
}

// ---- memory ------------------------------------------------------------------------

namespace {

struct Half {
    Half *next, *prev;
    uint64_t magic;
};
AntiSkill g_half_lock;
Half *g_halves = nullptr;
uint32_t g_half_count = 0;
constexpr uint32_t kHalfKeep = 128; // free ones that are kept, although their other half is free as well

void half_put(Half *h) {
    h->next = g_halves;
    h->prev = nullptr;
    h->magic = kHalfFree;
    if (g_halves != nullptr) g_halves->prev = h;
    g_halves = h;
    ++g_half_count;
}
void half_out(Half *h) {
    (h->prev != nullptr ? h->prev->next : g_halves) = h->next;
    if (h->next != nullptr) h->next->prev = h->prev;
    h->magic = 0;
    --g_half_count;
}

} // namespace

void *half_page_new() {
    const uint64_t flags = anti_skill_lock_irqsave(g_half_lock);
    if (g_halves == nullptr) {
        const uint64_t page = tree_diagram_alloc_page();
        for (uint32_t i = 0; page != 0 && i < 2; ++i)
            half_put(reinterpret_cast<Half *>(teleport_high_alias(page) + (1 - i) * kHalfPage));
    }
    Half *h = g_halves;
    if (h != nullptr) half_out(h);
    anti_skill_unlock_irqrestore(g_half_lock, flags);
    return h;
}
void half_page_free(void *p) {
    if (p == nullptr) return;
    const auto at = reinterpret_cast<uint64_t>(p);
    auto *other = reinterpret_cast<Half *>(at ^ kHalfPage);
    const uint64_t flags = anti_skill_lock_irqsave(g_half_lock);
    if (g_half_count >= kHalfKeep && other->magic == kHalfFree) {
        half_out(other);
        tree_diagram_free_page((at & ~static_cast<uint64_t>(2 * kHalfPage - 1)) & ~kHighHalfBase);
    } else {
        half_put(reinterpret_cast<Half *>(p));
    }
    anti_skill_unlock_irqrestore(g_half_lock, flags);
}

Letter *letter_new(uint32_t room) {
    room = room <= kLetterRoom ? kLetterRoom : (room + 7) & ~7u;
    auto *l = static_cast<Letter *>(room == kLetterRoom ? half_page_new() : dark_matter_alloc(sizeof(Letter) + room));
    if (l != nullptr) *l = {nullptr, nullptr, room, 0, 0, 0};
    return l;
}
void letter_free(Letter *l) {
    if (l == nullptr) return;
    if (l->owner != nullptr) antenna_letter_back(*l->owner, l->cost);
    if (l->room == kLetterRoom) half_page_free(l);
    else dark_matter_free(l);
}

// ---- sums --------------------------------------------------------------------------

uint32_t net_sum(const void *data, uint32_t len, uint32_t sum) {
    typedef uint64_t __attribute__((may_alias)) Eight;
    typedef uint16_t __attribute__((may_alias)) Two;
    const auto *p = static_cast<const uint8_t *>(data);
    const auto at = [&] { return reinterpret_cast<uint64_t>(p); };
    const auto fold = [](uint64_t x) {
        x = (x & 0xffffffffu) + (x >> 32);
        x = (x & 0xffff) + (x >> 16 & 0xffff) + (x >> 32);
        x = (x & 0xffff) + (x >> 16);
        return static_cast<uint32_t>((x & 0xffff) + (x >> 16));
    };
    uint64_t total = 0;
    const bool odd = (at() & 1) != 0 && len != 0;
    if (odd) {
        total = static_cast<uint64_t>(*p++) << 8;
        --len;
    }
    for (; len >= 2 && (at() & 7) != 0; p += 2, len -= 2) total += *reinterpret_cast<const Two *>(p);
    for (; len >= 32; p += 32, len -= 32) {
        const auto *w = reinterpret_cast<const Eight *>(p);
        const uint64_t a = w[0], b = w[1], c = w[2], d = w[3];
        total += (a & 0xffffffffu) + (a >> 32) + (b & 0xffffffffu) + (b >> 32) +
                 (c & 0xffffffffu) + (c >> 32) + (d & 0xffffffffu) + (d >> 32);
    }
    for (; len >= 2; p += 2, len -= 2) total += *reinterpret_cast<const Two *>(p);
    if (len != 0) total += *p;
    uint32_t r = fold(total);
    if (odd) r = (r << 8 | r >> 8) & 0xffff; // (each byte stood in the other half of its word)
    return fold(static_cast<uint64_t>(r) + sum);
}
uint16_t net_check(uint32_t sum) {
    sum = (sum & 0xffff) + (sum >> 16);
    return static_cast<uint16_t>(~(sum + (sum >> 16)));
}
uint32_t net_pseudo(const Addr &from, const Addr &to, uint8_t protocol, uint32_t len) {
    const uint8_t tail[4] = {0, protocol, static_cast<uint8_t>(len >> 8), static_cast<uint8_t>(len)};
    const uint32_t skip = from.v4() ? 12 : 0;
    return net_sum(tail, 4, net_sum(to.b + skip, 16 - skip, net_sum(from.b + skip, 16 - skip, 0)));
}

bool addr_under(const Addr &a, const Addr &net, uint32_t prefix) {
    const uint32_t bytes = prefix / 8, bits = prefix % 8;
    if (__builtin_memcmp(a.b, net.b, bytes) != 0) return false;
    return bits == 0 || ((a.b[bytes] ^ net.b[bytes]) & (0xff00 >> bits) & 0xff) == 0;
}
static Addr net_of(const Addr &a, uint32_t prefix, bool ones = false) {
    Addr r = a;
    for (uint32_t i = 0; i < 16; ++i) {
        const uint32_t kept = prefix >= 8 * (i + 1) ? 8 : prefix > 8 * i ? prefix - 8 * i : 0;
        const auto rest = static_cast<uint8_t>(0xff >> kept);
        r.b[i] = static_cast<uint8_t>(ones ? a.b[i] | rest : a.b[i] & ~rest);
    }
    return r;
}

// ---- links, addresses, routes --------------------------------------------------------

namespace {

bool everybody_in(const LinkAddr &a, const Addr &to) { // is that the address of all in the net?
    if (!a.broadcast.any() && a.broadcast == to) return true;
    return a.ip.v4() && to.v4() && a.prefix < 127 && to == net_of(a.ip, a.prefix, true);
}

template <class T> void append(T *&list, T *x) {
    T **at = &list;
    while (*at != nullptr) at = &(*at)->next;
    x->next = nullptr;
    *at = x;
    ++g_ways_version;
}
// Whoever `which` says yes to is taken out and freed. How many there were.
template <class T, class F> uint32_t cut(T *&list, F which) {
    uint32_t n = 0;
    for (T **at = &list; *at != nullptr;) {
        T *x = *at;
        if (!which(*x)) { at = &x->next; continue; }
        *at = x->next;
        dark_matter_free(x);
        ++n;
    }
    if (n != 0) ++g_ways_version;
    return n;
}
// What ways_ready() has put aside: each can become any of the three.
struct Aside { Aside *next; };
Aside *g_aside = nullptr;
uint32_t g_asides = 0;
constexpr uint64_t kAside = sizeof(Link) > sizeof(NetRoute) ? sizeof(Link) : sizeof(NetRoute);
static_assert(sizeof(LinkAddr) <= kAside);
template <class T> T *made(const T &like) {
    static_assert(sizeof(T) <= kAside);
    auto *x = static_cast<T *>(dark_matter_alloc(sizeof(T)));
    if (x == nullptr && g_aside != nullptr) {
        x = reinterpret_cast<T *>(g_aside);
        g_aside = g_aside->next;
        --g_asides;
    }
    if (x != nullptr) *x = like;
    return x;
}

// The way to the others of the net that an address is in. (Not while the link is down.)
void route_beside(const LinkAddr &a) {
    if (!a.link->up || a.second || a.prefix == 128 || a.link->kind == LinkKind::loop) return;
    const NetRoute r = {nullptr, a.link->ns, net_of(a.ip, a.prefix), a.prefix, kAny4, a.link, a.ip, 0, 253, 2, 1};
    if (NetRoute *x = made(r)) {
        append(g_routes, x);
        goalkeeper_route(*x, false);
    }
}

} // namespace

bool ways_ready() {
    uint32_t most = 8; // (goalkeeper_pair(): two loopbacks, a pair, their addresses and the ways to them)
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) ++most; // (a link that is turned on again gets the ways beside each)
    while (g_asides < most) {
        auto *x = static_cast<Aside *>(dark_matter_alloc(kAside));
        if (x == nullptr) return false;
        *x = {g_aside};
        g_aside = x;
        ++g_asides;
    }
    return true;
}

Link *link_numbered(int ns, uint32_t index) {
    for (Link *l = g_links; l != nullptr; l = l->next) if (l->ns == ns && l->index == index) return l;
    return nullptr;
}
Link *link_named(int ns, const char *name) {
    for (Link *l = g_links; l != nullptr; l = l->next) if (l->ns == ns && __builtin_strncmp(l->name, name, sizeof l->name) == 0) return l;
    return nullptr;
}
// A new one each time: a socket may still be bound to one that is gone, or be in a group on it.
static uint32_t link_next_index(int ns, LinkKind kind) {
    static uint32_t last = 1;
    if (kind == LinkKind::loop) return 1;
    do if (++last < 2) last = 2;
    while (link_numbered(ns, last) != nullptr);
    return last;
}
Link *link_make(int ns, LinkKind kind, const char *name, uint32_t mtu) {
    Link like = {};
    like.kind = kind;
    like.ns = ns;
    like.index = link_next_index(ns, kind);
    like.mtu = mtu;
    for (uint32_t i = 0; i + 1 < sizeof like.name && name[i] != 0; ++i) like.name[i] = name[i];
    if (kind == LinkKind::pair) {
        const uint32_t r = net_random(), s = net_random();
        for (uint32_t i = 0; i < 6; ++i) like.mac[i] = static_cast<uint8_t>((i < 4 ? r : s) >> (8 * (i % 4)));
        like.mac[0] = static_cast<uint8_t>((like.mac[0] & 0xfc) | 2); // one that nobody was given
    }
    Link *l = made(like);
    if (l != nullptr) append(g_links, l);
    return l;
}
Link *link_loop(int ns) {
    Link *l = link_numbered(ns, 1);
    if (l != nullptr) return l;
    l = link_make(ns, LinkKind::loop, "lo", 65536);
    if (l != nullptr && ns == 0) link_set_up(l, true);
    return l;
}
void link_remove(Link *l) {
    Link *peer = l->peer;
    stalker_forget(l);
    cut(g_routes, [&](const NetRoute &r) { return r.link == l; });
    cut(g_link_addrs, [&](const LinkAddr &a) { return a.link == l; });
    if (peer != nullptr) peer->peer = nullptr;
    cut(g_links, [&](const Link &x) { return &x == l; });
    if (peer != nullptr) link_remove(peer);
}
void link_move(Link *l, int ns) {
    if (l->ns == ns) return;
    link_set_up(l, false);
    cut(g_link_addrs, [&](const LinkAddr &a) { return a.link == l; });
    if (link_numbered(ns, l->index) != nullptr) l->index = link_next_index(ns, l->kind);
    l->ns = ns;
    ++g_ways_version;
}
void link_set_up(Link *l, bool up) {
    if (l->up == up) return;
    l->up = up;
    ++g_ways_version;
    if (!up) {
        stalker_forget(l);
        cut(g_routes, [&](const NetRoute &r) { return r.link == l; });
        return;
    }
    if (l->kind == LinkKind::loop) {
        bool any = false;
        for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) any = any || a->link == l;
        if (any) return;
        (void)link_address(l, kLoop4, 96 + 8, kAny4, 254, false);
        (void)link_address(l, kLoop6, 128, kAny4, 254, false);
        return;
    }
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) if (a->link == l) route_beside(*a);
    stalker_look();
}
static bool beside(const LinkAddr &a, const LinkAddr &b) { // of the same net on the same link
    return a.link == b.link && a.prefix == b.prefix && a.ip.v4() == b.ip.v4() && addr_under(a.ip, b.ip, b.prefix);
}
int64_t link_address(Link *l, const Addr &ip, uint32_t prefix, const Addr &broadcast, uint32_t scope, bool leased) {
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next)
        if (a->link == l && a->ip == ip && a->prefix == prefix) return -17; // -EEXIST
    LinkAddr like = {nullptr, l, ip, broadcast, static_cast<uint8_t>(prefix), static_cast<uint8_t>(scope), leased, false, {}};
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) like.second = like.second || beside(*a, like);
    __builtin_memcpy(like.label, l->name, sizeof like.label);
    LinkAddr *a = made(like);
    if (a == nullptr) return -12;
    append(g_link_addrs, a);
    route_beside(*a);
    if (l->kind == LinkKind::card && l->up) stalker_announce(l, ip);
    stalker_look();
    return 0;
}
int64_t link_address_gone(Link *l, const Addr &ip, uint32_t prefix) {
    LinkAddr was = {};
    if (cut(g_link_addrs, [&](const LinkAddr &a) {
        if (was.link != nullptr || a.link != l || !(a.ip == ip) || (a.prefix != prefix && prefix != 0)) return false;
        was = a;
        return true;
    }) == 0) return -99; // -EADDRNOTAVAIL
    const bool still = railgun_local(l->ns, ip);
    cut(g_routes, [&](const NetRoute &r) {
        if (r.ns != l->ns || !(r.source == ip)) return false;
        const bool its_own = r.link == l && r.proto == 2 && r.prefix == was.prefix; // the way to its net
        if (its_own) goalkeeper_route(r, true);
        return its_own || !still;
    });
    bool last = ip.v4();
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) last = last && !(a->link == l && a->ip.v4());
    if (last) { // it does not speak IPv4 any more (Linux fib_disable_ip(): nobody is told)
        cut(g_routes, [&](const NetRoute &r) { return r.link == l && r.to.v4(); });
        return 0;
    }
    if (was.second) return 0;
    for (LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) { // the next one takes its place
        if (!beside(*a, was)) continue;
        a->second = false;
        route_beside(*a);
        break;
    }
    return 0;
}

int64_t route_add(const NetRoute &r, bool replace, bool create, bool exclusive) {
    const auto same = [&](const NetRoute &x) { return x.ns == r.ns && x.prefix == r.prefix && x.to == r.to && x.metric == r.metric; };
    bool there = false;
    for (const NetRoute *x = g_routes; x != nullptr; x = x->next) {
        if (!same(*x)) continue;
        there = true;
        if (exclusive) return -17;
        if (!replace && x->link == r.link && x->via == r.via) return -17;
    }
    if (!there && !create) return -2; // -ENOENT
    NetRoute *x = made(r);
    if (x == nullptr) return -12;
    if (replace) cut(g_routes, same);
    append(g_routes, x);
    return 0;
}
int64_t route_gone(const NetRoute &r, NetRoute *was) {
    bool done = false;
    const uint32_t n = cut(g_routes, [&](const NetRoute &x) {
        if (done || x.ns != r.ns || x.prefix != r.prefix || !(x.to == r.to) || (r.link != nullptr && x.link != r.link) ||
            (!r.via.any() && !(x.via == r.via)) || (r.metric != 0 && x.metric != r.metric)) return false;
        *was = x;
        return done = true;
    });
    return n != 0 ? 0 : -3; // -ESRCH
}

namespace {

// The address by which `ip` is one of ours: itself, or one of a loopback whose whole net is this
// machine then (Linux makes that route RTN_LOCAL: 127.0.0.1/8 is why all of 127.x is here).
const LinkAddr *mine(int ns, const Addr &ip) {
    const LinkAddr *net = nullptr;
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) {
        if (a->link->ns != ns) continue;
        if (a->ip == ip) return a;
        if (net == nullptr && a->link->kind == LinkKind::loop && a->link->up && ip.v4() && a->ip.v4() &&
            addr_under(ip, a->ip, a->prefix) && !everybody_in(*a, ip)) net = a;
    }
    return net;
}

} // namespace

bool railgun_local(int ns, const Addr &ip) { return mine(ns, ip) != nullptr; }

namespace {

// The address to come from over this link, for somebody at `to`.
Addr source_on(const Link *l, const Addr &to, const Addr &via) {
    const LinkAddr *best = nullptr;
    const Addr &beside = via.any() ? to : via;
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) {
        if (a->link->ns != l->ns || a->ip.v4() != to.v4() || a->scope == 254) continue;
        const auto rank = [&](const LinkAddr &x) { return (x.link == l ? 2 : 0) + (addr_under(beside, x.ip, x.prefix) ? 1 : 0); };
        if (best == nullptr || rank(*a) > rank(*best)) best = a;
    }
    return best != nullptr ? best->ip : to.v4() ? kAny4 : kAny6;
}

struct Narrow { Addr to; uint32_t mtu; uint64_t until; }; // (RFC 1191) somewhere on this way it is narrower
Narrow g_narrow[16];

// Who has asked 10.0.2.3 and was sent on, by its port.
struct Asked { uint8_t protocol; uint16_t port; uint64_t when; };
Asked g_asked[32];
void asked(bool moved, uint8_t protocol, uint16_t port) {
    Asked *a = &g_asked[0];
    for (Asked &x : g_asked) {
        if (x.when != 0 && x.protocol == protocol && x.port == port) { a = &x; break; }
        if (x.when < a->when) a = &x;
    }
    const bool there = a->when != 0 && a->protocol == protocol && a->port == port;
    if (moved) *a = {protocol, port, net_now()};
    else if (there) a->when = 0; // (now the same port asks the other one by its own name)
}
constexpr Addr kOldServer = addr4(10, 0, 2, 3);
// The one that whoever has `port` here takes `from` for.
Addr asked_for(const End &from, uint8_t protocol, uint16_t port) {
    if (from.port == 53 && from.ip == g_name_server)
        for (const Asked &a : g_asked) if (a.when != 0 && a.protocol == protocol && a.port == port) return kOldServer;
    return from.ip;
}
bool server_moved(int ns) {
    if (ns != 0 || g_name_server.any() || g_name_server == kOldServer) return false;
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next)
        if (a->link->ns == ns && addr_under(kOldServer, a->ip, a->prefix)) return false;
    return true;
}

} // namespace

void net_name_server(const Addr &server) {
    g_name_server = server;
    ++g_ways_version;
}

int64_t railgun_way(int ns, const Addr &given, const Addr &from, uint32_t out, Way *way) {
    const Addr to = !given.any() ? given : given.v4() ? kLoop4 : kLoop6; // (Linux: nobody in particular is here)
    *way = {};
    way->ns = ns;
    way->to = to;
    way->source = from;
    if (!from.any() && (from.v4() != to.v4() || !railgun_local(ns, from))) return -101; // (there is no way from the one to the other)
    Link *only = out != 0 ? link_numbered(ns, out) : nullptr;
    if (out != 0 && only == nullptr) return -19; // -ENODEV
    if (const LinkAddr *here = mine(ns, to)) {
        Link *lo = link_loop(ns);
        if (lo == nullptr || !lo->up) return -101;
        way->link = lo;
        way->local = true;
        way->next = to;
        way->mtu = lo->mtu;
        if (from.any()) way->source = here->ip;
        return 0;
    }
    way->multicast = to.multicast();
    way->broadcast = to.everybody();
    // To many at once: by the link that the source is on, if nobody has said another one.
    if (only == nullptr && !from.any() && (way->broadcast || way->multicast))
        if (const LinkAddr *a = mine(ns, from)) only = a->link;
    if (only != nullptr && !only->up) return -101;
    if (way->broadcast || (way->multicast && only != nullptr)) {
        for (Link *l = g_links; l != nullptr && way->link == nullptr; l = l->next)
            if (l->ns == ns && l->up && (only == nullptr ? l->kind != LinkKind::loop : l == only)) way->link = l;
        if (way->link == nullptr) return -101;
    } else {
        for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next)
            if (a->link->ns == ns && a->link->up && everybody_in(*a, to) && (only == nullptr || a->link == only)) {
                way->link = a->link;
                way->broadcast = true;
                if (from.any()) way->source = a->ip;
            }
    }
    if (way->link != nullptr) {
        way->next = to;
        if (way->source.any()) way->source = source_on(way->link, to, kAny4);
    } else if (to.loopback()) {
        return -101;
    } else {
        const NetRoute *best = nullptr;
        for (const NetRoute *r = g_routes; r != nullptr; r = r->next) {
            if (r->ns != ns || r->to.v4() != to.v4() || !addr_under(to, r->to, r->prefix) || (only != nullptr && r->link != only)) continue;
            if (best == nullptr || r->prefix > best->prefix || (r->prefix == best->prefix && r->metric < best->metric)) best = r;
        }
        if (best == nullptr) {
            if (only == nullptr) return -101;
            way->link = only; // (whoever says which way it goes is believed: everybody is on that link)
            way->next = to;
            if (from.any()) way->source = source_on(only, to, kAny4);
        } else {
            if (best->link == nullptr) return best->type == 7 ? -113 : best->type == 8 ? -13 : best->type == 6 ? -22 : -101;
            way->link = best->link;
            way->next = best->via.any() ? to : best->via;
            if (from.any()) way->source = !best->source.any() ? best->source : source_on(best->link, to, best->via);
        }
    }
    way->mtu = way->link->mtu;
    if (way->link->kind == LinkKind::loop) { // what leaves by this one comes in by it, and `to` is not here
        if (!way->broadcast && !way->multicast) return -113;
        way->local = true;
        return 0;
    }
    if (from.loopback()) return -22; // (nothing goes out with this address)
    if (!to.v4() && way->link->kind != LinkKind::pair) return -101; // (IPv6 does not go out into the world yet)
    if (way->link->kind == LinkKind::pair) {
        const Link *peer = way->link->peer;
        way->local = true;
        way->ns = peer->ns;
        way->nobody = !way->broadcast && !way->multicast && (!peer->up || !railgun_local(peer->ns, to));
    }
    const uint64_t now = net_now();
    for (const Narrow &n : g_narrow) if (n.until > now && n.to == to && n.mtu < way->mtu) way->mtu = n.mtu;
    return 0;
}
int64_t railgun_way_to(int ns, const End &to, const Addr &from, uint32_t out, Way *way) {
    const bool moved = to.port == 53 && to.ip == kOldServer && server_moved(ns);
    const int64_t r = railgun_way(ns, moved ? g_name_server : to.ip, from, out, way);
    way->moved = moved;
    return r;
}

// ---- going out --------------------------------------------------------------------------

namespace {

uint16_t g_id = 0;

// The header in front of what lies in the letter.
void put_head(Letter *l, const Addr &from, const Addr &to, const Sending &s, uint32_t part = 0) {
    const uint32_t len = l->len;
    if (from.v4()) {
        l->at -= 20;
        l->len += 20;
        uint8_t *h = l->begin();
        h[0] = 0x45;
        h[1] = s.tos;
        put16(h + 2, l->len);
        put16(h + 4, s.one_piece && part == 0 ? 0 : g_id);
        put16(h + 6, part | (s.one_piece ? 0x4000 : 0));
        h[8] = s.ttl;
        h[9] = s.protocol;
        put16(h + 10, 0);
        __builtin_memcpy(h + 12, from.ip4(), 4);
        __builtin_memcpy(h + 16, to.ip4(), 4);
        const uint16_t check = net_check(net_sum(h, 20, 0));
        __builtin_memcpy(h + 10, &check, 2);
        return;
    }
    l->at -= 40;
    l->len += 40;
    uint8_t *h = l->begin();
    put32(h, 6u << 28 | static_cast<uint32_t>(s.tos) << 20);
    put16(h + 4, len);
    h[6] = s.protocol;
    h[7] = s.ttl;
    __builtin_memcpy(h + 8, from.b, 16);
    __builtin_memcpy(h + 24, to.b, 16);
}

// In this machine. `back`: it is also for those where it comes from.
void ip4_whole(Link *link, Letter *l, bool wide);
void ip4_part(Link *link, Letter *l, bool wide);
void arrive(const Way &way, Letter *l, bool back = false, bool by_hand = false) {
    Link *in = way.link->kind == LinkKind::pair && !back ? way.link->peer : way.link;
    if (way.local && !back) {
        way.link->out.bytes += l->len; ++way.link->out.packets;
        if (!in->up) {
            ++way.link->out.dropped;
            return letter_free(l);
        }
        in->in.bytes += l->len; ++in->in.packets;
    }
    const uint8_t *h = l->begin();
    const bool wide = way.broadcast || way.multicast;
    if (by_hand) return (be16(h + 6) & 0x3fff) != 0 ? ip4_part(in, l, wide) : ip4_whole(in, l, wide); // (as from outside: anything may be in it)
    Packet p = {};
    p.link = in;
    p.ns = in->ns;
    p.wide = wide;
    p.head = h;
    p.letter = l;
    if (h[0] >> 4 == 4) {
        p.from = addr4(h + 12);
        p.to = addr4(h + 16);
        p.tos = h[1];
        p.ttl = h[8];
        p.protocol = h[9];
        p.head_len = (h[0] & 15u) * 4;
    } else {
        __builtin_memcpy(p.from.b, h + 8, 16);
        __builtin_memcpy(p.to.b, h + 24, 16);
        p.tos = static_cast<uint8_t>(be16(h) >> 4);
        p.ttl = h[7];
        p.protocol = h[6];
        p.head_len = 40;
    }
    p.data = h + p.head_len;
    p.len = l->len - p.head_len;
    railgun_input(p);
    letter_free(p.letter);
}

Letter *copy_of(const uint8_t *from, uint32_t len) {
    Letter *l = letter_new(kHeadRoom + len + kLetterTail);
    if (l == nullptr) return nullptr;
    l->at = kHeadRoom;
    l->len = len;
    __builtin_memcpy(l->begin(), from, len);
    return l;
}

} // namespace

int64_t railgun_send(const Way &way, const Sending &s, Letter *l) {
    ++g_net_counts.out;
    if (way.to == g_name_server && !s.whole && l->len >= 4 && (s.protocol == 6 || s.protocol == 17)) asked(way.moved, s.protocol, be16(l->begin()));
    if (!way.link->up) {
        letter_free(l);
        ++g_net_counts.out_dropped;
        return -100; // -ENETDOWN
    }
    if (s.whole) {
        uint8_t *h = l->begin();
        put16(h + 2, l->len);
        if (be16(h + 4) == 0) put16(h + 4, ++g_id);
        if (be32(h + 12) == 0) __builtin_memcpy(h + 12, s.from.ip4(), 4);
        put16(h + 10, 0);
        const uint16_t check = net_check(net_sum(h, (h[0] & 15u) * 4, 0));
        __builtin_memcpy(h + 10, &check, 2);
        if (l->len > way.mtu && way.link->kind != LinkKind::loop) {
            letter_free(l);
            return -90; // -EMSGSIZE
        }
    } else if (s.one_piece && l->len + (s.from.v4() ? 20 : 40) > way.mtu && way.link->kind != LinkKind::loop) {
        letter_free(l);
        ++g_net_counts.out_dropped;
        return -90;
    } else if (l->len + 20 > way.mtu && !way.local) { // in pieces (across a pair it goes whole: nobody sees the difference)
        ++g_id;
        ++g_net_counts.cut;
        const uint32_t step = (way.mtu - 20) & ~7u;
        for (uint32_t at = 0; at < l->len; at += step) {
            const uint32_t n = l->len - at < step ? l->len - at : step;
            Letter *part = copy_of(l->begin() + at, n);
            if (part == nullptr) {
                letter_free(l);
                return -12;
            }
            put_head(part, s.from, way.to, s, at / 8 | (at + n < l->len ? 0x2000 : 0));
            if (at + n == l->len) { // the last one takes the sender's room along
                part->owner = l->owner;
                part->cost = l->cost;
                l->owner = nullptr;
            }
            ++g_net_counts.parts_out;
            stalker_send(way, part);
        }
        letter_free(l);
        return 0;
    } else {
        ++g_id;
        put_head(l, s.from, way.to, s);
    }
    if (way.link->kind != LinkKind::loop) {
        if (way.broadcast || (way.multicast && !s.quiet)) { // those in here hear it as well
            if (Letter *again = copy_of(l->begin(), l->len)) arrive(way, again, true);
        }
        if (way.multicast && s.ttl == 0) { // ... and nobody else
            letter_free(l);
            return 0;
        }
    }
    if (way.local && !way.nobody) arrive(way, l, false, s.whole);
    else stalker_send(way, l);
    return 0;
}

void railgun_across(Link *link, Letter *l) {
    const uint8_t *h = l->begin();
    Way way;
    way.link = link;
    way.local = true;
    if (h[0] >> 4 == 4) way.to = addr4(h + 16);
    else __builtin_memcpy(way.to.b, h + 24, 16);
    if (railgun_local(link->peer->ns, way.to)) return arrive(way, l);
    ++link->peer->in.dropped; // (it is the gateway that is there, and it passes nothing on)
    letter_free(l);
}

// ---- coming in ---------------------------------------------------------------------------

namespace {

// A packet in parts, until all of them are there.
struct Puzzle {
    Puzzle *next;
    Link *link;
    Addr from, to;
    uint16_t id;
    uint8_t protocol;
    uint32_t have, whole;  // bytes; whole 0: the last one has not come
    Letter *parts;         // in order; `cost`: where it belongs
    Due due;
};
Puzzle *g_puzzles = nullptr;
uint32_t g_parts = 0;
constexpr uint32_t kPartsMost = 4 * 1024 * 1024 / kHalfPage; // (Linux ipfrag_high_thresh)

void puzzle_away(Puzzle *z) {
    for (Puzzle **at = &g_puzzles; *at != nullptr; at = &(*at)->next)
        if (*at == z) { *at = z->next; break; }
    while (z->parts != nullptr) {
        Letter *l = z->parts;
        z->parts = l->next;
        --g_parts;
        letter_free(l);
    }
    net_due_gone(z->due);
    dark_matter_free(z);
}

// The IP packet at the letter's beginning is whole and right: it goes to whom it is for.
void ip4_whole(Link *link, Letter *l, bool wide) {
    const uint8_t *h = l->begin();
    Packet p = {};
    p.link = link;
    p.ns = link->ns;
    p.from = addr4(h + 12);
    p.to = addr4(h + 16);
    p.protocol = h[9];
    p.ttl = h[8];
    p.tos = h[1];
    p.wide = wide;
    p.head = h;
    p.head_len = (h[0] & 15u) * 4;
    p.data = h + p.head_len;
    p.len = l->len - p.head_len;
    p.letter = l;
    const auto right = [&] { return net_check(net_sum(p.data, p.len, net_pseudo(p.from, p.to, p.protocol, p.len))) == 0; };
    bool good = true;
    if (p.protocol == 6) good = p.len >= 20 && right();
    if (p.protocol == 17) good = p.len >= 8 && be16(p.data + 4) >= 8 && be16(p.data + 4) <= p.len && (be16(p.data + 6) == 0 || right());
    if (!good) {
        ++g_net_counts.in_errors;
        if (p.protocol == 6) ++g_tcp_counts.bad;
    } else {
        if (p.protocol == 6 || p.protocol == 17) p.from = asked_for({p.from, be16(p.data)}, p.protocol, be16(p.data + 2));
        railgun_input(p);
    }
    letter_free(p.letter);
}

void puzzle_due(Due *d) {
    auto *z = reinterpret_cast<Puzzle *>(reinterpret_cast<uint8_t *>(d) - __builtin_offsetof(Puzzle, due));
    ++g_net_counts.parts_lost;
    if (z->parts != nullptr && z->parts->cost == 0) { // the first part is there: its sender is told
        const uint8_t *h = z->parts->begin();
        const uint32_t head = (h[0] & 15u) * 4;
        Packet p = {z->link, z->link->ns, z->from, z->to, z->protocol, h[8], h[1], false, h, head, h + head, z->parts->len - head, nullptr};
        railgun_refuse(p, 11, 1);
    }
    puzzle_away(z);
}

void ip4_part(Link *link, Letter *l, bool wide) { // takes the letter
    const uint8_t *h = l->begin();
    const uint32_t head = (h[0] & 15u) * 4, field = be16(h + 6), at = (field & 0x1fff) * 8, n = l->len - head;
    const bool more = (field & 0x2000) != 0;
    const Addr from = addr4(h + 12), to = addr4(h + 16);
    ++g_net_counts.parts_in;
    if (n == 0 || (more && n % 8 != 0) || at + n + head > 65535 || g_parts >= kPartsMost) return letter_free(l);
    Puzzle *z = g_puzzles;
    while (z != nullptr && !(z->link == link && z->id == be16(h + 4) && z->protocol == h[9] && z->from == from && z->to == to)) z = z->next;
    if (z == nullptr) {
        z = static_cast<Puzzle *>(dark_matter_alloc(sizeof(Puzzle)));
        if (z == nullptr || !net_due_room()) {
            dark_matter_free(z);
            return letter_free(l);
        }
        *z = {g_puzzles, link, from, to, be16(h + 4), h[9], 0, 0, nullptr, {puzzle_due}};
        g_puzzles = z;
        net_due(z->due, net_now() + net_span(30000));
    }
    Letter **place = &z->parts;
    while (*place != nullptr && (*place)->cost < at) place = &(*place)->next;
    const auto bytes = [](const Letter *x) { return x->len - (*(x->bytes() + x->at) & 15u) * 4; };
    const Letter *before = nullptr;
    for (const Letter *x = z->parts; x != *place; x = x->next) before = x;
    if (*place != nullptr && (*place)->cost == at && bytes(*place) == n) return letter_free(l); // twice the same
    // (Behind the last one there can be nothing: `whole` is what the room for all of them is made from.)
    if ((before != nullptr && before->cost + bytes(before) > at) || (*place != nullptr && (!more || at + n > (*place)->cost)) ||
        (z->whole != 0 && (at + n > z->whole || (!more && at + n != z->whole)))) { // they do not fit together (RFC 5722)
        ++g_net_counts.parts_lost;
        puzzle_away(z);
        return letter_free(l);
    }
    l->cost = at;
    l->next = *place;
    *place = l;
    ++g_parts;
    z->have += n;
    if (!more) z->whole = at + n;
    if (z->whole == 0 || z->have != z->whole) return;
    const uint32_t first = (z->parts->begin()[0] & 15u) * 4;
    Letter *all = letter_new(kHeadRoom + first + z->whole + kLetterTail);
    if (all != nullptr) {
        all->at = kHeadRoom;
        all->len = first + z->whole;
        __builtin_memcpy(all->begin(), z->parts->begin(), first);
        for (const Letter *x = z->parts; x != nullptr; x = x->next)
            __builtin_memcpy(all->begin() + first + x->cost, x->bytes() + x->at + (x->len - bytes(x)), bytes(x));
        put16(all->begin() + 2, all->len);
        put16(all->begin() + 6, 0);
        ++g_net_counts.whole_made;
    }
    puzzle_away(z);
    if (all != nullptr) ip4_whole(link, all, wide);
}

void ip4_in(Link *link, Letter *l) { // takes the letter
    ++g_net_counts.in;
    const uint8_t *h = l->begin();
    const uint32_t head = l->len >= 20 ? (h[0] & 15u) * 4 : 0, total = l->len >= 20 ? be16(h + 2) : 0;
    if (head < 20 || h[0] >> 4 != 4 || head > l->len || total < head || total > l->len || net_check(net_sum(h, head, 0)) != 0) {
        ++g_net_counts.in_errors;
        return letter_free(l);
    }
    l->len = total; // (a short frame is filled up)
    const Addr from = addr4(h + 12), to = addr4(h + 16);
    bool wide = to.everybody() || to.multicast();
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) wide = wide || (a->link == link && everybody_in(*a, to));
    if (from.multicast() || from.everybody() || from.loopback() || to.loopback() || railgun_local(link->ns, from) ||
        (!wide && !railgun_local(link->ns, to))) {
        ++g_net_counts.in_dropped;
        return letter_free(l);
    }
    if ((be16(h + 6) & 0x3fff) != 0) return ip4_part(link, l, wide);
    ip4_whole(link, l, wide);
}

// What an ICMP error quotes: the packet it is about, which was ours.
void refused(const Packet &p, uint8_t type, uint8_t code, uint32_t info, const uint8_t *quoted, uint32_t len) {
    const bool v4 = p.from.v4();
    uint32_t head = v4 ? (len >= 20 ? (quoted[0] & 15u) * 4 : 0) : 40;
    if (head < 20 || quoted[0] >> 4 != (v4 ? 4 : 6) || len < head + 8) return;
    End here, there;
    if (v4) {
        here.ip = addr4(quoted + 12);
        there.ip = addr4(quoted + 16);
    } else {
        __builtin_memcpy(here.ip.b, quoted + 8, 16);
        __builtin_memcpy(there.ip.b, quoted + 24, 16);
    }
    const uint8_t protocol = quoted[v4 ? 9 : 6];
    const uint8_t *data = quoted + head;
    if (protocol == 6 || protocol == 17) {
        here.port = be16(data);
        there.port = be16(data + 2);
        there.ip = asked_for(there, protocol, here.port);
    }
    // (Linux icmp_err_convert, icmpv6_err_convert)
    static const uint8_t kErrors[] = {101, 113, 92, 111, 90, 95, 101, 112, 64, 101, 113, 101, 113, 113, 113, 113};
    Setback why = {113, static_cast<uint8_t>(v4 ? 2 : 3), type, code, false, 0, p.from};
    if (v4 && type == 3 && code < sizeof kErrors) {
        why.error = kErrors[code];
        why.hard = (0xe7cc >> code & 1) != 0; // (not 0, 1, 4, 5, 11, 12)
        if (code == 4) {
            uint32_t mtu = info & 0xffff;
            if (mtu < 552) mtu = 552; // (Linux ip_rt_min_pmtu)
            why.info = mtu;
            Narrow *n = &g_narrow[0];
            for (Narrow &x : g_narrow) {
                if (x.to == there.ip) { n = &x; break; }
                if (x.until < n->until) n = &x;
            }
            *n = {there.ip, mtu, net_now() + net_span(600000)};
            ++g_ways_version;
        }
    } else if (type == (v4 ? 12 : 4)) {
        why.error = 71;
        why.hard = true;
    } else if (!v4 && type == 1) {
        why.error = code == 4 ? 111 : code == 1 || code == 5 || code == 6 ? 13 : code == 0 ? 101 : 113;
        why.hard = code == 4 || code == 1 || code == 5 || code == 6;
    }
    if (protocol == 6) return queens_refused(p.ns, here, there, be32(data + 4), static_cast<int>(why.error), why.info);
    antenna_refused(p.ns, protocol, here, there, why, data, len - head);
}

void answer_echo(const Packet &p, uint8_t type) {
    Way way;
    if (railgun_way(p.ns, p.from, p.to, 0, &way) != 0) return;
    Letter *l = copy_of(p.data, p.len);
    if (l == nullptr) return;
    uint8_t *m = l->begin();
    m[0] = type;
    put16(m + 2, 0);
    const uint16_t check = net_check(net_sum(m, l->len, p.from.v4() ? 0 : net_pseudo(p.to, p.from, 58, l->len)));
    __builtin_memcpy(m + 2, &check, 2);
    ++g_net_counts.icmp_out;
    (void)railgun_send(way, {p.to, p.protocol, 64, p.tos}, l);
}

void icmp_in(Packet &p) {
    ++g_net_counts.icmp_in;
    const bool v4 = p.protocol == 1;
    if (p.len < 8 || v4 != p.from.v4() || net_check(net_sum(p.data, p.len, v4 ? 0 : net_pseudo(p.from, p.to, 58, p.len))) != 0) {
        ++g_net_counts.icmp_in_errors;
        return;
    }
    const uint8_t type = p.data[0], code = p.data[1];
    if (type == (v4 ? 8 : 128)) {
        if (!p.wide) answer_echo(p, v4 ? 0 : 129);
    } else if (type == (v4 ? 0 : 129)) {
        antenna_ping_input(p);
    } else if (v4 ? type == 3 || type == 11 || type == 12 : type >= 1 && type <= 4) {
        refused(p, type, code, be32(p.data + 4), p.data + 8, p.len - 8);
    }
}

} // namespace

void railgun_input(Packet &p) {
    ++g_net_counts.in_delivered;
    const bool raw = antenna_raw_input(p);
    switch (p.protocol) {
    case 1: case 58: return icmp_in(p);
    case 6: return queens_input(p);
    case 17: return antenna_udp_input(p);
    default:
        if (raw) return;
        ++g_net_counts.in_unknown;
        railgun_refuse(p, 3, 2);
    }
}

void railgun_refuse(const Packet &p, uint8_t type, uint8_t code) {
    const bool v4 = p.from.v4();
    if (p.wide || p.from.any() || p.from.multicast()) return;
    if (p.protocol == (v4 ? 1 : 58) && p.len >= 1 && (v4 ? p.data[0] != 8 && p.data[0] != 0 : p.data[0] < 128)) return; // never about an error
    if (p.link->kind == LinkKind::card) { // (Linux icmp_msgs_per_sec, icmp_msgs_burst)
        static uint64_t last = 0, tokens = 50;
        const uint64_t now = net_now(), more = (now - last) / net_span(1);
        if (more != 0) {
            tokens = tokens + more < 50 ? tokens + more : 50;
            last = now;
        }
        if (tokens == 0) return;
        --tokens;
    }
    Way way;
    if (railgun_way(p.ns, p.from, p.to, 0, &way) != 0) return;
    if (!v4) { // (the same thing has other numbers there)
        code = type == 3 && code == 3 ? 4 : type == 3 && code == 2 ? 1 : 0;
        type = type == 3 ? (code == 4 ? 1 : 4) : 3;
    }
    const uint32_t most = (v4 ? 576 - 20 : 1280 - 40) - 8, whole = p.head_len + p.len, n = whole < most ? whole : most;
    Letter *l = letter_new(kHeadRoom + 8 + n + kLetterTail);
    if (l == nullptr) return;
    l->at = kHeadRoom;
    l->len = 8 + n;
    uint8_t *m = l->begin();
    __builtin_memset(m, 0, 8);
    m[0] = type;
    m[1] = code;
    __builtin_memcpy(m + 8, p.head, n);
    const uint8_t protocol = v4 ? 1 : 58;
    const uint16_t check = net_check(net_sum(m, l->len, v4 ? 0 : net_pseudo(p.to, p.from, 58, l->len)));
    __builtin_memcpy(m + 2, &check, 2);
    ++g_net_counts.icmp_out;
    (void)railgun_send(way, {p.to, protocol, 64, static_cast<uint8_t>((p.tos & 0x1e) | 0xc0)}, l);
}

void railgun_nobody_there(Link *link, Letter *l) {
    const uint8_t *h = l->begin();
    if (h[0] >> 4 == 4) {
        Packet p = {};
        p.link = link;
        p.ns = link->ns;
        p.from = p.to = addr4(h + 12);
        refused(p, 3, 1, 0, h, l->len);
    } else {
        Packet p = {};
        p.link = link;
        p.ns = link->ns;
        __builtin_memcpy(p.from.b, h + 8, 16);
        p.to = p.from;
        refused(p, 1, 3, 0, h, l->len);
    }
    letter_free(l);
}

void railgun_wire(Link *link, Letter *l) {
    const uint8_t *e = l->begin();
    link->in.bytes += l->len;
    ++link->in.packets;
    if (l->len < 14 || !link->up || ((e[0] & 1) == 0 && __builtin_memcmp(e, link->mac, 6) != 0)) return letter_free(l);
    const uint32_t type = be16(e + 12);
    l->at += 14;
    l->len -= 14;
    if (type == 0x0800) return ip4_in(link, l);
    if (type == 0x0806) stalker_arp(link, l->begin(), l->len);
    else ++link->in.dropped;
    letter_free(l);
}

void railgun_begin() {
    asm volatile("mrs %0, cntfrq_el0" : "=r"(g_hz));
    g_id = static_cast<uint16_t>(net_random());
    queens_begin();
    const auto &card = drivers::misaka_mail_status();
    {
        NetSection section;
        if (card.present) { // (before lo: net_beat())
            Link *eth = link_make(0, LinkKind::card, "eth0", 1500);
            if (eth != nullptr) {
                __builtin_memcpy(eth->mac, card.mac, 6);
                g_card = eth;
                link_set_up(eth, true);
                dhcp_begin(eth);
            }
        }
        (void)link_loop(0);
    }
    drivers::misaka_mail_listen();
}

} // namespace index
