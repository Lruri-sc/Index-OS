#include "index/goalkeeper.hpp"

#include "index/aim_stalker.hpp"
#include "index/antenna.hpp"
#include "index/dark_matter.hpp"
#include "index/event_queue.hpp"
#include "index/hound_dog.hpp"
#include "index/linux_abi.hpp"

namespace index {

namespace {

// ---- the sockets ------------------------------------------------------------------------------

constexpr uint32_t kKeepers = 4096; // (as many as there can be descriptors; net_keeper_news() has a bit for each)
constexpr int32_t kRoute = 0, kUser = 2, kUevent = 15; // NETLINK_USERSOCK: only programs talk there

struct Keeper {
    Keeper *next, **at;
    uint32_t number, refs;      // (bytes 16 to 23: never kHalfFree)
    int ns;
    int32_t protocol;
    uint8_t type;
    bool bound;
    uint32_t portid, groups;    // its address
    uint64_t hears;             // groups, by bits: what bind() and NETLINK_ADD_MEMBERSHIP have said
    uint32_t to_portid, to_groups;
    Letter *first, **end;       // what has come. slip.link: the group, slip.when: the sender's portid
    uint32_t in_cost, in_most, out_most, dropped;
    uint32_t parts;             // of dumps, that have not been read (slip.port: it is one)
    uint64_t events;
    int32_t error;
    bool cap_ack, strict, say_group, no_overrun, ext_ack;
};
static_assert(sizeof(Keeper) <= kHalfPage);
Keeper *g_table[kKeepers];
Keeper *g_keepers = nullptr;
uint32_t g_first_free = 0;
uint32_t g_hearing = 0;         // so many are in groups

Keeper *keeper_of(int idx) { return idx >= 0 && static_cast<uint32_t>(idx) < kKeepers ? g_table[idx] : nullptr; }

int64_t name_it(Keeper &k, uint32_t portid, uint32_t own) { // (Linux netlink_insert, netlink_autobind)
    const auto taken = [&](uint32_t id) {
        for (const Keeper *o = g_keepers; o != nullptr; o = o->next)
            if (o->bound && o->ns == k.ns && o->protocol == k.protocol && o->portid == id) return true;
        return false;
    };
    if (portid != 0 && taken(portid)) return -98;
    if (portid == 0) portid = own;
    for (uint32_t other = static_cast<uint32_t>(-4097); taken(portid); --other) portid = other;
    k.portid = portid;
    k.bound = true;
    return 0;
}
void hears(Keeper &k, uint64_t groups) {
    if (k.hears == 0 && groups != 0) ++g_hearing;
    if (k.hears != 0 && groups == 0) --g_hearing;
    k.hears = groups;
    k.groups = static_cast<uint32_t>(groups);
}

// Takes the letter. null: there was no memory for it.
void post(Keeper &k, Letter *l, uint32_t group, uint32_t sender = 0, bool part = false) {
    if (l != nullptr) l->cost = antenna_cost(l->len);
    if (l == nullptr || (k.in_cost != 0 && k.in_cost + l->cost > k.in_most)) {
        ++k.dropped;
        letter_free(l);
        if (k.no_overrun) return;
        k.error = 105; // -ENOBUFS: it has missed something
    } else {
        slip_of(l).link = group;
        slip_of(l).when = sender;
        slip_of(l).port = part;
        k.parts += part;
        l->next = nullptr;
        l->owner = nullptr;
        *k.end = l;
        k.end = &l->next;
        k.in_cost += l->cost;
    }
    ++k.events;
    net_keeper_news(static_cast<int>(k.number));
}

// ---- composing ----------------------------------------------------------------------------------

uint16_t get2(const uint8_t *b) { uint16_t v; __builtin_memcpy(&v, b, 2); return v; }
uint32_t get4(const uint8_t *b) { uint32_t v; __builtin_memcpy(&v, b, 4); return v; }
void put2(uint8_t *b, uint32_t v) { const auto x = static_cast<uint16_t>(v); __builtin_memcpy(b, &x, 2); }
void put4(uint8_t *b, uint32_t v) { __builtin_memcpy(b, &v, 4); }

enum : uint16_t {
    kError = 2, kDone = 3, kNewLink = 16, kDelLink, kGetLink, kSetLink, kNewAddr, kDelAddr, kGetAddr,
    kNewRoute = 24, kDelRoute, kGetRoute, kNewNeigh = 28, kDelNeigh, kGetNeigh, kNewRule = 32, kGetRule = 34,
    kGetQdisc = 38, kGetClass = 42, kGetFilter = 46,
};
enum : uint16_t { kRequest = 1, kMulti = 2, kAck = 4, kDump = 0x300, kReplace = 0x100, kExcl = 0x200, kCreate = 0x400 };

struct Text { // one message
    uint32_t n = 0;
    alignas(8) uint8_t b[768];
    uint8_t *more(uint32_t len) { // (a multiple of four; everything in here is known to fit)
        uint8_t *p = b + n;
        len = (len + 3) & ~3u;
        if (n + len > sizeof b) return b + sizeof b - len;
        __builtin_memset(p, 0, len);
        n += len;
        return p;
    }
    void begin(uint16_t type, uint32_t flags, uint32_t seq, uint32_t portid) {
        n = 0;
        uint8_t *h = more(16);
        put2(h + 4, type);
        put2(h + 6, flags);
        put4(h + 8, seq);
        put4(h + 12, portid);
    }
    void attr(uint16_t type, const void *data, uint32_t len) {
        if (n + 4 + ((len + 3) & ~3u) > sizeof b) return;
        uint8_t *a = more(4 + len);
        put2(a, 4 + len);
        put2(a + 2, type);
        if (len != 0) __builtin_memcpy(a + 4, data, len);
    }
    void attr1(uint16_t type, uint8_t v) { attr(type, &v, 1); }
    void attr4(uint16_t type, uint32_t v) { attr(type, &v, 4); }
    void text(uint16_t type, const char *s) {
        uint32_t len = 0;
        while (s[len] != 0) ++len;
        attr(type, s, len + 1);
    }
    void address(uint16_t type, const Addr &ip) { ip.v4() ? attr(type, ip.ip4(), 4) : attr(type, ip.b, 16); }
    uint32_t nest(uint16_t type) { const uint32_t at = n; put2(more(4) + 2, type); return at; }
    void end_nest(uint32_t at) { put2(b + at, n - at); }
    void end() { put4(b, n); }
};

uint32_t link_flags(const Link &l) {
    const bool carrier = l.kind != LinkKind::pair || (l.peer != nullptr && l.peer->up);
    return (l.kind == LinkKind::loop ? 8u : 0x1002u) | (l.up ? 1u : 0u) | (l.up && carrier ? 0x10040u : 0u);
}
uint32_t link_type(const Link &l) { return l.kind == LinkKind::loop ? 772 : 1; }
const uint8_t kOnes[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, kZeros[36] = {};

void tell(Text &t, const Link &l) {
    uint8_t *m = t.more(16);
    put2(m + 2, link_type(l));
    put4(m + 4, l.index);
    put4(m + 8, link_flags(l));
    const bool loop = l.kind == LinkKind::loop, carrier = (link_flags(l) & 0x10000u) != 0;
    t.text(3, l.name);
    t.attr4(13, 1000);
    // IFLA_OPERSTATE: unknown, up, down; "lower layer down": it waits for its peer, which is beside it
    t.attr1(16, static_cast<uint8_t>(loop ? 0 : carrier ? 6 : l.up && l.peer != nullptr && l.peer->ns == l.ns ? 3 : 2));
    t.attr1(17, 0);
    t.attr4(4, l.mtu);
    t.attr4(50, loop ? 0 : 68);
    t.attr4(51, loop ? 0 : l.kind == LinkKind::card ? 1500 : 65535);
    t.attr4(27, 0);
    t.attr4(30, 0);
    t.attr4(31, 1);
    t.attr4(32, 1);
    t.attr1(33, carrier || loop);
    t.text(6, !l.up ? "noop" : l.kind == LinkKind::card ? "pfifo_fast" : "noqueue");
    t.attr(14, kZeros, 32);
    t.attr(1, l.mac, 6);
    t.attr(2, loop ? kZeros : kOnes, 6);
    uint64_t wide[25] = {l.in.packets, l.out.packets, l.in.bytes, l.out.bytes, 0, 0, l.in.dropped, l.out.dropped};
    uint32_t narrow[24];
    for (uint32_t i = 0; i < 24; ++i) narrow[i] = static_cast<uint32_t>(wide[i]);
    t.attr(23, wide, sizeof wide);
    t.attr(7, narrow, sizeof narrow);
    if (l.kind != LinkKind::pair) return;
    if (l.peer != nullptr) t.attr4(5, l.peer->index);
    const uint32_t info = t.nest(18);
    t.text(1, "veth");
    t.end_nest(info);
}
void tell(Text &t, const LinkAddr &a) {
    const bool v4 = a.ip.v4();
    uint8_t *m = t.more(8);
    m[0] = v4 ? 2 : 10;
    m[1] = static_cast<uint8_t>(v4 ? a.prefix - 96 : a.prefix);
    m[2] = static_cast<uint8_t>((a.leased ? 0 : 0x80) | (v4 && a.second ? 1 : 0)); // IFA_F_PERMANENT, IFA_F_SECONDARY
    m[3] = a.scope;
    put4(m + 4, a.link->index);
    t.address(1, a.ip);
    if (v4) {
        t.address(2, a.ip);
        if (!a.broadcast.any()) t.address(4, a.broadcast);
        t.text(3, a.label);
    }
    const uint32_t life[4] = {0xffffffffu, 0xffffffffu, 0, 0};
    t.attr(6, life, 16);
    t.attr4(8, m[2]);
}
void tell(Text &t, const NetRoute &r) {
    const bool v4 = r.to.v4();
    uint8_t *m = t.more(12);
    m[0] = v4 ? 2 : 10;
    m[1] = static_cast<uint8_t>(v4 ? r.prefix - 96 : r.prefix);
    m[4] = 254; // RT_TABLE_MAIN
    m[5] = r.proto;
    m[6] = r.scope;
    m[7] = r.type;
    t.attr4(15, 254);
    if (m[1] != 0) t.address(1, r.to);
    if (r.metric != 0) t.attr4(6, r.metric);
    if (!r.source.any()) t.address(7, r.source);
    if (!r.via.any()) t.address(5, r.via);
    if (r.link != nullptr) t.attr4(4, r.link->index);
}
uint32_t trace_number(Trace s) { // NUD_*
    switch (s) {
    case Trace::incomplete: return 1;
    case Trace::reachable: return 2;
    case Trace::stale: return 4;
    case Trace::delay: return 8;
    case Trace::probe: return 0x10;
    case Trace::failed: return 0x20;
    case Trace::permanent: break;
    }
    return 0x80;
}
void tell(Text &t, const Neighbour &n) {
    uint8_t *m = t.more(12);
    m[0] = n.ip.v4() ? 2 : 10;
    put4(m + 4, n.link->index);
    const uint32_t state = trace_number(stalker_state(n));
    put2(m + 8, state);
    m[11] = 1; // RTN_UNICAST
    t.address(1, n.ip);
    if (state != 1 && state != 0x20) t.attr(2, n.mac, 6);
    t.attr4(4, n.asked);
    const auto ago = [](uint64_t t0) { return t0 == 0 ? 0u : static_cast<uint32_t>(net_us(net_now() - t0) / 10000); };
    const uint32_t times[4] = {ago(n.heard), ago(n.used), ago(n.heard), 1};
    t.attr(3, times, 16);
}

Letter *letter_of(const Text &t) {
    Letter *l = letter_new(t.n + kLetterTail);
    if (l == nullptr) return nullptr;
    l->len = t.n;
    __builtin_memcpy(l->begin(), t.b, t.n);
    return l;
}
void spread(int ns, uint32_t group, const Text &t) { // to all that are in it (RTNLGRP_*)
    for (Keeper *k = g_keepers; k != nullptr; k = k->next)
        if (k->ns == ns && k->protocol == kRoute && (k->hears >> (group - 1) & 1) != 0) post(*k, letter_of(t), group);
}

// ---- requests ---------------------------------------------------------------------------------------

struct Request {
    Keeper &k;
    uint16_t type, flags;
    uint32_t seq, portid;
    const uint8_t *body;
    uint32_t len;
    int into, there;             // the namespace that IFLA_NET_NS_* means, for the link and for its peer; -1: it is not said
    bool may;                    // CAP_NET_ADMIN
};

const uint8_t *find(const uint8_t *from, uint32_t len, uint16_t type, uint32_t *n, uint32_t least = 0) {
    const uint8_t *found = nullptr; // (the last one counts, as with nla_parse())
    for (uint32_t at = 0; at + 4 <= len;) {
        const uint32_t whole = get2(from + at);
        if (whole < 4 || whole > len - at) break;
        if ((get2(from + at + 2) & 0x3fff) == type) {
            *n = whole - 4;
            found = from + at + 4;
        }
        at += (whole + 3) & ~3u;
    }
    return found != nullptr && *n >= least ? found : nullptr;
}
const uint8_t *option(const Request &q, uint32_t head, uint16_t type, uint32_t *n, uint32_t least = 0) {
    return q.len > head ? find(q.body + head, q.len - head, type, n, least) : nullptr;
}
bool read_name(const uint8_t *from, uint32_t n, char *to) {
    uint32_t i = 0;
    for (; i < n && i < 15 && from[i] != 0; ++i) to[i] = static_cast<char>(from[i]);
    to[i] = 0;
    return i != 0;
}
bool too_long(const uint8_t *a, uint32_t n) { return n > 16 || (n == 16 && a[15] != 0); }
bool good_name(const char *name) { // for a link (Linux dev_valid_name)
    if (name[0] == 0 || __builtin_strcmp(name, ".") == 0 || __builtin_strcmp(name, "..") == 0) return false;
    for (; *name != 0; ++name) if (*name == '/' || *name == ':' || *name == ' ' || (*name >= '\t' && *name <= '\r')) return false;
    return true;
}
bool read_address(uint8_t family, const uint8_t *from, uint32_t n, Addr *to) {
    if (from == nullptr || n < (family == 2 ? 4 : 16)) return false;
    if (family == 2) *to = addr4(from);
    else __builtin_memcpy(to->b, from, 16);
    return true;
}
Addr masked(const Addr &a, uint32_t prefix) {
    Addr r = a;
    for (uint32_t i = prefix; i < 128; ++i) r.b[i / 8] = static_cast<uint8_t>(r.b[i / 8] & ~(0x80 >> i % 8));
    return r;
}

// All of a kind, in as many letters as it takes, and a message that says it was all. Or nothing, if there is no memory for
// one of them: whoever reads it has no other way to see that something is missing.
class Dump {
public:
    explicit Dump(const Request &q) : q_(q) {}
    ~Dump() {
        while (first_ != nullptr) letter_free(next());
    }
    int64_t over() {
        Text t;
        t.begin(kDone, kMulti, q_.seq, q_.portid);
        (void)t.more(4);
        t.end();
        add(t);
        if (short_) return -105;
        while (first_ != nullptr) {
            // (It goes in whole, whatever SO_RCVBUF says. One at a time: answer().)
            const uint32_t most = q_.k.in_most;
            q_.k.in_most = UINT32_MAX;
            post(q_.k, next(), 0, 0, true);
            q_.k.in_most = most;
        }
        return 0;
    }
    template <class T> void say(uint16_t type, const T &x) {
        Text t;
        t.begin(type, kMulti, q_.seq, q_.portid);
        tell(t, x);
        t.end();
        add(t);
    }
    void add(const Text &t) {
        if (last_ == nullptr || last_->len + t.n > last_->room - kLetterTail) {
            Letter *l = short_ ? nullptr : letter_new(kLetterRoom);
            short_ = l == nullptr;
            if (short_) return;
            (last_ != nullptr ? last_->next : first_) = l;
            last_ = l;
        }
        __builtin_memcpy(last_->begin() + last_->len, t.b, t.n);
        last_->len += t.n;
    }
private:
    Letter *next() {
        Letter *l = first_;
        first_ = l->next;
        return l;
    }
    const Request &q_;
    Letter *first_ = nullptr, *last_ = nullptr;
    bool short_ = false;
};
template <class T> int64_t reply(const Request &q, uint16_t type, const T &x) {
    Text t;
    t.begin(type, 0, q.seq, q.portid);
    tell(t, x);
    t.end();
    Letter *l = letter_of(t);
    if (l == nullptr) return -105;
    post(q.k, l, 0);
    return 0;
}

Link *link_meant(const Request &q, bool *named) {
    const uint32_t index = get4(q.body + 4);
    if (index != 0) return link_numbered(q.k.ns, index);
    uint32_t n;
    char name[16];
    const uint8_t *a = option(q, 16, 3, &n, 1);
    if (a == nullptr) a = option(q, 16, 53, &n, 1); // IFLA_ALT_IFNAME
    if (a != nullptr && too_long(a, n)) return nullptr;
    if (a == nullptr || !read_name(a, n, name)) { *named = false; return nullptr; }
    return link_named(q.k.ns, name);
}
int64_t get_links(const Request &q) {
    if ((q.flags & kDump) == kDump) {
        Dump all(q);
        for (const Link *l = g_links; l != nullptr; l = l->next) if (l->ns == q.k.ns) all.say(kNewLink, *l);
        return all.over();
    }
    if (q.len < 16) return -22;
    bool named = true;
    const Link *l = link_meant(q, &named);
    return l != nullptr ? reply(q, kNewLink, *l) : named ? -19 : -22;
}

// Another name, also while it is up; its addresses go by it too ("eth0:1" keeps what is behind the
// colon). (Linux dev_change_name, inetdev_changename)
int64_t rename_link(Link *l, const char *name) {
    if (__builtin_strcmp(name, l->name) == 0) return 0;
    if (!good_name(name)) return -22;
    if (link_named(l->ns, name) != nullptr) return -17; // -EEXIST
    for (LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) {
        if (a->link != l) continue;
        char old[16];
        __builtin_memcpy(old, a->label, 16);
        __builtin_memset(a->label, 0, 16);
        uint32_t n = 0, colon = 0;
        while (old[colon] != 0 && old[colon] != ':') ++colon;
        for (; name[n] != 0; ++n) a->label[n] = name[n];
        for (; old[colon] != 0 && n < 15; ++colon) a->label[n++] = old[colon];
    }
    __builtin_memcpy(l->name, name, 16);
    return 0;
}

bool good_mac(const uint8_t *m) { return (m[0] & 1) == 0 && __builtin_memcmp(m, kZeros, 6) != 0; }
void turn(Link *l, bool up) {
    const bool changes = l->up != up;
    link_set_up(l, up);
    if (changes && l->peer != nullptr) goalkeeper_link(*l->peer, false); // (it has a carrier now, or none)
}
// What a message says about a link that is there, or has just been made.
int64_t change_link(const Request &q, Link *l, const uint8_t *body, uint32_t len, bool fresh) {
    uint32_t n;
    const uint8_t *a;
    const auto has = [&](uint16_t type, uint32_t least) { return len > 16 ? find(body + 16, len - 16, type, &n, least) : nullptr; };
    const uint32_t flags = get4(body + 8), change = get4(body + 12);
    if (q.into >= 0 && !fresh) {
        if (l->kind == LinkKind::loop) return -22;
        char name[16];
        __builtin_memcpy(name, l->name, 16);
        if (l->ns != q.into && link_named(q.into, name) != nullptr) { // then by the one it is to have, if that is free
            if ((a = has(3, 1)) == nullptr || !read_name(a, n, name) || link_named(q.into, name) != nullptr) return -17;
            if (!good_name(name)) return -22;
        }
        if (l->ns != q.into) {
            goalkeeper_link(*l, true);
            (void)link_loop(q.into);
            link_move(l, q.into);
            (void)rename_link(l, name);
            goalkeeper_link(*l, false);
        }
    }
    if ((a = has(4, 4)) != nullptr) { // IFLA_MTU
        const uint32_t mtu = get4(a), most = l->kind == LinkKind::card ? 1500 : 65535;
        if (l->kind != LinkKind::loop && (mtu < 68 || mtu > most)) return -22;
        l->mtu = l->kind == LinkKind::loop && mtu > 65536 ? 65536 : mtu;
        ++g_ways_version;
    }
    if ((a = has(1, 6)) != nullptr) { // IFLA_ADDRESS
        if (l->kind != LinkKind::pair) return -95;
        if (!good_mac(a)) return -99;
        __builtin_memcpy(l->mac, a, 6);
    }
    if (!fresh && get4(q.body + 4) != 0 && (a = has(3, 1)) != nullptr) { // IFLA_IFNAME
        char name[16];
        if (!read_name(a, n, name)) return -22;
        if (const int64_t no = rename_link(l, name)) return no;
    }
    if ((flags | change) != 0) {
        const uint32_t now = change != 0 ? (flags & change) | (link_flags(*l) & ~change) : flags;
        turn(l, (now & 1) != 0);
    }
    goalkeeper_link(*l, false);
    return 0;
}
void free_name(int ns, char *name) { // "veth0", or the next one that nobody has
    for (uint32_t i = 0; i < 100000; ++i) {
        uint32_t n = 4, digits = 1;
        __builtin_memcpy(name, "veth", 4);
        for (uint32_t v = i; v >= 10; v /= 10) ++digits;
        for (uint32_t v = i, d = digits; d-- != 0; v /= 10) name[n + d] = static_cast<char>('0' + v % 10);
        name[n + digits] = 0;
        if (link_named(ns, name) == nullptr) return;
    }
}
int64_t make_pair(const Request &q) {
    uint32_t n, info_len, data_len, peer_len = 0;
    const uint8_t *info = option(q, 16, 18, &info_len), *kind = info != nullptr ? find(info, info_len, 1, &n, 4) : nullptr;
    if (kind == nullptr) return -95;
    if (__builtin_memcmp(kind, "veth", 4) != 0 || (n > 4 && kind[4] != 0)) return -95; // -EOPNOTSUPP: there is no other kind
    const uint8_t *data = find(info, info_len, 2, &data_len), *peer = data != nullptr ? find(data, data_len, 1, &peer_len, 16) : nullptr;
    char name[16], other[16];
    const uint8_t *a = option(q, 16, 3, &n, 1);
    const int ns = q.into >= 0 ? q.into : q.k.ns, there = q.there >= 0 ? q.there : peer != nullptr ? q.k.ns : ns;
    (void)link_loop(ns);
    (void)link_loop(there);
    const bool mine_said = a != nullptr;
    if (mine_said) {
        if (!read_name(a, n, name) || !good_name(name)) return -22;
        if (link_named(ns, name) != nullptr) return -17;
    }
    a = peer != nullptr && peer_len > 16 ? find(peer + 16, peer_len - 16, 3, &n) : nullptr;
    if (a != nullptr) {
        if (n == 0 || too_long(a, n)) return -34;
        if (!read_name(a, n, other) || !good_name(other)) return -22;
        if (link_named(there, other) != nullptr || (mine_said && ns == there && __builtin_strcmp(name, other) == 0)) return -17;
    } else {
        free_name(there, other);
    }
    Link *two = link_make(there, LinkKind::pair, other, 1500); // (the peer comes first, as on Linux)
    if (two == nullptr) return -105;
    if (!mine_said) free_name(ns, name);
    Link *one = link_make(ns, LinkKind::pair, name, 1500);
    if (one == nullptr) {
        link_remove(two);
        return -105;
    }
    one->peer = two;
    two->peer = one;
    int64_t r = peer != nullptr ? change_link(q, two, peer, peer_len, true) : 0;
    if (r == 0 && peer == nullptr) goalkeeper_link(*two, false);
    if (r == 0) r = change_link(q, one, q.body, q.len, true);
    if (r != 0) link_remove(one);
    return r;
}
int64_t new_link(const Request &q) {
    if (q.len < 16) return -22;
    bool named = true;
    Link *l = link_meant(q, &named);
    if (l == nullptr) {
        if (q.type != kNewLink) return named ? -19 : -22;
        if ((q.flags & kCreate) == 0) return -19;
        return make_pair(q);
    }
    if ((q.flags & kExcl) != 0 && q.type == kNewLink) return -17;
    return change_link(q, l, q.body, q.len, false);
}
int64_t del_link(const Request &q) {
    if (q.len < 16) return -22;
    bool named = true;
    Link *l = link_meant(q, &named);
    if (l == nullptr) return named ? -19 : -22;
    if (l->kind != LinkKind::pair) return -95;
    goalkeeper_link(*l, true);
    if (l->peer != nullptr) goalkeeper_link(*l->peer, true);
    link_remove(l);
    return 0;
}

int64_t get_addresses(const Request &q) {
    if ((q.flags & kDump) != kDump) return -95;
    const uint8_t family = q.len != 0 ? q.body[0] : 0;
    const uint32_t only = q.k.strict && q.len >= 8 ? get4(q.body + 4) : 0;
    Dump all(q);
    // (Link by link, IPv4 first, as Linux says them.)
    for (uint32_t kind = 0; kind < 2; ++kind) {
        if (family != 0 && family != (kind == 0 ? 2 : 10)) continue;
        for (const Link *l = g_links; l != nullptr; l = l->next)
            for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next)
                if (a->link == l && l->ns == q.k.ns && a->ip.v4() == (kind == 0) && (only == 0 || only == l->index)) all.say(kNewAddr, *a);
    }
    return all.over();
}
int64_t set_address(const Request &q) {
    if (q.len < 8) return -22;
    const uint8_t family = q.body[0];
    if (family != 2 && family != 10) return -95;
    const uint32_t base = family == 2 ? 96 : 0;
    Link *l = link_numbered(q.k.ns, get4(q.body + 4));
    uint32_t n, m;
    Addr ip, wide = kAny4;
    const uint8_t *local = option(q, 8, 2, &n);
    if (local == nullptr) local = option(q, 8, 1, &n);
    if (!read_address(family, local, n, &ip) || q.body[1] + base > 128) return -22;
    if (l == nullptr) return -19;
    if (q.type == kDelAddr) {
        const bool any = family == 2 && option(q, 8, 1, &n) == nullptr; // (IFA_ADDRESS: the prefix counts as well)
        for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next)
            if (a->link == l && a->ip == ip && (any || a->prefix == q.body[1] + base)) {
                const LinkAddr was = *a;
                const int64_t r = link_address_gone(l, ip, was.prefix);
                if (r == 0) goalkeeper_address(was, true);
                return r;
            }
        return -99;
    }
    if (const uint8_t *b = option(q, 8, 4, &m, 4); b != nullptr && family == 2) wide = addr4(b);
    const int64_t r = link_address(l, ip, q.body[1] + base, wide, q.body[3], false);
    if (r == -17) return (q.flags & kReplace) != 0 && (q.flags & kExcl) == 0 ? 0 : -17;
    if (r != 0) return r;
    for (LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) {
        if (a->link != l || !(a->ip == ip) || a->prefix != q.body[1] + base) continue;
        const uint8_t *label = option(q, 8, 3, &m, 1);
        if (label != nullptr) (void)read_name(label, m, a->label);
        goalkeeper_address(*a, false);
    }
    return 0;
}

// What a message says about a route.
int64_t read_route(const Request &q, NetRoute *r) {
    if (q.len < 12) return -22;
    const uint8_t family = q.body[0];
    if (family != 2 && family != 10) return -95;
    const uint32_t base = family == 2 ? 96 : 0;
    uint32_t n;
    *r = {};
    r->ns = q.k.ns;
    r->to = r->via = r->source = family == 2 ? kAny4 : kAny6;
    r->prefix = static_cast<uint8_t>(q.body[1] + base);
    r->proto = q.body[5];
    r->scope = q.body[6];
    r->type = q.body[7] != 0 ? q.body[7] : 1;
    if (q.body[1] + base > 128) return -22;
    const uint8_t *a = option(q, 12, 15, &n, 4);
    const uint32_t table = a != nullptr ? get4(a) : q.body[4];
    if ((table != 0 && table != 254) || option(q, 12, 9, &n) != nullptr || option(q, 12, 30, &n) != nullptr) return -95; // (other tables, several ways)
    if ((a = option(q, 12, 1, &n)) != nullptr && !read_address(family, a, n, &r->to)) return -22;
    if (a == nullptr && q.body[1] != 0) return -22;
    if (!(masked(r->to, r->prefix) == r->to)) return -22;
    if ((a = option(q, 12, 5, &n)) != nullptr && !read_address(family, a, n, &r->via)) return -22;
    if ((a = option(q, 12, 7, &n)) != nullptr && !read_address(family, a, n, &r->source)) return -22;
    if ((a = option(q, 12, 6, &n, 4)) != nullptr) r->metric = get4(a);
    if ((a = option(q, 12, 4, &n, 4)) != nullptr && get4(a) != 0) {
        r->link = link_numbered(q.k.ns, get4(a));
        if (r->link == nullptr) return -19;
    }
    return 0;
}
// The link on which a router is next to us: the best way to it is by no other router. (Whether it
// is there today does not matter. Linux fib_check_nh)
Link *link_beside(const NetRoute &r) {
    const NetRoute *best = nullptr;
    for (const NetRoute *x = g_routes; x != nullptr; x = x->next) {
        if (x->ns != r.ns || x->to.v4() != r.via.v4() || !addr_under(r.via, x->to, x->prefix) || (r.link != nullptr && x->link != r.link)) continue;
        if (best == nullptr || x->prefix > best->prefix || (x->prefix == best->prefix && x->metric < best->metric)) best = x;
    }
    return best != nullptr && best->via.any() && !railgun_local(r.ns, r.via) ? best->link : nullptr;
}
int64_t route_that(NetRoute &r) { // is there somebody to give it to?
    if (r.type >= 6 && r.type <= 9) {
        r.link = nullptr;
        return r.type == 9 ? -95 : 0;
    }
    if (r.type != 1) return -22;
    if (!r.source.any() && !railgun_local(r.ns, r.source)) return -22;
    if (!r.via.any()) {
        r.link = link_beside(r);
        if (r.link == nullptr) return -101;
    }
    if (r.link == nullptr) return -19;
    return r.link->up ? 0 : -100; // -ENETDOWN
}
int64_t set_route(const Request &q) {
    NetRoute r;
    if (const int64_t e = read_route(q, &r); e != 0) return e;
    if (q.type == kNewRoute && q.body[7] == 0) return -22;
    if (q.type == kDelRoute) {
        NetRoute was;
        const int64_t e = route_gone(r, &was);
        if (e == 0) goalkeeper_route(was, true);
        return e;
    }
    if (const int64_t e = route_that(r); e != 0) return e;
    const int64_t e = route_add(r, (q.flags & kReplace) != 0, (q.flags & kCreate) != 0, (q.flags & kExcl) != 0);
    if (e == 0) goalkeeper_route(r, false);
    return e;
}
int64_t get_routes(const Request &q) {
    const uint8_t family = q.len != 0 ? q.body[0] : 0;
    uint32_t n;
    if ((q.flags & kDump) == kDump) {
        const uint8_t *a = option(q, 12, 15, &n, 4);
        const uint32_t table = !q.k.strict || q.len < 12 ? 0 : a != nullptr ? get4(a) : q.body[4];
        if (table != 0 && table != 254 && table != 255 && table != 253) return -2;
        Dump all(q);
        for (const NetRoute *r = table == 255 || table == 253 ? nullptr : g_routes; r != nullptr; r = r->next)
            if (r->ns == q.k.ns && (family == 0 || family == (r->to.v4() ? 2 : 10))) all.say(kNewRoute, *r);
        return all.over();
    }
    if (q.len < 12) return -22;
    if (family != 2 && family != 10) return -95;
    Addr to = family == 2 ? kAny4 : kAny6, from = to;
    const uint8_t *a = option(q, 12, 1, &n);
    if (a != nullptr && !read_address(family, a, n, &to)) return -22;
    a = option(q, 12, 2, &n);
    if (a != nullptr && !read_address(family, a, n, &from)) return -22;
    a = option(q, 12, 4, &n, 4);
    Way way;
    if (const int64_t e = railgun_way(q.k.ns, to, from, a != nullptr ? get4(a) : 0, &way); e != 0) return e;
    const bool here = way.local && way.link->kind == LinkKind::loop;
    Text t;
    t.begin(kNewRoute, 0, q.seq, q.portid);
    uint8_t *m = t.more(12);
    m[0] = family;
    m[1] = family == 2 ? 32 : 128;
    m[4] = here ? 255 : 254;
    m[7] = here ? 2 : way.broadcast ? 3 : way.multicast ? 5 : 1;
    put4(m + 8, 0x200); // RTM_F_CLONED
    t.attr4(15, m[4]);
    t.address(1, way.to);
    if (!(way.next == way.to)) t.address(5, way.next);
    t.attr4(4, way.link->index);
    if (from.any()) t.address(7, way.source);
    else t.address(2, from);
    const uint32_t metric = way.mtu;
    if (metric != way.link->mtu) {
        const uint32_t nest = t.nest(8);
        t.attr4(2, metric);
        t.end_nest(nest);
    }
    t.end();
    Letter *l = letter_of(t);
    if (l == nullptr) return -105;
    post(q.k, l, 0);
    return 0;
}

int64_t neighbours(const Request &q) {
    const uint8_t family = q.len != 0 ? q.body[0] : 0;
    if (q.type == kGetNeigh && (q.flags & kDump) == kDump) {
        const uint32_t only = q.len >= 12 ? get4(q.body + 4) : 0;
        Dump all(q);
        for (const Neighbour *n = g_neighbours; n != nullptr; n = n->next)
            if (n->link->ns == q.k.ns && (family == 0 || family == (n->ip.v4() ? 2 : 10)) && (only == 0 || only == n->link->index)) all.say(kNewNeigh, *n);
        return all.over();
    }
    if (q.len < 12) return -22;
    if (family != 2) return -95;
    uint32_t n;
    Addr ip;
    Link *l = link_numbered(q.k.ns, get4(q.body + 4));
    const uint8_t *dst = option(q, 12, 1, &n);
    if (!read_address(family, dst, n, &ip)) return -22;
    if (l == nullptr) return -19;
    Neighbour *there = stalker_find(l, ip);
    if (q.type == kGetNeigh) return there != nullptr ? reply(q, kNewNeigh, *there) : -2;
    if (q.type == kDelNeigh) return stalker_drop(l, ip);
    const uint8_t *mac = option(q, 12, 2, &n, 6);
    if (there != nullptr && (q.flags & kExcl) != 0) return -17;
    if (there == nullptr && (q.flags & kCreate) == 0) return -2;
    if (mac == nullptr) return -22;
    return stalker_set(l, ip, mac, (get2(q.body + 8) & 0x80) != 0);
}

int64_t rules(const Request &q) { // the three there are always
    if ((q.flags & kDump) != kDump) return -95;
    const uint8_t family = q.len != 0 ? q.body[0] : 0;
    Dump all(q);
    static const struct { uint32_t order, table; } kRules[] = {{0, 255}, {32766, 254}, {32767, 253}};
    for (uint8_t f = 2; f <= 10; f = static_cast<uint8_t>(f + 8)) {
        if (family != 0 && family != f) continue;
        for (const auto &rule : kRules) {
            if (f == 10 && rule.table == 253) continue;
            Text t;
            t.begin(kNewRule, kMulti, q.seq, q.portid);
            uint8_t *m = t.more(12);
            m[0] = f;
            m[4] = static_cast<uint8_t>(rule.table);
            m[7] = 1; // FR_ACT_TO_TBL
            t.attr4(15, rule.table);
            t.attr4(14, 0xffffffffu);
            if (rule.order != 0) t.attr4(6, rule.order);
            t.attr1(21, 2);
            t.end();
            all.add(t);
        }
    }
    return all.over();
}

int64_t answer(const Request &q) {
    const bool looks = q.type >= 16 && q.type % 4 == 2;
    if (q.type > 123) return -95; // (RTM_MAX)
    if (q.len == 0) return 0;
    if (!looks && !q.may) return -1; // -EPERM
    if (q.type < 20) { // IFLA_IFNAME
        uint32_t n;
        const uint8_t *name = option(q, 16, 3, &n);
        if (name != nullptr && (n == 0 || too_long(name, n))) return -34; // -ERANGE
    }
    // -EBUSY: the one before is still going on. (Linux writes one part ahead of the reader.)
    if (looks && (q.flags & kDump) == kDump && q.k.parts > 1) return -16;
    if (!looks && !ways_ready()) return -105;
    switch (q.type) {
    case kGetLink: return get_links(q);
    case kNewLink: case kSetLink: return new_link(q);
    case kDelLink: return del_link(q);
    case kGetAddr: return get_addresses(q);
    case kNewAddr: case kDelAddr: return set_address(q);
    case kGetRoute: return get_routes(q);
    case kNewRoute: case kDelRoute: return set_route(q);
    case kGetNeigh: case kNewNeigh: case kDelNeigh: return neighbours(q);
    case kGetRule: return rules(q);
    case kGetQdisc: case kGetClass: case kGetFilter:
        return (q.flags & kDump) != kDump ? -95 : Dump(q).over();
    default: return -95; // -EOPNOTSUPP
    }
}
constexpr uint32_t ack_room(uint32_t len) { return 20 + ((len + 3) & ~3u) + kLetterTail; }
void acknowledge(Keeper &k, Letter *l, const uint8_t *message, uint32_t len, int64_t error) { // (Linux netlink_ack)
    const uint32_t quoted = error != 0 && !k.cap_ack ? len : 16;
    l->len = 20 + ((quoted + 3) & ~3u);
    uint8_t *m = l->begin();
    __builtin_memset(m, 0, l->len);
    put4(m, 20 + quoted);
    put2(m + 4, kError);
    put2(m + 6, quoted < len ? 0x100 : 0); // NLM_F_CAPPED
    __builtin_memcpy(m + 8, message + 8, 4);
    put4(m + 12, k.portid);
    put4(m + 16, static_cast<uint32_t>(error));
    __builtin_memcpy(m + 20, message, quoted);
    post(k, l, 0);
}

} // namespace

void goalkeeper_link(const Link &l, bool gone) {
    if (g_hearing == 0) return;
    Text t;
    t.begin(gone ? kDelLink : kNewLink, 0, 0, 0);
    tell(t, l);
    t.end();
    spread(l.ns, 1, t);
}
void goalkeeper_address(const LinkAddr &a, bool gone) {
    if (g_hearing == 0) return;
    Text t;
    t.begin(gone ? kDelAddr : kNewAddr, 0, 0, 0);
    tell(t, a);
    t.end();
    spread(a.link->ns, a.ip.v4() ? 5 : 9, t);
}
void goalkeeper_route(const NetRoute &r, bool gone) {
    if (g_hearing == 0) return;
    Text t;
    t.begin(gone ? kDelRoute : kNewRoute, 0, 0, 0);
    tell(t, r);
    t.end();
    spread(r.ns, r.to.v4() ? 7 : 11, t);
}

// ---- the calls --------------------------------------------------------------------------------------

int keeper_socket(uint8_t type, int32_t protocol, int ns) {
    if (type != 2 && type != 3) return -94;                             // -ESOCKTNOSUPPORT
    if (protocol != kRoute && protocol != kUser && protocol != kUevent) return -93; // -EPROTONOSUPPORT
    NetSection section;
    if (link_loop(ns) == nullptr) return -105;
    while (g_first_free < kKeepers && g_table[g_first_free] != nullptr) ++g_first_free;
    if (g_first_free == kKeepers) return -23;
    auto *k = static_cast<Keeper *>(half_page_new());
    if (k == nullptr) return -105;
    __builtin_memset(static_cast<void *>(k), 0, sizeof *k);
    k->number = g_first_free;
    k->refs = 1;
    k->ns = ns;
    k->protocol = protocol;
    k->type = type;
    k->end = &k->first;
    k->in_most = k->out_most = 212992;
    k->next = g_keepers;
    k->at = &g_keepers;
    if (g_keepers != nullptr) g_keepers->at = &k->next;
    g_keepers = k;
    g_table[k->number] = k;
    return static_cast<int>(k->number);
}
void keeper_hold(int idx) {
    NetLook look;
    if (Keeper *k = keeper_of(idx)) ++k->refs;
}
void keeper_drop(int idx) {
    NetSection section;
    Keeper *k = keeper_of(idx);
    if (k == nullptr || --k->refs != 0) return;
    g_table[idx] = nullptr;
    if (static_cast<uint32_t>(idx) < g_first_free) g_first_free = static_cast<uint32_t>(idx);
    hears(*k, 0);
    *k->at = k->next;
    if (k->next != nullptr) k->next->at = k->at;
    while (k->first != nullptr) {
        Letter *l = k->first;
        k->first = l->next;
        letter_free(l);
    }
    half_page_free(k);
}
int keeper_ns(int idx) {
    NetLook look;
    const Keeper *k = keeper_of(idx);
    return k != nullptr ? k->ns : 0;
}
void keeper_facts(int idx, uint8_t *type, int32_t *protocol) {
    NetLook look;
    if (const Keeper *k = keeper_of(idx)) {
        *type = k->type;
        *protocol = k->protocol;
    }
}
int64_t keeper_bind(int idx, uint32_t portid, uint32_t groups, uint32_t own, uint32_t rights) {
    NetSection section;
    Keeper *k = keeper_of(idx);
    if (k == nullptr) return -9;
    if (groups != 0 && k->protocol == kUser && (rights & 1) == 0) return -1; // -EPERM
    const int64_t r = !k->bound ? name_it(*k, portid, own) : portid == k->portid ? 0 : -22;
    if (r == 0) hears(*k, (k->hears & ~0xffffffffull) | groups);
    return r;
}
int64_t keeper_connect(int idx, uint32_t portid, uint32_t groups, uint32_t own, uint32_t rights) {
    NetSection section;
    Keeper *k = keeper_of(idx);
    if (k == nullptr) return -9;
    if ((portid != 0 || groups != 0) && k->protocol != kUser && (rights & 1) == 0) return -1;
    if (!k->bound) (void)name_it(*k, 0, own);
    k->to_portid = portid;
    k->to_groups = groups & -groups; // (one group)
    return 0;
}
void keeper_disconnect(int idx) {
    NetSection section;
    if (Keeper *k = keeper_of(idx)) k->to_portid = k->to_groups = 0;
}
void keeper_name(int idx, bool peer, uint32_t *portid, uint32_t *groups) {
    NetLook look;
    const Keeper *k = keeper_of(idx);
    *portid = k == nullptr ? 0 : peer ? k->to_portid : k->portid;
    *groups = k == nullptr ? 0 : peer ? k->to_groups : k->groups;
}

namespace {

// From one program to others: to a group, and to one of them. (Linux netlink_broadcast, netlink_unicast)
int64_t pass_on(Keeper &k, uint32_t portid, uint32_t groups, const uint8_t *data, uint32_t len) {
    const uint32_t group = groups != 0 ? static_cast<uint32_t>(__builtin_ctz(groups)) + 1 : 0;
    const auto give = [&](Keeper &to, uint32_t as) {
        Letter *l = letter_new(len + kLetterTail);
        if (l == nullptr) return false;
        l->len = len;
        __builtin_memcpy(l->begin(), data, len);
        post(to, l, as, k.portid);
        return true;
    };
    Keeper *one = nullptr;
    for (Keeper *o = g_keepers; o != nullptr; o = o->next) {
        if (o->ns != k.ns || o->protocol != k.protocol) continue;
        if (o->bound && o->portid == portid) one = o;
        else if (o != &k && group != 0 && (o->hears >> (group - 1) & 1) != 0) (void)give(*o, group);
    }
    if (portid == 0 && k.protocol == kRoute) return len; // (the kernel is the one)
    if (one == nullptr) return -111;                     // -ECONNREFUSED
    if (one->in_cost != 0 && one->in_cost + antenna_cost(len) > one->in_most) return -11;
    return give(*one, 0) ? static_cast<int64_t>(len) : -105;
}

// The namespace that a process or a descriptor stands for in these attributes of a link: -1: none is named.
int ns_meant(const uint8_t *from, uint32_t len) {
    uint32_t w;
    int ns = -1;
    if (const uint8_t *a = find(from, len, 19, &w, 4)) ns = linux_net_ns_of(false, get4(a));      // IFLA_NET_NS_PID
    else if (const uint8_t *b = find(from, len, 28, &w, 4)) ns = linux_net_ns_of(true, get4(b)); // IFLA_NET_NS_FD
    return ns;
}

} // namespace

int64_t keeper_send(int idx, const KeeperMail &to, const uint8_t *data, uint32_t len, uint32_t own, uint32_t rights) {
    int32_t protocol;
    {
        NetSection section;
        Keeper *k = keeper_of(idx);
        if (k == nullptr) return -9;
        protocol = k->protocol;
        if (!k->bound) (void)name_it(*k, 0, own);
        const uint32_t portid = to.named ? to.portid : k->to_portid, groups = to.named ? to.groups : k->to_groups;
        if (to.named && (portid != 0 || groups != 0) && protocol != kUser && (rights & 1) == 0) return -1;
        if (len > k->out_most - 32) return -90;
        if (portid != 0 || groups != 0 || protocol != kRoute) {
            const int64_t r = pass_on(*k, portid, groups, data, len);
            if (portid != 0 || protocol != kRoute) return r;
        }
    }
    for (uint32_t at = 0; len - at >= 16;) {
        const uint8_t *m = data + at;
        const uint32_t n = get4(m);
        if (n < 16 || n > len - at) break;
        const uint16_t type = get2(m + 4), flags = get2(m + 6);
        // The namespace that somebody means by a process or a descriptor is asked for without the lock.
        int into = -1, there = -1;
        if ((type == kNewLink || type == kSetLink) && n >= 32) {
            uint32_t w;
            const uint8_t *a = find(m + 32, n - 32, 18, &w); // IFLA_LINKINFO, IFLA_INFO_DATA, VETH_INFO_PEER
            if (a != nullptr) a = find(a, w, 2, &w);
            if (a != nullptr) a = find(a, w, 1, &w, 16);
            if (a != nullptr) there = ns_meant(a + 16, w - 16);
            into = ns_meant(m + 32, n - 32);
        }
        // (What it is told about it comes first: whoever has asked for an answer waits for it.)
        for (bool again = (flags & kRequest) != 0; again;) {
            Letter *word = letter_new(ack_room(n));
            {
                NetSection section;
                Keeper *k = keeper_of(idx);
                if (k == nullptr) {
                    letter_free(word);
                    return -9;
                }
                int64_t r = word == nullptr ? -105 : into < -1 ? into : there < -1 ? there : 0;
                if (type >= 16 && r == 0) r = answer({*k, type, flags, get4(m + 8), k->portid, m + 16, n - 16, into, there, (rights & 1) != 0});
                again = r == -105;
                if (!again) {
                    const bool dumped = type % 4 == 2 && (flags & kDump) == kDump;
                    if (r != 0 || ((flags & kAck) != 0 && !dumped)) {
                        acknowledge(*k, word, m, n, r);
                        word = nullptr;
                    }
                }
            }
            if (again && !hound_hunts()) { // nobody has any memory left
                NetSection section;
                if (Keeper *k = keeper_of(idx)) word != nullptr ? acknowledge(*k, word, m, n, -105) : post(*k, nullptr, 0);
                break;
            }
            letter_free(word);
        }
        at += (n + 3) & ~3u;
        if (at > len) break;
    }
    return len;
}

int64_t keeper_receive(int idx, bool peek, Letter **out, KeeperMail *from) {
    NetSection section;
    *out = nullptr;
    Keeper *k = keeper_of(idx);
    if (k == nullptr) return -9;
    if (k->error != 0) {
        const int32_t e = k->error;
        k->error = 0;
        return -e;
    }
    Letter *l = k->first;
    if (l == nullptr) return -11;
    const uint32_t group = slip_of(l).link;
    *from = {true, static_cast<uint32_t>(slip_of(l).when), group != 0 && group <= 32 ? 1u << (group - 1) : 0u};
    if (peek) {
        Letter *same = letter_new(l->len + kLetterTail);
        if (same == nullptr) return -12;
        same->len = l->len;
        __builtin_memcpy(same->begin(), l->begin(), l->len);
        slip_of(same) = slip_of(l);
        *out = same;
        return l->len;
    }
    k->first = l->next;
    if (k->first == nullptr) k->end = &k->first;
    k->in_cost -= l->cost;
    k->parts -= slip_of(l).port;
    *out = l;
    return l->len;
}
uint32_t keeper_notes(int idx, Letter *l, uint8_t *to, uint32_t room, bool *cut) {
    {
        NetLook look;
        const Keeper *k = keeper_of(idx);
        if (k == nullptr || !k->say_group) return 0;
    }
    if (room < 24) { // NETLINK_PKTINFO
        *cut = true;
        return 0;
    }
    __builtin_memset(to, 0, 24);
    const uint64_t whole = 20;
    __builtin_memcpy(to, &whole, 8);
    put4(to + 8, 270);
    put4(to + 12, 3);
    put4(to + 16, slip_of(l).link);
    return 24;
}
bool keeper_ready(int idx) {
    NetLook look;
    const Keeper *k = keeper_of(idx);
    return k == nullptr || k->first != nullptr || k->error != 0;
}
uint32_t keeper_poll(int idx, PollStamp *stamp) {
    NetLook look;
    const Keeper *k = keeper_of(idx);
    if (k == nullptr) return 0x18;
    if (stamp != nullptr) *stamp = {k->events, 1};
    return 0x304u | (k->first != nullptr ? 0x41u : 0u) | (k->error != 0 ? 8u : 0u);
}
int64_t keeper_error(int idx) {
    NetSection section;
    Keeper *k = keeper_of(idx);
    if (k == nullptr) return 0;
    const int32_t e = k->error;
    k->error = 0;
    return e;
}
int64_t keeper_set(int idx, int level, int name, const uint8_t *value, uint32_t len, uint32_t rights) {
    if (len < 4) return -22;
    int32_t v;
    __builtin_memcpy(&v, value, 4);
    NetSection section;
    Keeper *k = keeper_of(idx);
    if (k == nullptr) return -9;
    if (level == 1) {
        const bool force = name == 32 || name == 33;
        if (name != 7 && name != 8 && !force) return -92;
        if (force && (rights & 1) == 0) return -1;
        uint32_t n = static_cast<uint32_t>(v);
        const uint32_t most = force ? 8u << 20 : 212992;
        n = n < most ? n : most;
        const uint32_t floor = name == 7 || name == 32 ? 4608 : 2304;
        (name == 7 || name == 32 ? k->out_most : k->in_most) = 2 * n > floor ? 2 * n : floor;
        return 0;
    }
    if (level != 270) return -92;
    switch (name) {
    case 1: case 2: { // NETLINK_ADD_MEMBERSHIP, NETLINK_DROP_MEMBERSHIP
        if (k->protocol == kUser && (rights & 1) == 0) return -1;
        if (v < 1 || v > 63) return -22;
        const uint64_t bit = 1ull << (v - 1);
        if (!k->bound) (void)name_it(*k, 0, k->number + 0x40000000u);
        hears(*k, name == 1 ? k->hears | bit : k->hears & ~bit);
        return 0;
    }
    case 3: k->say_group = v != 0; return 0;
    case 5: k->no_overrun = v != 0; return 0;
    case 10: k->cap_ack = v != 0; return 0;
    case 11: k->ext_ack = v != 0; return 0; // (more words about an error: there are none)
    case 12: k->strict = v != 0; return 0;
    default: return -92;
    }
}
int64_t keeper_get(int idx, int level, int name, uint8_t *value, uint32_t len) {
    NetLook look;
    const Keeper *k = keeper_of(idx);
    if (k == nullptr) return -9;
    int32_t v;
    if (level == 1) {
        switch (name) {
        case 7: v = static_cast<int32_t>(k->out_most); break;
        case 8: v = static_cast<int32_t>(k->in_most); break;
        case 1: case 2: case 5: case 6: case 9: case 10: case 11: case 12: case 15: case 16: v = 0; break;
        case 18: case 19: v = 1; break;
        default: return -92;
        }
    } else if (level == 270) {
        switch (name) {
        case 3: v = k->say_group; break;
        case 5: v = k->no_overrun; break;
        case 9: { // NETLINK_LIST_MEMBERSHIPS
            const uint32_t n = len < 8 ? len & ~3u : 8;
            __builtin_memcpy(value, &k->hears, n);
            return n;
        }
        case 10: v = k->cap_ack; break;
        case 11: v = k->ext_ack; break;
        case 12: v = k->strict; break;
        default: return -92;
        }
    } else {
        return -92;
    }
    if (len < 4) return -22;
    __builtin_memcpy(value, &v, 4);
    return 4;
}
bool keeper_look(int ns, uint32_t i, KeeperSeen *s) {
    NetLook look;
    for (const Keeper *k = g_keepers; k != nullptr; k = k->next) {
        if (k->ns != ns || i-- != 0) continue;
        *s = {static_cast<int>(k->number), k->protocol, k->portid, k->groups, k->in_cost, k->refs, k->dropped};
        return true;
    }
    return false;
}

// ---- the ioctls ---------------------------------------------------------------------------------------

namespace {

LinkAddr *labelled(const Link *l, const char *label) { // its first address of this name ("eth0", "eth0:1")
    for (LinkAddr *a = g_link_addrs; a != nullptr; a = a->next)
        if (a->link == l && a->ip.v4() && __builtin_strcmp(a->label, label) == 0) return a;
    return nullptr;
}
void put_name4(uint8_t *to, const Addr &ip) { // struct sockaddr_in
    __builtin_memset(to, 0, 16);
    put2(to, 2);
    __builtin_memcpy(to + 4, ip.ip4(), 4);
}
Addr mask_of(uint32_t prefix) { // (of 32)
    Addr m = kAny4;
    for (uint32_t i = 0; i < prefix; ++i) m.b[12 + i / 8] = static_cast<uint8_t>(m.b[12 + i / 8] | 0x80 >> i % 8);
    return m;
}
int32_t prefix_of(const Addr &mask) { // -1: that is none
    const uint32_t m = be32(mask.ip4());
    uint32_t n = 0;
    while (n < 32 && (m >> (31 - n) & 1) != 0) ++n;
    return n == 32 || (m << n) == 0 ? static_cast<int32_t>(n) : -1;
}
Addr everybody_in(const Addr &ip, uint32_t prefix) {
    Addr r = ip;
    for (uint32_t i = prefix; i < 32; ++i) r.b[12 + i / 8] = static_cast<uint8_t>(r.b[12 + i / 8] | 0x80 >> i % 8);
    return r;
}

int64_t arp(int ns, uint32_t request, uint8_t *arg, uint32_t rights) { // struct arpreq
    if (request != 0x8954 && (rights & 1) == 0) return -1;
    if (get2(arg) != 2) return -97; // -EAFNOSUPPORT
    const Addr ip = addr4(arg + 4);
    char name[16];
    __builtin_memcpy(name, arg + 52, 16);
    name[15] = 0;
    Link *l = nullptr;
    Way way;
    if (name[0] != 0) l = link_named(ns, name);
    else if (railgun_way(ns, ip, kAny4, 0, &way) == 0) l = way.link;
    if (l == nullptr) return name[0] != 0 ? -19 : -101;
    if (request == 0x8953) return stalker_drop(l, ip) == 0 ? 0 : -6; // -ENXIO
    if (request == 0x8955) return stalker_set(l, ip, arg + 18, (get4(arg + 32) & 4) != 0);
    const Neighbour *n = stalker_find(l, ip);
    if (n == nullptr) return -6;
    const uint32_t state = trace_number(stalker_state(*n));
    put2(arg + 16, 1);
    __builtin_memcpy(arg + 18, n->mac, 6);
    put4(arg + 32, state == 1 || state == 0x20 ? 0 : state == 0x80 ? 6 : 2); // ATF_COM, ATF_PERM
    return 0;
}

} // namespace

uint32_t goalkeeper_size(uint32_t request) {
    switch (request) {
    case 0x8953: case 0x8954: case 0x8955: return 68;
    case 0x8910: case 0x8913: case 0x8914: case 0x8915: case 0x8916: case 0x8917: case 0x8918: case 0x8919: case 0x891a:
    case 0x891b: case 0x891c: case 0x891d: case 0x891e: case 0x8921: case 0x8922: case 0x8923: case 0x8924: case 0x8927:
    case 0x8933: case 0x8935: case 0x8942: case 0x8943: case 0x8946: case 0x8947: case 0x8948: case 0x8970: return 40;
    default: return 0;
    }
}

int64_t goalkeeper_ioctl(int ns, uint32_t request, uint8_t *arg, uint32_t rights) {
    NetSection section;
    if (link_loop(ns) == nullptr) return -105;
    if (request >= 0x8953 && request <= 0x8955) return arp(ns, request, arg, rights);
    uint8_t *v = arg + 16;
    if (request == 0x8910) { // SIOCGIFNAME
        const Link *l = link_numbered(ns, get4(v));
        if (l == nullptr) return -19;
        __builtin_memcpy(arg, l->name, 16);
        return 0;
    }
    char label[16], name[16];
    __builtin_memcpy(label, arg, 16);
    label[15] = 0;
    __builtin_memcpy(name, label, 16);
    for (char &c : name) if (c == ':') { c = 0; break; }
    const bool sets = request == 0x8914 || request == 0x8916 || request == 0x8918 || request == 0x891a || request == 0x891c ||
                      request == 0x891e || (request >= 0x8922 && request <= 0x8924) || request == 0x8943;
    if (sets && (rights & 1) == 0) return -1;
    if (sets && !ways_ready()) return -105;
    Link *l = link_named(ns, name);
    if (l == nullptr) return -19;
    LinkAddr *a = labelled(l, label);
    switch (request) {
    case 0x8913: __builtin_memset(v, 0, 8); put2(v, link_flags(*l)); return 0;
    case 0x8914:
        if (__builtin_strcmp(name, label) != 0) { // ("eth0:1" is an address: off means that it goes)
            if (a == nullptr) return -99;
            if ((get2(v) & 1) != 0) return 0;
            const LinkAddr was = *a;
            (void)link_address_gone(l, was.ip, was.prefix);
            goalkeeper_address(was, true);
            return 0;
        }
        turn(l, (get2(v) & 1) != 0);
        break;
    case 0x8915: case 0x8917: if (a == nullptr) return -99; put_name4(v, a->ip); return 0;
    case 0x8919: if (a == nullptr) return -99; put_name4(v, a->broadcast); return 0;
    case 0x891b: if (a == nullptr) return -99; put_name4(v, mask_of(a->prefix - 96u)); return 0;
    case 0x8916: { // SIOCSIFADDR
        if (get2(v) != 2) return -22;
        const Addr ip = addr4(v + 4);
        if (a != nullptr) {
            if (a->ip == ip) return 0;
            const LinkAddr was = *a;
            (void)link_address_gone(l, was.ip, was.prefix);
            goalkeeper_address(was, true);
        }
        if (ip.any()) return 0;
        const uint8_t top = ip.ip4()[0];
        const uint32_t prefix = top < 128 ? 8 : top < 192 ? 16 : top < 224 ? 24 : 32; // (Linux inet_abc_len)
        const int64_t r = link_address(l, ip, 96 + prefix, prefix < 31 && l->kind != LinkKind::loop ? everybody_in(ip, prefix) : kAny4,
                                       ip.loopback() ? 254 : 0, false);
        if (r != 0) return r;
        for (LinkAddr *x = g_link_addrs; x != nullptr; x = x->next)
            if (x->link == l && x->ip == ip) {
                __builtin_memcpy(x->label, label, 16);
                goalkeeper_address(*x, false);
            }
        return 0; // (it does not turn the link on; ifconfig does that itself)
    }
    case 0x891a:
        if (a == nullptr) return -99;
        a->broadcast = addr4(v + 4);
        ++g_ways_version;
        goalkeeper_address(*a, false);
        return 0;
    case 0x891c: { // SIOCSIFNETMASK
        if (a == nullptr) return -99;
        const int32_t prefix = prefix_of(addr4(v + 4));
        if (prefix < 0) return -22;
        const LinkAddr was = *a;
        if (was.prefix == 96 + prefix) return 0;
        (void)link_address_gone(l, was.ip, was.prefix);
        goalkeeper_address(was, true);
        const bool usual = was.broadcast == everybody_in(was.ip, was.prefix - 96u);
        const int64_t r = link_address(l, was.ip, 96u + static_cast<uint32_t>(prefix), usual && prefix < 31 ? everybody_in(was.ip, static_cast<uint32_t>(prefix)) : was.broadcast, was.scope, false);
        for (LinkAddr *x = g_link_addrs; x != nullptr; x = x->next)
            if (x->link == l && x->ip == was.ip) {
                __builtin_memcpy(x->label, was.label, 16);
                goalkeeper_address(*x, false);
            }
        return r;
    }
    case 0x8918: return 0; // (the other end of a point-to-point link: there is none)
    case 0x891d: put4(v, 0); return 0;
    case 0x891e: return -95;
    case 0x8921: put4(v, l->mtu); return 0;
    case 0x8922: {
        const uint32_t mtu = get4(v), most = l->kind == LinkKind::card ? 1500 : 65535;
        if (l->kind != LinkKind::loop && (mtu < 68 || mtu > most)) return -22;
        l->mtu = l->kind == LinkKind::loop && mtu > 65536 ? 65536 : mtu;
        ++g_ways_version;
        break;
    }
    case 0x8923: { // SIOCSIFNAME
        char other[16];
        if (!read_name(v, 16, other)) return -22;
        if (const int64_t no = rename_link(l, other)) return no;
        break;
    }
    case 0x8924:
        if (l->kind != LinkKind::pair) return -95;
        if (get2(v) != 1) return -22;
        if (!good_mac(v + 2)) return -99;
        __builtin_memcpy(l->mac, v + 2, 6);
        break;
    case 0x8927:
        __builtin_memset(v, 0, 16);
        put2(v, link_type(*l));
        __builtin_memcpy(v + 2, l->mac, 6);
        return 0;
    case 0x8933: put4(v, l->index); return 0;
    case 0x8935: put2(v, 0); return 0;
    case 0x8942: put4(v, 1000); return 0;
    case 0x8970: __builtin_memset(v, 0, 24); return 0;
    default: return -95; // SIOCETHTOOL, SIOCGMIIPHY, ...
    }
    goalkeeper_link(*l, false);
    return 0;
}

int64_t goalkeeper_route(int ns, bool add, const uint8_t *e, const char *device, uint32_t rights) {
    if ((rights & 1) == 0) return -1;
    NetSection section;
    if (!ways_ready()) return -105;
    const uint32_t flags = get2(e + 56);
    NetRoute r = {};
    r.ns = ns;
    r.source = r.via = kAny4;
    r.to = addr4(e + 12);
    r.type = (flags & 0x200) != 0 ? 7 : 1; // RTF_REJECT
    r.proto = 3;
    r.metric = get2(e + 80) != 0 ? get2(e + 80) - 1u : 0;
    if (get2(e + 8) != 2) return -97;
    const int32_t prefix = (flags & 4) != 0 ? 32 : prefix_of(addr4(e + 44)); // RTF_HOST
    if (prefix < 0) return -22;
    r.prefix = static_cast<uint8_t>(96 + prefix);
    if (!(masked(r.to, r.prefix) == r.to)) return -22;
    if ((flags & 2) != 0) { // RTF_GATEWAY
        r.via = addr4(e + 28);
        if (r.via.any()) return -22;
    }
    r.scope = r.via.any() ? 253 : 0;
    if (device[0] != 0 && (r.link = link_named(ns, device)) == nullptr) return -19;
    if (!add) {
        NetRoute was;
        const int64_t gone = route_gone(r, &was);
        if (gone == 0) goalkeeper_route(was, true);
        return gone;
    }
    if (const int64_t no = route_that(r); no != 0) return no;
    const int64_t done = route_add(r, false, true, true);
    if (done == 0) goalkeeper_route(r, false);
    return done;
}

uint32_t goalkeeper_list(int ns, uint8_t *to, uint32_t room) {
    NetSection section;
    (void)link_loop(ns);
    uint32_t n = 0;
    for (const Link *l = g_links; l != nullptr; l = l->next)
        for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) {
            if (a->link != l || l->ns != ns || !a->ip.v4()) continue;
            if (to == nullptr) { n += 40; continue; }
            if (n + 40 > room) return n;
            __builtin_memset(to + n, 0, 40);
            __builtin_memcpy(to + n, a->label, 16);
            put_name4(to + n + 16, a->ip);
            n += 40;
        }
    return n;
}

int64_t goalkeeper_pair(const uint8_t *here, int ns, const uint8_t *there) {
    NetSection section;
    if (!ways_ready()) return -105;
    const Addr at[2] = {addr4(here), addr4(there)};
    const int in[2] = {0, ns};
    Link *l[2] = {};
    for (uint32_t i = 0; i < 2; ++i) {
        char name[16];
        (void)link_loop(in[i]);
        free_name(in[i], name);
        l[i] = link_make(in[i], LinkKind::pair, name, 1500);
        if (l[i] != nullptr) continue;
        if (i != 0) link_remove(l[0]);
        return -105;
    }
    l[0]->peer = l[1];
    l[1]->peer = l[0];
    for (uint32_t i = 0; i < 2; ++i) {
        (void)link_address(l[i], at[i], 128, kAny4, 0, false);
        link_set_up(l[i], true);
        goalkeeper_link(*l[i], false);
        for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) if (a->link == l[i]) goalkeeper_address(*a, false);
        NetRoute r = {};
        r.ns = in[i];
        r.to = at[1 - i];
        r.prefix = 128;
        r.via = kAny4;
        r.link = l[i];
        r.source = at[i];
        r.scope = 253;
        r.proto = 3;
        r.type = 1;
        if (route_add(r, false, true, true) == 0) goalkeeper_route(r, false);
    }
    return 0;
}

bool goalkeeper_seen(int ns, uint32_t i, Link *out) {
    NetLook look;
    for (const Link *l = g_links; l != nullptr; l = l->next) {
        if (l->ns != ns || i-- != 0) continue;
        *out = *l;
        return true;
    }
    return false;
}

} // namespace index
