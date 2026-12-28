#include "index/antenna.hpp"

#include "index/dark_matter.hpp"
#include "index/dhcp.hpp"
#include "index/event_queue.hpp"
#include "index/usermode.hpp"

namespace index {

Antenna *g_antennas = nullptr;
uint32_t g_raw_tcp = 0;

namespace {

const Antenna kFreshAntenna{}; // (to copy from: it is too large for the stack)

Antenna *g_table[kAntennas];   // by their numbers
uint32_t g_first_free = 0;     // no number below this one is free
uint32_t g_waiting = 0;        // letters that lie with all of them
constexpr uint32_t kPortLists = 256, kPairLists = 1024;
Antenna *g_ports[3][kPortLists]; // tcp, udp, ping
Antenna *g_pairs[kPairLists];

Antenna *&ports_of(AntennaKind kind, int ns, uint16_t port) {
    return g_ports[static_cast<uint32_t>(kind)][(port + static_cast<uint32_t>(ns) * 37) % kPortLists];
}
Antenna *&pairs_of(int ns, const End &here, const End &there) {
    static uint64_t key[3];
    if (key[0] == 0) {
        const uint64_t word = 3;
        for (uint32_t i = 0; i < 3; ++i) { const uint64_t w[2] = {word, i}; key[i] = net_secret(w, 2) | 1; }
    }
    const auto mix = [](uint64_t a, uint64_t b) { const auto p = static_cast<unsigned __int128>(a) * b; return static_cast<uint64_t>(p) ^ static_cast<uint64_t>(p >> 64); };
    const uint64_t ends = static_cast<uint64_t>(here.port) << 48 | static_cast<uint64_t>(there.port) << 32 | static_cast<uint32_t>(ns);
    const uint64_t h = mix(here.ip.half(1) ^ key[0], there.ip.half(1) ^ key[1]) ^ here.ip.half(0) ^ there.ip.half(0);
    return g_pairs[mix(h ^ ends, key[2]) % kPairLists];
}
void hang(Antenna *&list, Antenna &a, Hook Antenna::*where) {
    Hook &h = a.*where;
    h.next = list;
    h.at = &list;
    if (list != nullptr) (list->*where).at = &h.next;
    list = &a;
}
bool same(const End &a, const End &b) { return a.port == b.port && a.ip == b.ip; }
bool on_a_link(const Addr &ip) { return ip.b[0] == 0xfe && (ip.b[1] & 0xc0) == 0x80; } // fe80::/10
// "Nobody in particular" is this machine, for an IPv6 socket that has an IPv4 address over IPv4.
Addr meant(const Antenna &a, const Addr &ip) { return ip == kAny6 ? a.here.ip.v4() ? kLoop4 : kLoop6 : ip; }
// The address that what it sends comes from. any(): the way has to say.
Addr sender(const Antenna &a) { return !a.for_many ? a.here.ip : a.here.ip.v4() ? kAny4 : kAny6; }
bool datagrams(const Antenna &a) { return a.kind != AntennaKind::tcp; }

// Two sockets want the same port: does one of them get what is meant for the other?
uint32_t families(const Addr &ip, bool only6) { return ip.v4() ? 1 : ip.any() && !only6 ? 3 : 2; } // 1: IPv4, 2: IPv6
bool overlap(const Antenna &a, const Addr &ip, const Antenna &b) {
    if (a.link != 0 && b.link != 0 && a.link != b.link) return false;
    if (ip.any() || b.here.ip.any()) return (families(ip, a.only6) & families(b.here.ip, b.only6)) != 0;
    return ip == b.here.ip;
}
// May `a` have this address and port beside those that have it already? (Linux inet_bind_conflict,
// udp_lib_lport_inuse)
bool may_have(const Antenna &a, const Addr &ip, uint16_t port) {
    for (const Antenna *b = ports_of(a.kind, a.ns, port); b != nullptr; b = b->port.next) {
        if (b == &a || b->ns != a.ns || b->here.port != port || !overlap(a, ip, *b)) continue;
        if (a.orders.reuse_port && b->orders.reuse_port && (a.uid == b->uid || b->ship.state == TcpState::time_wait)) continue;
        if (a.orders.reuse_address && b->orders.reuse_address && b->ship.state != TcpState::listen) continue;
        return false;
    }
    return true;
}
uint16_t pick_port(const Antenna &a) { // one that nobody has. 0: there is none
    const uint32_t from = a.orders.ports_from != 0 ? a.orders.ports_from : 32768, to = a.orders.ports_to != 0 ? a.orders.ports_to : 60999,
                   n = to - from + 1, start = net_random() % n;
    for (uint32_t i = 0; i < n; ++i) {
        const auto port = static_cast<uint16_t>(from + (start + i) % n);
        const Antenna *b = ports_of(a.kind, a.ns, port);
        while (b != nullptr && (b->ns != a.ns || b->here.port != port)) b = b->port.next;
        if (b == nullptr) return port;
    }
    return 0;
}
void has_port(Antenna &a, uint16_t port) {
    antenna_unhang(a, &Antenna::port);
    a.here.port = port;
    if (port != 0 && a.kind != AntennaKind::raw) hang(ports_of(a.kind, a.ns, port), a, &Antenna::port);
}
bool some_port(Antenna &a) { // whoever sends without having asked for one gets one
    if (a.here.port != 0 || a.kind == AntennaKind::raw) return true;
    const uint16_t port = pick_port(a);
    if (port != 0) has_port(a, port);
    return port != 0;
}

// How well a socket fits what has come for `here` by `link` (0: nobody knows). -1: not at all.
// (Linux compute_score)
int fits(const Antenna &a, const End &here, const End &there, uint32_t link) {
    const bool v4 = here.ip.v4();
    if ((a.link != 0 && link != 0 && a.link != link) || (v4 ? a.v6 && (a.only6 || a.kind == AntennaKind::ping) : !a.v6)) return -1;
    int score = a.v6 ? 1 : 2;
    if (!a.here.ip.any()) {
        if (!(a.here.ip == here.ip)) return -1;
        score += 4;
    } else if (a.here.ip.v4() && !v4) {
        return -1;
    }
    if (a.connected && datagrams(a)) {
        if (!same(a.there, there)) return -1;
        score += 8;
    }
    return score + (a.link != 0 ? 4 : 0);
}
// Of several that share the port (SO_REUSEPORT) each one gets its share of the others.
Antenna *best(Antenna *list, int ns, const End &here, const End &there, uint32_t link, bool listeners) {
    Antenna *found = nullptr;
    int most = -1;
    uint32_t n = 0, luck = 0;
    for (Antenna *a = list; a != nullptr; a = a->port.next) {
        if (a->ns != ns || a->here.port != here.port || (listeners && a->ship.state != TcpState::listen)) continue;
        const int score = fits(*a, here, there, link);
        if (score < 0 || score < most) continue;
        if (score > most) {
            most = score;
            found = a;
            n = 1;
        } else if (a->orders.reuse_port) {
            if (n == 1) luck = there.ip.word4() * 2654435761u ^ there.port * 40503u;
            luck = luck * 1664525 + 1013904223;
            if ((static_cast<uint64_t>(luck) * ++n) >> 32 == 0) found = a;
        }
    }
    return found;
}

int free_number() {
    while (g_first_free < kAntennas && g_table[g_first_free] != nullptr) ++g_first_free;
    return g_first_free < kAntennas ? static_cast<int>(g_first_free) : -23; // -ENFILE
}
void has_number(Antenna &a, int n) {
    a.number = n;
    a.refs = 1;
    __atomic_store_n(&g_table[n], &a, __ATOMIC_RELEASE);
}

bool in_group(const Antenna &a, const Addr &ip, uint32_t link) {
    for (const Audience *g = a.groups; g != nullptr; g = g->next) if (g->ip == ip && (g->link == 0 || g->link == link)) return true;
    return false;
}

} // namespace

Antenna *antenna_of(int idx) { return idx >= 0 && static_cast<uint32_t>(idx) < kAntennas ? g_table[idx] : nullptr; }
int antenna_ns(int idx) {
    NetLook look;
    const Antenna *a = antenna_of(idx);
    return a != nullptr ? a->ns : 0;
}
bool antenna_only6(int idx) {
    NetLook look;
    const Antenna *a = antenna_of(idx);
    return a != nullptr && a->only6;
}
uint32_t antenna_low_water(int idx) {
    NetLook look;
    const Antenna *a = antenna_of(idx);
    return a != nullptr ? static_cast<uint32_t>(a->orders.low_water) : 1;
}
AntennaKind antenna_kind(int idx) {
    const Antenna *a = idx >= 0 && static_cast<uint32_t>(idx) < kAntennas ? __atomic_load_n(&g_table[idx], __ATOMIC_ACQUIRE) : nullptr;
    return a != nullptr ? a->kind : AntennaKind::tcp;
}

// ---- making and ending them -----------------------------------------------------------

Antenna *antenna_make(AntennaKind kind, int ns) {
    auto *a = static_cast<Antenna *>(half_page_new());
    if (a == nullptr || !net_due_room()) {
        half_page_free(a);
        return nullptr;
    }
    __builtin_memcpy(static_cast<void *>(a), &kFreshAntenna, sizeof *a);
    a->kind = kind;
    a->ns = ns;
    a->due.run = queens_due;
    a->in_end = &a->in_first;
    a->back_end = &a->back_first;
    hang(g_antennas, *a, &Antenna::every);
    return a;
}
void antenna_unhang(Antenna &a, Hook Antenna::*where) {
    Hook &h = a.*where;
    if (h.at == nullptr) return;
    *h.at = h.next;
    if (h.next != nullptr) (h.next->*where).at = h.at;
    h = {};
}
Antenna *antenna_child(Antenna &listener) {
    Antenna *a = antenna_make(AntennaKind::tcp, listener.ns);
    if (a == nullptr) return nullptr;
    a->protocol = listener.protocol;
    a->v6 = listener.v6;
    a->only6 = listener.only6;
    a->uid = listener.uid;
    a->link = listener.link;
    a->orders = listener.orders;
    antenna_take_port(*a, listener);
    return a;
}
void antenna_take_port(Antenna &a, const Antenna &like) {
    has_port(a, like.here.port);
    a.port_given = like.port_given;
    a.ip_given = like.ip_given;
}
void antenna_end(Antenna &a) {
    if (a.gone) return;
    a.gone = true;
    antenna_unhang(a, &Antenna::every);
    antenna_unhang(a, &Antenna::port);
    antenna_unhang(a, &Antenna::pair);
    while (a.groups != nullptr) {
        Audience *g = a.groups;
        a.groups = g->next;
        dark_matter_free(g);
    }
    const auto burn = [](Letter *l) {
        while (l != nullptr) {
            Letter *next = l->next;
            letter_free(l);
            --g_waiting;
            l = next;
        }
    };
    burn(a.in_first);
    burn(a.back_first);
    a.in_first = a.back_first = nullptr;
    letter_free(a.held);
    a.held = nullptr;
    a.ship.in.empty();
    a.ship.out.empty();
    if (a.kind == AntennaKind::raw && a.protocol == 6) --g_raw_tcp;
    net_due_gone(a.due);
    if (a.out_cost == 0) net_free(a);
}
void antenna_letter_back(Antenna &a, uint32_t cost) {
    const uint32_t before = a.out_cost, most = a.orders.out_most;
    a.out_cost -= cost;
    if (a.gone) {
        if (a.out_cost == 0) net_free(a);
        return;
    }
    // (Who waits to send goes on below the limit, poll() speaks of room below half of it.)
    const auto below = [&](uint32_t limit) { return before >= limit && a.out_cost < limit; };
    if (below(most) || below(most / 2)) net_news(a, kNewsOut);
}
int32_t antenna_take_error(Antenna &a) {
    const int32_t e = a.error;
    a.error = 0;
    return -e;
}

Antenna *antenna_find_pair(int ns, const End &here, const End &there) {
    for (Antenna *a = pairs_of(ns, here, there); a != nullptr; a = a->pair.next)
        if (a->ns == ns && same(a->here, here) && same(a->there, there)) return a;
    return nullptr;
}
void antenna_pair(Antenna &a) {
    antenna_unhang(a, &Antenna::pair);
    hang(pairs_of(a.ns, a.here, a.there), a, &Antenna::pair);
}
Antenna *antenna_find_listener(int ns, const End &here, const End &there, uint32_t link) {
    return best(ports_of(AntennaKind::tcp, ns, here.port), ns, here, there, link, true);
}

int antenna_socket(AntennaKind kind, uint8_t protocol, int ns, uint32_t uid, bool v6) {
    NetSection section;
    if (link_loop(ns) == nullptr) return -105; // (a namespace has one from the beginning)
    const int n = free_number();
    if (n < 0) return n;
    Antenna *a = antenna_make(kind, ns);
    if (a == nullptr) return -105; // -ENOBUFS
    a->protocol = protocol;
    a->uid = uid;
    a->v6 = v6;
    a->here.ip = a->there.ip = v6 ? kAny6 : kAny4;
    if (kind == AntennaKind::tcp) { // (Linux tcp_rmem, tcp_wmem)
        a->orders.in_most = 131072;
        a->orders.out_most = 16384;
    }
    if (kind == AntennaKind::raw) {
        a->orders.header_included = protocol == 255; // IPPROTO_RAW
        if (protocol == 6) ++g_raw_tcp;
    }
    has_number(*a, n);
    return n;
}
void antenna_hold(int idx) {
    NetLook look;
    if (Antenna *a = antenna_of(idx)) ++a->refs;
}
void antenna_drop(int idx) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    if (a == nullptr || --a->refs != 0) return;
    g_table[idx] = nullptr;
    if (static_cast<uint32_t>(idx) < g_first_free) g_first_free = static_cast<uint32_t>(idx);
    a->number = -1;
    a->linger_until = 0;
    if (a->kind == AntennaKind::tcp) queens_leave(*a);
    else antenna_end(*a);
}
bool antenna_facts(int idx, AntennaKind *kind, bool *v6, uint8_t *protocol) {
    NetLook look;
    const Antenna *a = antenna_of(idx);
    if (a == nullptr) return false;
    if (kind != nullptr) *kind = a->kind;
    if (v6 != nullptr) *v6 = a->v6;
    if (protocol != nullptr) *protocol = a->protocol;
    return true;
}

// ---- names --------------------------------------------------------------------------------

int64_t antenna_bind(int idx, const End &at, uint32_t link, bool low_ports) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    if (a == nullptr) return -9;
    const auto known = [&] {
        if (at.ip.any() || at.ip.multicast() || at.ip.everybody() || railgun_local(a->ns, at.ip) || a->orders.anywhere()) return true;
        Way way; // (a net's address for all that are in it)
        return railgun_way(a->ns, at.ip, kAny4, 0, &way) == 0 && way.broadcast;
    };
    const bool raw = a->kind == AntennaKind::raw, tcp = a->kind == AntennaKind::tcp;
    // (What is wrong first is said first: Linux __inet_bind, __inet6_bind.)
    if (a->v6 && (at.ip.v4() ? a->only6 : tcp && at.ip.multicast())) return -22;
    if (!a->v6 && !known()) return -99; // -EADDRNOTAVAIL
    if (!raw && a->kind != AntennaKind::ping && at.port != 0 && at.port < 1024 && !low_ports) return -13; // -EACCES
    if ((tcp && a->ship.state != TcpState::closed) || (!raw && a->here.port != 0)) return -22;
    if (a->v6) {
        if (on_a_link(at.ip) && link == 0 && a->link == 0) return -22;
        if (!known()) return -99;
    }
    if (link != 0) a->link = link;
    if (!raw) {
        uint16_t port = at.port;
        if (port == 0 && !(a->orders.no_port_yet && !at.ip.any()) && (port = pick_port(*a)) == 0) return -98; // -EADDRINUSE
        if (port != 0 && !may_have(*a, at.ip, port)) return -98;
        a->here.ip = at.ip;
        has_port(*a, port);
        a->port_given = at.port != 0;
    }
    a->here.ip = at.ip;
    a->ip_given = !at.ip.any();
    a->for_many = a->ip_given && (at.ip.multicast() || at.ip.everybody() || (!a->orders.anywhere() && !railgun_local(a->ns, at.ip)));
    return 0;
}

int64_t antenna_name(int idx, bool peer, End *name, uint32_t *link) {
    NetLook look;
    const Antenna *a = antenna_of(idx);
    if (a == nullptr) return -9;
    if (link != nullptr) *link = a->link;
    if (!peer) {
        *name = a->here;
        if (a->kind == AntennaKind::raw) name->port = a->protocol;
        return 0;
    }
    if (a->kind == AntennaKind::tcp ? a->there.port == 0 || a->ship.state == TcpState::closed || a->ship.state == TcpState::syn_sent || a->ship.state == TcpState::listen
                                    : !a->connected) return -107; // -ENOTCONN
    *name = a->there;
    return 0;
}

namespace {

void nameless(Antenna &a) { // what was not asked for by bind() is given back
    const Addr any = a.v6 ? kAny6 : kAny4;
    a.there = {any, 0};
    if (!a.ip_given) a.here.ip = any;
    if (!a.ip_given) a.for_many = false;
    if (!a.port_given) has_port(a, 0);
}

// The connection is over, and the socket is as good as new: what has come and was not read is gone,
// too, or whoever it calls next would seem to have said it (Linux tcp_disconnect).
void begin_anew(Antenna &a) {
    a.ship.in.empty();
    a.ship.read = a.ship.next;
    a.ship.fin_in = false;
    a.in_shut = a.out_shut = a.calling = a.connected = false;
    nameless(a);
}

int64_t connect_tcp(Antenna &a, const End &to, uint32_t link, int64_t bad) {
    const TcpState state = a.ship.state;
    if (a.calling) {
        if (state == TcpState::syn_sent || state == TcpState::syn_received) return -114; // -EALREADY
        a.calling = false;
        if (state != TcpState::closed) {
            a.connected = true;
            return 0;
        }
        const int64_t e = antenna_take_error(a);
        begin_anew(a);
        return e != 0 ? e : -103; // -ECONNABORTED
    }
    if (a.connected || state != TcpState::closed) return -106; // -EISCONN
    if (bad != 0) return bad;
    if (to.ip.multicast() || to.ip.everybody() || (a.only6 && to.ip.v4())) return -101;
    if (on_a_link(to.ip) && (link != 0 && a.link != 0 ? link != a.link : link == 0 && a.link == 0)) return -22;
    Way way;
    if (link != 0 && a.link == 0) a.link = link;
    const int64_t r = railgun_way_to(a.ns, {meant(a, to.ip), to.port}, sender(a), a.link, &way);
    if (r != 0) return r;
    if (way.broadcast || way.multicast) return -101;
    const End there = {way.moved ? to.ip : way.to, to.port};
    const Addr from = sender(a).any() ? way.source : a.here.ip;
    uint32_t iss = 0;
    if (a.here.port == 0) {
        if (!some_port(a)) return -99;
    } else if (Antenna *old = antenna_find_pair(a.ns, {from, a.here.port}, there)) {
        iss = queens_reuse(*old);
        if (iss == 0) return -99; // -EADDRNOTAVAIL
    }
    a.here.ip = from;
    a.for_many = false;
    a.there = there;
    antenna_pair(a);
    a.calling = true;
    a.error = 0;
    (void)queens_connect(a, way, iss);
    return -115; // -EINPROGRESS
}
int64_t connect_datagrams(Antenna &a, const End &to, uint32_t link, int64_t bad) {
    if (!some_port(a)) return -11;
    if (bad != 0) return bad;
    if (a.only6 && to.ip.v4()) return -101;
    uint32_t out = a.link != 0 ? a.link : link;
    if (on_a_link(to.ip) && out == 0) return -22;
    Addr from = sender(a);
    if (to.ip.multicast()) {
        if (out == 0) out = a.orders.wide_link;
        if (from.any()) from = a.orders.wide_from;
    }
    Way way;
    const int64_t r = railgun_way_to(a.ns, {meant(a, to.ip), to.port}, from, out, &way);
    if (r != 0) return r;
    if (way.broadcast && !a.orders.broadcast) return -13; // -EACCES
    if (a.here.ip.any()) a.here.ip = from.any() ? way.source : from;
    a.there = {way.moved ? to.ip : way.to, to.port};
    a.connected = true;
    a.soft_error = 0;
    return 0;
}

} // namespace

int64_t antenna_connect(int idx, const End &to, uint32_t link, int64_t bad) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    if (a == nullptr) return -9;
    return a->kind == AntennaKind::tcp ? connect_tcp(*a, to, link, bad) : connect_datagrams(*a, to, link, bad);
}
int64_t antenna_disconnect(int idx) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    if (a == nullptr) return -9;
    if (a->kind == AntennaKind::tcp) {
        const TcpState was = a->ship.state;
        const bool told = was != TcpState::closed && was != TcpState::listen && was != TcpState::last_ack && was != TcpState::closing;
        queens_abort(*a);
        begin_anew(*a);
        a->error = told ? 104 : 0; // (Linux tcp_disconnect leaves that behind)
    } else {
        a->connected = false;
        nameless(*a);
        a->link = 0;
    }
    net_news(*a, kNewsIn | kNewsOut | (a->kind == AntennaKind::tcp ? kNewsAccept : 0)); // (it may have listened)
    return 0;
}

int64_t antenna_listen(int idx, int32_t backlog) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    if (a == nullptr) return -9;
    if (a->kind != AntennaKind::tcp) return -95; // -EOPNOTSUPP
    const TcpState state = a->ship.state;
    if (a->connected || a->calling || (state != TcpState::closed && state != TcpState::listen)) return -22;
    if (state == TcpState::closed) {
        if (!some_port(*a)) return -98;
        if (!may_have(*a, a->here.ip, a->here.port)) return -98; // (somebody else has begun to listen there)
    }
    return queens_listen(*a, static_cast<uint32_t>(backlog) > 4096 ? 4096 : static_cast<uint32_t>(backlog)); // somaxconn
}
bool antenna_listening(int idx) {
    NetLook look;
    const Antenna *a = antenna_of(idx);
    return a != nullptr && a->kind == AntennaKind::tcp && a->ship.state == TcpState::listen;
}
int antenna_accept(int idx, End *from) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    if (a == nullptr) return -9;
    if (a->kind != AntennaKind::tcp) return -95;
    if (a->ship.state != TcpState::listen) return -22;
    if (a->ship.waiting == nullptr) return -11;
    const int n = free_number();
    if (n < 0) return n;
    Antenna *c = queens_accept(*a);
    has_number(*c, n);
    c->connected = true;
    *from = c->there;
    return n;
}

int64_t antenna_shutdown(int idx, int how) {
    if (how < 0 || how > 2) return -22;
    NetSection section;
    Antenna *a = antenna_of(idx);
    if (a == nullptr) return -9;
    const bool in = how != 1, out = how != 0;
    int64_t r = 0;
    if (a->kind != AntennaKind::tcp) {
        if (!a->connected) r = -107;
        if (a->kind != AntennaKind::raw || a->connected) {
            a->in_shut = a->in_shut || in;
            a->out_shut = a->out_shut || out;
        }
    } else {
        switch (a->ship.state) {
        case TcpState::listen:
            if (!in) break;
            queens_silence(*a);
            break;
        case TcpState::syn_sent:
            queens_abort(*a);
            a->in_shut = a->out_shut = false;
            a->error = 104;
            a->calling = false;
            nameless(*a);
            break;
        case TcpState::closed:
            r = -107;
            [[fallthrough]];
        default:
            a->in_shut = a->in_shut || in;
            if (out && !a->out_shut) {
                a->out_shut = true;
                queens_shutdown(*a);
            }
        }
    }
    net_news(*a, kNewsIn | kNewsOut | (a->kind == AntennaKind::tcp ? kNewsAccept : 0));
    return r;
}
void antenna_fail(int idx, int32_t error) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    if (a == nullptr) return;
    a->error = error;
    net_news(*a, kNewsIn | kNewsOut);
}
int64_t antenna_sock_error(int idx, bool soft) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    if (a == nullptr) return 0;
    if (a->error == 0 && soft) { // (Linux sock_error, then sk_err_soft)
        const int32_t e = a->soft_error;
        a->soft_error = 0;
        return e;
    }
    return -antenna_take_error(*a);
}
namespace {
bool lingered(const Antenna &a) { // (Linux sk_stream_wait_close: nothing of ours is on its way any more)
    const TcpState s = a.ship.state;
    return a.linger_until <= net_now() || (s != TcpState::fin_wait1 && s != TcpState::closing && s != TcpState::last_ack);
}
} // namespace
bool antenna_linger(int idx) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    if (a == nullptr || a->refs != 1 || a->kind != AntennaKind::tcp || !a->orders.lingers || a->orders.linger <= 0) return false;
    if (a->linger_until == 0) {
        if (queens_unread(*a) != 0) return false; // (that ends it at once)
        if (!a->out_shut) {
            a->out_shut = true;
            queens_shutdown(*a);
        }
        a->linger_until = net_now() + net_span(1000ull * static_cast<uint32_t>(a->orders.linger));
        net_due(a->due, a->linger_until);
    }
    return !lingered(*a);
}
bool antenna_lingered(int idx) {
    NetLook look;
    const Antenna *a = antenna_of(idx);
    return a == nullptr || lingered(*a);
}

// ---- streams -----------------------------------------------------------------------------------

int64_t antenna_write(int idx, const uint8_t *from, uint32_t n, bool more) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    return a == nullptr ? -9 : queens_write(*a, from, n, more);
}
int64_t antenna_read(int idx, uint8_t *to, uint32_t n, uint32_t skip, bool peek, bool some) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    return a == nullptr ? -9 : queens_read(*a, to, n, skip, peek, some);
}

// ---- datagrams -----------------------------------------------------------------------------------

uint32_t antenna_cost(uint32_t len) {
    // (What Linux's sk_buff of a datagram takes: a kmalloc()ed piece for the headers, the data and
    // skb_shared_info, and the sk_buff itself.)
    uint32_t n = 512;
    const uint32_t need = len + 64 + 320;
    while (n < need && n < 8192) n *= 2;
    if (n < need) n = (need + 4095) & ~4095u;
    return n + 256;
}

namespace {

uint32_t waiting_most() { return static_cast<uint32_t>(g_net_fund.most) * 2; } // (as much memory as the streams may have)

// Takes the letter, whose packet is as the program will see it.
void deliver(Antenna &a, Letter *l, const Packet &p, uint16_t port) {
    l->cost = antenna_cost(l->len);
    if (a.in_cost + l->cost > a.orders.in_most && a.in_cost != 0) {
        ++a.dropped;
        ++g_net_counts.rcvbuf_errors;
        return letter_free(l);
    }
    if (g_waiting >= waiting_most()) {
        ++a.dropped;
        return letter_free(l);
    }
    slip_of(l) = {p.from, p.to, net_now(), p.link->index, port, p.ttl, p.tos};
    l->next = nullptr;
    l->owner = nullptr;
    *a.in_end = l;
    a.in_end = &l->next;
    a.in_cost += l->cost;
    ++g_waiting;
    net_news(a, kNewsIn);
}
Letter *copy(const uint8_t *from, uint32_t len) {
    Letter *l = letter_new(kHeadRoom + len + kLetterTail);
    if (l == nullptr) return nullptr;
    l->at = kHeadRoom;
    l->len = len;
    __builtin_memcpy(l->begin(), from, len);
    return l;
}
// The packet's own letter, from `at` on, if nobody else needs it and there is room for the slip.
Letter *take_over(Packet &p, const uint8_t *at, uint32_t len) {
    Letter *l = p.letter;
    if (l == nullptr || at < l->bytes() || at + len > l->bytes() + l->room - kLetterTail) return copy(at, len);
    p.letter = nullptr;
    l->at = static_cast<uint32_t>(at - l->bytes());
    l->len = len;
    return l;
}

bool wants(const Antenna &a, const Packet &p, const End &here, const End &there) {
    if (fits(a, here, there, p.link->index) < 0) return false;
    if (!p.to.multicast() || a.orders.wide_all) return true;
    return in_group(a, p.to, p.link->index);
}
// Is this machine in the group on that link? (Everybody is in 224.0.0.1 and in ff02::1.)
bool hears(int ns, const Addr &ip, uint32_t link) {
    constexpr Addr kNodes = {{0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
    if (ip == addr4(224, 0, 0, 1) || ip == kNodes) return true;
    for (const Antenna *a = g_antennas; a != nullptr; a = a->every.next)
        if (a->ns == ns && a->groups != nullptr && in_group(*a, ip, link)) return true;
    return false;
}

} // namespace

void antenna_udp_input(Packet &p) {
    ++g_net_counts.udp_in;
    if (p.len < 8 || be16(p.data + 4) < 8 || be16(p.data + 4) > p.len) {
        ++g_net_counts.udp_errors;
        return;
    }
    const End there = {p.from, be16(p.data)}, here = {p.to, be16(p.data + 2)};
    const uint8_t *data = p.data + 8;
    const uint32_t len = be16(p.data + 4) - 8u;
    Antenna *list = ports_of(AntennaKind::udp, p.ns, here.port);
    if (!p.wide) {
        Antenna *a = best(list, p.ns, here, there, p.link->index, false);
        if (a != nullptr) {
            Letter *l = take_over(p, data, len);
            if (l != nullptr) deliver(*a, l, p, there.port);
            return;
        }
        if (dhcp_input(p, data, len)) return;
        ++g_net_counts.udp_nobody;
        return railgun_refuse(p, 3, 3);
    }
    if (p.to.multicast() && !hears(p.ns, p.to, p.link->index)) return;
    Antenna *last = nullptr; // (everybody gets one, the last of them this one)
    for (Antenna *a = list; a != nullptr; a = a->port.next) {
        if (a->ns != p.ns || a->here.port != here.port || !wants(*a, p, here, there)) continue;
        if (last != nullptr) {
            Letter *l = copy(data, len);
            if (l != nullptr) deliver(*last, l, p, there.port);
        }
        last = a;
    }
    if (last == nullptr) {
        (void)dhcp_input(p, data, len);
        return;
    }
    Letter *l = take_over(p, data, len);
    if (l != nullptr) deliver(*last, l, p, there.port);
}

void antenna_ping_input(Packet &p) {
    const End here = {p.to, be16(p.data + 4)}, there = {p.from, 0};
    Antenna *a = best(ports_of(AntennaKind::ping, p.ns, here.port), p.ns, here, there, p.link->index, false);
    if (a == nullptr) return;
    Letter *l = take_over(p, p.data, p.len);
    if (l != nullptr) deliver(*a, l, p, 0);
}

bool antenna_raw_input(Packet &p) {
    bool any = false;
    const bool v4 = p.from.v4();
    if (p.to.multicast() && !hears(p.ns, p.to, p.link->index)) return true;
    for (Antenna *a = g_antennas, *next; a != nullptr; a = next) {
        next = a->every.next;
        if (a->kind != AntennaKind::raw || a->ns != p.ns || a->protocol != p.protocol || a->v6 == v4) continue;
        const End here = {p.to, 0}, there = {p.from, a->there.port};
        if (!wants(*a, p, {here.ip, a->here.port}, there)) continue;
        any = true;
        if ((p.protocol == 1 || p.protocol == 58) && p.len != 0 && (a->orders.types[p.data[0] / 32] >> p.data[0] % 32 & 1) != 0) continue;
        // (Of IPv4 they see the header as well.)
        Letter *l = v4 ? copy(p.head, p.head_len + p.len) : copy(p.data, p.len);
        if (l != nullptr) deliver(*a, l, p, 0);
    }
    return any;
}

void antenna_refused(int ns, uint8_t protocol, const End &here, const End &there, const Setback &why, const uint8_t *quoted, uint32_t len) {
    const AntennaKind kind = protocol == 17 ? AntennaKind::udp : protocol == 1 || protocol == 58 ? AntennaKind::ping : AntennaKind::raw;
    End mine = here;
    uint32_t skip = 0;
    Antenna *a = nullptr;
    if (kind == AntennaKind::udp) {
        a = best(ports_of(kind, ns, here.port), ns, here, there, 0, false);
        skip = 8;
    } else if (kind == AntennaKind::ping && len >= 8) {
        mine.port = be16(quoted + 4);
        a = best(ports_of(kind, ns, mine.port), ns, mine, there, 0, false);
    }
    if (a == nullptr) {
        for (Antenna *r = g_antennas; r != nullptr; r = r->every.next)
            if (r->kind == AntennaKind::raw && r->ns == ns && r->protocol == protocol && r->connected && r->there.ip == there.ip && why.hard) {
                r->error = static_cast<int32_t>(why.error);
                net_news(*r, kNewsIn | kNewsOut);
            }
        return;
    }
    const bool v6 = !there.ip.v4();
    bool hard = why.hard;
    if (why.info != 0) { // it was too large
        if (a->orders.pmtu[v6] == 0) return;
        hard = true;
    }
    if (a->orders.say_errors[v6]) {
        const uint32_t n = len > skip ? len - skip : 0;
        Letter *l = copy(quoted + (len > skip ? skip : len), n);
        if (l != nullptr) {
            l->cost = antenna_cost(n);
            if (a->in_cost + l->cost > a->orders.in_most) {
                letter_free(l);
            } else {
                slip_of(l) = {there.ip, here.ip, net_now(), 0, there.port, 0, 0};
                setback_of(l) = why;
                l->next = nullptr;
                *a->back_end = l;
                a->back_end = &l->next;
                a->in_cost += l->cost;
                ++g_waiting;
            }
        }
    } else if (!hard || !a->connected) {
        return;
    }
    a->error = static_cast<int32_t>(why.error);
    net_news(*a, kNewsIn | kNewsOut);
}

namespace {

int64_t send_whole(Antenna *a, const Manner &how, Letter *l) {
    const uint32_t len = l->len;
    const auto no = [&](int64_t why) {
        letter_free(l);
        return why;
    };
    const Orders &o = a->orders;
    const bool raw = a->kind == AntennaKind::raw, ping = a->kind == AntennaKind::ping;
    if (!some_port(*a)) return no(kNoPortLeft);
    if (len > 65535) return no(-90); // -EMSGSIZE
    if (ping && (len < 8 || l->begin()[0] != (a->v6 ? 128 : 8) || l->begin()[1] != 0)) return no(-22);
    if (how.to == nullptr && !a->connected) return no(-89); // -EDESTADDRREQ
    End to = how.to != nullptr ? *how.to : a->there;
    if (a->kind == AntennaKind::udp && to.port == 0) return no(-22);
    if ((ping || raw) && a->v6 && to.ip.v4()) return no(-22); // (::ffff:a.b.c.d is for TCP and UDP)
    if (a->only6 && to.ip.v4()) return no(-101);
    to.ip = meant(*a, to.ip);
    const bool v6 = !to.ip.v4();
    uint32_t out = a->link != 0 ? a->link : how.link;
    Addr from = !how.from.any() ? how.from : sender(*a);
    if (to.ip.multicast()) {
        if (out == 0) out = o.wide_link;
        if (from.any()) from = o.wide_from;
    }
    if (!how.from.any() && !railgun_local(a->ns, how.from)) return no(-22);
    Way way;
    const int64_t r = railgun_way_to(a->ns, to, from, out, &way);
    if (r != 0) {
        if (r == -101) ++g_net_counts.out_no_route;
        return no(r);
    }
    if (way.broadcast && !o.broadcast) return no(-13);
    if (from.any()) from = way.source;
    if (len > 65535u - (raw && o.header_included ? 0 : raw ? 20 : 28) + (v6 ? 20 : 0)) return no(-90);
    if (a->error != 0) return no(antenna_take_error(*a));
    if (a->out_shut) return no(-32);
    const uint32_t cost = antenna_cost(len);
    if (!way.local) {
        if (a->out_cost >= o.out_most) return no(-11); // (the last one may go beyond it: Linux sock_alloc_send_pskb)
        l->owner = a;
        l->cost = cost;
        a->out_cost += cost;
    }
    Sending s = {};
    s.from = from;
    s.protocol = ping ? (v6 ? 58 : 1) : raw ? a->protocol : 17;
    const int32_t set = way.multicast ? (v6 ? o.wide_hops : o.wide_ttl) : (v6 ? o.hops : o.ttl);
    s.ttl = static_cast<uint8_t>(how.ttl >= 0 ? how.ttl : set >= 0 ? set : 64);
    s.tos = static_cast<uint8_t>(how.tos >= 0 ? how.tos : v6 ? o.class6 : o.tos);
    s.one_piece = o.pmtu[v6] >= 2; // IP_PMTUDISC_DO, PROBE
    s.quiet = !o.wide_loop[v6];
    s.whole = raw && o.header_included && !v6;
    if (s.whole && (len < 20 || (l->begin()[0] & 15u) * 4 > len || (l->begin()[0] & 15u) < 5)) return no(-22);
    if (a->kind == AntennaKind::udp) {
        l->at -= 8;
        l->len += 8;
        uint8_t *h = l->begin();
        put16(h, a->here.port);
        put16(h + 2, to.port);
        put16(h + 4, l->len);
        put16(h + 6, 0);
        if (!way.local) {
            uint16_t check = net_check(net_sum(h, l->len, net_pseudo(from, way.to, 17, l->len)));
            if (check == 0) check = 0xffff;
            __builtin_memcpy(h + 6, &check, 2);
        }
        ++g_net_counts.udp_out;
    } else if (ping || s.protocol == 58) {
        uint8_t *m = l->begin();
        if (len < 4) return no(-22);
        if (ping) put16(m + 4, a->here.port);
        put16(m + 2, 0);
        const uint16_t check = net_check(net_sum(m, len, v6 ? net_pseudo(from, way.to, 58, len) : 0));
        __builtin_memcpy(m + 2, &check, 2);
    }
    const int64_t sent = railgun_send(way, s, l);
    return sent != 0 ? sent : len;
}

// One more part of a datagram that is written in several calls. The first of them has said where
// it goes. (Linux: the socket is "corked")
int64_t send_part(Antenna &a, const Manner &how, Letter *l, bool more) {
    const uint32_t len = l->len;
    int64_t no = 0;
    if (a.out_cost >= a.orders.out_most) no = -11;
    else if (a.held == nullptr) {
        const End to = how.to != nullptr ? *how.to : a.there;
        if (!some_port(a)) no = kNoPortLeft;
        else if (how.to == nullptr && !a.connected) no = -89;
        else if (to.port == 0) no = -22;
        a.held_to = to;
        a.held_from = how.from;
        a.held_link = how.link;
        a.held_ttl = how.ttl;
        a.held_tos = how.tos;
    }
    const uint32_t before = a.held != nullptr ? a.held->len : 0, all = before + len;
    if (no == 0 && all > (a.held_to.ip.v4() ? 65507u : 65527u)) no = -90; // -EMSGSIZE
    if (no != 0) {
        letter_free(l);
        if (no == -90) {
            letter_free(a.held);
            a.held = nullptr;
        }
        return no;
    }
    if (a.held == nullptr) {
        a.held = l;
    } else {
        if (a.held->at + all + kLetterTail > a.held->room) { // (twice as large, so that this is not done for every byte)
            const uint32_t room = 2 * all < 65535 ? 2 * all : 65535;
            Letter *larger = letter_new(kHeadRoom + room + kLetterTail);
            if (larger == nullptr) {
                letter_free(l);
                letter_free(a.held);
                a.held = nullptr;
                return -105; // -ENOBUFS
            }
            larger->at = kHeadRoom;
            larger->len = before;
            __builtin_memcpy(larger->begin(), a.held->begin(), before);
            letter_free(a.held);
            a.held = larger;
        }
        __builtin_memcpy(a.held->begin() + before, l->begin(), len);
        a.held->len = all;
        letter_free(l);
    }
    if (more || a.orders.cork) return len;
    l = a.held;
    a.held = nullptr;
    const int64_t sent = send_whole(&a, {&a.held_to, a.held_from, a.held_link, a.held_ttl, a.held_tos}, l);
    return sent < 0 ? sent : len;
}

} // namespace

int64_t antenna_send(int idx, const Manner &how, Letter *l, bool more) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    if (a == nullptr) {
        letter_free(l);
        return -9;
    }
    const bool parts = a->kind == AntennaKind::udp && (a->held != nullptr || more || a->orders.cork);
    return parts ? send_part(*a, how, l, more) : send_whole(a, how, l);
}
void antenna_push(Antenna &a) {
    Letter *l = a.held;
    if (l == nullptr) return;
    a.held = nullptr;
    (void)send_whole(&a, {&a.held_to, a.held_from, a.held_link, a.held_ttl, a.held_tos}, l);
}

int64_t antenna_receive(int idx, bool peek, bool back, bool waits, Letter **out) {
    NetSection section;
    *out = nullptr;
    Antenna *a = antenna_of(idx);
    if (a == nullptr) return -9;
    Letter *&first = back ? a->back_first : a->in_first;
    if (!back && a->error != 0) return antenna_take_error(*a);
    Letter *l = first;
    if (l == nullptr) return !back && a->in_shut && waits ? 0 : -11;
    if (peek) {
        Letter *same = letter_new(l->room);
        if (same == nullptr) return -12;
        same->at = l->at;
        same->len = l->len;
        __builtin_memcpy(same->begin(), l->begin(), l->len);
        slip_of(same) = slip_of(l);
        setback_of(same) = setback_of(l);
        *out = same;
        return l->len;
    }
    first = l->next;
    if (first == nullptr) (back ? a->back_end : a->in_end) = &first;
    a->in_cost -= l->cost;
    --g_waiting;
    if (back) { // What came by ICMP is the socket's error as well: now the next one is, or none (Linux sock_dequeue_err_skb).
        if (first != nullptr && setback_of(first).origin >= 2) a->error = static_cast<int32_t>(setback_of(first).error);
        else if (setback_of(l).origin >= 2) a->error = 0;
        if (first != nullptr) net_news(*a, kNewsIn | kNewsOut);
    }
    *out = l;
    return l->len;
}

// ---- looking ----------------------------------------------------------------------------------------

bool antenna_recv_ready(int idx, uint32_t least) {
    NetLook look;
    const Antenna *a = antenna_of(idx);
    if (a == nullptr) return true;
    if (a->kind != AntennaKind::tcp) return a->in_first != nullptr || a->error != 0 || a->in_shut;
    return !queens_read_waits(*a) && (queens_unread(*a) >= least || a->error != 0 || a->in_shut || a->ship.fin_in || a->ship.state == TcpState::closed);
}
bool antenna_send_ready(int idx) {
    NetLook look;
    const Antenna *a = antenna_of(idx);
    if (a == nullptr || a->error != 0 || a->out_shut) return true;
    if (a->kind != AntennaKind::tcp) return a->out_cost < a->orders.out_most;
    const TcpState s = a->ship.state;
    if (s == TcpState::syn_sent || s == TcpState::syn_received) return false;
    return (s != TcpState::established && s != TcpState::close_wait) || (queens_room(*a) != 0 && a->ship.short_at == 0);
}
bool antenna_accept_ready(int idx) {
    NetLook look;
    const Antenna *a = antenna_of(idx);
    return a == nullptr || a->ship.state != TcpState::listen || a->ship.waiting != nullptr;
}
bool antenna_connect_ready(int idx) {
    NetLook look;
    const Antenna *a = antenna_of(idx);
    return a == nullptr || (a->ship.state != TcpState::syn_sent && a->ship.state != TcpState::syn_received);
}

uint32_t antenna_poll(int idx, PollStamp *stamp) {
    constexpr uint32_t kIn = 0x41, kOut = 0x104, kErr = 8, kHup = 0x10, kRdHup = 0x2000, kPri = 2;
    NetLook look;
    const Antenna *a = antenna_of(idx);
    if (a == nullptr) return kErr | kHup;
    if (stamp != nullptr) *stamp = {a->in_events, a->out_events};
    uint32_t r = 0;
    if (a->error != 0 || a->back_first != nullptr) r |= kErr;
    if (datagrams(*a)) {
        if (a->back_first != nullptr) r |= kPri;
        if (a->in_shut) r |= kIn | kRdHup;
        if (a->in_shut && a->out_shut) r |= kHup;
        if (a->in_first != nullptr) r |= kIn;
        if (a->out_cost < a->orders.out_most / 2) r |= kOut | 0x200;
        return r;
    }
    const TcpState s = a->ship.state;
    if (s == TcpState::listen) return a->ship.waiting != nullptr ? r | kIn : r;
    if (s == TcpState::closed || (a->in_shut && a->out_shut)) r |= kHup;
    if (a->in_shut) r |= kIn | kRdHup;
    if (s == TcpState::syn_sent || s == TcpState::syn_received) return r;
    const uint32_t unread = queens_unread(*a);
    if (unread != 0 && unread >= static_cast<uint32_t>(a->orders.low_water)) r |= kIn;
    if (a->out_shut || s == TcpState::closed || queens_writable(*a)) r |= kOut;
    return r;
}

int64_t antenna_queued(int idx, int what) {
    NetLook look;
    const Antenna *a = antenna_of(idx);
    if (a == nullptr) return -9;
    if (a->kind != AntennaKind::tcp) {
        if (what == 0) return a->in_first != nullptr ? a->in_first->len : 0;
        if (what == 1) return a->out_cost;
        return -22;
    }
    const Ship &s = a->ship;
    if (s.state == TcpState::listen) return -22;
    if (what == 0) return queens_unread(*a);
    if (s.state == TcpState::closed || s.state == TcpState::syn_sent || s.state == TcpState::syn_received) return 0;
    if (what == 1) return s.end - s.una + (s.fin && !seq_after(s.una, s.end) ? 1 : 0);
    return seq_before(s.nxt, s.end) ? s.end - s.nxt : 0;
}

uint32_t antenna_look(int ns, AntennaKind kind, bool v6, uint32_t skip, AntennaSeen *to, uint32_t most) {
    NetLook look;
    uint32_t n = 0;
    for (const Antenna *a = g_antennas; a != nullptr && n < most; a = a->every.next) {
        if (a->ns != ns || a->kind != kind || a->v6 != v6) continue;
        const Ship &s = a->ship;
        if (kind == AntennaKind::tcp && s.state == TcpState::closed) continue; // (Linux: it is in no table)
        if (kind != AntennaKind::tcp && kind != AntennaKind::raw && a->here.port == 0) continue;
        if (skip != 0) { --skip; continue; }
        AntennaSeen &x = to[n++];
        x = {};
        x.number = a->number;
        x.kind = kind;
        x.protocol = a->protocol;
        x.v6 = v6;
        x.here = a->here;
        x.there = a->there;
        if (kind == AntennaKind::raw) x.here.port = a->protocol;
        x.uid = a->uid;
        x.refs = a->refs;
        x.dropped = a->dropped;
        x.id = reinterpret_cast<uint64_t>(a);
        if (kind == AntennaKind::tcp) {
            x.state = s.state;
            x.out_waits = s.state == TcpState::listen ? s.backlog : s.end - s.una;
            x.in_waits = s.state == TcpState::listen ? s.waits : queens_unread(*a);
            if (s.state == TcpState::syn_sent || s.state == TcpState::syn_received || s.state == TcpState::time_wait) x.out_waits = x.in_waits = 0;
            x.timer = queens_timer(*a, &x.left);
            x.tries = s.tries;
            x.rto = s.rto;
            x.cwnd = s.cwnd;
            x.ssthresh = s.ssthresh >= 0x7fffffff ? -1 : static_cast<int32_t>(s.ssthresh);
        } else {
            x.state = a->connected ? TcpState::established : TcpState::closed;
            x.out_waits = a->out_cost;
            x.in_waits = a->in_cost;
        }
    }
    return n;
}

} // namespace index
