#include "index/antenna.hpp"

#include "index/dark_matter.hpp"
#include "index/event_queue.hpp"

namespace index {

// The options of network sockets (Linux sock_setsockopt, do_ip_setsockopt, do_ipv6_setsockopt,
// do_tcp_setsockopt), and what a receive tells besides the bytes. An option that has no effect here
// is refused, -ENOPROTOOPT: a program that asks for one and is told "yes" relies on it.

namespace {

constexpr int64_t kNoSuch = -92, kBad = -22;
constexpr int kSocket = 1, kIp = 0, kTcp = 6, kUdp = 17, kIpv6 = 41, kIcmpv6 = 58, kRaw = 255;
constexpr uint32_t kMostBuffer = 212992;         // net.core.[rw]mem_max

int32_t word(const uint8_t *value) { int32_t v; __builtin_memcpy(&v, value, 4); return v; }

// ---- groups --------------------------------------------------------------------------------

int64_t group_link(Antenna &a, const Addr &ip, uint32_t link, const Addr &mine, Link **out) {
    if (!ip.multicast()) return kBad;
    if (link != 0) {
        *out = link_numbered(a.ns, link);
    } else if (!mine.any()) {
        *out = nullptr;
        for (const LinkAddr *l = g_link_addrs; l != nullptr; l = l->next) if (l->link->ns == a.ns && l->ip == mine) *out = l->link;
    } else {
        Way way;
        *out = railgun_way(a.ns, ip, kAny4, a.link, &way) == 0 ? way.link : nullptr;
    }
    return *out != nullptr ? 0 : -19; // -ENODEV
}
int64_t join(Antenna &a, const Addr &ip, uint32_t link, const Addr &mine) {
    Link *l = nullptr;
    if (const int64_t r = group_link(a, ip, link, mine, &l); r != 0) return r;
    uint32_t n = 0;
    for (const Audience *g = a.groups; g != nullptr; g = g->next, ++n) if (g->ip == ip && g->link == l->index) return -98; // -EADDRINUSE
    if (n >= 20) return -105; // -ENOBUFS (igmp_max_memberships)
    auto *g = static_cast<Audience *>(dark_matter_alloc(sizeof(Audience)));
    if (g == nullptr) return -105;
    *g = {a.groups, ip, l->index};
    a.groups = g;
    return 0;
}
int64_t leave(Antenna &a, const Addr &ip, uint32_t link, const Addr &mine) {
    Link *l = nullptr;
    if (const int64_t r = group_link(a, ip, link, mine, &l); r == kBad) return r;
    for (Audience **at = &a.groups; *at != nullptr; at = &(*at)->next) {
        Audience *g = *at;
        if (!(g->ip == ip) || (l != nullptr && g->link != l->index)) continue;
        *at = g->next;
        dark_matter_free(g);
        return 0;
    }
    return -99; // -EADDRNOTAVAIL
}

// ---- setting -------------------------------------------------------------------------------

int64_t set_socket(Antenna &a, int name, const uint8_t *value, uint32_t len, uint32_t rights) {
    Orders &o = a.orders;
    if (name == 25) { // SO_BINDTODEVICE: a name, or nothing
        char device[16] = {};
        for (uint32_t i = 0; i < len && i < 15 && value[i] != 0; ++i) device[i] = static_cast<char>(value[i]);
        if (a.link != 0 && (rights & 2) == 0) return -1; // -EPERM
        const Link *l = device[0] != 0 ? link_named(a.ns, device) : nullptr;
        if (device[0] != 0 && l == nullptr) return -19;
        a.link = l != nullptr ? l->index : 0;
        ++g_ways_version; // (its way is looked for anew, and so is everybody's)
        return 0;
    }
    if (len < 4) return kBad;
    const int32_t v = word(value);
    const bool on = v != 0;
    switch (name) {
    case 1:
        if (on && (rights & 1) == 0) return -13;
        o.debug = on;
        return 0;
    case 2: o.reuse_address = on; return 0;
    case 3: case 4: case 30: case 38: case 39: return kNoSuch; // they can only be read
    case 5: o.dont_route = on; return 0;
    case 6: o.broadcast = on; return 0;
    case 7: case 32: case 8: case 33: { // SO_SNDBUF(FORCE), SO_RCVBUF(FORCE)
        const bool force = name >= 32, out = name == 7 || name == 32;
        if (force && (rights & 1) == 0) return -1;
        uint32_t n = static_cast<uint32_t>(v);
        if (force) n = v < 0 ? 0 : n;
        else n = n < kMostBuffer ? n : kMostBuffer;
        if (n > 8u << 20) n = 8u << 20;
        const uint32_t twice = 2 * n, floor = out ? 4608 : 2304;
        (out ? o.out_most : o.in_most) = twice > floor ? twice : floor;
        (out ? o.out_fixed : o.in_fixed) = true;
        if (a.kind == AntennaKind::tcp) queens_buffers(a);
        net_news(a, out ? kNewsOut : kNewsIn);
        return 0;
    }
    case 9:
        o.keepalive = on;
        if (a.kind == AntennaKind::tcp) queens_keep(a);
        return 0;
    case 10: o.oob_inline = on; return 0;
    case 12:
        if ((v < 0 || v > 6) && (rights & 3) == 0) return -1;
        o.priority = static_cast<uint32_t>(v);
        return 0;
    case 13:
        if (len < 8) return kBad;
        o.lingers = on;
        if (on) o.linger = word(value + 4) < 0 ? INT32_MAX / 1000 : word(value + 4);
        return 0;
    case 14: return 0; // SO_BSDCOMPAT: nothing on Linux either
    case 15: o.reuse_port = on; return 0;
    case 18:
        o.low_water = v < 0 ? INT32_MAX : v == 0 ? 1 : v;
        net_news(a, kNewsIn);
        return 0;
    case 29: case 63: o.say_when = on ? 1 : 0; return 0;
    case 35: case 64: o.say_when = on ? 2 : 0; return 0;
    case 36:
        if ((rights & 3) == 0) return -1;
        o.mark = static_cast<uint32_t>(v);
        return 0;
    case 40: o.say_dropped = on; return 0;
    case 62: // SO_BINDTOIFINDEX
        if (a.link != 0 && (rights & 2) == 0) return -1;
        if (v < 0) return kBad;
        if (v != 0 && link_numbered(a.ns, static_cast<uint32_t>(v)) == nullptr) return -19;
        a.link = static_cast<uint32_t>(v);
        ++g_ways_version;
        return 0;
    default: return kNoSuch;
    }
}

int64_t set_ip(Antenna &a, int name, const uint8_t *value, uint32_t len, uint32_t rights) {
    Orders &o = a.orders;
    const int32_t v = len >= 4 ? word(value) : len != 0 ? value[0] : 0;
    const bool on = v != 0;
    const auto flag = [&](bool &f) -> int64_t { f = on; return 0; };
    switch (name) {
    case 1: o.tos = static_cast<uint8_t>(a.kind == AntennaKind::tcp ? (v & ~3) | (o.tos & 3) : v); return 0;
    case 2:
        if (len < 1 || (v != -1 && (v < 1 || v > 255))) return kBad;
        o.ttl = static_cast<int16_t>(v);
        return 0;
    case 3: return a.kind == AntennaKind::raw ? flag(o.header_included) : kNoSuch;
    case 4: return len == 0 ? 0 : kNoSuch; // IP_OPTIONS: only "none"
    case 8: return flag(o.say_to[0]);
    case 10:
        if (v < 0 || v > 5) return kBad;
        o.pmtu[0] = static_cast<uint8_t>(v);
        return 0;
    case 11: return flag(o.say_errors[0]);
    case 12: return flag(o.say_ttl[0]);
    case 13: return flag(o.say_tos[0]);
    case 15: if (len < 1) return kBad; return flag(o.freebind);
    case 19: // IP_TRANSPARENT
        if (v != 0 && (rights & 3) == 0) return -1;
        if (len < 1) return kBad;
        return flag(o.transparent);
    case 24: return flag(o.no_port_yet);
    case 32: { // IP_MULTICAST_IF: an address, ip_mreq, ip_mreqn
        if (a.kind == AntennaKind::tcp || len < 4) return kBad;
        const Addr mine = addr4(value + (len >= 8 ? 4 : 0));
        uint32_t link = len >= 12 ? static_cast<uint32_t>(word(value + 8)) : 0;
        if (link != 0) {
            if (link_numbered(a.ns, link) == nullptr) return -99;
        } else if (!mine.any()) {
            for (const LinkAddr *l = g_link_addrs; l != nullptr; l = l->next) if (l->link->ns == a.ns && l->ip == mine) link = l->link->index;
            if (link == 0) return -99;
        }
        if (link != 0 && a.link != 0 && a.link != link) return kBad;
        o.wide_link = link;
        o.wide_from = mine;
        return 0;
    }
    case 33:
        if (a.kind == AntennaKind::tcp || len < 1 || v < -1 || v > 255) return kBad;
        o.wide_ttl = static_cast<int16_t>(v == -1 ? 1 : v);
        return 0;
    case 34: if (len < 1) return kBad; return flag(o.wide_loop[0]);
    case 35: case 36: { // IP_ADD_MEMBERSHIP, IP_DROP_MEMBERSHIP: ip_mreq, ip_mreqn
        if (a.kind == AntennaKind::tcp) return -71; // -EPROTO
        if (len < 8) return kBad;
        const uint32_t link = len >= 12 ? static_cast<uint32_t>(word(value + 8)) : 0;
        return name == 35 ? join(a, addr4(value), link, addr4(value + 4)) : leave(a, addr4(value), link, addr4(value + 4));
    }
    case 42: case 45: // MCAST_JOIN_GROUP, MCAST_LEAVE_GROUP: group_req
        if (len < 136) return kBad;
        if (value[8] != 2) return -99;
        return name == 42 ? join(a, addr4(value + 12), static_cast<uint32_t>(word(value)), kAny4)
                          : leave(a, addr4(value + 12), static_cast<uint32_t>(word(value)), kAny4);
    case 49:
        if (len < 1 || v < 0 || v > 1) return kBad;
        return flag(o.wide_all);
    case 51: { // IP_LOCAL_PORT_RANGE
        if (len != 4) return kBad;
        const auto low = static_cast<uint16_t>(v), high = static_cast<uint16_t>(static_cast<uint32_t>(v) >> 16);
        if (low != 0 && high != 0 && low > high) return kBad;
        o.ports_from = low;
        o.ports_to = high;
        return 0;
    }
    default: return kNoSuch;
    }
}

int64_t set_ip6(Antenna &a, int name, const uint8_t *value, uint32_t len, uint32_t rights) {
    Orders &o = a.orders;
    if (len < 4) return kBad;
    const int32_t v = word(value);
    const bool on = v != 0;
    const auto flag = [&](bool &f) -> int64_t { f = on; return 0; };
    Addr ip;
    switch (name) {
    case 16:
        if (v < -1 || v > 255) return kBad;
        o.hops = static_cast<int16_t>(v);
        return 0;
    case 17:
        if (a.kind == AntennaKind::tcp) return kNoSuch;
        if (v != 0 && link_numbered(a.ns, static_cast<uint32_t>(v)) == nullptr) return -19;
        if (v != 0 && a.link != 0 && a.link != static_cast<uint32_t>(v)) return kBad;
        o.wide_link = static_cast<uint32_t>(v);
        return 0;
    case 18:
        if (a.kind == AntennaKind::tcp) return kNoSuch;
        if (v < -1 || v > 255) return kBad;
        o.wide_hops = static_cast<int16_t>(v == -1 ? 1 : v);
        return 0;
    case 19: if (v < 0 || v > 1) return kBad; return flag(o.wide_loop[1]);
    case 20: case 21:
        if (a.kind == AntennaKind::tcp) return -71;
        if (len < 20) return kBad;
        __builtin_memcpy(ip.b, value, 16);
        if (ip.v4()) return kBad;
        return name == 20 ? join(a, ip, static_cast<uint32_t>(word(value + 16)), kAny4) : leave(a, ip, static_cast<uint32_t>(word(value + 16)), kAny4);
    case 23:
        if (v < 0 || v > 5) return kBad;
        o.pmtu[1] = static_cast<uint8_t>(v);
        return 0;
    case 25: return flag(o.say_errors[1]);
    case 26:
        if (a.here.port != 0 || a.ip_given) return kBad;
        return flag(a.only6);
    case 29: if (v < 0 || v > 1) return kBad; return flag(o.wide_all);
    case 49: return flag(o.say_to[1]);
    case 51: return flag(o.say_ttl[1]);
    case 66: return flag(o.say_tos[1]);
    case 67:
        if (v < -1 || v > 255) return kBad;
        o.class6 = static_cast<uint8_t>(v == -1 ? 0 : v);
        return 0;
    case 75:
        if (v != 0 && (rights & 3) == 0) return -1;
        return flag(o.transparent);
    case 78: return flag(o.freebind);
    default: return kNoSuch;
    }
}

int64_t set_tcp(Antenna &a, int name, const uint8_t *value, uint32_t len) {
    Orders &o = a.orders;
    if (name == 13) { // TCP_CONGESTION: there is one
        const auto is = [&](const char *what) {
            uint32_t i = 0;
            while (i < len && what[i] != 0 && value[i] == static_cast<uint8_t>(what[i])) ++i;
            return what[i] == 0 && (i == len || value[i] == 0);
        };
        return len == 0 ? kBad : is("reno") ? 0 : -2; // -ENOENT
    }
    if (len < 4) return kBad;
    const int32_t v = word(value);
    const auto within = [&](int32_t from, int32_t to) { return v >= from && v <= to; };
    switch (name) {
    case 1:
        o.nodelay = v != 0;
        if (o.nodelay) queens_push(a);
        return 0;
    case 2:
        if (v != 0 && !within(88, 32767)) return kBad;
        o.most_mss = static_cast<uint16_t>(v);
        return 0;
    case 3:
        o.cork = v != 0;
        if (!o.cork) queens_push(a);
        return 0;
    case 4:
        if (!within(1, 32767)) return kBad;
        o.keep_idle = static_cast<uint32_t>(v);
        queens_keep(a);
        return 0;
    case 5:
        if (!within(1, 32767)) return kBad;
        o.keep_gap = static_cast<uint32_t>(v);
        return 0;
    case 6:
        if (!within(1, 127)) return kBad;
        o.keep_tries = static_cast<uint8_t>(v);
        return 0;
    case 7:
        if (!within(1, 127)) return kBad;
        o.syn_tries = static_cast<uint8_t>(v);
        return 0;
    case 8: o.linger2 = v < 0 ? -1 : v > 120 ? 120 : v; return 0;
    case 12: queens_quick(a, v != 0); return 0;
    case 18:
        if (v < 0) return kBad;
        o.user_timeout = static_cast<uint32_t>(v);
        return 0;
    case 25:
        o.lowat = static_cast<uint32_t>(v);
        net_news(a, kNewsOut);
        return 0;
    default: return kNoSuch;
    }
}

} // namespace

int64_t antenna_set(int idx, int level, int name, const uint8_t *value, uint32_t len, uint32_t rights) {
    NetSection section;
    Antenna *a = antenna_of(idx);
    if (a == nullptr) return -9;
    if (level == kSocket) return set_socket(*a, name, value, len, rights);
    if (level == kIp && !(a->v6 && a->kind == AntennaKind::raw)) return set_ip(*a, name, value, len, rights);
    if (level == kIpv6 && a->v6) return set_ip6(*a, name, value, len, rights);
    if (level == kTcp && a->kind == AntennaKind::tcp) return set_tcp(*a, name, value, len);
    if (level == kUdp && a->kind == AntennaKind::udp && name == 1) { // UDP_CORK
        if (len < 4) return kBad;
        a->orders.cork = word(value) != 0;
        if (!a->orders.cork) antenna_push(*a);
        return 0;
    }
    if (a->kind == AntennaKind::raw && name == 1 && ((level == kRaw && a->protocol == 1) || (level == kIcmpv6 && a->protocol == 58))) {
        const uint32_t most = level == kRaw ? 4 : 32; // ICMP_FILTER, ICMPV6_FILTER
        if (len == 0) return kBad;
        __builtin_memcpy(a->orders.types, value, len < most ? len : most);
        return 0;
    }
    return kNoSuch;
}

// ---- reading ----------------------------------------------------------------------------------

int64_t antenna_get(int idx, int level, int name, uint8_t *value, uint32_t len) {
    NetSection section;
    const Antenna *a = antenna_of(idx);
    if (a == nullptr) return -9;
    const Orders &o = a->orders;
    const bool tcp = a->kind == AntennaKind::tcp;
    const auto bytes = [&](const void *from, uint32_t n) -> int64_t {
        n = n < len ? n : len;
        __builtin_memcpy(value, from, n);
        return n;
    };
    const auto say = [&](int32_t v) -> int64_t {
        if (level == kIp && len < 4 && len != 0 && v >= 0 && v <= 255) {
            value[0] = static_cast<uint8_t>(v);
            return 1;
        }
        return bytes(&v, 4);
    };
    if (level == kSocket) {
        switch (name) {
        case 1: return say(o.debug);
        case 2: return say(o.reuse_address);
        case 5: return say(o.dont_route);
        case 6: return say(o.broadcast);
        case 7: return say(static_cast<int32_t>(o.out_most));
        case 8: return say(static_cast<int32_t>(o.in_most));
        case 9: return say(o.keepalive);
        case 10: return say(o.oob_inline);
        case 11: case 14: return say(0);
        case 12: return say(static_cast<int32_t>(o.priority));
        case 13: { const int32_t v[2] = {o.lingers, o.linger}; return bytes(v, 8); }
        case 15: return say(o.reuse_port);
        case 18: return say(o.low_water);
        case 19: return say(1);
        case 25: {
            const Link *l = a->link != 0 ? link_numbered(a->ns, a->link) : nullptr;
            if (l == nullptr) return 0;
            if (len < 16) return kBad;
            uint32_t n = 0;
            while (l->name[n] != 0) ++n;
            return bytes(l->name, n + 1);
        }
        case 29: case 63: return say(o.say_when == 1);
        case 35: case 64: return say(o.say_when == 2);
        case 36: return say(static_cast<int32_t>(o.mark));
        case 40: return say(o.say_dropped);
        case 57: { const uint64_t v = reinterpret_cast<uint64_t>(a) >> 11 & 0xffffffffffull; return len < 8 ? kBad : bytes(&v, 8); } // SO_COOKIE
        case 62: return say(static_cast<int32_t>(a->link));
        default: return kNoSuch;
        }
    }
    const auto mtu = [&]() -> int64_t {
        Way way;
        const End to = a->there;
        if (a->there.ip.any() || railgun_way_to(a->ns, to, a->for_many ? kAny6 : a->here.ip, a->link, &way) != 0) return -107;
        return static_cast<int64_t>(way.mtu);
    };
    if (level == kIp && !(a->v6 && a->kind == AntennaKind::raw)) {
        switch (name) {
        case 1: return say(o.tos);
        case 2: return say(o.ttl >= 0 ? o.ttl : 64);
        case 3: return a->kind == AntennaKind::raw ? say(o.header_included) : kNoSuch;
        case 4: return 0; // there are none
        case 8: return say(o.say_to[0]);
        case 10: return say(o.pmtu[0]);
        case 11: return say(o.say_errors[0]);
        case 12: return say(o.say_ttl[0]);
        case 13: return say(o.say_tos[0]);
        case 14: { const int64_t m = mtu(); return m < 0 ? m : say(static_cast<int32_t>(m)); }
        case 15: return say(o.freebind);
        case 19: return say(o.transparent);
        case 24: return say(o.no_port_yet);
        case 32: return bytes(o.wide_from.ip4(), 4);
        case 33: return say(o.wide_ttl);
        case 34: return say(o.wide_loop[0]);
        case 49: return say(o.wide_all);
        case 51: return say(static_cast<int32_t>(static_cast<uint32_t>(o.ports_to) << 16 | o.ports_from));
        default: return kNoSuch;
        }
    }
    if (level == kIpv6 && a->v6) {
        switch (name) {
        case 16: return say(o.hops >= 0 ? o.hops : 64);
        case 17: return tcp ? kNoSuch : say(static_cast<int32_t>(o.wide_link));
        case 18: return tcp ? kNoSuch : say(o.wide_hops);
        case 19: return say(o.wide_loop[1]);
        case 23: return say(o.pmtu[1]);
        case 24: { const int64_t m = mtu(); return m < 0 ? m : say(static_cast<int32_t>(m)); }
        case 25: return say(o.say_errors[1]);
        case 26: return say(a->only6);
        case 29: return say(o.wide_all);
        case 49: return say(o.say_to[1]);
        case 51: return say(o.say_ttl[1]);
        case 66: return say(o.say_tos[1]);
        case 67: return say(o.class6);
        case 75: return say(o.transparent);
        case 78: return say(o.freebind);
        default: return kNoSuch;
        }
    }
    if (level == kTcp && tcp) {
        const Ship &s = a->ship;
        const bool fresh = s.state == TcpState::closed || s.state == TcpState::listen;
        switch (name) {
        case 1: return say(o.nodelay);
        case 2: return say(fresh && o.most_mss != 0 ? o.most_mss : s.mss);
        case 3: return say(o.cork);
        case 4: return say(static_cast<int32_t>(o.keep_idle));
        case 5: return say(static_cast<int32_t>(o.keep_gap));
        case 6: return say(o.keep_tries);
        case 7: return say(o.syn_tries);
        case 8: return say(o.linger2);
        case 11: {
            uint8_t info[kOptionMost] = {};
            return bytes(info, queens_info(*a, info));
        }
        case 12: return say(!s.pingpong);
        case 13: return bytes("reno\0\0\0\0\0\0\0\0\0\0\0", 16);
        case 18: return say(static_cast<int32_t>(o.user_timeout));
        case 25: return say(static_cast<int32_t>(o.lowat));
        default: return kNoSuch;
        }
    }
    if (level == kUdp && a->kind == AntennaKind::udp && name == 1) return say(o.cork);
    if (a->kind == AntennaKind::raw && name == 1 && level == kRaw && a->protocol == 1) return bytes(o.types, 4);
    if (a->kind == AntennaKind::raw && name == 1 && level == kIcmpv6 && a->protocol == 58) return bytes(o.types, 32);
    return kNoSuch;
}

// ---- control messages ---------------------------------------------------------------------------

uint32_t antenna_notes(int idx, Letter *l, bool back, uint8_t *to, uint32_t room, bool *cut) {
    Orders o;
    uint32_t dropped = 0;
    bool v6 = false, any = false;
    Addr mine = kAny4;
    const Slip &slip = slip_of(l);
    {
        NetLook look;
        const Antenna *a = antenna_of(idx);
        if (a == nullptr) return 0;
        o = a->orders;
        dropped = a->dropped;
        v6 = a->v6;
        for (const LinkAddr *x = g_link_addrs; x != nullptr && !any; x = x->next)
            if (x->link->ns == a->ns && x->link->index == slip.link && x->ip.v4() == slip.to.v4()) {
                mine = x->ip;
                any = true;
            }
        if (railgun_local(a->ns, slip.to)) mine = slip.to;
    }
    uint32_t n = 0;
    const auto put = [&](int32_t level, int32_t type, const void *data, uint32_t len) {
        if (*cut || n + 16 > room) { // (Linux put_cmsg: what does not fit is cut off, a header alone is nothing)
            *cut = true;
            return;
        }
        uint32_t fits = len;
        if (n + 16 + len > room) {
            fits = room - n - 16;
            *cut = true;
        }
        const uint64_t whole = 16 + fits;
        __builtin_memcpy(to + n, &whole, 8);
        __builtin_memcpy(to + n + 8, &level, 4);
        __builtin_memcpy(to + n + 12, &type, 4);
        __builtin_memcpy(to + n + 16, data, fits);
        n += 16 + fits;
        while (n % 8 != 0 && n < room) to[n++] = 0;
    };
    const bool v4 = back ? slip.from.v4() : slip.to.v4();
    if (back) {
        const Setback &s = setback_of(l);
        uint8_t x[16 + 28] = {};
        __builtin_memcpy(x, &s.error, 4);
        x[4] = s.origin;
        x[5] = s.type;
        x[6] = s.code;
        __builtin_memcpy(x + 8, &s.info, 4);
        if (v4) {
            x[16] = 2;
            __builtin_memcpy(x + 20, s.offender.ip4(), 4);
            put(0, 11, x, 32);
        } else {
            x[16] = 10;
            __builtin_memcpy(x + 24, s.offender.b, 16);
            put(41, 25, x, 44);
        }
        return n;
    }
    if (o.say_when != 0) {
        const uint64_t ns = linux_timerfd_now_ns(true) - net_us(net_now() - slip.when) * 1000,
                       v[2] = {ns / 1000000000, o.say_when == 1 ? ns % 1000000000 / 1000 : ns % 1000000000};
        put(1, o.say_when == 1 ? 29 : 35, v, 16);
    }
    if (o.say_dropped && dropped != 0) put(1, 40, &dropped, 4);
    if (v4 && o.say_to[0]) {
        uint8_t x[12];
        __builtin_memcpy(x, &slip.link, 4);
        __builtin_memcpy(x + 4, mine.ip4(), 4);
        __builtin_memcpy(x + 8, slip.to.ip4(), 4);
        put(0, 8, x, 12);
    }
    const int32_t ttl = slip.ttl;
    if (v4 && o.say_ttl[0]) put(0, 2, &ttl, 4);
    if (v4 && o.say_tos[0]) put(0, 1, &slip.tos, 1);
    if (v6 && o.say_to[1]) {
        uint8_t x[20];
        __builtin_memcpy(x, slip.to.b, 16);
        __builtin_memcpy(x + 16, &slip.link, 4);
        put(41, 50, x, 20);
    }
    if (v6 && !v4 && o.say_ttl[1]) put(41, 52, &ttl, 4);
    const int32_t tos = slip.tos;
    if (v6 && !v4 && o.say_tos[1]) put(41, 67, &tos, 4);
    return n;
}

} // namespace index
