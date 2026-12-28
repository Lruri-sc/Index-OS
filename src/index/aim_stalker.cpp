#include "index/aim_stalker.hpp"

#include "drivers/misaka_mail.hpp"
#include "index/dark_matter.hpp"

namespace index {

Neighbour *g_neighbours = nullptr;

namespace {

uint32_t g_neighbour_count = 0;
// (Linux: base_reachable_time, delay_first_probe_time, retrans_time, mcast_solicit,
// unres_qlen_bytes, gc_thresh1, gc_thresh3.)
constexpr uint32_t kReachable = 30000, kDelay = 5000, kAgain = 1000, kQuestions = 3, kWaiting = 212992, kKeep = 128, kMost = 1024;
constexpr uint8_t kEverybody[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, kNobody[6] = {};

void frame(Link *link, const uint8_t *to, uint32_t type, Letter *l) {
    l->at -= 14;
    l->len += 14;
    uint8_t *e = l->begin();
    __builtin_memcpy(e, to, 6);
    __builtin_memcpy(e + 6, link->mac, 6);
    put16(e + 12, type);
    link->out.bytes += l->len;
    ++link->out.packets;
    if (!drivers::misaka_mail_send(l)) ++link->out.dropped;
}

void arp(Link *link, uint32_t what, const uint8_t *to, const Addr &from, const uint8_t *target_mac, const Addr &target) {
    Letter *l = letter_new(0);
    if (l == nullptr) return;
    l->at = kHeadRoom;
    l->len = 46; // (the least a frame has to carry)
    uint8_t *m = l->begin();
    __builtin_memset(m, 0, l->len);
    put16(m, 1);
    put16(m + 2, 0x0800);
    m[4] = 6;
    m[5] = 4;
    put16(m + 6, what);
    __builtin_memcpy(m + 8, link->mac, 6);
    __builtin_memcpy(m + 14, from.ip4(), 4);
    __builtin_memcpy(m + 18, target_mac, 6);
    __builtin_memcpy(m + 24, target.ip4(), 4);
    frame(link, to, 0x0806, l);
}

// The address of ours that somebody at `ip` on this link will answer to.
Addr asker(const Link *link, const Addr &ip) {
    Addr any = kAny4;
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) {
        if (a->link != link || !a->ip.v4()) continue;
        if (addr_under(ip, a->ip, a->prefix)) return a->ip;
        if (any.any()) any = a->ip;
    }
    return any;
}
bool there(const Neighbour &n) { // at the other end of a pair
    return n.link->kind == LinkKind::pair && n.link->peer->up && railgun_local(n.link->peer->ns, n.ip);
}
void ask(Neighbour &n) {
    const bool known = n.state == Trace::probe;
    ++n.asked;
    if (n.link->kind == LinkKind::pair) return;
    arp(n.link, 1, known ? n.mac : kEverybody, asker(n.link, n.ip), known ? n.mac : kNobody, n.ip);
}

void let_go(Neighbour &n, bool told) { // of what waits for it
    while (n.first != nullptr) {
        Letter *l = n.first;
        n.first = l->next;
        if (told) railgun_nobody_there(n.link, l);
        else letter_free(l);
    }
    n.end = &n.first;
    n.waiting = 0;
}
void away(Neighbour *n) {
    for (Neighbour **at = &g_neighbours; *at != nullptr; at = &(*at)->next)
        if (*at == n) { *at = n->next; break; }
    let_go(*n, false);
    net_due_gone(n->due);
    --g_neighbour_count;
    dark_matter_free(n);
}

void learn(Neighbour &n, const uint8_t *mac, Trace state) {
    __builtin_memcpy(n.mac, mac, 6);
    n.state = state;
    n.asked = 0;
    n.heard = net_now();
    net_not_due(n.due);
    Link *const link = n.link;
    uint8_t to[6];
    __builtin_memcpy(to, mac, 6);
    Letter *l = n.first;
    n.first = nullptr;
    n.end = &n.first;
    n.waiting = 0;
    while (l != nullptr) { // (behind a pair an answer comes at once, and may need room for a neighbour: `n` can be gone)
        Letter *next = l->next;
        if (link->kind == LinkKind::pair) railgun_across(link, l);
        else frame(link, to, 0x0800, l);
        l = next;
    }
}

void due(Due *d) {
    auto &n = *reinterpret_cast<Neighbour *>(reinterpret_cast<uint8_t *>(d) - __builtin_offsetof(Neighbour, due));
    if (there(n)) return learn(n, n.link->peer->mac, Trace::reachable);
    switch (n.state) {
    case Trace::delay: // nobody has said that it works: a question to where it was
        n.state = Trace::probe;
        n.asked = 0;
        [[fallthrough]];
    case Trace::incomplete:
    case Trace::probe:
        if (n.asked < kQuestions) {
            ask(n);
            net_due(n.due, net_now() + net_span(kAgain));
            return;
        }
        n.state = Trace::failed;
        let_go(n, true);
        return;
    default: return;
    }
}

Neighbour *meet(Link *link, const Addr &ip) { // found or made: null: no room for more
    if (Neighbour *n = stalker_find(link, ip)) return n;
    if (g_neighbour_count >= kKeep) { // the one that nobody has needed for the longest time makes room
        Neighbour *old = nullptr;
        for (Neighbour *n = g_neighbours; n != nullptr; n = n->next)
            if (n->state != Trace::permanent && n->first == nullptr && (old == nullptr || n->used < old->used)) old = n;
        if (old != nullptr && (g_neighbour_count >= kMost || net_now() - old->used > net_span(5000))) away(old);
        else if (g_neighbour_count >= kMost) return nullptr;
    }
    auto *n = static_cast<Neighbour *>(dark_matter_alloc(sizeof(Neighbour)));
    if (n == nullptr || !net_due_room()) {
        dark_matter_free(n);
        return nullptr;
    }
    *n = {g_neighbours, link, ip, {}, Trace::failed, 0, 0, net_now(), nullptr, nullptr, 0, {due}};
    n->end = &n->first;
    g_neighbours = n;
    ++g_neighbour_count;
    return n;
}

} // namespace

Trace stalker_state(const Neighbour &n) {
    return n.state == Trace::reachable && net_now() - n.heard > net_span(kReachable) ? Trace::stale : n.state;
}

Neighbour *stalker_find(Link *link, const Addr &ip) {
    for (Neighbour *n = g_neighbours; n != nullptr; n = n->next) if (n->link == link && n->ip == ip) return n;
    return nullptr;
}

void stalker_send(const Way &way, Letter *l) {
    if (way.broadcast) return frame(way.link, kEverybody, 0x0800, l);
    if (way.multicast) {
        const uint8_t *ip = way.next.ip4();
        const uint8_t to[6] = {1, 0, 0x5e, static_cast<uint8_t>(ip[1] & 0x7f), ip[2], ip[3]};
        return frame(way.link, to, 0x0800, l);
    }
    Neighbour *n = meet(way.link, way.next);
    if (n == nullptr) return letter_free(l);
    n->used = net_now();
    n->state = stalker_state(*n);
    if (way.link->kind == LinkKind::pair) {
        if (n->state == Trace::permanent || there(*n)) return railgun_across(way.link, l);
        if (n->state != Trace::incomplete) n->state = Trace::failed; // (they were there)
    }
    switch (n->state) {
    case Trace::stale: // it is used, and in a while somebody has to have said that it still works
        n->state = Trace::delay;
        net_due(n->due, net_now() + net_span(kDelay));
        [[fallthrough]];
    case Trace::reachable: case Trace::delay: case Trace::probe: case Trace::permanent:
        return frame(way.link, n->mac, 0x0800, l);
    case Trace::failed: // (every packet is a new attempt)
        n->state = Trace::incomplete;
        n->asked = 0;
        ask(*n);
        net_due(n->due, net_now() + net_span(kAgain));
        break;
    case Trace::incomplete: break;
    }
    while (n->first != nullptr && n->waiting + l->len > kWaiting) { // the oldest goes
        Letter *old = n->first;
        n->first = old->next;
        if (n->first == nullptr) n->end = &n->first;
        n->waiting -= old->len;
        ++way.link->out.dropped;
        letter_free(old);
    }
    l->next = nullptr;
    *n->end = l;
    n->end = &l->next;
    n->waiting += l->len;
}

void stalker_arp(Link *link, const uint8_t *m, uint32_t len) {
    if (len < 28 || be16(m) != 1 || be16(m + 2) != 0x0800 || m[4] != 6 || m[5] != 4) return;
    const uint32_t what = be16(m + 6);
    const uint8_t *mac = m + 8;
    const Addr from = addr4(m + 14), to = addr4(m + 24);
    if ((what != 1 && what != 2) || from.multicast() || from.everybody() || to.loopback() || to.multicast() || (mac[0] & 1) != 0) return;
    bool ours = false;
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) {
        if (a->link->ns != link->ns) continue;
        if (a->ip == from && !from.any()) return; // (another one has our address, or it is our own voice)
        ours = ours || a->ip == to;
    }
    if (what == 1 && from.any()) { // "has anybody this address?" (RFC 5227)
        if (ours) arp(link, 2, mac, to, mac, from);
        return;
    }
    Neighbour *n = what == 1 && ours ? meet(link, from) : stalker_find(link, from);
    if (n != nullptr && n->state != Trace::permanent) {
        const bool asked = what == 2 && (n->state == Trace::incomplete || n->state == Trace::probe || n->state == Trace::delay);
        const bool same = __builtin_memcmp(n->mac, mac, 6) == 0;
        if (asked) learn(*n, mac, Trace::reachable);
        else if (!same || n->state == Trace::incomplete || n->state == Trace::failed) learn(*n, mac, Trace::stale);
    }
    if (what == 1 && ours) arp(link, 2, mac, to, mac, from);
}

void stalker_look() {
    for (Neighbour *n = g_neighbours; n != nullptr;) {
        if (n->state != Trace::incomplete || !there(*n)) { n = n->next; continue; }
        learn(*n, n->link->peer->mac, Trace::reachable);
        n = g_neighbours; // (see there)
    }
}

void stalker_confirm(const Way &way) {
    if (way.link->kind != LinkKind::card) return;
    Neighbour *n = stalker_find(way.link, way.next);
    if (n == nullptr || (n->state != Trace::reachable && n->state != Trace::stale && n->state != Trace::delay && n->state != Trace::probe)) return;
    n->state = Trace::reachable;
    n->asked = 0;
    n->heard = net_now();
}

void stalker_announce(Link *link, const Addr &ip) {
    if (ip.v4()) arp(link, 1, kEverybody, ip, kNobody, ip);
}

void stalker_forget(Link *link) {
    for (Neighbour *n = g_neighbours, *next; n != nullptr; n = next) {
        next = n->next;
        if (n->link == link) away(n);
    }
}

int64_t stalker_set(Link *link, const Addr &ip, const uint8_t *mac, bool permanent) {
    if (link->kind == LinkKind::loop || (link->kind == LinkKind::card && !ip.v4())) return -22;
    Neighbour *n = meet(link, ip);
    if (n == nullptr) return -105; // -ENOBUFS
    learn(*n, mac, permanent ? Trace::permanent : Trace::stale);
    return 0;
}
int64_t stalker_drop(Link *link, const Addr &ip) {
    Neighbour *n = stalker_find(link, ip);
    if (n == nullptr) return -2; // -ENOENT
    away(n);
    return 0;
}

} // namespace index
