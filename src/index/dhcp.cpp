#include "index/dhcp.hpp"

#include "index/antenna.hpp"
#include "index/goalkeeper.hpp"
#include "index/imaginary_number_district.hpp"

namespace index {

namespace {

enum class Step : uint8_t { off, asking, chosen, bound };
struct Client {
    Link *card = nullptr;
    Step step = Step::off;
    bool fallen_back = false;    // it has the address it always has had
    uint32_t xid = 0;
    uint32_t times = 0;          // how often the same thing was asked
    uint64_t began = 0;
    uint64_t renew = 0, rebind = 0, ends = 0;
    Addr offered = kAny4;
    DhcpState state = {false, false, kAny4, kAny4, {kAny4, kAny4, kAny4}, kAny4, 24, 0, 0};
    Due due;
    uint8_t news = 0;            // for dhcp_tell(): 1 a lease, 2 fallen back, 3 it is over
} g_client;

constexpr Addr kUsual = addr4(10, 0, 2, 15), kUsualRouter = addr4(10, 0, 2, 2);
constexpr uint8_t kDiscover = 1, kOffer = 2, kRequest = 3, kAck = 5, kNak = 6;

bool ours_still(const Client &c) {
    bool there = false, other = false;
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) {
        if (a->link != c.card || !a->ip.v4()) continue;
        if (a->leased) there = true;
        else other = true;
    }
    return (c.state.ip.any() ? !there : there) && !other;
}
const LinkAddr *its_address(const Client &c) {
    const LinkAddr *a = g_link_addrs;
    while (a != nullptr && (a->link != c.card || !(a->ip == c.state.ip))) a = a->next;
    return a;
}
NetRoute its_route(const Client &c) { return {nullptr, c.card->ns, kAny4, 96, c.state.router, c.card, c.state.ip, 0, 0, 16, 1}; } // (RTPROT_DHCP)
void give_back(Client &c) { // the address, and with it its routes
    NetRoute was;
    if (!c.state.router.any() && route_gone(its_route(c), &was) == 0) goalkeeper_route(was, true);
    if (const LinkAddr *a = !c.state.ip.any() ? its_address(c) : nullptr) {
        const LinkAddr gone = *a;
        (void)link_address_gone(c.card, gone.ip, gone.prefix);
        goalkeeper_address(gone, true);
    }
    c.state.ip = c.state.router = kAny4;
    c.state.bound = false;
}
void take_it(Client &c, const Addr &ip, uint32_t prefix, const Addr &router) {
    if (c.state.ip == ip && c.state.prefix == prefix && c.state.router == router) return;
    give_back(c);
    Addr wide = ip;
    for (uint32_t i = prefix; i < 32; ++i) wide.b[12 + i / 8] = static_cast<uint8_t>(wide.b[12 + i / 8] | 0x80 >> i % 8);
    (void)link_address(c.card, ip, 96 + prefix, wide, 0, true);
    c.state.ip = ip;
    c.state.prefix = prefix;
    c.state.router = router;
    if (const LinkAddr *a = its_address(c)) goalkeeper_address(*a, false);
    if (!router.any() && route_add(its_route(c), true, true, false) == 0) goalkeeper_route(its_route(c), false);
}

void say(Client &c, uint8_t what) {
    Letter *l = letter_new(kHeadRoom + 8 + 300 + kLetterTail);
    if (l == nullptr) return;
    const bool renewing = c.step == Step::bound, wide = !renewing || net_now() >= c.rebind;
    l->at = kHeadRoom + 8;
    uint8_t *m = l->begin();
    __builtin_memset(m, 0, 300);
    m[0] = m[1] = 1;
    m[2] = 6;
    put32(m + 4, c.xid);
    put16(m + 8, static_cast<uint32_t>(net_us(net_now() - c.began) / 1000000));
    if (!renewing) m[10] = 0x80;                                  // (we do not hear what is sent to an address we do not have yet)
    else __builtin_memcpy(m + 12, c.state.ip.ip4(), 4);
    __builtin_memcpy(m + 28, c.card->mac, 6);
    put32(m + 236, 0x63825363);
    uint32_t n = 240;
    const auto put = [&](uint8_t b) { m[n++] = b; };
    const auto put_ip = [&](uint8_t option, const Addr &ip) {
        put(option);
        put(4);
        for (uint32_t i = 0; i < 4; ++i) put(ip.ip4()[i]);
    };
    put(53); put(1); put(what);
    if (what == kRequest && !renewing) {
        put_ip(50, c.offered);
        put_ip(54, c.state.server);
    }
    put(12); put(5); // the name of the machine
    for (uint32_t i = 0; i < 5; ++i) put(static_cast<uint8_t>("index"[i]));
    put(55); put(7);
    put(1); put(3); put(6); put(26); put(28); put(51); put(58);
    put(255);
    l->at -= 8;
    l->len = 308;
    uint8_t *h = l->begin();
    put16(h, 68);
    put16(h + 2, 67);
    put16(h + 4, l->len);
    put16(h + 6, 0);
    Way way;
    const Addr from = renewing ? c.state.ip : kAny4;
    if (wide || railgun_way(c.card->ns, c.state.server, from, 0, &way) != 0) {
        way = {};
        way.link = c.card;
        way.next = way.to = addr4(255, 255, 255, 255);
        way.broadcast = true;
        way.mtu = 1500;
        way.ns = c.card->ns;
    }
    const uint16_t check = net_check(net_sum(h, l->len, net_pseudo(from, way.to, 17, l->len)));
    __builtin_memcpy(h + 6, &check, 2);
    (void)railgun_send(way, {from, 17, 64, 0x10, false, false, true}, l);
}

void ask(Client &c, uint32_t wait = 0) { // ... milliseconds before the first question
    c.step = Step::asking;
    c.xid = net_random();
    c.times = 0;
    c.began = net_now();
    c.state.asking = true;
    if (wait == 0) say(c, kDiscover);
    net_due(c.due, c.began + net_span(wait != 0 ? wait : 1000));
}

void due(Due *) {
    Client &c = g_client;
    const uint64_t now = net_now();
    if (c.step == Step::off) return;
    if (!ours_still(c)) { // somebody else sees to it
        c.step = Step::off;
        c.state.asking = c.state.bound = false;
        return;
    }
    if (c.step == Step::bound) {
        if (now >= c.ends) {
            give_back(c);
            c.news = 3;
            return ask(c);
        }
        if (now >= c.renew) {
            say(c, kRequest);
            const uint64_t until = now < c.rebind ? c.rebind : c.ends, half = (until - now) / 2;
            c.renew = now + (half > net_span(60000) ? half : net_span(60000));
        }
        return net_due(c.due, sooner(c.renew, c.ends));
    }
    ++c.times;
    if (!c.fallen_back && c.state.ip.any() && now - c.began >= net_span(10000) && ways_ready()) {
        c.fallen_back = true;
        take_it(c, kUsual, 24, kUsualRouter);
        c.news = 2;
    }
    if (c.step == Step::chosen && c.times >= 4) return ask(c); // (whoever has offered it does not answer any more)
    say(c, c.step == Step::chosen ? kRequest : kDiscover);
    net_due(c.due, now + net_span(1000u << (c.times < 6 ? c.times : 6)));
}

} // namespace

void dhcp_begin(Link *card) {
    Client &c = g_client;
    c.card = card;
    c.due.run = due;
    if (net_due_room()) ask(c);
}

void dhcp_again() {
    NetSection section;
    Client &c = g_client;
    if (c.card == nullptr) return;
    give_back(c);
    c.fallen_back = false;
    net_not_due(c.due);
    ask(c);
}

bool dhcp_input(const Packet &p, const uint8_t *data, uint32_t len) {
    Client &c = g_client;
    if (c.card == nullptr || p.link != c.card || be16(p.data + 2) != 68 || be16(p.data) != 67) return false;
    if (c.step == Step::off || len < 240 || data[0] != 2 || be32(data + 4) != c.xid || be32(data + 236) != 0x63825363) return true;
    const auto option = [&](uint8_t which, uint32_t least) -> const uint8_t * {
        for (uint32_t i = 240; i + 1 < len && data[i] != 255;) {
            if (data[i] == 0) { ++i; continue; }
            const uint32_t n = data[i + 1];
            if (i + 2 + n > len) break;
            if (data[i] == which) return n >= least ? data + i + 1 : nullptr; // (its length first)
            i += 2 + n;
        }
        return nullptr;
    };
    const uint8_t *type = option(53, 1), *server = option(54, 4);
    if (type == nullptr) return true;
    if (type[1] == kOffer && c.step == Step::asking) {
        if (server == nullptr) return true;
        c.offered = addr4(data + 16);
        c.state.server = addr4(server + 1);
        c.step = Step::chosen;
        c.times = 0;
        say(c, kRequest);
        net_not_due(c.due);
        net_due(c.due, net_now() + net_span(1000));
        return true;
    }
    if (c.step != Step::chosen && c.step != Step::bound) return true;
    if (type[1] == kNak) {
        // (Not at once: some servers say no for ever.)
        const uint64_t began = c.step == Step::bound ? net_now() : c.began;
        if (!c.fallen_back) give_back(c);
        net_not_due(c.due);
        ask(c, 3000);
        c.began = began;
        return true;
    }
    if (type[1] != kAck || !ways_ready()) return true; // (without memory for it: as if it had not come)
    const uint8_t *mask = option(1, 4), *router = option(3, 4), *names = option(6, 4), *seconds = option(51, 4), *mtu = option(26, 2),
                  *renew = option(58, 4), *rebind = option(59, 4);
    uint32_t prefix = 0;
    if (mask != nullptr) while (prefix < 32 && (be32(mask + 1) >> (31 - prefix) & 1) != 0) ++prefix;
    else prefix = 24;
    const bool first = c.step == Step::chosen;
    if (first && !c.fallen_back && !ours_still(c)) { // (it has been given another one in the meantime)
        c.step = Step::off;
        c.state.asking = false;
        return true;
    }
    take_it(c, addr4(data + 16), prefix, router != nullptr ? addr4(router + 1) : kAny4);
    c.fallen_back = false;
    if (server != nullptr) c.state.server = addr4(server + 1);
    if (mtu != nullptr && be16(mtu + 1) >= 576 && be16(mtu + 1) <= 1500) {
        if (c.card->mtu != be16(mtu + 1)) {
            c.card->mtu = be16(mtu + 1);
            ++g_ways_version;
            goalkeeper_link(*c.card, false);
        }
    }
    for (uint32_t i = 0; i < 3; ++i) c.state.name_servers[i] = names != nullptr && names[0] >= 4 * (i + 1) ? addr4(names + 1 + 4 * i) : kAny4;
    net_name_server(c.state.name_servers[0]);
    const uint64_t now = net_now();
    uint32_t lease = seconds != nullptr ? be32(seconds + 1) : 86400;
    if (lease < 60) lease = 60;
    const uint32_t t1 = renew != nullptr && be32(renew + 1) < lease ? be32(renew + 1) : lease / 2,
                   t2 = rebind != nullptr && be32(rebind + 1) < lease ? be32(rebind + 1) : lease / 8 * 7;
    c.renew = now + net_span(1000ull * t1);
    c.rebind = now + net_span(1000ull * t2);
    c.ends = lease == UINT32_MAX ? UINT64_MAX : now + net_span(1000ull * lease);
    c.state.seconds = lease;
    c.state.since = now;
    c.state.bound = true;
    c.state.asking = false;
    c.step = Step::bound;
    c.xid = net_random();
    c.began = now;
    if (first) c.news = 1;
    net_not_due(c.due);
    net_due(c.due, sooner(c.renew, c.ends));
    return true;
}

DhcpState dhcp_state() {
    NetLook look;
    return g_client.state;
}

void dhcp_tell() {
    if (__atomic_load_n(&g_client.news, __ATOMIC_RELAXED) == 0) return;
    DhcpState s;
    uint8_t what;
    {
        NetLook look;
        s = g_client.state;
        what = g_client.news;
        g_client.news = 0;
    }
    if (what == 0) return;
    namespace district = imaginary_number_district;
    const auto ip = [](const Addr &a) {
        for (uint32_t i = 0; i < 4; ++i) {
            if (i != 0) district::putc('.');
            district::dec(a.ip4()[i]);
        }
    };
    district::write(what == 1 ? "eth0: DHCP: " : what == 2 ? "eth0: nobody answers DHCP, taking " : "eth0: the DHCP lease is over\n");
    if (what == 3) return;
    ip(s.ip);
    district::putc('/');
    district::dec(s.prefix);
    if (!s.router.any()) {
        district::write(", router ");
        ip(s.router);
    }
    if (what == 1 && !s.name_servers[0].any()) {
        district::write(", name server ");
        ip(s.name_servers[0]);
    }
    district::putc('\n');
}

} // namespace index
