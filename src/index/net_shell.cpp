#include "index/net_shell.hpp"

#include "drivers/misaka_mail.hpp"
#include "index/antenna.hpp"
#include "index/bank.hpp"
#include "index/dhcp.hpp"
#include "index/imaginary_number_district.hpp"

namespace index {
namespace {

void print(Report &r) {
    const uint64_t length = r.length(), first = r.keep();
    char piece[129];
    for (uint64_t at = 0, n; at < length && (n = Report::copy(first, length, at, piece, sizeof piece - 1)) != 0; at += n) {
        piece[n] = 0;
        imaginary_number_district::write(piece);
    }
    Report::let_go(first);
}
template <typename... Words>
void say(const char *format, Words... words) {
    Report r;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wformat-security"
    r.say(format, words...);
#pragma clang diagnostic pop
    print(r);
}

// The kernel's shell is no task that could sleep: it waits with interrupts on, and the network
// goes on behind them (net_beat()).
template <typename There>
bool wait_for(uint32_t ms, There there) {
    const uint64_t end = net_now() + net_span(ms);
    while (!there()) {
        if (net_now() >= end) return false;
        asm volatile("wfi");
    }
    return true;
}

struct Words { // what is left of the line
    const char *at;
    void blanks() { while (*at == ' ') ++at; }
    bool take(const char *word) {
        uint32_t n = 0;
        while (word[n] != 0 && at[n] == word[n]) ++n;
        if (word[n] != 0 || (at[n] != 0 && at[n] != ' ')) return false;
        at += n;
        blanks();
        return true;
    }
    bool number(uint32_t most, uint32_t *out) {
        if (*at < '0' || *at > '9') return false;
        uint64_t v = 0;
        for (; *at >= '0' && *at <= '9' && v <= most; ++at) v = v * 10 + static_cast<uint32_t>(*at - '0');
        *out = static_cast<uint32_t>(v);
        return v <= most;
    }
    bool ip(Addr *out) {
        uint8_t b[4];
        for (uint32_t i = 0, v; i < 4; ++i) {
            if (i != 0 && *at++ != '.') return false;
            if (!number(255, &v)) return false;
            b[i] = static_cast<uint8_t>(v);
        }
        *out = addr4(b);
        blanks();
        return true;
    }
    bool port(uint16_t *out) {
        uint32_t v;
        if (!number(65535, &v) || v == 0) return false;
        *out = static_cast<uint16_t>(v);
        blanks();
        return true;
    }
    uint32_t length() const { uint32_t n = 0; while (at[n] != 0) ++n; return n; }
};

struct Socket { // for as long as a command lasts
    int number;
    explicit Socket(AntennaKind kind, uint8_t protocol) : number(antenna_socket(kind, protocol, 0, 0, false)) {
        if (number < 0) say("net: no socket (%d)\n", number);
    }
    ~Socket() { if (number >= 0) antenna_drop(number); }
    explicit operator bool() const { return number >= 0; }
    int64_t send(const void *data, uint32_t n, const End *to) {
        Letter *l = letter_new(kHeadRoom + n + kLetterTail);
        if (l == nullptr) return -105;
        l->at = kHeadRoom;
        l->len = n;
        __builtin_memcpy(l->begin(), data, n);
        Manner how;
        how.to = to;
        return antenna_send(number, how, l, false);
    }
    Letter *receive(uint32_t ms, int64_t *how) { // null: *how is why, -11: nothing has come
        Letter *l = nullptr;
        (void)wait_for(ms, [&] { return antenna_recv_ready(number); });
        *how = antenna_receive(number, false, false, false, &l);
        return l;
    }
    int64_t connect(const End &to) {
        int64_t r = antenna_connect(number, to, 0);
        if (r != -115) return r;
        if (!wait_for(5000, [&] { return antenna_connect_ready(number); })) return -110;
        return antenna_connect(number, to, 0);
    }
    void read_once(uint32_t ms) {
        uint8_t b[1024];
        (void)wait_for(ms, [&] { return antenna_recv_ready(number); });
        const int64_t n = antenna_read(number, b, sizeof b, 0, false, false);
        if (n <= 0) return say("net: nothing has come (%ld)\n", n);
        say("net: %ld bytes: ", n);
        for (int64_t i = 0; i < n; ++i) imaginary_number_district::putc(static_cast<char>(b[i]));
        imaginary_number_district::putc('\n');
    }
};
void say_ip(const Addr &a) { say("%u.%u.%u.%u", a.ip4()[0], a.ip4()[1], a.ip4()[2], a.ip4()[3]); }

void status() {
    const auto &card = drivers::misaka_mail_status();
    if (!card.present) say("MisakaMail: there is no card.\n");
    else say("MisakaMail: rings of %u and %u, %s\n", card.in_ring, card.out_ring,
             drivers::misaka_mail_calls() ? "it calls" : "it has not called yet, somebody looks at it 100 times a second");
    const DhcpState d = dhcp_state();
    if (d.bound) {
        say("DHCP: ");
        say_ip(d.ip);
        say("/%u from ", d.prefix);
        say_ip(d.server);
        say(" for %u s\n", d.seconds);
    } else if (d.asking) {
        say("DHCP: nobody has answered yet\n");
    }
    Report r;
    constexpr uint64_t kAll[] = {kNetDev, kNetRoute, kNetArp};
    for (const uint64_t which : kAll) bank_net_text(r, 0, which, nullptr);
    print(r);
}

void ping(Words w) {
    Addr to;
    if (*w.at == 0) {
        Way way;
        NetLook look;
        if (railgun_way(0, addr4(1, 1, 1, 1), kAny4, 0, &way) != 0) return say("net ping: there is no router.\n");
        to = way.next;
    } else if (!w.ip(&to)) {
        return say("usage: net ping [a.b.c.d]\n");
    }
    Socket s(AntennaKind::ping, 1);
    if (!s) return;
    const End end{to, 0};
    for (uint8_t turn = 1; turn <= 3; ++turn) {
        const uint8_t echo[16] = {8, 0, 0, 0, 0, 0, 0, turn, 'M', 'i', 's', 'a', 'k', 'a', '2', '0'};
        const uint64_t since = net_now();
        int64_t r = s.send(echo, sizeof echo, &end);
        Letter *l = r >= 0 ? s.receive(1000, &r) : nullptr;
        if (l != nullptr) say("net ping: answer %u after %lu us\n", turn, net_us(slip_of(l).when - since));
        else say("net ping: no answer %u (%ld)\n", turn, r);
        letter_free(l);
    }
}

// An A record, by one question to the name server. (RFC 1035)
void resolve(Words w) {
    uint8_t q[300] = {0, 0, 1, 0, 0, 1};
    uint32_t n = 12;
    for (const char *p = w.at; *p != 0;) {
        uint32_t len = 0;
        while (p[len] != 0 && p[len] != '.') ++len;
        if (len == 0 || len > 63 || n + len > 270) return say("usage: net resolve a.name\n");
        q[n++] = static_cast<uint8_t>(len);
        for (uint32_t i = 0; i < len; ++i) q[n++] = static_cast<uint8_t>(p[i]);
        p += len + (p[len] == '.');
    }
    if (n == 12) return say("usage: net resolve a.name\n");
    const uint8_t tail[5] = {0, 0, 1, 0, 1}; // the root, A, IN
    __builtin_memcpy(q + n, tail, sizeof tail);
    n += sizeof tail;
    put16(q, net_random());
    Addr server = addr4(10, 0, 2, 3);
    {
        NetLook look;
        if (!g_name_server.any()) server = g_name_server;
    }
    Socket s(AntennaKind::udp, 17);
    if (!s || s.connect({server, 53}) != 0) return say("net resolve: no way to the name server.\n");
    for (uint32_t turn = 0; turn < 3; ++turn) {
        int64_t r = s.send(q, n, nullptr);
        Letter *l = r >= 0 ? s.receive(2000, &r) : nullptr;
        if (l == nullptr) continue;
        const uint8_t *a = l->begin();
        const uint32_t len = l->len;
        const auto over_name = [&](uint32_t at) { // len: there is none
            while (at < len && a[at] != 0 && a[at] < 0xc0) at += 1u + a[at];
            return at >= len ? len : at + (a[at] == 0 ? 1 : 2);
        };
        bool found = false;
        if (len >= 12 && be16(a) == be16(q) && (a[2] & 0x80) != 0 && (a[3] & 15) == 0) {
            uint32_t at = 12;
            for (uint32_t i = be16(a + 4); i != 0; --i) at = over_name(at) + 4;
            for (uint32_t i = be16(a + 6); i != 0 && !found; --i) {
                at = over_name(at);
                if (at + 10 > len) break;
                const uint32_t size = be16(a + at + 8);
                found = be16(a + at) == 1 && be16(a + at + 2) == 1 && size == 4 && at + 14 <= len;
                if (found) {
                    say("net resolve: %s is ", w.at);
                    say_ip(addr4(a + at + 10));
                    say("\n");
                }
                at += 10 + size;
            }
        }
        letter_free(l);
        if (!found) say("net resolve: the server knows no address for %s.\n", w.at);
        return;
    }
    say("net resolve: the server does not answer.\n");
}

void address(Words w) {
    Addr ip;
    if (!w.ip(&ip)) return say("usage: net ip a.b.c.d\n");
    int64_t r = -19;
    {
        NetSection section;
        for (LinkAddr *a = g_link_addrs; g_card != nullptr && a != nullptr;) {
            const Addr old = a->ip;
            const uint32_t prefix = a->prefix;
            const bool goes = a->link == g_card && old.v4();
            a = a->next;
            if (goes) (void)link_address_gone(g_card, old, prefix);
        }
        Addr all = ip;
        all.b[15] = 255;
        if (g_card != nullptr) r = link_address(g_card, ip, 120, all, 0, false);
    }
    if (r != 0) say("net ip: %ld\n", r);
    else status();
}

void datagram(Words w) {
    End to;
    if (!w.ip(&to.ip) || !w.port(&to.port)) return say("usage: net udp a.b.c.d port text\n");
    Socket s(AntennaKind::udp, 17);
    if (s) say("net udp: %ld\n", s.send(w.at, w.length(), &to));
}
void dial(Words w) {
    End to;
    if (!w.ip(&to.ip) || !w.port(&to.port)) return say("usage: net tcp a.b.c.d port text\n");
    Socket s(AntennaKind::tcp, 6);
    if (!s) return;
    if (const int64_t r = s.connect(to); r != 0) return say("net tcp: not connected (%ld)\n", r);
    if (w.length() != 0) (void)antenna_write(s.number, reinterpret_cast<const uint8_t *>(w.at), w.length(), false);
    s.read_once(3000);
}
void hear(Words w, bool tcp) {
    End at;
    if (!w.port(&at.port)) return say("usage: net %s port\n", tcp ? "tcplisten" : "udprecv");
    Socket s(tcp ? AntennaKind::tcp : AntennaKind::udp, tcp ? 6 : 17);
    if (!s) return;
    if (const int64_t r = antenna_bind(s.number, at, 0, true); r != 0) return say("net: port %u: %ld\n", at.port, r);
    if (!tcp) {
        int64_t r;
        Letter *l = s.receive(10000, &r);
        if (l == nullptr) return say("net udprecv: nothing has come (%ld)\n", r);
        say("net udprecv: %u bytes from ", l->len);
        say_ip(slip_of(l).from);
        say(":%u: ", slip_of(l).port);
        for (uint32_t i = 0; i < l->len; ++i) imaginary_number_district::putc(static_cast<char>(l->begin()[i]));
        imaginary_number_district::putc('\n');
        return letter_free(l);
    }
    (void)antenna_listen(s.number, 4);
    End from;
    int child = -11;
    (void)wait_for(15000, [&] { return (child = antenna_accept(s.number, &from)) >= 0; });
    if (child < 0) return say("net tcplisten: nobody has called.\n");
    say("net tcplisten: ");
    say_ip(from.ip);
    say(":%u\n", from.port);
    antenna_drop(s.number);
    s.number = child;
    s.read_once(5000);
}

} // namespace

void net_command(const char *words) {
    Words w{words};
    w.blanks();
    if (*w.at == 0) status();
    else if (w.take("ping")) ping(w);
    else if (w.take("resolve")) resolve(w);
    else if (w.take("dhcp")) dhcp_again();
    else if (w.take("ip")) address(w);
    else if (w.take("udp")) datagram(w);
    else if (w.take("tcp")) dial(w);
    else if (w.take("udprecv")) hear(w, false);
    else if (w.take("tcplisten")) hear(w, true);
    else if (w.take("sockets")) {
        Report r;
        bank_net_text(r, 0, kNetTcp, nullptr);
        bank_net_text(r, 0, kNetUdp, nullptr);
        print(r);
    } else {
        say("usage: net | net sockets | net ping [a.b.c.d] | net resolve name | net dhcp | net ip a.b.c.d\n"
            "       net udp|tcp a.b.c.d port text | net udprecv|tcplisten port\n");
    }
}

} // namespace index
