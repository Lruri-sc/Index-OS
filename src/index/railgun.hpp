#pragma once

#include <stdint.h>

namespace index {

// [Railgun] 超電磁砲: the internet protocol. Which way a packet goes, what becomes of one that
// comes in, and what everything of the network shares: the lock, the marks, the clock.
//
// g_net_lock covers all of it: the card's rings, neighbours, addresses, routes, ports and every
// socket (Antenna, with its TCP state in QueensFleet). It comes after g_esper_lock and before the
// page allocator and the kernel heap. Nobody waits while holding it, neither for a device nor
// for the other end: who has to wait sleeps, like everywhere else.
//
// Whoever changes something in a NetSection only leaves marks: this connection has something to
// send, that socket has news for whoever sleeps on it, at that moment something is due. The end
// of the section works them off. So nothing here ever calls itself, however long the chain of
// answers between two sockets of this machine gets.

struct Antenna;
struct Letter;
struct Link;

// An address. An IPv4 one is ::ffff:a.b.c.d, as an AF_INET6 socket sees it: everything below the
// system calls knows one kind only.
struct alignas(8) Addr {
    uint8_t b[16];
    uint64_t half(uint32_t i) const { uint64_t v; __builtin_memcpy(&v, b + 8 * i, 8); return v; }
    bool operator==(const Addr &o) const { return half(0) == o.half(0) && half(1) == o.half(1); }
    bool v4() const { return half(0) == 0 && (half(1) & 0xffffffffu) == 0xffff0000u; }
    const uint8_t *ip4() const { return b + 12; }
    uint32_t word4() const { uint32_t v; __builtin_memcpy(&v, b + 12, 4); return v; } // (as it lies there)
    bool any() const { return half(0) == 0 && (half(1) == 0 || half(1) == 0xffff0000u); } // 0.0.0.0, ::
    bool loopback() const { return v4() ? b[12] == 127 : half(0) == 0 && half(1) == 1ull << 56; }
    bool multicast() const { return v4() ? (b[12] & 0xf0) == 0xe0 : b[0] == 0xff; }
    bool everybody() const { return v4() && word4() == 0xffffffffu; } // 255.255.255.255
};
constexpr Addr addr4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d}};
}
inline Addr addr4(const uint8_t *ip) { return addr4(ip[0], ip[1], ip[2], ip[3]); }
inline constexpr Addr kAny4 = addr4(0, 0, 0, 0), kAny6 = {{}}, kLoop4 = addr4(127, 0, 0, 1),
                      kLoop6 = {{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
// Are the first `prefix` bits (of 128) the same?
bool addr_under(const Addr &a, const Addr &net, uint32_t prefix);

struct End { // of a connection, or of a datagram's way
    Addr ip = kAny4;
    uint16_t port = 0;
};

// ---- links, addresses, routes ------------------------------------------------

enum class LinkKind : uint8_t { loop, card, pair };
struct LinkUse { uint64_t bytes = 0, packets = 0, dropped = 0; };
struct Link {
    Link *next;
    LinkKind kind;
    bool up;
    int ns;           // the network namespace it is in
    uint32_t index;   // its number there
    uint32_t mtu;
    char name[16];
    uint8_t mac[6];
    Link *peer;       // the other end of a pair (veth)
    LinkUse in, out;
};
struct LinkAddr {
    LinkAddr *next;
    Link *link;
    Addr ip;
    Addr broadcast;   // kAny4: none
    uint8_t prefix;   // of 128
    uint8_t scope;    // RT_SCOPE_*: 0 everywhere, 253 on this link, 254 in this machine
    bool leased;      // by the DHCP client
    bool second;      // another one of the same net was there before it: the way to that net is the other's
    char label[16];
};
struct NetRoute {
    NetRoute *next;
    int ns;
    Addr to;
    uint8_t prefix;   // of 128
    Addr via;         // the router; any(): the destination itself is on the link
    Link *link;       // null: there is no way (type)
    Addr source;      // any(): whatever address the link has
    uint32_t metric;
    uint8_t scope, proto, type; // RT_SCOPE_*, RTPROT_*, RTN_*
};
// All of them, under the lock; new ones go to the end.
extern Link *g_links;
extern Link *g_card;          // the one of them that is a real one, or null
extern LinkAddr *g_link_addrs;
extern NetRoute *g_routes;
// Counts every change of the three. (A connection remembers its way until this changes.)
extern uint32_t g_ways_version;

// For whoever changes them (Goalkeeper, the DHCP client). 0 or -errno.
// One change makes several of them, and there is no way back from the middle: so that none is missing, there have to be
// enough before it begins. False: there is no memory for that.
bool ways_ready();
Link *link_loop(int ns);                       // made when it is first asked for
Link *link_named(int ns, const char *name);
Link *link_numbered(int ns, uint32_t index);
Link *link_make(int ns, LinkKind kind, const char *name, uint32_t mtu); // null: no memory
void link_remove(Link *l);                     // with its addresses and routes, and the peer
void link_move(Link *l, int ns);
void link_set_up(Link *l, bool up);
int64_t link_address(Link *l, const Addr &ip, uint32_t prefix, const Addr &broadcast, uint32_t scope, bool leased); // -17: is there
int64_t link_address_gone(Link *l, const Addr &ip, uint32_t prefix); // -99: is not
int64_t route_add(const NetRoute &r, bool replace, bool create, bool exclusive);
int64_t route_gone(const NetRoute &r, NetRoute *was); // -3 (ESRCH): there is none like it

// Which way a packet goes.
struct Way {
    Link *link = nullptr;
    Addr next = kAny4;    // the neighbour that is given it
    Addr to = kAny4;      // the address it goes to
    Addr source = kAny4;  // the address it comes from, if the sender has not said
    uint32_t mtu = 0;
    bool local = false;   // it stays in this machine: `link` is a loopback or a pair
    int ns = 0;           // ... and arrives in this namespace
    bool nobody = false;  // ... if somebody there gets the address soon: AIMStalker looks for them
    bool broadcast = false, multicast = false;
    bool moved = false;   // `to` stands in for the address that was asked for: net_name_server()
};
// `from`: the address the sender has (any(): none yet). `out`: only this way (0: any). 0, or
// -101 (ENETUNREACH), -113 (EHOSTUNREACH), -19: there is no such link.
int64_t railgun_way(int ns, const Addr &to, const Addr &from, uint32_t out, Way *way);
bool railgun_local(int ns, const Addr &ip);    // is this one of the namespace's own addresses?

// ---- packets -------------------------------------------------------------------

// A frame or a packet that has to lie somewhere: for the card, for a neighbour whose address is
// asked for, as a part of a larger one. Half a page if it goes into one, else from the heap.
struct Letter {
    Letter *next;
    Antenna *owner;     // the socket whose SO_SNDBUF it takes `cost` of until it is gone
    uint32_t room;      // bytes there are, a multiple of eight
    uint32_t at, len;   // where the packet begins, and how long it is
    uint32_t cost;
    uint8_t *bytes() { return reinterpret_cast<uint8_t *>(this + 1); }
    const uint8_t *bytes() const { return reinterpret_cast<const uint8_t *>(this + 1); }
    uint8_t *begin() { return bytes() + at; }
    const uint8_t *begin() const { return bytes() + at; }
};
constexpr uint32_t kHalfPage = 2048, kLetterRoom = kHalfPage - sizeof(Letter);
// (Neither these nor half pages need the lock.)
Letter *letter_new(uint32_t room); // null: no memory
void letter_free(Letter *l);       // with an owner: under the lock
// Half a page for something else. Its bytes 16 to 23 must never be kHalfFree.
constexpr uint64_t kHalfFree = 0x6b6f746f6d695f6bull;
void *half_page_new();
void half_page_free(void *p);

// What stands in front of an IP packet's payload when it is made: room for the card's header, the
// Ethernet one and the largest IP one.
constexpr uint32_t kHeadRoom = 64;

// A packet that is there, unwrapped as far as IP and found to be whole.
struct Packet {
    Link *link;             // it came in here
    int ns;
    Addr from, to;
    uint8_t protocol, ttl, tos;
    bool wide;              // not to this machine alone: broadcast, multicast
    const uint8_t *head;    // the IP header
    uint32_t head_len;
    const uint8_t *data;    // what is behind it
    uint32_t len;
    Letter *letter;         // it lies in this one. Who takes it over writes a null here.
};
// One that is to go out. It lies in a letter, with kHeadRoom bytes before it.
struct Sending {
    Addr from;
    uint8_t protocol, ttl, tos;
    bool whole = false;     // (IP_HDRINCL) it begins with its IP header
    bool one_piece = false; // it may not be cut up (DF)
    bool quiet = false;     // (multicast) those in here do not hear it
};
int64_t railgun_send(const Way &way, const Sending &s, Letter *l); // takes the letter. 0, or -errno
void railgun_wire(Link *link, Letter *l); // an Ethernet frame has come: takes the letter
void railgun_input(Packet &p);            // an IP packet for this machine

// An answer of the kind "that did not arrive". `code` of type 3 (destination unreachable).
void railgun_refuse(const Packet &p, uint8_t type, uint8_t code);
// The packet `l`, which begins with its IP header, goes to the other end of a pair. Takes it.
void railgun_across(Link *link, Letter *l);
// The packet `l`, which begins with its IP header, could not be delivered on the wire: whoever
// sent it is told what an ICMP "host unreachable" would tell it. Takes the letter.
void railgun_nobody_there(Link *link, Letter *l);

// Many an /etc/resolv.conf here names 10.0.2.3, the name server of QEMU's own network. If that
// network is not there, what goes to its port 53 goes to the name server that DHCP has told us of
// (Way::to), and the answer comes from where the question went. any(): DHCP has told of none.
void net_name_server(const Addr &server);
extern Addr g_name_server;
// railgun_way() for somebody who has a port to go to.
int64_t railgun_way_to(int ns, const End &to, const Addr &from, uint32_t out, Way *way);

// One's complement sums. `sum` goes on from an earlier piece of even length.
uint32_t net_sum(const void *data, uint32_t len, uint32_t sum);
uint16_t net_check(uint32_t sum); // folded and turned over, as it lies in a header
uint32_t net_pseudo(const Addr &from, const Addr &to, uint8_t protocol, uint32_t len);

inline uint16_t be16(const uint8_t *b) { return static_cast<uint16_t>(b[0] << 8 | b[1]); }
inline uint32_t be32(const uint8_t *b) {
    return static_cast<uint32_t>(b[0]) << 24 | static_cast<uint32_t>(b[1]) << 16 | static_cast<uint32_t>(b[2]) << 8 | b[3];
}
inline void put16(uint8_t *b, uint32_t v) { b[0] = static_cast<uint8_t>(v >> 8); b[1] = static_cast<uint8_t>(v); }
inline void put32(uint8_t *b, uint32_t v) { put16(b, v >> 16); put16(b + 2, v); }

// ---- the section, the marks, the clock --------------------------------------------

class NetSection {
public:
    NetSection();
    ~NetSection() { leave(); }
    // Works off the marks, lets go of the lock, wakes whoever has news. Not under g_esper_lock.
    void leave();
    NetSection(const NetSection &) = delete;
    NetSection &operator=(const NetSection &) = delete;
private:
    uint64_t daif_;
    bool in_ = true;
};
// To look only (also under g_esper_lock): no marks may be left.
class NetLook {
public:
    NetLook();
    ~NetLook();
    NetLook(const NetLook &) = delete;
    NetLook &operator=(const NetLook &) = delete;
private:
    uint64_t daif_;
};

// What has to happen at a certain moment (CNTVCT). `run` is called under the lock, with nothing
// arranged any more. It may come too early: who puts something off leaves the arrangement as it
// is, and looks at the clock when it comes.
struct Due {
    void (*run)(Due *) = nullptr;
    uint64_t when = 0;
    uint32_t place = 0;             // in the heap, from 1. 0: nothing is arranged.
};
bool net_due_room();                // for one more of them: whoever has one asks when it is made. false: no memory
void net_due_gone(Due &d);          // ... and says when it is gone
void net_due(Due &d, uint64_t when); // unless it is arranged for an earlier moment already
void net_not_due(Due &d);
uint64_t net_next_due();            // UINT64_MAX: nothing. Without the lock.

// The marks. There is something to do for a TCP socket (queens_output()); whoever sleeps on this
// one may go on.
enum : uint8_t { kNewsIn = 1, kNewsOut = 2, kNewsAccept = 4, kNewsEnd = 8 }; // (In and Out together are the end, too)
void net_todo(Antenna &a);
void net_news(Antenna &a, uint8_t what);
void net_free(Antenna &a);          // once nothing has a mark on it any more
void net_keeper_news(int number);   // something has come for that netlink socket (Goalkeeper)
constexpr uint64_t kNetBreath = 256 * 1024; // so many bytes are copied (g_net_fund.moved) before others may have the lock
uint64_t net_now();                 // CNTVCT
uint64_t net_span(uint64_t ms);     // so many counts
uint64_t net_us(uint64_t counts);   // and back, in microseconds
uint32_t net_random();
// A number that nobody can tell who does not know the kernel's secret, always the same for the
// same words. (SipHash-2-4)
uint64_t net_secret(const uint64_t *words, uint32_t n);
inline uint64_t sooner(uint64_t a, uint64_t b) { return a < b ? a : b; }

// After every interrupt of CPU 0: what the card has brought, what is due.
void net_beat();
void railgun_begin();               // at boot, after the card was looked for

// For /proc/net and netlink: how a namespace's IP has fared. (Linux ipstats, icmp)
struct NetCounts {
    uint64_t in, in_errors, in_unknown, in_dropped, in_delivered, out, out_no_route, out_dropped,
        parts_in, whole_made, parts_lost, cut, parts_out, icmp_in, icmp_in_errors, icmp_out,
        udp_in, udp_nobody, udp_errors, udp_out, rcvbuf_errors;
};
extern NetCounts g_net_counts;

} // namespace index
