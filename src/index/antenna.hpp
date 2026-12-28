#pragma once

#include <stdint.h>

#include "index/queens_fleet.hpp"
#include "index/railgun.hpp"

namespace index {

struct PollStamp;

// Antenna: a network socket. Named for the Misaka clones' brainwave receivers. TCP's part of it
// is the Ship (QueensFleet), which way things go is Railgun's business; here are the table, the
// ports, UDP, ping and raw sockets, what poll() says, and (antenna_orders.cpp) the options.
//
// Fd::sock_idx is its number. A socket is made when it is asked for; there may be as many as
// there may be open file descriptions.
constexpr uint32_t kAntennas = 16384;

enum class AntennaKind : uint8_t { tcp, udp, ping, raw };

struct Hook { // a place in a list of sockets
    Antenna *next = nullptr, **at = nullptr;
};
// What is known of a datagram besides its bytes. It lies at the end of its letter.
struct Slip {
    Addr from, to;
    uint64_t when;       // it came (CNTVCT)
    uint32_t link;       // ... in here
    uint16_t port;       // the sender's
    uint8_t ttl, tos;
};
inline Slip &slip_of(Letter *l) { return *reinterpret_cast<Slip *>(l->bytes() + l->room - sizeof(Slip)); }
// Why a datagram did not arrive. (struct sock_extended_err; for IP_RECVERR it lies before the slip,
// and the letter has the datagram, whose receiver is slip.to, port.)
struct Setback {
    uint32_t error;
    uint8_t origin, type, code; // 1 local, 2 ICMP, 3 ICMPv6
    bool hard;                  // it is told although nobody has asked for such news
    uint32_t info;              // the MTU
    Addr offender;
};
constexpr uint32_t kLetterTail = sizeof(Slip) + sizeof(Setback); // room behind a datagram
inline Setback &setback_of(Letter *l) { return *reinterpret_cast<Setback *>(l->bytes() + l->room - kLetterTail); }

struct Audience { // a multicast group a socket is in
    Audience *next;
    Addr ip;
    uint32_t link;       // 0: any
};

// Its options. A listener's children have the same ones.
struct Orders {
    // SOL_SOCKET
    bool reuse_address = false, reuse_port = false, broadcast = false, dont_route = false, oob_inline = false, debug = false;
    bool in_fixed = false, out_fixed = false;     // SO_RCVBUF, SO_SNDBUF have been said
    uint32_t in_most = 212992, out_most = 212992; // as they are read: twice what may lie there
    int32_t low_water = 1;
    bool lingers = false;
    int32_t linger = 0;                           // seconds
    uint32_t priority = 0, mark = 0;
    uint8_t say_when = 0;                         // SO_TIMESTAMP 1, SO_TIMESTAMPNS 2
    bool say_dropped = false;
    // IP. The first of two is IPv4's.
    int16_t ttl = -1, hops = -1, wide_ttl = 1, wide_hops = 1; // -1: 64
    uint8_t tos = 0, class6 = 0, pmtu[2] = {1, 1};            // IP_PMTUDISC_WANT
    bool wide_loop[2] = {true, true}, wide_all = true, header_included = false, freebind = false, transparent = false, no_port_yet = false;
    bool anywhere() const { return freebind || transparent; } // it may have an address that nobody has here
    bool say_to[2] = {}, say_ttl[2] = {}, say_tos[2] = {}, say_errors[2] = {};
    uint32_t wide_link = 0;                       // IP_MULTICAST_IF
    Addr wide_from = kAny4;
    uint32_t types[8] = {};                       // (raw ICMP) those that are not wanted
    uint16_t ports_from = 0, ports_to = 0;        // IP_LOCAL_PORT_RANGE
    // TCP
    bool nodelay = false, cork = false, keepalive = false;
    uint8_t syn_tries = 6, keep_tries = 9;
    uint16_t most_mss = 0;                        // TCP_MAXSEG. 0: whatever goes
    uint32_t keep_idle = 7200, keep_gap = 75;     // seconds
    uint32_t user_timeout = 0;                    // ms
    int32_t linger2 = 60;                         // seconds that nobody's connection stays in FIN_WAIT2
    uint32_t lowat = 0;                           // TCP_NOTSENT_LOWAT. 0: none
};

struct Antenna {
    AntennaKind kind = AntennaKind::tcp;
    uint8_t protocol = 0;
    bool v6 = false;            // made as an AF_INET6 one
    bool only6 = false;         // IPV6_V6ONLY
    int number = -1;            // Fd::sock_idx. -1: nobody has a descriptor for it (yet, any more)
    int ns = 0;
    uint32_t refs = 0;          // descriptions that have it
    uint32_t uid = 0;           // by whom it was made
    uint32_t link = 0;          // SO_BINDTODEVICE: only over this one
    End here, there;
    bool port_given = false, ip_given = false; // by bind(), not picked for it
    bool for_many = false; // here.ip is a group's or a whole net's: it hears what goes there, and what it sends comes from
                           // whatever address the way says (Linux: inet_saddr is 0 then)
    bool connected = false;     // `there` is where it sends to
    bool calling = false;       // (TCP) connect() has begun, and nobody has been told yet how it ended
    bool orphan = false;        // (TCP) closed, but not everything has arrived
    bool gone = false;

    Hook every, port, pair;     // the lists it is in
    Antenna *todo_next = nullptr, *news_next = nullptr, *gone_next = nullptr;
    bool todo = false;
    uint8_t news = 0;
    Due due;

    uint64_t in_events = 0, out_events = 0; // what an edge-triggered epoll counts
    int32_t error = 0;          // for the next call, which takes it (SO_ERROR)
    int32_t soft_error = 0;     // why nothing gets there, in case that is all there is to say
    uint64_t linger_until = 0;  // close() waits so long. 1: it has waited long enough
    bool in_shut = false, out_shut = false;
    Orders orders;
    Audience *groups = nullptr;

    // Datagrams that have come, and those that have come back.
    Letter *in_first = nullptr, **in_end = nullptr;
    Letter *back_first = nullptr, **back_end = nullptr;
    uint32_t in_cost = 0, dropped = 0;
    uint32_t out_cost = 0;      // letters that are still on their way to the card
    // (UDP: MSG_MORE, UDP_CORK) A datagram that is written in several calls, and where it goes.
    Letter *held = nullptr;
    End held_to;
    Addr held_from = kAny4;
    uint32_t held_link = 0;
    int16_t held_ttl = -1, held_tos = -1;

    Ship ship;
};
static_assert(sizeof(Antenna) <= kHalfPage);

// ---- for the others in here, under the lock ---------------------------------------------

extern Antenna *g_antennas;                      // all of them, by `every`
extern uint32_t g_raw_tcp;                       // raw sockets that want to see TCP
Antenna *antenna_make(AntennaKind kind, int ns); // no number yet. null: no memory
Antenna *antenna_child(Antenna &listener);       // the same with its options and its port
void antenna_end(Antenna &a);                    // out of all lists; its memory goes with the section
void antenna_unhang(Antenna &a, Hook Antenna::*where);
int32_t antenna_take_error(Antenna &a);          // 0 or -errno
Antenna *antenna_find_pair(int ns, const End &here, const End &there);
void antenna_pair(Antenna &a);                   // its two ends are known: it is found by them
void antenna_take_port(Antenna &a, const Antenna &like); // it holds the same port as well
Antenna *antenna_find_listener(int ns, const End &here, const End &there, uint32_t link);
void antenna_letter_back(Antenna &a, uint32_t cost);
uint32_t antenna_cost(uint32_t len);             // what a datagram takes of SO_RCVBUF (Linux truesize)
void antenna_udp_input(Packet &p);
void antenna_ping_input(Packet &p);
bool antenna_raw_input(Packet &p);               // raw sockets get a copy. false: there is none for this protocol
// A datagram of ours, from `here` to `there`, did not arrive. `quoted`: how it begins.
void antenna_refused(int ns, uint8_t protocol, const End &here, const End &there, const Setback &why, const uint8_t *quoted, uint32_t len);
Antenna *antenna_of(int idx);                    // null: there is no such socket
void antenna_push(Antenna &a);                   // what UDP_CORK has held back goes

// ---- for the system calls: `idx` is one that the caller has a reference to -----------------

// socket(): the number, or -errno.
int antenna_socket(AntennaKind kind, uint8_t protocol, int ns, uint32_t uid, bool v6);
void antenna_hold(int idx);
void antenna_drop(int idx);                      // the last one ends it
bool antenna_facts(int idx, AntennaKind *kind, bool *v6, uint8_t *protocol);
AntennaKind antenna_kind(int idx);               // (it never changes: this needs no lock)
int antenna_ns(int idx);
bool antenna_only6(int idx);                     // IPV6_V6ONLY
uint32_t antenna_low_water(int idx);             // SO_RCVLOWAT
int64_t antenna_bind(int idx, const End &at, uint32_t link, bool low_ports);
// connect(). TCP: -115 (EINPROGRESS) when the SYN is out, -114 (EALREADY) while it is, and then
// once how it has ended. `bad`: what is wrong with `to`, told if there is nothing else to tell.
int64_t antenna_connect(int idx, const End &to, uint32_t link, int64_t bad = 0);
int64_t antenna_disconnect(int idx);             // connect(AF_UNSPEC)
int64_t antenna_listen(int idx, int32_t backlog);
bool antenna_listening(int idx);
// accept(): the number of the new one, whose other end is `from`; -11, -errno. The caller holds it.
int antenna_accept(int idx, End *from);
int64_t antenna_shutdown(int idx, int how);
int64_t antenna_name(int idx, bool peer, End *name, uint32_t *link);
// SO_ERROR: 0 or an errno, and it is taken. `soft`: why nothing gets there, if there is nothing worse.
int64_t antenna_sock_error(int idx, bool soft = true);
void antenna_fail(int idx, int32_t error);       // the next call shall have this one
// close() of the last descriptor with SO_LINGER: has it to wait? (Asking for the first time sends
// the FIN.) antenna_lingered(): is that over?
bool antenna_linger(int idx);
bool antenna_lingered(int idx);

// Of a stream. The end is 0, "wait" is -11. `some`: the call has read something already; what else
// there is to be told waits for the next one (0).
int64_t antenna_write(int idx, const uint8_t *from, uint32_t n, bool more);
int64_t antenna_read(int idx, uint8_t *to, uint32_t n, uint32_t skip, bool peek, bool some);
// A datagram. The letter holds the bytes, with kHeadRoom before and kLetterTail behind them, and is
// taken in any case.
struct Manner { // how one of them goes (control messages), or: as the options say
    const End *to = nullptr;
    Addr from = kAny4;
    uint32_t link = 0;
    int16_t ttl = -1, tos = -1;
};
// Bytes, -errno; -11: no room, wait for it. `more`: (UDP) it is not the whole datagram yet.
int64_t antenna_send(int idx, const Manner &how, Letter *l, bool more);
constexpr int64_t kNoPortLeft = -1011;           // EAGAIN as well, but nothing to wait for
// The next one: its length, and the letter. -11: none. 0 and no letter: shut down. `peek`: a copy,
// and it stays. `back`: one that has come back (MSG_ERRQUEUE).
int64_t antenna_receive(int idx, bool peek, bool back, bool waits, Letter **out);
// The control messages that the options ask for: how many bytes at `to`, at most `room`; *cut:
// not all of them fit.
uint32_t antenna_notes(int idx, Letter *l, bool back, uint8_t *to, uint32_t room, bool *cut);

// The second look before a caller sleeps: would it get an answer at once?
bool antenna_recv_ready(int idx, uint32_t least = 1);
bool antenna_send_ready(int idx);
bool antenna_accept_ready(int idx);
bool antenna_connect_ready(int idx);
uint32_t antenna_poll(int idx, PollStamp *stamp = nullptr);
int64_t antenna_queued(int idx, int what);       // FIONREAD 0, SIOCOUTQ 1, SIOCOUTQNSD 2; or -22

// An option as the program gave it, or room for one: how many bytes it has, or -errno.
// `rights`: CAP_NET_ADMIN 1, CAP_NET_RAW 2.
int64_t antenna_set(int idx, int level, int name, const uint8_t *value, uint32_t len, uint32_t rights);
int64_t antenna_get(int idx, int level, int name, uint8_t *value, uint32_t len);
constexpr uint32_t kOptionMost = 256;

// For /proc/net and netlink.
struct AntennaSeen {
    int number;
    AntennaKind kind;
    uint8_t protocol;
    bool v6;
    TcpState state;
    End here, there;
    uint32_t out_waits, in_waits, uid, refs, dropped, tries, cwnd;
    int32_t ssthresh;
    uint8_t timer;               // 0 none, 1 retransmit, 2 keepalive or the end, 3 TIME_WAIT, 4 zero window
    uint64_t left, rto;          // counts
    uint64_t id;
};
// Up to `most` of them of this namespace and kind, `skip` left out. How many there were.
uint32_t antenna_look(int ns, AntennaKind kind, bool v6, uint32_t skip, AntennaSeen *s, uint32_t most);

} // namespace index
