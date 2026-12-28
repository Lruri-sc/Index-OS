#pragma once

#include <stdint.h>

#include "index/railgun.hpp"
#include "index/spool.hpp"

namespace index {

// [QueensFleet] 女王艦隊: TCP. (RFC 9293; 7323 scaling and timestamps, 2018 and 6675 selective
// acknowledgement, 5681 and 6582 congestion, 6298 the timer, 5961 and 6191 against strangers.)
// The numbers that a program can notice are Linux's.
//
// A position in a stream is its sequence number, and that is all there is: a byte lies in its
// ring at the place that its number gives it, the rings are powers of two long, so nothing has
// to be done when the numbers begin again. Two of them are compared by their distance.

enum class TcpState : uint8_t { // (as /proc/net/tcp and TCP_INFO number them)
    established = 1, syn_sent, syn_received, fin_wait1, fin_wait2, time_wait, closed, close_wait, last_ack, listen, closing
};

inline bool seq_before(uint32_t a, uint32_t b) { return static_cast<int32_t>(a - b) < 0; }
inline bool seq_after(uint32_t a, uint32_t b) { return seq_before(b, a); }
inline uint32_t seq_first(uint32_t a, uint32_t b) { return seq_before(a, b) ? a : b; }
inline uint32_t seq_last(uint32_t a, uint32_t b) { return seq_before(a, b) ? b : a; }
struct Range { uint32_t from, to; };

// The bytes of one direction: Spool (spool.hpp). What all of them may hold together is g_net_fund.most. (Linux tcp_mem)

struct Ship { // a connection, or a listener
    TcpState state = TcpState::closed;

    // What goes out: una <= nxt <= top. After a timeout `nxt` goes back to `una`.
    uint32_t iss = 0;
    uint32_t una = 0;          // the first that is not acknowledged
    uint32_t nxt = 0;          // the next one to be sent
    uint32_t top = 0;          // behind the last that was ever sent
    uint32_t end = 0;          // behind the last that the program has written
    bool fin = false;          // our FIN comes there, and has the number `end`
    bool more = false;         // MSG_MORE: a part of a segment waits for more
    bool waited = false;       // ... but not for ever
    bool forced = false;       // what their window has room for goes, however little that is
    uint32_t limit = 0;        // so many bytes may lie there
    uint32_t wnd = 0, wl1 = 0, wl2 = 0, wnd_most = 0; // the window they have given, and its history
    uint8_t their_shift = 0, our_shift = 0;
    uint16_t mss = 536;        // bytes in a full segment, options taken off
    uint16_t their_mss = 536;  // what they can take
    uint32_t small_end = 0;    // behind the last segment that was not a full one (Minshall)
    Spool out;

    // How much may be under way, in full segments.
    uint32_t cwnd = 0, ssthresh = 0x7fffffff, grown = 0;
    bool recovery = false;     // fast: until `recover` is acknowledged
    bool lost = false;         // the timer has gone off: until `recover` is acknowledged
    uint32_t recover = 0;
    uint32_t again_to = 0;     // holes up to here have been filled once more
    uint8_t dup_acks = 0;
    uint8_t tries = 0;         // how often the timer has sent something in vain
    uint8_t has_count = 0;     // ranges they have behind a hole (SACK), in order
    Range has[32] = {};

    // Time, in counts.
    uint64_t srtt = 0, rttvar = 0, rto = 0, rtt_min = 0;
    uint64_t timed_at = 0;     // one segment's flight is measured: until `timed` is acknowledged
    uint32_t timed = 0;
    uint64_t send_at = 0;      // send it again, or knock at a closed window
    uint64_t ack_at = 0;       // the acknowledgement that has been put off
    uint64_t keep_at = 0;      // keepalive
    uint64_t wait_at = 0;      // what waits for more to go with it goes
    uint64_t short_at = 0;     // the writer found no memory: it may try again then
    uint64_t end_at = 0;       // of TIME_WAIT, of a connection that nobody has any more
    uint64_t sent = 0, heard = 0, data_at = 0; // when data was last sent, when anything last came, and data
    uint64_t stalled = 0;      // since when nothing has been acknowledged

    // What comes in: read <= next <= right.
    uint32_t irs = 0;
    uint32_t read = 0;         // the first the program has not read
    uint32_t next = 0;         // the next one that is expected
    uint32_t right = 0;        // behind the last that they may send
    uint32_t acked = 0;        // as far as we have told them
    uint32_t in_limit = 0;     // so many bytes may lie there
    uint32_t copied = 0;       // where the reader was when ...
    uint64_t copied_at = 0;    // ... this round trip began: is the window what holds it up?
    uint8_t early_count = 0;   // ranges that lie there behind a hole, in order
    Range early[32] = {};
    uint32_t newest = 0;       // ... the last of them that came
    Range twice = {};          // came although it was there: they are told once (RFC 2883)
    bool fin_early = false;    // their FIN is behind a hole, at ...
    uint32_t fin_at = 0;
    bool fin_in = false;       // it has come: nothing follows
    Spool in;

    // Acknowledging.
    bool ack_now = false;
    bool pingpong = false;     // it answers what it gets: the answer carries the acknowledgement
    uint8_t quick = 0;         // so many are not put off
    uint16_t in_mss = 536, in_last = 0; // what they put into a segment, and did the last time
    uint64_t strayed = 0;      // when something out of the window was last answered

    // Agreed on.
    bool wscale = false, sack = false, ts = false;
    uint32_t ts_recent = 0, ts_base = 0;
    uint64_t ts_recent_at = 0;

    // The way: good as long as nothing has changed there. (road())
    Way way;
    uint32_t way_version = 0;
    uint64_t confirmed = 0;    // when the neighbour was last said to be there

    // A listener's children: those that shake hands, and those that wait for accept().
    Antenna *mother = nullptr;
    Antenna *child_next = nullptr, **child_at = nullptr;
    Antenna *greeting = nullptr, *waiting = nullptr, **waiting_end = nullptr;
    uint32_t greetings = 0, waits = 0, backlog = 0;

    // Counted. (TCP_INFO)
    uint64_t bytes_out = 0, bytes_acked = 0, bytes_in = 0, bytes_again = 0;
    uint32_t segs_out = 0, segs_in = 0, again = 0, data_out = 0, data_in = 0;
};

// ---- under the lock ----------------------------------------------------------------

int64_t queens_listen(Antenna &a, uint32_t backlog);
int64_t queens_connect(Antenna &a, const Way &way, uint32_t iss); // its two ends are known: a SYN goes out. iss 0: whatever
// (TIME_WAIT) The first number of a new connection in its place, and it is gone. 0: not yet.
uint32_t queens_reuse(Antenna &old);
void queens_silence(Antenna &a);                 // a listener stops
int64_t queens_write(Antenna &a, const uint8_t *from, uint32_t n, bool more); // how many it has taken, -errno
// 0: the end. `some`: the caller has something already, and an error can wait.
int64_t queens_read(Antenna &a, uint8_t *to, uint32_t n, uint32_t skip, bool peek, bool some);
bool queens_read_waits(const Antenna &a);        // would it have to wait?
void queens_shutdown(Antenna &a);                // no more to send
void queens_abort(Antenna &a);                   // a reset for them, if they know of us, and it is over
void queens_leave(Antenna &a);                   // nobody has a descriptor any more
Antenna *queens_accept(Antenna &a);              // or null
void queens_buffers(Antenna &a);                 // SO_SNDBUF, SO_RCVBUF have been said
void queens_push(Antenna &a);                    // what waits for more to go with it goes
void queens_keep(Antenna &a);                    // SO_KEEPALIVE, TCP_KEEPIDLE have been said
void queens_quick(Antenna &a, bool on);          // TCP_QUICKACK
uint32_t queens_unread(const Antenna &a);
uint32_t queens_room(const Antenna &a);          // bytes it would take now
bool queens_writable(const Antenna &a);          // ... enough to say so
uint32_t queens_info(const Antenna &a, uint8_t *to); // struct tcp_info: its length
// For /proc/net/tcp: which timer it is, and how many counts are left.
uint8_t queens_timer(const Antenna &a, uint64_t *left);

void queens_output(Antenna &a);                  // what there is to be done for it: only the section's end calls this
void queens_due(Due *d);                         // its clock
void queens_input(Packet &p);                    // a segment from the wire
// What became of a segment on its way: `error` is an errno. `mtu`: it was too large (or 0).
void queens_refused(int ns, const End &here, const End &there, uint32_t seq, int error, uint32_t mtu);
void queens_begin();

extern uint32_t g_time_waits, g_orphans;
// (Linux snmp, netstat) for /proc/net.
struct TcpCounts {
    uint64_t active, passive, failed, resets, segs_in, segs_out, again, bad, resets_out, timeouts, early, listen_dropped, strayed;
};
extern TcpCounts g_tcp_counts;

// For the tests: of what goes over a loopback, so many of a thousand are lost, come twice, come
// late. (prctl 'IDNT', root)
struct Rough { uint32_t lost, twice, late; uint64_t seed; };
void queens_rough(const Rough &r);

} // namespace index
