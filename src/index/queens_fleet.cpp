#include "index/queens_fleet.hpp"

#include "index/aim_stalker.hpp"
#include "index/antenna.hpp"
#include "index/dark_matter.hpp"
#include "index/tree_diagram.hpp"

namespace index {

uint32_t g_time_waits = 0, g_orphans = 0;
TcpCounts g_tcp_counts;

namespace {

const Ship kFreshShip{}; // (to copy from: it is too large for the stack)

constexpr uint8_t kFin = 1, kSyn = 2, kRst = 4, kPsh = 8, kAck = 16;
// (Linux: TCP_INIT_CWND, tcp_min_rto, TCP_RTO_MAX, TCP_TIMEOUT_INIT, TCP_DELACK_MIN,
// TCP_TIMEWAIT_LEN, tcp_retries2, tcp_synack_retries, tcp_orphan_retries, tcp_max_tw_buckets,
// tcp_max_orphans, tcp_syn_linear_timeouts, tcp_rmem, tcp_wmem.)
constexpr uint32_t kFirstWindow = 10, kRtoLeast = 200, kRtoMost = 120000, kRtoFirst = 1000, kAckDelay = 40, kTimeWait = 60000,
                   kTries = 15, kAnswerTries = 5, kOrphanTries = 8, kTimeWaits = 4096, kOrphans = 4096, kSteadySyns = 4,
                   kInMost = 3 * 1024 * 1024, kOutLeast = 65536, kOutMost = 4 * 1024 * 1024, kGreetings = 256;
constexpr uint32_t kRanges = sizeof Ship::has / sizeof(Range);

struct Segment { // unwrapped, or never wrapped
    End from, to;
    int ns = 0;
    uint32_t link = 0;             // it came in here
    uint32_t seq = 0, ack = 0;
    uint32_t len = 0;              // bytes of data
    uint32_t wnd = 0;              // as it stands in the header
    uint8_t flags = 0, tos = 0;
    uint16_t mss = 0;              // 0: not said
    int8_t shift = -1;             // -1: not said
    bool sack_ok = false, ts = false;
    uint32_t ts_val = 0, ts_echo = 0;
    uint32_t sacks = 0;
    Range sack[4] = {};
    const uint8_t *flat = nullptr; // the data ...
    const Spool *spool = nullptr;  // ... or it lies in the sender's ring
    uint32_t numbers() const { return len + ((flags & kSyn) != 0 ? 1 : 0) + ((flags & kFin) != 0 ? 1 : 0); }
};

void take(const Segment &g);

uint64_t span(uint64_t ms) { return net_span(ms); }
Antenna &owner_of(Due *d) { return *reinterpret_cast<Antenna *>(reinterpret_cast<uint8_t *>(d) - __builtin_offsetof(Antenna, due)); }
uint32_t least(uint32_t a, uint32_t b) { return a < b ? a : b; }
uint32_t largest(uint32_t a, uint32_t b) { return a > b ? a : b; }
uint32_t clock_ms(const Ship &s) { return static_cast<uint32_t>(net_us(net_now()) / 1000) + s.ts_base; }

// ---- going out ----------------------------------------------------------------------------

Rough g_rough = {};
struct Late { Due due; Segment g; };
uint32_t g_lates = 0;

bool roughly(uint32_t of_a_thousand) { // (the same seed, the same luck)
    g_rough.seed = g_rough.seed * 6364136223846793005ull + 1442695040888963407ull;
    return (g_rough.seed >> 33) % 1000 < of_a_thousand;
}
void late(Due *d) {
    auto *l = reinterpret_cast<Late *>(d);
    take(l->g);
    net_due_gone(l->due);
    dark_matter_free(l);
    --g_lates;
}
// It goes over a loopback, as over a wire that is not a good one.
void over_rough(const Segment &g) {
    if (roughly(g_rough.lost)) return;
    if (roughly(g_rough.late) && g_lates < 64) {
        auto *l = static_cast<Late *>(dark_matter_alloc(sizeof(Late) + g.len));
        if (l != nullptr && net_due_room()) {
            l->due = {late};
            l->g = g;
            auto *data = reinterpret_cast<uint8_t *>(l + 1);
            if (g.spool != nullptr) g.spool->get(g.seq, data, g.len);
            else if (g.len != 0) __builtin_memcpy(data, g.flat, g.len);
            l->g.spool = nullptr;
            l->g.flat = data;
            ++g_lates;
            net_due(l->due, net_now() + span(1 + g_rough.seed % 30));
            return;
        }
        dark_matter_free(l);
    }
    const bool twice = roughly(g_rough.twice);
    take(g);
    if (twice && (g.spool == nullptr || g.len == 0)) take(g); // (the ring's bytes may be acknowledged and gone by now)
}

// Gives it a header, unless it stays in the machine: then it is simply there.
void send(const Way &way, Segment &g, uint8_t ttl) {
    ++g_tcp_counts.segs_out;
    if (way.local && !way.nobody && !g_raw_tcp) {
        Link *in = way.link->kind == LinkKind::pair ? way.link->peer : way.link;
        const uint32_t whole = g.len + 40;
        way.link->out.bytes += whole; ++way.link->out.packets;
        in->in.bytes += whole; ++in->in.packets;
        g.ns = way.ns;
        g.link = in->index;
        if ((g_rough.lost | g_rough.twice | g_rough.late) != 0) return over_rough(g);
        return take(g);
    }
    Letter *l = letter_new(kHeadRoom + 60 + g.len);
    if (l == nullptr) return; // (it is lost, as on a wire)
    l->at = kHeadRoom;
    uint8_t *h = l->begin();
    put16(h, g.from.port);
    put16(h + 2, g.to.port);
    put32(h + 4, g.seq);
    put32(h + 8, g.ack);
    h[13] = g.flags;
    put16(h + 14, g.wnd);
    put32(h + 16, 0);
    uint32_t n = 20;
    const auto put = [&](uint8_t b) { h[n++] = b; };
    if (g.mss != 0) { put(2); put(4); put16(h + n, g.mss); n += 2; }
    if (g.sack_ok && g.ts) { put(4); put(2); }
    else if (g.sack_ok) { put(1); put(1); put(4); put(2); }
    else if (g.ts) { put(1); put(1); }
    if (g.ts) { put(8); put(10); put32(h + n, g.ts_val); put32(h + n + 4, g.ts_echo); n += 8; }
    if (g.shift >= 0) { put(1); put(3); put(3); put(static_cast<uint8_t>(g.shift)); }
    if (g.sacks != 0) {
        put(1); put(1); put(5); put(static_cast<uint8_t>(2 + 8 * g.sacks));
        for (uint32_t i = 0; i < g.sacks; ++i, n += 8) { put32(h + n, g.sack[i].from); put32(h + n + 4, g.sack[i].to); }
    }
    h[12] = static_cast<uint8_t>(n / 4 << 4);
    if (g.spool != nullptr) g.spool->get(g.seq, h + n, g.len);
    else if (g.len != 0) __builtin_memcpy(h + n, g.flat, g.len);
    l->len = n + g.len;
    const uint16_t check = net_check(net_sum(h, l->len, net_pseudo(g.from.ip, way.to, 6, l->len)));
    __builtin_memcpy(h + 16, &check, 2);
    (void)railgun_send(way, {g.from.ip, 6, ttl, g.tos, false, true}, l);
}

// Nobody takes this segment: whoever sent it hears that there is no such connection.
void refuse(const Segment &g) {
    if ((g.flags & kRst) != 0) return;
    Way way;
    if (railgun_way_to(g.ns, g.from, g.to.ip, 0, &way) != 0) return;
    Segment r;
    r.from = g.to;
    r.to = g.from;
    r.flags = kRst;
    if ((g.flags & kAck) != 0) {
        r.seq = g.ack;
    } else {
        r.flags |= kAck;
        r.ack = g.seq + g.numbers();
    }
    ++g_tcp_counts.resets_out;
    send(way, r, 64);
}

// What fits into a segment on this way.
void fit(Antenna &a) {
    Ship &s = a.ship;
    uint32_t m = s.way.mtu - (a.there.ip.v4() ? 40 : 60);
    m = least(least(m, 65495), s.their_mss);
    if (a.orders.most_mss != 0) m = least(m, a.orders.most_mss);
    if (s.ts) m -= 12;
    s.mss = static_cast<uint16_t>(largest(m, 48));
}
// Which way it goes, as long as nothing changes there. false: there is none (now).
bool road(Antenna &a) {
    Ship &s = a.ship;
    if (s.way.link != nullptr && s.way_version == g_ways_version) return true;
    const int64_t r = railgun_way_to(a.ns, a.there, a.here.ip, a.link, &s.way);
    if (r != 0) {
        s.way.link = nullptr;
        a.soft_error = static_cast<int32_t>(-r);
        return false;
    }
    s.way_version = g_ways_version;
    fit(a);
    return true;
}

// How much may come: what the program has not read takes room, and what was promised stays
// promised. They hear of more only if it is worth it.
uint32_t offer(Ship &s) {
    const uint32_t lies = s.next - s.read, have = seq_after(s.right, s.next) ? s.right - s.next : 0;
    uint32_t w = s.in_limit > lies ? s.in_limit - lies : 0;
    if (w < have || w - have < least(s.in_limit / 2, s.in_mss)) w = have;
    w = least(w, 65535u << s.our_shift);
    const uint32_t unit = 1u << s.our_shift;
    w = w / unit * unit;
    if (w < have) w += unit; // (the ring has a page more than the limit)
    s.right = s.next + w;
    return w;
}

// The ranges that the next segment tells them of, and how much data has room beside them.
uint32_t ranges_told(const Ship &s) {
    if (!s.sack) return 0;
    return least(s.early_count + (s.twice.from != s.twice.to ? 1u : 0u), s.ts ? 3 : 4);
}
uint32_t piece(const Ship &s) {
    const uint32_t k = ranges_told(s);
    return s.mss - (k != 0 ? 4 + 8 * k : 0);
}

// `n` numbers from `seq` on, and what goes along with everything: the acknowledgement, the window.
void sail(Antenna &a, uint32_t seq, uint32_t n, uint8_t flags) {
    Ship &s = a.ship;
    Segment g;
    g.from = a.here;
    g.to = a.there;
    g.seq = seq;
    g.tos = a.orders.tos;
    if ((flags & kSyn) != 0) {
        --n;
        g.wnd = least(s.in_limit, 65535);
        s.right = s.next + g.wnd;
        g.mss = static_cast<uint16_t>(least(s.way.mtu - (a.there.ip.v4() ? 40 : 60), 65495));
        if (a.orders.most_mss != 0 && a.orders.most_mss < g.mss) g.mss = a.orders.most_mss;
        g.sack_ok = s.sack;
        if (s.wscale) g.shift = static_cast<int8_t>(s.our_shift);
    } else {
        if (s.fin && n != 0 && seq + n == s.end + 1) {
            --n;
            flags |= kFin;
        }
        g.wnd = offer(s) >> s.our_shift;
        const uint32_t told = ranges_told(s);
        if (told != 0 && s.twice.from != s.twice.to) {
            g.sack[g.sacks++] = s.twice;
            s.twice = {};
        }
        const auto grew = [&](const Range &r) { return !seq_before(s.newest, r.from) && seq_before(s.newest, r.to); };
        for (uint32_t i = 0; i < s.early_count && g.sacks < told; ++i) if (grew(s.early[i])) g.sack[g.sacks++] = s.early[i]; // first
        for (uint32_t i = 0; i < s.early_count && g.sacks < told; ++i) if (!grew(s.early[i])) g.sack[g.sacks++] = s.early[i];
    }
    g.len = n;
    g.spool = &s.out;
    if (s.state != TcpState::syn_sent) {
        flags |= kAck;
        g.ack = s.next;
    }
    if (s.ts) {
        g.ts = true;
        g.ts_val = clock_ms(s);
        g.ts_echo = s.state != TcpState::syn_sent ? s.ts_recent : 0;
    }
    g.flags = flags;
    const uint64_t now = net_now();
    if (g.numbers() != 0) {
        if (n != 0) {
            // What goes out soon after something has come in is an answer to it.
            if (s.data_in != 0 && now - s.data_at < span(kAckDelay)) s.pingpong = true;
            s.bytes_out += n;
            ++s.data_out;
        }
        s.sent = now;
    }
    ++s.segs_out;
    s.acked = s.next;
    s.ack_now = false;
    s.ack_at = 0;
    if (s.quick != 0) --s.quick;
    send(s.way, g, static_cast<uint8_t>(a.there.ip.v4() ? (a.orders.ttl >= 0 ? a.orders.ttl : 64) : a.orders.hops >= 0 ? a.orders.hops : 64));
}

// ---- how much may go -------------------------------------------------------------------------

// Everything below this that they do not have is lost: enough of what was sent later has come.
uint32_t lost_to(const Ship &s) {
    uint32_t edge = s.una, bytes = 0;
    for (uint32_t i = s.has_count; i-- != 0 && edge == s.una;) {
        bytes += s.has[i].to - s.has[i].from;
        if (s.has_count - i >= 3 || bytes > 2u * s.mss) edge = s.has[i].from;
    }
    if (!s.recovery) return edge;
    const uint32_t first = s.una + least(s.mss, (s.has_count != 0 ? s.has[0].from : s.top) - s.una);
    return seq_last(edge, first); // (the first one is what the recovery is about)
}
// Bytes that are neither there nor lost, and those that were sent once more. (RFC 6675 pipe)
uint32_t under_way(const Ship &s) {
    if (s.has_count == 0 && !s.recovery) return s.nxt - s.una;
    const uint32_t lost = lost_to(s);
    uint32_t n = 0, at = s.una;
    for (uint32_t i = 0; i <= s.has_count; ++i) {
        const uint32_t to = i < s.has_count ? seq_first(s.has[i].from, s.nxt) : s.nxt;
        if (seq_before(at, to)) {
            const uint32_t on = seq_last(at, lost);
            if (seq_before(on, to)) n += to - on;
            if (s.recovery && seq_before(at, seq_first(to, s.again_to))) n += seq_first(to, s.again_to) - at;
        }
        if (i < s.has_count) at = seq_last(at, s.has[i].to);
    }
    // Without SACK every acknowledgement that says nothing new says that one more has come.
    const uint32_t there = s.sack ? 0 : static_cast<uint32_t>(s.dup_acks) * s.mss;
    return n > there ? n - there : 0;
}
// The next piece that is lost and has not been sent once more.
bool next_hole(const Ship &s, uint32_t *at, uint32_t *n) {
    const uint32_t lost = lost_to(s);
    uint32_t p = seq_last(s.una, s.again_to), edge = lost;
    for (uint32_t i = 0; i < s.has_count; ++i) {
        if (seq_before(p, s.has[i].from)) {
            edge = seq_first(edge, s.has[i].from);
            break;
        }
        p = seq_last(p, s.has[i].to);
    }
    if (!seq_before(p, edge)) return false;
    *at = p;
    *n = least(edge - p, piece(s));
    return true;
}

// The number of a segment without any data: what comes next, as far as they have seen.
uint32_t bare(const Ship &s) { return seq_first(s.top, s.una + s.wnd); }

void arrange(Antenna &a) {
    if (a.gone) return;
    const Ship &s = a.ship;
    uint64_t when = UINT64_MAX;
    const uint64_t all[] = {s.send_at, s.ack_at, s.keep_at, s.wait_at, s.short_at, s.end_at, a.linger_until > 1 ? a.linger_until : 0};
    for (const uint64_t t : all) if (t != 0) when = sooner(when, t);
    if (when != UINT64_MAX) net_due(a.due, when);
}

void child_out(Antenna &c) { // of its listener's list
    Ship &s = c.ship;
    if (s.child_at == nullptr) return;
    *s.child_at = s.child_next;
    if (s.child_next != nullptr) s.child_next->ship.child_at = s.child_at;
    s.child_next = nullptr;
    s.child_at = nullptr;
}

void to_end(Antenna &a, uint64_t ms) { a.ship.end_at = net_now() + span(ms); }

// It is over: nothing more comes or goes. What has come can still be read; `error` is told once.
void over(Antenna &a, int error) {
    Ship &s = a.ship;
    if (s.state == TcpState::closed) return;
    const bool nobodys = a.refs == 0 && s.mother == nullptr, greeting = s.state == TcpState::syn_received && s.mother != nullptr;
    if (s.state == TcpState::time_wait) --g_time_waits;
    if (a.orphan) --g_orphans;
    a.orphan = false;
    s.state = TcpState::closed;
    s.send_at = s.ack_at = s.keep_at = s.wait_at = s.short_at = s.end_at = 0;
    s.ack_now = false;
    s.out.empty();
    s.early_count = 0;
    antenna_unhang(a, &Antenna::pair);
    if (greeting) {
        child_out(a);
        --s.mother->ship.greetings;
    }
    if (nobodys || greeting) return antenna_end(a);
    if (!a.port_given) antenna_unhang(a, &Antenna::port);
    a.in_shut = a.out_shut = true;
    if (error != 0) a.error = error;
    net_news(a, kNewsIn | kNewsOut);
}
void timed_out(Antenna &a) {
    ++g_tcp_counts.failed;
    over(a, a.soft_error != 0 ? a.soft_error : 110); // ETIMEDOUT
}

} // namespace

namespace {

void put_out(Antenna &a) {
    Ship &s = a.ship;
    if (s.state == TcpState::closed || s.state == TcpState::listen) return;
    const uint64_t now = net_now();
    if (!road(a)) { // it may be there again when the timer goes off
        if ((s.top != s.una || seq_before(s.nxt, s.end) || s.nxt == s.una) && s.send_at == 0) s.send_at = now + s.rto;
        s.ack_now = false;
        return arrange(a);
    }
    if (s.state == TcpState::time_wait) {
        if (s.ack_now) sail(a, s.top, 0, 0);
        return arrange(a);
    }
    if (s.state == TcpState::syn_sent || s.state == TcpState::syn_received) {
        const bool first = s.nxt == s.iss;
        if (first || s.ack_now) {
            s.nxt = s.top = s.iss + 1;
            if (first) s.send_at = now + s.rto;
            if (s.tries == 0 && first) { s.timed = s.nxt; s.timed_at = now; }
            sail(a, s.iss, 1, kSyn);
        }
        return arrange(a);
    }
    // After a pause nobody knows how much the way can carry. (RFC 2861)
    if (s.una == s.top && s.sent != 0 && now - s.sent > s.rto && s.cwnd > kFirstWindow) s.cwnd = kFirstWindow;

    while (s.recovery && under_way(s) + s.mss <= s.cwnd * s.mss) {
        uint32_t at, n;
        if (!next_hole(s, &at, &n)) break;
        s.again_to = at + n;
        s.timed_at = 0;
        s.send_at = now + s.rto;
        ++s.again; ++g_tcp_counts.again;
        s.bytes_again += n;
        sail(a, at, n, 0);
        if (s.state == TcpState::closed) return;
        if (g_net_fund.moved > kNetBreath) return net_todo(a);
    }
    bool held = false; // by their window
    for (;;) {
        for (uint32_t i = 0; i < s.has_count; ++i) // (after a timeout) what they have is not sent again
            if (!seq_before(s.nxt, s.has[i].from) && seq_before(s.nxt, s.has[i].to)) s.nxt = s.has[i].to;
        if (seq_after(s.nxt, s.end) || (s.nxt == s.end && !s.fin)) break; // it has all been sent
        const uint32_t left = s.end - s.nxt, edge = s.una + s.wnd, whole = piece(s);
        // (They have closed the window over something that is under way: the first of it goes again all the same, and is
        // the question whether it is still closed.)
        const bool shut = s.wnd == 0 && s.nxt == s.una && s.una != s.top;
        const uint32_t room = shut ? whole : seq_before(s.nxt, edge) ? edge - s.nxt : 0;
        uint32_t n = least(least(left, room), whole);
        const bool last = n == left, fin = last && s.fin && n < room, again = seq_before(s.nxt, s.top);
        if (n == 0 && !fin) { held = true; break; }
        const uint32_t flight = under_way(s);
        if (flight != 0 && flight + n > s.cwnd * s.mss) break;
        if (n < whole && !fin && !again) {
            if (!last) { // their window ends in the middle of it: small pieces do not help them
                if (n < s.wnd_most / 2 && !s.forced) { held = true; break; }
            } else if (a.orders.cork || s.more) {
                if (!s.waited) {
                    if (s.wait_at == 0) s.wait_at = now + span(200);
                    break;
                }
            } else if (!a.orders.nodelay && seq_after(s.small_end, s.una) && !seq_after(s.small_end, s.nxt)) {
                break; // (Nagle, as Minshall has it: one small segment at a time)
            }
        }
        const uint32_t seq = s.nxt;
        if (n < whole) s.small_end = seq + n;
        n += fin ? 1 : 0;
        s.nxt += n;
        s.top = seq_last(s.top, s.nxt);
        if (last) s.wait_at = 0, s.waited = false;
        s.forced = false;
        if (s.send_at == 0 || flight == 0) s.send_at = now + s.rto;
        if (again) {
            ++s.again; ++g_tcp_counts.again;
            s.bytes_again += n;
        } else if (s.timed_at == 0) {
            s.timed = s.nxt;
            s.timed_at = now;
        }
        sail(a, seq, n, last ? kPsh : 0);
        if (s.state == TcpState::closed) return;
        if (g_net_fund.moved > kNetBreath) return net_todo(a);
    }
    if (s.una == s.top) {
        if (!held) s.send_at = 0;
        else if (s.send_at == 0) s.send_at = now + s.rto; // to knock there
    }
    if (s.ack_now) sail(a, bare(s), 0, 0);
    arrange(a);
}

} // namespace

void queens_output(Antenna &a) {
    const bool full = a.orders.lowat != 0 && !queens_writable(a);
    put_out(a);
    if (full && queens_writable(a)) net_news(a, kNewsOut); // (TCP_NOTSENT_LOWAT: little waits here now)
}

namespace {

// ---- the clock ---------------------------------------------------------------------------------

// Nobody has acknowledged anything for too long.
bool given_up(const Antenna &a) {
    const Ship &s = a.ship;
    const uint64_t now = net_now();
    if (s.state == TcpState::syn_sent)
        return s.tries >= a.orders.syn_tries + kSteadySyns || (a.orders.user_timeout != 0 && now - s.stalled >= span(a.orders.user_timeout));
    if (s.state == TcpState::syn_received) return s.tries >= kAnswerTries;
    // (Nobody has it any more, and they do not want the rest: for how long shall it be kept?)
    if (a.refs == 0 && s.mother == nullptr) return s.tries >= kOrphanTries || (s.wnd == 0 && s.rto >= span(kRtoMost));
    if (a.orders.user_timeout != 0) return s.tries != 0 && now - s.stalled >= span(a.orders.user_timeout);
    return s.tries >= kTries;
}

void again(Antenna &a) {
    Ship &s = a.ship;
    s.send_at = 0;
    if (given_up(a)) return timed_out(a);
    ++s.tries;
    if (s.top == s.una) { // their window is closed: is it still?
        s.rto = sooner(2 * s.rto, span(kRtoMost));
        s.send_at = net_now() + s.rto;
        if (s.wnd != 0) { // it is only small
            s.forced = true;
            return net_todo(a);
        }
        if (road(a)) sail(a, s.una - 1, 0, 0); // (they have that one: they will say so)
        return;
    }
    ++g_tcp_counts.timeouts;
    if (!s.lost) {
        const uint32_t flight = (s.top - s.una + s.mss - 1) / s.mss;
        s.ssthresh = largest(flight / 2, 2);
    }
    if (s.state != TcpState::syn_sent || s.tries > kSteadySyns) s.rto = sooner(2 * s.rto, span(kRtoMost));
    s.lost = true;
    s.recovery = false;
    s.recover = s.top;
    s.has_count = 0;
    s.dup_acks = 0;
    s.cwnd = 1;
    s.grown = 0;
    s.timed_at = 0;
    s.nxt = s.una; // (all of it once more, but what they turn out to have)
    s.way_version = 0;
    net_todo(a);
}

void keep(Antenna &a) {
    Ship &s = a.ship;
    const uint64_t now = net_now(), idle = span(1000ull * a.orders.keep_idle), quiet = now - s.heard;
    s.keep_at = 0;
    if (!a.orders.keepalive || s.state == TcpState::closed || s.state == TcpState::syn_sent || s.state == TcpState::listen) return;
    if (s.top != s.una || seq_before(s.nxt, s.end)) { // the other timer asks
        s.keep_at = now + idle;
        return;
    }
    if (quiet < idle) {
        s.keep_at = s.heard + idle;
        return;
    }
    if (a.orders.user_timeout != 0 ? s.tries != 0 && quiet >= span(a.orders.user_timeout) : s.tries >= a.orders.keep_tries) {
        if (road(a)) sail(a, bare(s), 0, kRst);
        return timed_out(a);
    }
    ++s.tries;
    s.keep_at = now + span(1000ull * a.orders.keep_gap);
    if (road(a)) sail(a, s.una - 1, 0, 0);
}

} // namespace

void queens_due(Due *d) {
    Antenna &a = owner_of(d);
    Ship &s = a.ship;
    const uint64_t now = net_now();
    const auto due = [&](uint64_t t) { return t != 0 && now >= t; };
    if (due(s.end_at)) {
        s.end_at = 0;
        return over(a, 0);
    }
    if (due(s.wait_at)) {
        s.wait_at = 0;
        s.waited = true;
        net_todo(a);
    }
    if (due(s.short_at)) {
        s.short_at = 0;
        net_news(a, kNewsOut);
    }
    if (a.linger_until > 1 && due(a.linger_until)) {
        a.linger_until = 1;
        net_news(a, kNewsOut);
    }
    if (due(s.ack_at)) {
        s.ack_at = 0;
        s.ack_now = true;
        s.pingpong = false; // (the answer has not come)
        net_todo(a);
    }
    if (due(s.keep_at)) keep(a);
    if (due(s.send_at)) again(a);
    arrange(a);
}

namespace {

// ---- agreeing ---------------------------------------------------------------------------------

uint64_t tuple(const Antenna &a, uint64_t what) {
    const uint64_t words[] = {a.here.ip.half(0), a.here.ip.half(1), a.there.ip.half(0), a.there.ip.half(1),
                              static_cast<uint64_t>(a.here.port) << 16 | a.there.port, static_cast<uint64_t>(static_cast<uint32_t>(a.ns)) << 32 | what};
    return net_secret(words, 6);
}

// A connection's state at its beginning.
void lay_keel(Antenna &a, const Way &way, uint32_t iss) {
    Ship &s = a.ship;
    s.in.empty();
    s.out.empty();
    Antenna *const mother = s.mother;
    s = kFreshShip;
    s.mother = mother;
    s.way = way;
    s.way_version = g_ways_version;
    // (RFC 6528: every four thousand millionth of a second 16 more, for this pair)
    s.iss = iss != 0 ? iss : static_cast<uint32_t>(tuple(a, 1)) + static_cast<uint32_t>(net_us(net_now()) * 16);
    s.una = s.nxt = s.top = s.small_end = s.iss;
    s.end = s.iss + 1;
    s.ts_base = static_cast<uint32_t>(tuple(a, 2));
    s.cwnd = kFirstWindow;
    s.rto = span(kRtoFirst);
    s.quick = 16;
    s.stalled = s.heard = net_now();
    s.in_limit = a.orders.in_fixed ? largest(a.orders.in_most / 2, 1152) : 65536;
    uint32_t space = largest(2 * s.in_limit, 2 * kInMost);
    while (space > 65535 && s.our_shift < 14) { space >>= 1; ++s.our_shift; }
    s.limit = a.orders.out_fixed ? largest(a.orders.out_most / 2, 2304) : kOutLeast;
}
// What their SYN says of them. (What they do not know is not used.)
void meet(Antenna &a, const Segment &g) {
    Ship &s = a.ship;
    s.irs = g.seq;
    s.read = s.next = s.right = s.acked = s.copied = g.seq + 1;
    s.wscale = s.wscale && g.shift >= 0;
    s.their_shift = s.wscale ? static_cast<uint8_t>(least(static_cast<uint32_t>(g.shift), 14)) : 0;
    if (!s.wscale) s.our_shift = 0;
    s.sack = s.sack && g.sack_ok;
    s.ts = s.ts && g.ts;
    if (s.ts) {
        s.ts_recent = g.ts_val;
        s.ts_recent_at = net_now();
    }
    s.their_mss = g.mss != 0 ? static_cast<uint16_t>(largest(g.mss, 88)) : a.there.ip.v4() ? 536 : 1220;
    fit(a);
    s.in_mss = static_cast<uint16_t>(least(s.mss, 536));
    s.wl1 = g.seq;
}
void measured(Ship &s, uint64_t r) { // (RFC 6298; the least that its deviation counts is Linux's)
    if (r == 0) r = 1;
    if (s.srtt == 0) {
        s.srtt = r;
        s.rttvar = r / 2;
    } else {
        const uint64_t off = s.srtt > r ? s.srtt - r : r - s.srtt;
        s.rttvar = (3 * s.rttvar + off) / 4;
        s.srtt = (7 * s.srtt + r) / 8;
    }
    if (s.rtt_min == 0 || r < s.rtt_min) s.rtt_min = r;
}
void set_rto(Ship &s) {
    if (s.srtt == 0) { s.rto = span(kRtoFirst); return; }
    const uint64_t off = 4 * s.rttvar;
    s.rto = sooner(s.srtt + (off > span(kRtoLeast) ? off : span(kRtoLeast)), span(kRtoMost));
}
void established(Antenna &a) {
    Ship &s = a.ship;
    s.state = TcpState::established;
    s.tries = 0;
    s.lost = false;
    s.send_at = 0;
    s.cwnd = kFirstWindow;
    set_rto(s);
    s.stalled = s.heard = s.copied_at = net_now();
    if (a.orders.keepalive) {
        s.keep_at = s.heard + span(1000ull * a.orders.keep_idle);
        arrange(a);
    }
    queens_buffers(a);
    if (a.out_shut) queens_shutdown(a); // (shut down while both were still calling)
}

// ---- a listener ----------------------------------------------------------------------------------

void greet(Antenna &l, const Segment &g, uint32_t iss) {
    if ((g.flags & kRst) != 0) return;
    if ((g.flags & kAck) != 0) return refuse(g);
    if ((g.flags & (kSyn | kFin)) != kSyn) return;
    if (l.ship.waits > l.ship.backlog) {
        ++g_tcp_counts.listen_dropped;
        return;
    }
    if (l.ship.greetings >= kGreetings) { // the one that has been at it for the longest time is probably nobody
        Antenna *old = l.ship.greeting;
        while (old->ship.child_next != nullptr) old = old->ship.child_next;
        ++g_tcp_counts.listen_dropped;
        over(*old, 0);
    }
    Way way;
    if (railgun_way_to(g.ns, g.from, g.to.ip, l.link, &way) != 0) return;
    Antenna *c = antenna_child(l);
    if (c == nullptr) return;
    c->here = g.to;
    c->there = g.from;
    c->ship.mother = &l;
    lay_keel(*c, way, iss);
    Ship &s = c->ship;
    s.wscale = s.sack = s.ts = true;
    meet(*c, g);
    s.wnd = s.wnd_most = g.wnd;
    s.state = TcpState::syn_received;
    antenna_pair(*c);
    s.child_next = l.ship.greeting;
    s.child_at = &l.ship.greeting;
    if (s.child_next != nullptr) s.child_next->ship.child_at = &s.child_next;
    l.ship.greeting = c;
    ++l.ship.greetings;
    net_todo(*c);
}

// Its handshake is over. false: nobody has room for it, their word is forgotten (they think it stands).
bool welcome(Antenna &c) {
    Antenna *l = c.ship.mother;
    if (l == nullptr) return true; // (both have called at the same time)
    if (l->ship.waits > l->ship.backlog) {
        ++g_tcp_counts.listen_dropped;
        return false;
    }
    child_out(c);
    --l->ship.greetings;
    c.ship.child_at = l->ship.waiting_end;
    *l->ship.waiting_end = &c;
    l->ship.waiting_end = &c.ship.child_next;
    ++l->ship.waits;
    ++g_tcp_counts.passive;
    net_news(*l, kNewsAccept);
    return true;
}

// ---- coming in: what they have of ours --------------------------------------------------------------

// A range is added to a list of them that is in order and has no two that touch. false: no room.
bool add_range(Range *list, uint8_t &count, Range r) {
    uint32_t i = 0;
    while (i < count && seq_before(list[i].to, r.from)) ++i;
    uint32_t j = i;
    while (j < count && !seq_before(r.to, list[j].from)) {
        r.from = seq_first(r.from, list[j].from);
        r.to = seq_last(r.to, list[j].to);
        ++j;
    }
    if (i == j) {
        if (count == kRanges) return false;
        __builtin_memmove(list + i + 1, list + i, (count - i) * sizeof(Range));
        ++count;
    } else if (j > i + 1) {
        __builtin_memmove(list + i + 1, list + j, (count - j) * sizeof(Range));
        count = static_cast<uint8_t>(count - (j - i - 1));
    }
    list[i] = r;
    return true;
}
void cut_ranges(Range *list, uint8_t &count, uint32_t below) {
    uint32_t n = 0;
    while (n < count && !seq_after(list[n].to, below)) ++n;
    __builtin_memmove(list, list + n, (count - n) * sizeof(Range));
    count = static_cast<uint8_t>(count - n);
    if (count != 0 && seq_before(list[0].from, below)) list[0].from = below;
}

uint64_t held_by(const Ship &s) {
    uint64_t n = 0;
    for (uint32_t i = 0; i < s.has_count; ++i) n += s.has[i].to - s.has[i].from;
    return n;
}

void grow(Ship &s, uint32_t bytes, uint32_t flight) {
    if (s.cwnd * s.mss >= 2 * flight) return; // it is not what holds us up
    uint32_t n = (bytes + s.mss - 1) / s.mss;
    if (s.cwnd < s.ssthresh) {
        const uint32_t most = s.ssthresh - s.cwnd, k = least(n, most);
        s.cwnd += k;
        n -= k;
    }
    s.grown += n;
    if (s.grown >= s.cwnd) {
        s.grown -= s.cwnd;
        ++s.cwnd;
    }
    s.cwnd = least(s.cwnd, kOutMost / s.mss + kFirstWindow);
}

void answer(Antenna &a) { // at once
    a.ship.ack_now = true;
    net_todo(a);
}
// The same for something that does not belong here, but not again and again. (Linux tcp_invalid_ratelimit)
void answer_stray(Antenna &a, const Segment &g) {
    ++g_tcp_counts.strayed;
    const uint64_t now = net_now();
    if (a.ship.strayed != 0 && now - a.ship.strayed < span(500) && (g.len == 0 || (g.flags & kSyn) != 0)) return;
    a.ship.strayed = now;
    answer(a);
}

// false: the segment is not looked at any further.
bool acknowledged(Antenna &a, const Segment &g) {
    Ship &s = a.ship;
    const uint32_t una = s.una, flight = s.top - s.una;
    if (seq_after(g.ack, s.top)) { // of something that was never sent
        answer_stray(a, g);
        return false;
    }
    if (seq_before(g.ack, s.una - s.wnd_most - 1)) { // (RFC 5961)
        answer_stray(a, g);
        return false;
    }
    if (s.top == s.una || seq_after(g.ack, s.una)) s.tries = 0;

    const uint64_t had = held_by(s);
    if (s.sack && g.sacks != 0) {
        for (uint32_t i = 0; i < g.sacks; ++i) {
            const Range r = g.sack[i];
            if (!seq_before(r.from, r.to) || !seq_after(r.from, seq_last(g.ack, s.una)) || seq_after(r.to, s.top)) continue;
            (void)add_range(s.has, s.has_count, r);
        }
    }
    const bool told_more = held_by(s) > had;
    // Their window, from the latest word they have said.
    const uint32_t wnd = g.wnd << s.their_shift;
    bool moved = false;
    if (!seq_before(g.ack, s.una) && (seq_after(g.ack, s.una) || seq_after(g.seq, s.wl1) || (g.seq == s.wl1 && wnd > s.wnd))) {
        moved = wnd != s.wnd;
        const bool opened = s.wnd == 0 && wnd != 0;
        s.wnd = wnd;
        s.wl1 = g.seq;
        s.wnd_most = largest(s.wnd_most, wnd);
        if (opened && s.top == s.una) {
            s.send_at = 0;
            s.tries = 0;
            set_rto(s);
        }
        if (moved) net_todo(a);
    }
    if (s.wnd == 0 && g.ack == s.una) s.tries = 0; // (they are there, and only do not want more now)

    if (seq_after(g.ack, s.una)) {
        const uint32_t n = g.ack - s.una;
        const uint64_t now = net_now();
        if (s.timed_at != 0 && !seq_before(g.ack, s.timed)) {
            measured(s, now - s.timed_at);
            s.timed_at = 0;
        } else if (s.timed_at == 0 && s.ts && g.ts && g.ts_echo != 0 && (s.lost || s.recovery)) { // it says itself which one it answers
            const uint32_t ms = clock_ms(s) - g.ts_echo;
            if (ms < kRtoMost) measured(s, span(ms != 0 ? ms : 1));
        }
        const uint32_t data = seq_after(g.ack, s.end) ? s.end - una : n;
        const bool full = !queens_writable(a);
        s.una = g.ack;
        s.nxt = seq_last(s.nxt, s.una);
        s.out.let_go(una, una + data, una + data != s.end);
        s.bytes_acked += data;
        cut_ranges(s.has, s.has_count, s.una);
        s.stalled = now;
        a.soft_error = 0;
        set_rto(s);
        s.send_at = s.una != s.top ? now + s.rto : 0;
        if (s.recovery) {
            if (!seq_before(s.una, s.recover)) {
                s.recovery = false;
                s.cwnd = largest(least(s.ssthresh, (s.top - s.una) / s.mss + 3), 2);
                s.dup_acks = 0;
            } else { // the next hole
                const uint32_t segments = (n + s.mss - 1) / s.mss;
                s.dup_acks = static_cast<uint8_t>(s.dup_acks > segments - 1 ? s.dup_acks - (segments - 1) : 0);
                if (!s.sack) s.again_to = s.una;
            }
        } else {
            if (s.lost && !seq_before(s.una, s.recover)) s.lost = false;
            s.dup_acks = 0;
            grow(s, n, flight);
        }
        queens_buffers(a);
        net_todo(a);
        if (full && queens_writable(a)) net_news(a, kNewsOut);
        if (now - s.confirmed > span(1000) && s.way.link != nullptr && s.way_version == g_ways_version) {
            s.confirmed = now;
            stalker_confirm(s.way);
        }
    } else if (g.ack == s.una && s.una != s.top && (told_more || (!s.sack && g.len == 0 && !moved && (g.flags & kFin) == 0))) {
        if (s.dup_acks < 200) ++s.dup_acks;
        if (!s.sack) net_todo(a);
    }
    if (told_more) net_todo(a);
    if (!s.recovery && !s.lost && s.una != s.top && (s.dup_acks >= 3 || seq_after(lost_to(s), s.una))) {
        s.recovery = true;
        s.recover = s.top;
        s.again_to = s.una;
        s.ssthresh = largest(s.cwnd / 2, 2);
        s.cwnd = s.ssthresh;
        s.grown = 0;
        net_todo(a);
    }
    return true;
}

// ---- coming in: their data ----------------------------------------------------------------------------

// The end of what they send.
void fin_came(Antenna &a) {
    Ship &s = a.ship;
    s.fin_in = true;
    s.fin_early = false;
    if (s.early_count != 0) { // what claims to come behind the end does not count
        s.in.let_go(s.next + Spool::kPage, s.early[s.early_count - 1].to + Spool::kPage - 1, true);
        s.early_count = 0;
    }
    ++s.next;
    a.in_shut = true;
    s.pingpong = false;
    answer(a);
    net_news(a, kNewsIn | kNewsEnd);
}

// [seq, seq + n) of the segment goes to its place.
void lay_down(Antenna &a, const Segment &g, uint32_t seq, uint32_t n) {
    Ship &s = a.ship;
    const uint32_t behind = s.early_count != 0 ? s.early[s.early_count - 1].to : s.next;
    uint32_t done = 0;
    if (s.in.make_room(seq + n - s.read, s.read, seq_last(behind, s.next)))
        done = g.spool != nullptr ? s.in.put_from(seq, *g.spool, n) : s.in.put(seq, g.flat + (seq - g.seq), n);
    if (done == 0) return; // (no memory: they will send it again)
    s.bytes_in += done;
    if (seq != s.next) {
        ++g_tcp_counts.early;
        if (add_range(s.early, s.early_count, {seq, seq + done})) s.newest = seq;
        return answer(a); // (they hear of the hole at once)
    }
    s.next += done;
    if (s.early_count != 0) {
        while (s.early_count != 0 && !seq_after(s.early[0].from, s.next)) {
            s.next = seq_last(s.next, s.early[0].to);
            __builtin_memmove(s.early, s.early + 1, (--s.early_count) * sizeof(Range));
        }
        answer(a);
    }
    s.right = seq_last(s.right, s.next);
    if (n >= s.in_mss || (n >= 536 && n == s.in_last)) s.in_mss = static_cast<uint16_t>(least(n, 65535));
    s.in_last = static_cast<uint16_t>(least(n, 65535));
    if (queens_unread(a) >= static_cast<uint32_t>(a.orders.low_water)) net_news(a, kNewsIn);
    // Is it acknowledged now, or with the answer, or soon?
    if (s.next - s.acked > s.in_mss || (s.quick != 0 && !s.pingpong)) answer(a);
    else if (s.ack_at == 0) s.ack_at = net_now() + span(kAckDelay), net_todo(a);
}

void data_came(Antenna &a, const Segment &g) {
    Ship &s = a.ship;
    uint32_t seq = g.seq, n = g.len;
    bool fin = (g.flags & kFin) != 0;
    if (n == 0 && !fin) return;
    if (seq_before(seq, s.next)) { // the beginning is there already
        const uint32_t old = least(s.next - seq, n);
        if (s.sack && old != 0) s.twice = {seq, seq + old};
        answer(a);
        seq += old;
        n -= old;
        if (seq_before(seq, s.next)) return; // (their FIN once more)
    }
    if (seq_after(seq + n, s.right)) { // more than was asked for
        n = seq_before(seq, s.right) ? s.right - seq : 0;
        fin = false;
        answer(a);
    }
    if (n != 0) {
        ++s.data_in;
        for (uint32_t i = 0; i < s.early_count; ++i) // the whole of it is there
            if (!seq_before(seq, s.early[i].from) && !seq_after(seq + n, s.early[i].to)) {
                if (s.sack) s.twice = {seq, seq + n};
                answer(a);
                n = 0;
                break;
            }
    }
    const uint32_t end = g.seq + g.len;
    if (n != 0) lay_down(a, g, seq, n);
    if (fin && !s.fin_in) {
        s.fin_early = true;
        s.fin_at = end;
    }
    if (s.fin_early && s.next == s.fin_at) fin_came(a);
    else if (fin) answer(a);
}

// ---- coming in: the states ---------------------------------------------------------------------------

// Our FIN is acknowledged and theirs has come. Whoever still has a descriptor has a closed socket
// now; the two numbers stay taken for a while, so that nothing that is still on its way finds
// a new connection there.
void time_wait(Antenna &a) {
    Ship &s = a.ship;
    Antenna *w = &a;
    if (a.refs != 0 || s.mother != nullptr) {
        w = g_time_waits < kTimeWaits ? antenna_make(AntennaKind::tcp, a.ns) : nullptr;
        if (w != nullptr) {
            w->v6 = a.v6;
            w->uid = a.uid;
            w->here = a.here;
            w->there = a.there;
            w->orders.tos = a.orders.tos;
            w->link = a.link;
            Ship &t = w->ship;
            t.una = t.nxt = t.top = t.end = s.nxt;
            t.irs = s.irs;
            t.next = t.read = t.acked = s.next;
            t.right = s.right;
            t.in_limit = 0;
            t.our_shift = s.our_shift;
            t.ts = s.ts;
            t.ts_recent = s.ts_recent;
            t.ts_recent_at = s.ts_recent_at;
            t.ts_base = s.ts_base;
            t.way = s.way;
            t.way_version = s.way_version;
            t.ack_now = s.ack_now;
            t.rto = s.rto;
            t.wnd = s.wnd;
        }
        over(a, 0); // (it leaves the pair)
        if (w == nullptr) return;
        antenna_take_port(*w, a);
        antenna_pair(*w);
    } else {
        if (g_time_waits >= kTimeWaits) return over(a, 0);
        if (a.orphan) --g_orphans;
        a.orphan = false;
        s.in.empty();
        s.out.empty();
        s.send_at = s.ack_at = s.keep_at = s.wait_at = s.short_at = 0;
    }
    ++g_time_waits;
    w->ship.state = TcpState::time_wait;
    to_end(*w, kTimeWait);
    net_todo(*w);
}

void in_time_wait(Antenna &a, const Segment &g) {
    Ship &s = a.ship;
    const bool old = s.ts && g.ts && static_cast<int32_t>(g.ts_val - s.ts_recent) < 0;
    if (!old && g.seq == s.next && (g.numbers() == 0 || (g.flags & kRst) != 0)) {
        if ((g.flags & kRst) != 0) return over(a, 0);
        to_end(a, kTimeWait);
        if (g.ts) {
            s.ts_recent = g.ts_val;
            s.ts_recent_at = net_now();
        }
        return;
    }
    if ((g.flags & (kSyn | kRst | kAck)) == kSyn && !old &&
        (seq_after(g.seq, s.next) || (s.ts && g.ts && static_cast<int32_t>(g.ts_val - s.ts_recent) > 0))) { // a new one
        Antenna *l = antenna_find_listener(g.ns, g.to, g.from, g.link);
        if (l != nullptr) {
            uint32_t iss = s.nxt + 65535 + 2;
            if (iss == 0) iss = 1;
            over(a, 0);
            return greet(*l, g, iss);
        }
    }
    if ((g.flags & kRst) != 0) return;
    if (old || (g.flags & kAck) != 0) to_end(a, kTimeWait);
    answer_stray(a, g);
}

void in_syn_sent(Antenna &a, const Segment &g) {
    Ship &s = a.ship;
    const bool ack = (g.flags & kAck) != 0;
    if (ack && (!seq_after(g.ack, s.iss) || seq_after(g.ack, s.top))) return refuse(g);
    if (ack && g.ts && g.ts_echo != 0 && seq_after(g.ts_echo, clock_ms(s))) return refuse(g);
    if ((g.flags & kRst) != 0) {
        if (!ack) return;
        ++g_tcp_counts.failed;
        return over(a, 111); // ECONNREFUSED
    }
    if ((g.flags & kSyn) == 0) return;
    meet(a, g);
    s.wnd = s.wnd_most = g.wnd;
    if (!ack) { // they call us, too
        s.state = TcpState::syn_received;
        s.nxt = s.una;
        s.send_at = 0;
        return net_todo(a);
    }
    if (s.timed_at != 0) measured(s, net_now() - s.timed_at);
    s.timed_at = 0;
    s.una = g.ack;
    s.nxt = s.top = seq_last(s.nxt, s.una);
    established(a);
    answer(a);
    net_news(a, kNewsOut);
    if (g.len != 0 || (g.flags & kFin) != 0) {
        Segment rest = g;
        rest.flags &= static_cast<uint8_t>(~kSyn);
        if (rest.spool == nullptr) { rest.seq = g.seq + 1; data_came(a, rest); }
    }
}

void reset_came(Antenna &a) {
    ++g_tcp_counts.resets;
    const TcpState was = a.ship.state;
    over(a, was == TcpState::close_wait ? 32 : 104); // EPIPE, ECONNRESET
}

void in_connection(Antenna &a, const Segment &given) {
    Ship &s = a.ship;
    Segment g = given;
    const uint64_t now = net_now();
    const auto had = [&] { // what of it is there already is told, and nothing else
        if (s.sack && g.len != 0 && seq_before(g.seq, s.next)) s.twice = {g.seq, seq_first(g.seq + g.len, s.next)};
    };
    // Is it an old one, from before the numbers began again? (RFC 7323; one tick is no difference: Linux TCP_PAWS_WINDOW)
    if (s.ts && g.ts && (g.flags & kRst) == 0 && static_cast<int32_t>(s.ts_recent - g.ts_val) > 1 && now - s.ts_recent_at < span(24ull * 86400000)) {
        had();
        return answer_stray(a, g);
    }
    if (s.state == TcpState::syn_received) {
        if ((g.flags & (kSyn | kAck | kRst)) == kSyn && g.seq == s.irs) { // they have not heard us
            if (s.strayed == 0 || now - s.strayed >= span(500)) {
                s.strayed = now;
                answer(a);
            }
            return;
        }
        if ((g.flags & (kSyn | kAck)) == (kSyn | kAck) && g.seq == s.irs && g.ack == s.top) { // both have called
            ++g.seq;
            g.flags &= static_cast<uint8_t>(~kSyn);
        }
    }
    if (seq_before(g.seq + g.numbers(), s.acked) || seq_after(g.seq, s.right)) { // nothing of it is in the window
        if ((g.flags & kRst) != 0) return;
        had();
        return answer_stray(a, g);
    }
    if ((g.flags & kRst) != 0) { // (RFC 5961: only somebody who knows the very number may do that)
        const bool after_fin = s.fin_in && g.seq == s.next - 1;
        if (g.seq == s.next || after_fin) return reset_came(a);
        return answer_stray(a, g);
    }
    if ((g.flags & kSyn) != 0) return answer_stray(a, g);
    if ((g.flags & kAck) == 0) return;
    if (s.ts && g.ts && !seq_after(g.seq, s.acked) && static_cast<int32_t>(g.ts_val - s.ts_recent) >= 0) {
        s.ts_recent = g.ts_val;
        s.ts_recent_at = now;
    }
    // (After a pause the acknowledgements are not put off.)
    if (g.len != 0) {
        if (now - s.data_at > s.rto) s.quick = 16, s.pingpong = false;
        s.data_at = now;
    }
    s.heard = now;
    ++s.segs_in;

    if (s.state == TcpState::syn_received) {
        if (g.ack != s.top) return refuse(g);
        if (!welcome(a)) return;
        if (s.timed_at != 0) measured(s, now - s.timed_at);
        s.timed_at = 0;
        s.una = s.nxt = s.top;
        s.wnd = s.wnd_most = (given.flags & kSyn) != 0 ? g.wnd : g.wnd << s.their_shift; // (in a SYN it is never scaled)
        s.wl1 = g.seq;
        established(a);
        net_news(a, kNewsOut);
    }
    if (!acknowledged(a, g)) return;

    const bool all_there = s.fin && seq_after(s.una, s.end); // our FIN, too
    if (all_there) {
        if (s.state == TcpState::fin_wait1) {
            s.state = TcpState::fin_wait2;
            if (a.refs == 0) {
                if (a.orders.linger2 < 0) return queens_abort(a);
                to_end(a, 1000ull * static_cast<uint32_t>(a.orders.linger2 != 0 ? a.orders.linger2 : 60));
            }
            net_news(a, kNewsOut);
        } else if (s.state == TcpState::closing) {
            return time_wait(a);
        } else if (s.state == TcpState::last_ack) {
            return over(a, 0);
        }
    }
    switch (s.state) {
    case TcpState::established: case TcpState::fin_wait1: case TcpState::fin_wait2: break;
    default: // nothing can follow their FIN: it is the FIN once more, or nonsense
        if (g.numbers() != 0) answer(a);
        return;
    }
    if (a.in_shut && g.len != 0 && seq_after(g.seq + g.len, s.next) && s.state != TcpState::established) { // nobody will ever read that
        refuse(g);
        return over(a, 104);
    }
    data_came(a, g);
    if (!s.fin_in) return;
    if (s.state == TcpState::established) s.state = TcpState::close_wait;
    else if (s.state == TcpState::fin_wait1) s.state = TcpState::closing;
    else return time_wait(a);
}

void take(const Segment &g) {
    ++g_tcp_counts.segs_in;
    Antenna *a = antenna_find_pair(g.ns, g.to, g.from);
    if (a == nullptr) {
        a = antenna_find_listener(g.ns, g.to, g.from, g.link);
        if (a != nullptr) return greet(*a, g, 0);
        return refuse(g);
    }
    if (a->ship.state == TcpState::syn_sent) return in_syn_sent(*a, g);
    if (a->ship.state == TcpState::time_wait) return in_time_wait(*a, g);
    in_connection(*a, g);
}

} // namespace

void queens_input(Packet &p) {
    const uint8_t *h = p.data;
    const uint32_t head = p.len >= 20 ? (h[12] >> 4) * 4u : 0;
    if (p.wide || head < 20 || head > p.len) {
        ++g_tcp_counts.bad;
        return;
    }
    Segment g;
    g.from = {p.from, be16(h)};
    g.to = {p.to, be16(h + 2)};
    g.ns = p.ns;
    g.link = p.link->index;
    g.seq = be32(h + 4);
    g.ack = be32(h + 8);
    g.flags = h[13] & 0x1f;
    g.wnd = be16(h + 14);
    g.tos = p.tos;
    g.flat = h + head;
    g.len = p.len - head;
    for (uint32_t i = 20; i < head;) {
        const uint8_t what = h[i];
        if (what == 0) break;
        if (what == 1) { ++i; continue; }
        const uint32_t n = i + 1 < head ? h[i + 1] : 0;
        if (n < 2 || i + n > head) break;
        const uint8_t *o = h + i;
        if (what == 2 && n == 4) g.mss = be16(o + 2);
        if (what == 3 && n == 3) g.shift = static_cast<int8_t>(o[2] > 14 ? 14 : o[2]);
        if (what == 4 && n == 2) g.sack_ok = true;
        if (what == 8 && n == 10) {
            g.ts = true;
            g.ts_val = be32(o + 2);
            g.ts_echo = be32(o + 6);
        }
        if (what == 5 && n >= 10 && (n - 2) % 8 == 0)
            for (uint32_t k = 2; k < n && g.sacks < 4; k += 8) g.sack[g.sacks++] = {be32(o + k), be32(o + k + 4)};
        i += n;
    }
    take(g);
}

void queens_refused(int ns, const End &here, const End &there, uint32_t seq, int error, uint32_t mtu) {
    Antenna *a = antenna_find_pair(ns, here, there);
    if (a == nullptr) return;
    Ship &s = a->ship;
    if (s.state == TcpState::closed || s.state == TcpState::time_wait || s.state == TcpState::listen) return;
    if (seq_before(seq, s.una) || !seq_before(seq, s.top)) return; // (a guess of somebody's)
    if (mtu != 0) { // it was too large: smaller ones
        s.way_version = 0;
        if (s.state == TcpState::syn_sent || !road(*a)) return;
        s.nxt = s.una;
        s.timed_at = 0;
        return net_todo(*a);
    }
    if (s.state == TcpState::syn_sent || s.state == TcpState::syn_received) {
        ++g_tcp_counts.failed;
        return over(*a, error);
    }
    a->soft_error = error;
}

// ---- for the program --------------------------------------------------------------------------------

int64_t queens_listen(Antenna &a, uint32_t backlog) {
    Ship &s = a.ship;
    if (s.state != TcpState::listen) {
        s.in.empty();
        s.out.empty();
        s = kFreshShip;
        s.state = TcpState::listen;
        s.waiting_end = &s.waiting;
        a.in_shut = a.out_shut = false;
    }
    s.backlog = backlog;
    return 0;
}

int64_t queens_connect(Antenna &a, const Way &way, uint32_t iss) {
    lay_keel(a, way, iss);
    Ship &s = a.ship;
    s.wscale = s.sack = s.ts = true;
    s.state = TcpState::syn_sent;
    a.in_shut = a.out_shut = false;
    a.soft_error = 0;
    ++g_tcp_counts.active;
    net_todo(a);
    return 0;
}
// Whoever has bound himself to the port of a connection that is only waiting for its time to run out
// may make the same one again: the timestamps tell what is still on its way for the old one.
// (Linux tcp_twsk_unique, without `twp`)
uint32_t queens_reuse(Antenna &old) {
    const Ship &s = old.ship;
    if (s.state != TcpState::time_wait || !s.ts) return 0;
    const uint32_t iss = s.nxt + 65535 + 2;
    over(old, 0);
    return iss != 0 ? iss : 1;
}

uint32_t queens_room(const Antenna &a) {
    const Ship &s = a.ship;
    const uint32_t lies = s.end - s.una;
    if (a.orders.lowat != 0 && s.end - s.nxt >= a.orders.lowat && !seq_after(s.nxt, s.end)) return 0;
    return s.limit > lies ? s.limit - lies : 0;
}
bool queens_writable(const Antenna &a) { // (Linux sk_stream_is_writeable: a third of it is free)
    const Ship &s = a.ship;
    if (s.state != TcpState::established && s.state != TcpState::close_wait) return false;
    return queens_room(a) != 0 && queens_room(a) >= (s.end - s.una) / 2;
}
void queens_buffers(Antenna &a) {
    Ship &s = a.ship;
    if (a.orders.out_fixed) {
        s.limit = largest(a.orders.out_most / 2, 2304);
    } else if (s.state != TcpState::closed && s.state != TcpState::listen) {
        // As much as Linux gives (tcp_sndbuf_expand()): two congestion windows, and for each segment what it takes there
        // with everything around it. Who writes in bulk can fill nearly all of that.
        uint32_t segment = 1024;
        while (segment < s.mss + 640u) segment *= 2;
        const uint64_t want = 2ull * largest(s.cwnd, kFirstWindow) * (segment + 256);
        s.limit = largest(s.limit, want < kOutMost ? static_cast<uint32_t>(want) : kOutMost);
        a.orders.out_most = s.limit;
    }
    if (a.orders.in_fixed) s.in_limit = largest(a.orders.in_most / 2, 1152);
}

int64_t queens_write(Antenna &a, const uint8_t *from, uint32_t n, bool more) {
    Ship &s = a.ship;
    if (a.error != 0) return antenna_take_error(a);
    if (s.state == TcpState::syn_sent || s.state == TcpState::syn_received) return a.out_shut ? -32 : -11;
    if (a.out_shut || (s.state != TcpState::established && s.state != TcpState::close_wait)) return -32; // -EPIPE
    if (n == 0) return 0;
    const uint32_t room = queens_room(a);
    if (room == 0) {
        if (!s.waited && seq_before(s.nxt, s.end)) { // (what waits for more to go with it: there will not be any)
            s.waited = true;
            net_todo(a);
        }
        return -11;
    }
    n = least(n, room);
    if ((!s.out.make_room(s.end - s.una + n, s.una, s.end) || (n = s.out.put(s.end, from, n)) == 0)) {
        if (s.short_at == 0) s.short_at = net_now() + span(20); // (somebody will have given some back by then)
        arrange(a);
        return -11;
    }
    s.short_at = 0;
    s.end += n;
    s.more = more;
    if (more) s.waited = false;
    net_todo(a);
    return n;
}
void queens_push(Antenna &a) {
    a.ship.more = false;
    a.ship.wait_at = 0;
    net_todo(a);
}

void queens_keep(Antenna &a) {
    if (a.ship.state == TcpState::closed || a.ship.state == TcpState::listen) return;
    a.ship.keep_at = 0;
    if (a.orders.keepalive) keep(a);
    arrange(a);
}
void queens_quick(Antenna &a, bool on) {
    Ship &s = a.ship;
    s.pingpong = !on;
    if (!on || s.ack_at == 0) return;
    s.ack_now = true;
    net_todo(a);
}

uint32_t queens_unread(const Antenna &a) { return a.ship.next - a.ship.read - (a.ship.fin_in ? 1 : 0); }
static bool queens_read_over(const Antenna &a) { // nothing more comes
    const Ship &s = a.ship;
    return a.error != 0 || a.in_shut || s.fin_in || s.state == TcpState::closed || s.state == TcpState::listen;
}
bool queens_read_waits(const Antenna &a) { return queens_unread(a) == 0 && !queens_read_over(a); }
int64_t queens_read(Antenna &a, uint8_t *to, uint32_t n, uint32_t skip, bool peek, bool some) {
    Ship &s = a.ship;
    const uint32_t there = queens_unread(a);
    if (there <= skip) {
        if (s.fin_in) return 0;
        if (some) return queens_read_over(a) ? 0 : -11;
        if (a.error != 0) return antenna_take_error(a);
        if (a.in_shut) return 0;
        if (s.state == TcpState::closed || s.state == TcpState::listen) return -107; // -ENOTCONN
        return -11;
    }
    n = least(n, there - skip);
    s.in.get(s.read + skip, to, n);
    if (peek) return n;
    s.in.let_go(s.read, s.read + n, n != there || s.early_count != 0);
    s.read += n;
    if (s.state == TcpState::closed) return n;
    const uint64_t now = net_now();
    // If a whole window's worth is read within a round trip, it is the window that holds them up.
    if (!a.orders.in_fixed && now - s.copied_at > s.srtt) {
        const uint32_t fast = s.read - s.copied;
        if (2 * static_cast<uint64_t>(fast) >= s.in_limit && s.in_limit < kInMost && s.srtt != 0 && 4 * g_net_fund.pages < g_net_fund.most * 3) {
            s.in_limit = least(2 * s.in_limit, kInMost);
            a.orders.in_most = 2 * s.in_limit;
        }
        s.copied = s.read;
        s.copied_at = now;
    }
    // They hear of it when it is worth it, or when nothing else will be said soon.
    const uint32_t lies = s.next - s.read, have = seq_after(s.right, s.next) ? s.right - s.next : 0,
                   room = s.in_limit > lies ? s.in_limit - lies : 0;
    const bool worth = room > have && room - have >= least(s.in_limit / 2, 2u * s.in_mss) && (2 * have <= room || room - have >= s.in_limit / 2);
    if (!s.fin_in && (worth || (s.ack_at != 0 && lies == 0 && !s.pingpong))) answer(a);
    return n;
}

void queens_shutdown(Antenna &a) {
    Ship &s = a.ship;
    switch (s.state) {
    case TcpState::syn_received: return; // both have called: the FIN waits until our SYN has been heard (Linux 6.10)
    case TcpState::established: s.state = TcpState::fin_wait1; break;
    case TcpState::close_wait: s.state = TcpState::last_ack; break;
    default: return;
    }
    s.fin = true;
    s.more = false;
    net_todo(a);
}

void queens_abort(Antenna &a) {
    Ship &s = a.ship;
    switch (s.state) {
    case TcpState::listen: return queens_silence(a);
    case TcpState::established: case TcpState::close_wait: case TcpState::fin_wait1: case TcpState::fin_wait2: case TcpState::syn_received:
    case TcpState::closing: case TcpState::last_ack:
        if (road(a)) {
            ++g_tcp_counts.resets_out;
            sail(a, bare(s), 0, kRst);
        }
        break;
    default: break;
    }
    over(a, 0);
}

Antenna *queens_accept(Antenna &a) {
    Ship &s = a.ship;
    Antenna *c = s.waiting;
    if (c == nullptr) return nullptr;
    if (s.waiting_end == &c->ship.child_next) s.waiting_end = &s.waiting;
    child_out(*c);
    --s.waits;
    c->ship.mother = nullptr;
    return c;
}

void queens_silence(Antenna &a) { // those who have not been let in are sent away
    Ship &s = a.ship;
    while (s.greeting != nullptr) over(*s.greeting, 0);
    while (Antenna *c = queens_accept(a)) {
        if (c->ship.state != TcpState::closed) queens_abort(*c); // (nobody has it: that ends it)
        else antenna_end(*c);
    }
    s.state = TcpState::closed;
}

void queens_leave(Antenna &a) {
    Ship &s = a.ship;
    if (s.state == TcpState::listen) {
        queens_silence(a);
        return antenna_end(a);
    }
    if (s.state == TcpState::closed) return antenna_end(a);
    if (s.state == TcpState::syn_sent) return over(a, 0);
    if (queens_unread(a) != 0 || (a.orders.lingers && a.orders.linger == 0)) return queens_abort(a); // (they have to know that not all was read)
    if (g_orphans >= kOrphans) return queens_abort(a);
    a.in_shut = a.out_shut = true;
    ++g_orphans;
    a.orphan = true;
    queens_shutdown(a);
    if (s.state == TcpState::fin_wait2) {
        if (a.orders.linger2 < 0) return queens_abort(a);
        to_end(a, 1000ull * static_cast<uint32_t>(a.orders.linger2 != 0 ? a.orders.linger2 : 60));
        arrange(a);
    }
}

// ---- to be looked at ------------------------------------------------------------------------------------

uint8_t queens_timer(const Antenna &a, uint64_t *left) {
    const Ship &s = a.ship;
    const uint64_t now = net_now();
    const auto of = [&](uint64_t t) { *left = t > now ? t - now : 0; };
    *left = 0;
    if (s.state == TcpState::time_wait) { of(s.end_at); return 3; }
    if (s.send_at != 0) { of(s.send_at); return s.top == s.una ? 4 : 1; }
    if (s.keep_at != 0) { of(s.keep_at); return 2; }
    if (s.end_at != 0) { of(s.end_at); return 2; }
    return 0;
}

uint32_t queens_info(const Antenna &a, uint8_t *to) { // (include/uapi/linux/tcp.h)
    const Ship &s = a.ship;
    constexpr uint32_t kLen = 232;
    __builtin_memset(to, 0, kLen);
    const auto w = [&](uint32_t at, uint64_t v) { const auto x = static_cast<uint32_t>(v); __builtin_memcpy(to + at, &x, 4); };
    const auto q = [&](uint32_t at, uint64_t v) { __builtin_memcpy(to + at, &v, 8); };
    const auto us = [&](uint64_t counts) { return net_us(counts); };
    const auto segments = [&](uint32_t bytes) { return (bytes + s.mss - 1) / s.mss; };
    const uint64_t now = net_now();
    to[0] = static_cast<uint8_t>(s.state);
    to[1] = s.lost ? 4 : s.recovery ? 3 : s.dup_acks != 0 ? 1 : 0;
    to[2] = s.tries;
    to[3] = s.top == s.una ? s.tries : 0;
    to[4] = 0;
    to[5] = static_cast<uint8_t>((s.ts ? 1 : 0) | (s.sack ? 2 : 0) | (s.wscale ? 4 : 0));
    to[6] = static_cast<uint8_t>(s.their_shift | s.our_shift << 4);
    w(8, us(s.rto));
    w(12, us(span(kAckDelay)));
    if (s.state == TcpState::listen) {
        w(16, 0);
        w(24, s.waits);     // (tcpi_unacked: that many wait for accept())
        w(28, s.backlog);   // (tcpi_sacked: of so many)
        return kLen;
    }
    w(16, s.mss);
    w(20, s.in_mss);
    w(24, segments(s.top - s.una));
    w(28, segments(static_cast<uint32_t>(held_by(s))));
    w(32, s.recovery ? segments(lost_to(s) - s.una) : 0);
    w(36, 0);
    w(44, s.sent != 0 ? us(now - s.sent) / 1000 : 0);
    w(52, s.heard != 0 ? us(now - s.heard) / 1000 : 0);
    w(56, s.heard != 0 ? us(now - s.heard) / 1000 : 0);
    w(60, s.way.mtu);
    w(64, s.in_limit);
    w(68, us(s.srtt));
    w(72, us(s.rttvar));
    w(76, s.ssthresh);
    w(80, s.cwnd);
    w(84, s.in_mss);
    w(88, 3);
    w(92, us(s.srtt));
    w(96, s.in_limit);
    w(100, s.again);
    q(104, 0);
    q(112, UINT64_MAX);
    q(120, s.bytes_acked);
    q(128, s.bytes_in);
    w(136, s.segs_out);
    w(140, s.segs_in);
    w(144, seq_before(s.nxt, s.end) ? s.end - s.nxt : 0);
    w(148, us(s.rtt_min));
    w(152, s.data_in);
    w(156, s.data_out);
    q(200, s.bytes_out);
    q(208, s.bytes_again);
    w(224, s.early_count);
    w(228, s.wnd);
    return kLen;
}

void queens_rough(const Rough &r) { g_rough = r; }

void queens_begin() {
    g_net_fund.most = tree_diagram_total_pages() / 8;
}

} // namespace index
