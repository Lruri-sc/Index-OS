// [Bank] 書庫, the part about the network: /proc/<pid>/net, that is /proc/net, as whoever is in
// the network namespace of that process has it, and what /sys/class/net says about a link.

#include "index/aim_stalker.hpp"
#include "index/antenna.hpp"
#include "index/bank.hpp"
#include "index/goalkeeper.hpp"
#include "index/imaginary_number_channel.hpp"
#include "index/linux_abi.hpp"
#include "index/system_scan.hpp"
#include "index/usermode.hpp"

namespace index {
namespace {

// An address as these files have it: every four bytes read as one number of this machine.
void put_address(Report &r, const Addr &a, bool v6) {
    uint32_t w[4];
    __builtin_memcpy(w, a.b, sizeof w);
    if (!v6) r.say("%08X", w[3]);
    else if (a.any()) r.say("%032x", 0);
    else r.say("%08X%08X%08X%08X", w[0], w[1], w[2], w[3]);
}
void put_bytes(Report &r, const uint8_t *b, uint32_t n) { while (n-- != 0) r.say("%02x", *b++); }

void tell_dev(Report &r, int ns) {
    r.put("Inter-|   Receive                                                |  Transmit\n"
          " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n");
    Link l;
    for (uint32_t i = 0; goalkeeper_seen(ns, i, &l); ++i) {
        r.say("%6s: %7lu %7lu %4d %4lu %4d %5d %10d %9d ", l.name, l.in.bytes, l.in.packets, 0, l.in.dropped, 0, 0, 0, 0);
        r.say("%8lu %7lu %4d %4lu %4d %5d %7d %10d\n", l.out.bytes, l.out.packets, 0, l.out.dropped, 0, 0, 0, 0);
    }
}

constexpr uint32_t kUp = 1, kGateway = 2, kHost = 4, kReject = 0x200; // RTF_*
uint32_t route_flags(const NetRoute &t) {
    return kUp | (t.via.any() ? 0 : kGateway) | (t.prefix == 128 ? kHost : 0) | (t.type == 7 || t.type == 8 ? kReject : 0);
}
void tell_route(Report &r, int ns) {
    uint64_t line = r.length();
    const auto end = [&] {
        r.column(line, 127);
        r.put('\n');
        line = r.length();
    };
    r.put("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT");
    end();
    NetLook look;
    for (const NetRoute *t = g_routes; t != nullptr; t = t->next) {
        if (t->ns != ns || !t->to.v4() || t->prefix < 96) continue;
        Addr mask = kAny4;
        for (uint32_t bit = 96; bit < t->prefix; ++bit) mask.b[bit / 8] |= static_cast<uint8_t>(0x80 >> (bit & 7));
        r.say("%s\t%08X\t%08X\t%04X\t0\t0\t%u\t%08X\t0\t0\t0", t->link != nullptr ? t->link->name : "*", t->to.word4(),
              t->via.any() ? 0 : t->via.word4(), route_flags(*t), t->metric, mask.word4());
        end();
    }
}
void tell_route6(Report &r, int ns) {
    NetLook look;
    for (const NetRoute *t = g_routes; t != nullptr; t = t->next) {
        if (t->ns != ns || (t->to.v4() && t->prefix >= 96)) continue;
        put_bytes(r, t->to.b, 16);
        r.say(" %02x %032x 00 ", t->prefix, 0);
        put_bytes(r, t->via.any() ? kAny6.b : t->via.b, 16);
        r.say(" %08x %08x %08x %08x %8s\n", t->metric, 1, 0, route_flags(*t), t->link != nullptr ? t->link->name : "lo");
    }
}
void tell_addresses6(Report &r, int ns) {
    NetLook look;
    for (const LinkAddr *a = g_link_addrs; a != nullptr; a = a->next) {
        if (a->link->ns != ns || a->ip.v4()) continue;
        put_bytes(r, a->ip.b, 16);
        r.say(" %02x %02x %02x %02x %8s\n", a->link->index, a->prefix, a->ip.loopback() ? 0x10 : a->scope == 253 ? 0x20 : 0, 0x80 /*IFA_F_PERMANENT*/, a->link->name);
    }
}

void tell_arp(Report &r, int ns) {
    r.put("IP address       HW type     Flags       HW address            Mask     Device\n");
    NetLook look;
    for (const Neighbour *n = g_neighbours; n != nullptr; n = n->next) {
        if (n->link->ns != ns || !n->ip.v4()) continue;
        const Trace state = stalker_state(*n);
        const bool there = state != Trace::incomplete && state != Trace::failed;
        const uint8_t *ip = n->ip.ip4();
        const uint64_t line = r.length();
        r.say("%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
        r.column(line, 17);
        r.say("0x%-10x0x%-10x", 1, state == Trace::permanent ? 6 : there ? 2 : 0);
        for (uint32_t i = 0; i < 6; ++i) r.say(i == 0 ? "%02x" : ":%02x", there ? n->mac[i] : 0);
        r.say("     *        %s\n", n->link->name);
    }
}

// Of one kind of socket, a line for each. (Where a socket lies in the kernel is nobody's
// business: zeros.)
void tell_sockets(Report &r, int ns, const Esper *reader, AntennaKind kind, bool v6) {
    const bool tcp = kind == AntennaKind::tcp, udp = kind == AntennaKind::udp;
    const uint32_t width = v6 || kind == AntennaKind::raw ? 0 : tcp ? 149 : 127;
    uint64_t line = r.length();
    const auto end = [&] {
        if (width != 0) r.column(line, width);
        r.put('\n');
        line = r.length();
    };
    r.put(udp && !v6 ? "   sl" : "  sl");
    r.put(v6 ? "  local_address                         remote_address                       " : "  local_address rem_address  ");
    r.put(" st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode");
    if (!tcp) r.put(" ref pointer drops");
    end();
    AntennaSeen seen[8];
    uint32_t n = 0;
    for (uint32_t got; (got = antenna_look(ns, kind, v6, n, seen, 8)) != 0;) {
        for (uint32_t i = 0; i < got; ++i, ++n) {
            const AntennaSeen &s = seen[i];
            r.say(udp || (v6 && !tcp) || kind == AntennaKind::ping ? "%5u: " : "%4u: ", n);
            put_address(r, s.here.ip, v6);
            r.say(":%04X ", s.here.port);
            put_address(r, s.there.ip, v6);
            r.say(":%04X %02X %08X:%08X %02X:%08lX %08X ", s.there.port, static_cast<uint32_t>(s.state), s.out_waits, s.in_waits, s.timer, scan_ticks(s.left), s.tries);
            // (Nobody has those that the kernel goes on with after their close(): no number.)
            const bool short_one = tcp && (s.state == TcpState::time_wait || s.state == TcpState::syn_received);
            r.say("%5u %8d %u %u %016x", s.number < 0 ? 0 : linux_id_seen(reader, s.uid, false), 0, s.number < 0 ? 0 : linux_nameless(FdKind::socket, s.number), s.refs, 0);
            if (!tcp) r.say(" %u", s.dropped);
            else if (!short_one) r.say(" %lu %lu %u %u %d", scan_ticks(s.rto), scan_ticks(net_span(40)), 0, s.cwnd, s.state == TcpState::listen ? 0 : s.ssthresh);
            end();
        }
        if (got < 8) break;
    }
}

// (Linux unix_seq_show())
void tell_unix(Report &r, int ns) {
    r.put("Num       RefCount Protocol Flags    Type St Inode Path\n");
    ChannelSeen s;
    for (int i = inc_next(0); i >= 0; i = inc_next(i + 1)) {
        if (!inc_look(i, ns, &s)) continue;
        // (Nobody has one open that waits to be accepted: SS_CONNECTING, and no number.)
        const uint32_t state = s.opened ? s.connected ? 3 : 1 : s.connected ? 2 : 4;
        r.say("%016x: %08X %08X %08X %04X %02X %5u", 0, s.holds, 0, s.listening ? 0x10000 : 0, s.type, state, s.opened ? linux_nameless(FdKind::unix_sock, i) : 0);
        const bool abstract = s.path_len != 0 && s.path[0] == 0;
        for (uint32_t k = 0; k < s.path_len && (abstract || s.path[k] != 0); ++k) {
            if (k == 0) r.put(' ');
            r.put(s.path[k] == 0 ? '@' : s.path[k]);
        }
        r.put('\n');
    }
}

void tell_netlink(Report &r, int ns) {
    r.put("sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n");
    KeeperSeen s;
    for (uint32_t i = 0; keeper_look(ns, i, &s); ++i)
        r.say("%016x %-3d %-10u %08x %-8u %-8d %-5d %-8u %-8u %-8u\n", 0, s.protocol, s.portid, s.groups, s.waiting, 0, 0, s.refs, s.dropped, linux_nameless(FdKind::netlink, s.number));
}

void tell_sockstat(Report &r, int ns, bool v6) {
    uint32_t of[4] = {}, open = 0;
    {
        NetLook look;
        for (const Antenna *a = g_antennas; a != nullptr; a = a->every.next) {
            if (a->ns != ns) continue;
            if (a->number >= 0) ++open;
            if (a->v6 == v6 && (a->kind != AntennaKind::tcp || a->ship.state != TcpState::time_wait)) ++of[static_cast<uint32_t>(a->kind)];
        }
    }
    if (v6) {
        r.say("TCP6: inuse %u\nUDP6: inuse %u\nUDPLITE6: inuse 0\nRAW6: inuse %u\nFRAG6: inuse 0 memory 0\n", of[0], of[1], of[3]);
        return;
    }
    ChannelSeen c;
    KeeperSeen k;
    for (int i = inc_next(0); i >= 0; i = inc_next(i + 1)) if (inc_look(i, ns, &c) && c.opened) ++open;
    for (uint32_t i = 0; keeper_look(ns, i, &k); ++i) ++open;
    r.say("sockets: used %u\nTCP: inuse %u orphan %u tw %u alloc %u mem %lu\nUDP: inuse %u mem 0\nUDPLITE: inuse 0\nRAW: inuse %u\nFRAG: inuse 0 memory 0\n",
          open, of[0], g_orphans, g_time_waits, of[0] + g_time_waits, g_net_fund.pages, of[1], of[3]);
}

// (Linux snmp_seq_show. They are counted for the whole machine.)
void tell_snmp(Report &r) {
    NetCounts n;
    TcpCounts t;
    uint32_t established = 0;
    {
        NetLook look;
        n = g_net_counts;
        t = g_tcp_counts;
        for (const Antenna *a = g_antennas; a != nullptr; a = a->every.next)
            if (a->kind == AntennaKind::tcp && (a->ship.state == TcpState::established || a->ship.state == TcpState::close_wait)) ++established;
    }
    r.put("Ip: Forwarding DefaultTTL InReceives InHdrErrors InAddrErrors ForwDatagrams InUnknownProtos InDiscards InDelivers OutRequests OutDiscards OutNoRoutes ReasmTimeout ReasmReqds ReasmOKs ReasmFails FragOKs FragFails FragCreates OutTransmits\n");
    r.say("Ip: 2 64 %lu %lu 0 0 %lu %lu %lu %lu %lu %lu ", n.in, n.in_errors, n.in_unknown, n.in_dropped, n.in_delivered, n.out, n.out_dropped, n.out_no_route);
    r.say("%lu %lu %lu %lu %lu 0 %lu %lu\n", n.parts_lost, n.parts_in, n.whole_made, n.parts_lost, n.cut, n.parts_out, n.out);
    r.put("Icmp: InMsgs InErrors InCsumErrors OutMsgs OutErrors\n");
    r.say("Icmp: %lu %lu 0 %lu 0\n", n.icmp_in, n.icmp_in_errors, n.icmp_out);
    r.put("Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors\n");
    r.say("Tcp: 1 200 120000 -1 %lu %lu %lu %lu %u %lu %lu %lu %lu %lu 0\n", t.active, t.passive, t.failed, t.resets, established, t.segs_in, t.segs_out, t.again, t.bad, t.resets_out);
    r.put("Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors InCsumErrors IgnoredMulti MemErrors\n");
    r.say("Udp: %lu %lu %lu %lu %lu 0 %lu 0 0\n", n.udp_in, n.udp_nobody, n.udp_errors + n.rcvbuf_errors, n.udp_out, n.rcvbuf_errors, n.udp_errors);
}

void loopback(int ns) { // it is there from the beginning, only that nobody may have asked for it yet
    NetSection section;
    (void)link_loop(ns);
}

} // namespace

void bank_net_text(Report &r, int ns, uint64_t which, const Esper *me) {
    using Kind = AntennaKind;
    switch (which) {
    case kNetDev: return tell_dev(r, ns);
    case kNetRoute: return tell_route(r, ns);
    case kNetRoute6: return tell_route6(r, ns);
    case kNetAddress6: return tell_addresses6(r, ns);
    case kNetArp: return tell_arp(r, ns);
    case kNetTcp: return tell_sockets(r, ns, me, Kind::tcp, false);
    case kNetTcp6: return tell_sockets(r, ns, me, Kind::tcp, true);
    case kNetUdp: return tell_sockets(r, ns, me, Kind::udp, false);
    case kNetUdp6: return tell_sockets(r, ns, me, Kind::udp, true);
    case kNetPing: return tell_sockets(r, ns, me, Kind::ping, false);
    case kNetPing6: return tell_sockets(r, ns, me, Kind::ping, true);
    case kNetRaw: return tell_sockets(r, ns, me, Kind::raw, false);
    case kNetRaw6: return tell_sockets(r, ns, me, Kind::raw, true);
    case kNetUnix: return tell_unix(r, ns);
    case kNetNetlink: return tell_netlink(r, ns);
    case kNetSnmp: return tell_snmp(r);
    default: return tell_sockstat(r, ns, which == kNetSockstat6);
    }
}

int64_t bank_net(Report &r, const Asked &a) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *e = bank_task_locked(a);
    const int ns = e != nullptr ? e->net_ns : 0;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (e == nullptr) return -22; // -EINVAL: (Linux get_proc_task_net())
    loopback(ns);
    bank_net_text(r, ns, a.arg, bank_reader());
    return 0;
}

// Of "lo" and "eth0", as the reader's namespace has them.
int64_t bank_link(Report &r, const Asked &a) {
    const Esper *me = bank_reader();
    const char *name = (a.arg & kLinkCard) != 0 ? "eth0" : "lo";
    loopback(me != nullptr ? me->net_ns : 0);
    Link l;
    for (uint32_t i = 0;; ++i) {
        if (!goalkeeper_seen(me != nullptr ? me->net_ns : 0, i, &l)) return -19; // -ENODEV
        if (bank_same(l.name, name)) break;
    }
    const bool loop = l.kind == LinkKind::loop;
    switch (a.arg & ~kLinkCard) {
    case kLinkAddress:
        for (uint32_t i = 0; i < 6; ++i) r.say(i == 0 ? "%02x" : ":%02x", l.mac[i]);
        break;
    case kLinkMtu: r.say("%u", l.mtu); break;
    case kLinkState: r.put(!l.up ? "down" : loop ? "unknown" : "up"); break;
    case kLinkCarrier:
        if (!l.up) return -22;
        r.put('1');
        break;
    case kLinkFlags: r.say("0x%x", (loop ? 8u : 0x1002u) | (l.up ? 1u : 0u)); break; // IFF_*
    case kLinkIndex: r.say("%u", l.index); break;
    case kLinkType: r.say("%u", loop ? 772 : 1); break; // ARPHRD_*
    case kLinkBytesIn: r.say("%lu", l.in.bytes); break;
    case kLinkBytesOut: r.say("%lu", l.out.bytes); break;
    case kLinkPacketsIn: r.say("%lu", l.in.packets); break;
    case kLinkPacketsOut: r.say("%lu", l.out.packets); break;
    case kLinkDroppedIn: r.say("%lu", l.in.dropped); break;
    default: r.say("%lu", l.out.dropped); break;
    }
    r.put('\n');
    return 0;
}

} // namespace index
