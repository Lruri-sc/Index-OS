#!/usr/bin/env python3
"""The other end of the wire. Boots the kernel with a network card whose only neighbour is this script,
and runs /bin/outside there, which talks to it.

    python3 run_network_peer.py --kernel K --image DISK --logdir DIR [--smp 4] [--accel tcg|hvf] [--only NAME]

The neighbour is 10.9.8.1: DHCP server, router, name server and a host with services that misbehave
in ways QEMU's own network never does, each on a port of its own: segments lost, out of order, twice,
with wrong checksums, a window that closes and says nothing when it opens, resets beside the point,
FINs again and again, a neighbour that answers late or never. It has a TCP, UDP, ICMP and ARP of its own and looks
at every frame the kernel sends: lengths, checksums, sequence numbers, what the window allows.
Takes runtests.py's lock; stops only its own QEMU. Last line: NETWORK_PEER PASS|FAIL.
"""
import argparse
import fcntl
import heapq
import json
import os
import random
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

QEMU = '/opt/homebrew/bin/qemu-system-aarch64'
DEBUGFS = '/opt/homebrew/opt/e2fsprogs/sbin/debugfs'
LOCK = '/private/tmp/index-qemu-regression.lock'
TROUBLE = re.compile(rb'\bFAULT|panic|Unhandled|synchronous exception|\[EXCEPTION\]|\[UACCESS\]|\[GENTEN\]|\[STACKGUARD\]|\[DBLFREE\]|\[SHAHON\]|\[DEADLOCK')
MACS = [bytes.fromhex('525400090801'), bytes.fromhex('525400090802')]  # before and after it has moved
ip4 = lambda s: bytes(map(int, s.split('.')))
ME, GUEST, SILENT, LATE = ip4('10.9.8.1'), ip4('10.9.8.2'), ip4('10.9.8.77'), ip4('10.9.8.66')
NARROW, NOWHERE = ip4('192.0.2.5'), ip4('192.0.2.6')  # behind the router: at the end of a narrow way; unreachable
NARROW_MTU = 600
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
MASK = 0xffffffff
less = lambda a, b: ((a - b) & MASK) >> 31  # a before b, as sequence numbers go
gap = lambda a, b: ((a - b + 0x80000000) & MASK) - 0x80000000
pattern = bytes((i * 7 + (i >> 8) * 13 + (i >> 16)) & 255 for i in range(1 << 18))  # of which every stream here is made


def stream(at, n):
    at %= len(pattern)
    b = pattern[at:at + n]
    while len(b) < n:
        b += pattern[:n - len(b)]
    return b


def checksum(b):  # never 0, which means the same as 0xffff
    if len(b) & 1:
        b += b'\0'
    return 0xffff - int.from_bytes(b, 'big') % 0xffff


def right(b):
    if len(b) & 1:
        b += b'\0'
    return int.from_bytes(b, 'big') % 0xffff == 0


def ipv4(src, dst, proto, payload, ident=0, frag=0, ttl=64):
    h = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), ident, frag, ttl, proto, 0, src, dst)
    return h[:10] + struct.pack('!H', checksum(h)) + h[12:] + payload


def with_sum(src, dst, proto, b, at):  # b with its checksum, which lies at `at`
    c = checksum(src + dst + struct.pack('!HH', proto, len(b)) + b)
    return b[:at] + struct.pack('!H', c) + b[at + 2:]


class Conn:
    """One end of a TCP connection; the services below are kinds of it."""
    mss, scale, stamps, sack = 1460, 7, True, True  # what it offers
    room = 1 << 20      # what it lets come
    lose_in = 0         # every so-many-th segment with data is lost on its way here, the first time
    lose_out = swap_out = twice_out = 0  # the same for those that it sends
    bad_first = False   # each is sent with a wrong checksum and other bytes first
    slow_answer = 0     # seconds until its SYN|ACK
    stays = False       # is not forgotten when both have ended

    def __init__(self, net, here, there, seg=None):
        self.net, self.here, self.there = net, here, there
        self.active = seg is None
        self.iss = (net.rng.getrandbits(32) if net.rng.random() < .5 else MASK - net.rng.randrange(40000)) & MASK
        self.una = self.nxt = self.iss      # sent and not acknowledged; to be sent next
        self.base = (self.iss + 1) & MASK   # the number of out[0]
        self.out, self.closing, self.fin_at = bytearray(), False, None
        self.rcv, self.got, self.early, self.ended = 0, 0, {}, False  # `ended`: their FIN is here
        self.theirs, self.their_scale, self.their_mss = 0, 0, 536
        self.open, self.dead, self.acks, self.stamp = False, False, 0, 0
        self.timer, self.count_in, self.count_out, self.lost, self.held = None, 0, 0, set(), None
        self.limit = None       # as far as they may send
        self.recover = None     # after a loss: as far as it had sent then
        self.opts_ok = {}
        if seg:
            self.syn(seg)
        else:
            self.put(self.iss, SYN)
            self.nxt = (self.iss + 1) & MASK
            self.arm()

    # ---- what goes out
    def window(self):
        return self.room

    def put(self, seq, flags, data=b'', broken=False):
        o = b''
        if flags & SYN:
            o = b'\2\4' + struct.pack('!H', self.mss)
            if self.scale is not None and (self.active or 'scale' in self.opts_ok):
                o += b'\1\3\3' + bytes([self.scale])
            if self.sack and (self.active or 'sack' in self.opts_ok):
                o += b'\1\1\4\2'
        if self.stamps and (self.active and flags & SYN and not flags & ACK or 'stamp' in self.opts_ok):
            o += b'\1\1\x08\x0a' + struct.pack('!II', self.net.ms(), self.stamp)
        if self.early and 'sack' in self.opts_ok and not flags & SYN:
            blocks = b''.join(struct.pack('!II', a, b) for a, b in self.runs()[:3 if 'stamp' in self.opts_ok else 4])
            o += b'\1\1\5' + bytes([2 + len(blocks)]) + blocks
        w = self.window()
        if not flags & RST and flags & ACK:
            edge = (self.rcv + w) & MASK
            if self.limit is None or gap(edge, self.limit) > 0:
                self.limit = edge
        shift = 0 if flags & SYN or 'scale' not in self.opts_ok else self.scale
        h = struct.pack('!HHIIBBHHH', self.here[1], self.there[1], seq & MASK, self.rcv if flags & ACK else 0,
                        (5 + len(o) // 4) << 4, flags, min(w >> shift, 65535), 0, 0) + o
        b = with_sum(self.here[0], self.there[0], 6, h + data, 16)
        if broken:
            b = b[:-1] + bytes([b[-1] ^ 0x55])
        self.net.send_ip(self.here[0], self.there[0], 6, b)

    def runs(self):  # what has come early, as ranges
        out = []
        for s in sorted(self.early, key=lambda s: gap(s, self.rcv)):
            e = (s + len(self.early[s])) & MASK
            if out and gap(s, out[-1][1]) <= 0:
                if gap(e, out[-1][1]) > 0:
                    out[-1][1] = e
            else:
                out.append([s, e])
        return out

    def ack(self):
        self.put(self.nxt, ACK)

    def data(self, seq, b, last):
        flags = ACK | (PSH if last else 0)
        n = self.count_out = self.count_out + 1
        again = seq in self.lost
        if self.lose_out and n % self.lose_out == 0 and not again:
            self.lost.add(seq)
            return
        if self.bad_first:
            self.put(seq, flags, bytes(len(b)), broken=True)
        if self.swap_out and n % self.swap_out == 0 and self.held is None and not last:
            self.held = (seq, flags, b)  # goes behind the next one
            return
        self.put(seq, flags, b)
        if self.twice_out and n % self.twice_out == 0:
            self.put(seq, flags, b)
        if self.held:
            h, self.held = self.held, None
            self.put(*h)

    def push(self):
        """As much as their window takes."""
        if not self.open or self.dead:
            return
        size = min(self.mss, self.their_mss) - (12 if 'stamp' in self.opts_ok else 0)
        while True:
            at = gap(self.nxt, self.base)
            b = bytes(self.out[at:at + size])
            space = self.theirs - gap(self.nxt, self.una)
            if not b or space <= 0 or gap(self.nxt, self.una) > 256 << 10:
                break
            b = b[:space]
            if self.fin_at is not None:
                break
            seq, self.nxt = self.nxt, (self.nxt + len(b)) & MASK
            self.data(seq, b, at + len(b) == len(self.out))
        if self.held and gap(self.nxt, self.base) == len(self.out):
            h, self.held = self.held, None
            self.put(*h)
        if self.closing and self.fin_at is None and gap(self.nxt, self.base) == len(self.out):
            self.fin_at = self.nxt
            self.put(self.nxt, FIN | ACK)
            self.nxt = (self.nxt + 1) & MASK
        self.arm()

    def arm(self):
        if self.una != self.nxt or (self.open and self.theirs == 0 and gap(self.nxt, self.base) < len(self.out)):
            if self.timer is None:
                self.timer = self.net.after(.3 if self.open else 1, self.late)
        else:
            self.timer = None

    def late(self, me):
        if self.timer is not me or self.dead:
            return
        self.timer = None
        if not self.open:
            self.put(self.iss, SYN if self.active else SYN | ACK)
        elif self.una == self.nxt:  # their window is closed: one byte
            at = gap(self.nxt, self.base)
            self.put(self.nxt, ACK, bytes(self.out[at:at + 1]))
        else:
            self.again()
        self.timer = self.net.after(.5, self.late)

    def again(self):  # the first one that is missing
        at = gap(self.una, self.base)
        size = min(self.mss, self.their_mss) - (12 if 'stamp' in self.opts_ok else 0)
        if at < len(self.out):
            self.put(self.una, ACK | PSH, bytes(self.out[at:at + size]))
        elif self.fin_at is not None:
            self.put(self.fin_at, FIN | ACK)

    # ---- what comes in
    def syn(self, seg):
        self.rcv = (seg['seq'] + 1) & MASK
        self.opts_ok = {k: seg[k] for k in ('scale', 'sack', 'stamp') if k in seg and
                        {'scale': self.scale is not None, 'sack': self.sack, 'stamp': self.stamps}[k]}
        self.their_scale = min(seg['scale'], 14) if 'scale' in self.opts_ok else 0
        self.their_mss = seg.get('mss', 536)
        self.stamp = seg['stamp'][0] if 'stamp' in seg else 0
        self.theirs = seg['window']  # (never scaled in a SYN)
        if not self.active:
            self.nxt = (self.iss + 1) & MASK
            self.net.after(self.slow_answer, self.answer) if self.slow_answer else self.answer(None)

    def answer(self, _):
        self.put(self.iss, SYN | ACK)
        self.arm()

    def segment(self, seg):
        flags, seq, data = seg['flags'], seg['seq'], seg['data']
        if flags & RST:
            self.reset(seg)
            return
        if flags & SYN:
            if self.active and not self.open and flags & ACK and seg['ack'] == self.nxt:
                self.syn(seg)
                self.una = self.nxt
                self.open = True
                self.ack()
                self.opened()
                self.push()
            elif not self.open and not self.active:
                if not self.slow_answer:
                    self.put(self.iss, SYN | ACK)
            return
        if not flags & ACK:
            return self.net.is_wrong('a segment without ACK', seg)
        if 'stamp' in self.opts_ok:
            if 'stamp' not in seg:
                self.net.is_wrong('a segment without a time stamp', seg)
            elif gap(seg['stamp'][0], self.stamp) >= 0:
                self.stamp = seg['stamp'][0]
        if not self.open:
            if seg['ack'] != self.nxt:
                return
            self.una = self.nxt
            self.open = True
            self.opened()
        self.theirs = seg['window'] << self.their_scale
        went = gap(seg['ack'], self.una)
        if gap(seg['ack'], self.nxt) > 0:
            return self.net.is_wrong(f'acknowledges what was never sent ({gap(seg["ack"], self.nxt)} too many)', seg)
        if went > 0:
            self.una, self.acks, self.timer = seg['ack'], 0, None
            if self.recover is not None and gap(self.una, self.recover) >= 0:
                self.recover = None
            drop = min(gap(self.una, self.base), len(self.out))
            if drop > 0:
                del self.out[:drop]
                self.base = (self.base + drop) & MASK
            if self.recover is not None:
                self.again()
            if self.fin_at is not None and gap(self.una, self.fin_at) > 0:
                self.gone()
        elif went == 0 and not data and not flags & FIN and self.una != self.nxt:
            self.acks += 1
            if self.acks == 3 and self.recover is None:
                self.recover = self.nxt
                self.again()
        if data or flags & FIN:
            self.arrived(seq, data, bool(flags & FIN), seg)
        elif gap(seq, self.rcv) < 0:  # it asks whether we are there, or whether there is room again (RFC 9293 3.10.7.4)
            self.ack()
        self.push()
        if self.ended and self.fin_at is not None and gap(self.una, self.fin_at) > 0 and not self.stays:
            self.end()

    def arrived(self, seq, data, fin, seg):
        if data and len(data) > self.mss:
            self.net.is_wrong(f'{len(data)} bytes in a segment, more than {self.mss}', seg)
        beyond = gap((seq + len(data)) & MASK, self.limit)
        if beyond > 1 or beyond == 1 and len(data) > 1:  # (one byte may ask whether there is room again)
            self.net.is_wrong(f'{beyond} bytes beyond the window', seg)
        if data:
            self.count_in += 1
            if self.lose_in and self.count_in % self.lose_in == 0 and seq not in self.lost:
                self.lost.add(seq)
                return
        at = gap(self.rcv, seq)  # of these are here already
        if at > len(data) or at < 0:
            if at < 0 and data:
                self.early[seq] = data
                if fin:
                    self.early_fin = (seq + len(data)) & MASK
            return self.ack()
        new = data[at:]
        fresh = bool(new)
        room = max(gap(self.limit, self.rcv), 0)
        new = new[:room]
        self.take(new)
        while fresh:
            fresh = False
            for s in sorted(self.early, key=lambda s: gap(s, self.rcv)):
                if gap(s, self.rcv) <= 0:
                    d = self.early.pop(s)
                    self.take(d[gap(self.rcv, s):])
                    fresh = True
                    break
        end = (seq + len(data)) & MASK if fin else getattr(self, 'early_fin', None)
        if end is not None and end == self.rcv and not self.ended:
            self.rcv = (self.rcv + 1) & MASK
            self.ended = True
            self.finished()
        self.ack()

    def take(self, b):
        if b:
            self.rcv = (self.rcv + len(b)) & MASK
            self.came(b)
            self.got += len(b)

    def end(self):  # nothing is left of it
        self.dead = True
        self.timer = None
        self.net.conns.pop((self.here, self.there), None)

    # ---- what a service does
    def say(self, b):
        self.out += b
        self.push()

    def close(self):
        self.closing = True
        self.push()

    def opened(self): pass
    def came(self, b): pass
    def finished(self): self.close()  # they have said all
    def gone(self): pass              # they have heard all
    def reset(self, seg): self.end()


class Echo(Conn):
    def came(self, b): self.out += b

class Sink(Conn):  # takes the pattern, says at the end how much of it was right
    good = 0
    def came(self, b): self.good += b == stream(self.got, len(b)) and len(b)
    def finished(self):
        self.say(b'%d %d\n' % (self.got, self.good))
        self.close()

class LossySink(Sink): lose_in = 13
class PlainSink(LossySink): stamps = sack = False; scale = None; room = 65535  # as in 1988
class SmallSink(Sink): mss = 300

class ClosingSink(Sink):  # a window of 500 bytes that is shut for a while and does not say when it is open again
    room, shut, saw, scale = 500, False, 0, 0  # (with a scale of 7 it could not say 500)
    def window(self): return 0 if self.shut else min(self.room, 500 - (self.got - self.saw))
    def came(self, b):
        super().came(b)
        if self.got + len(b) - self.saw >= 500 and not self.shut:
            self.shut = True
            self.net.after(.8 if self.got < 2000 else .02, self.opens)
    def opens(self, _):
        self.shut, self.saw = False, self.got
        if self.got >= 2000:  # (from here on it says so)
            self.ack()

class Source(Conn):  # told a number, sends as much of the pattern
    asked = b''
    def came(self, b):
        self.asked += b
        if self.asked.endswith(b'\n'):
            self.say(stream(0, int(self.asked)))
            self.close()
    def finished(self): pass

class LossySource(Source): lose_out, swap_out, twice_out = 17, 11, 7
class PlainSource(LossySource): stamps = sack = False; scale = None
class BadFirst(Echo): bad_first = True
class Slow(Echo): slow_answer = 1.3

class Beside(Echo):
    """After "r": a reset one byte beside the point, one far away, and a SYN; none of them may end it. After "x": a right one."""
    def came(self, b):
        if b == b'r':
            for seq in (self.nxt + 1, self.nxt + 70000000):
                self.put(seq, RST)
            self.put(self.nxt, SYN)
            self.challenged = 0
            self.net.after(.1, lambda _: self.say(b'r%d' % self.challenged))
        elif b == b'x':
            self.put(self.nxt, RST)
            self.end()
        else:
            self.out += b
    challenged = 0
    def segment(self, seg):
        if not seg['data'] and not seg['flags'] & (FIN | RST | SYN) and seg['ack'] == self.nxt and self.una == self.nxt:
            self.challenged += 1
        super().segment(seg)

class FinAgain(Echo):
    """Ends first, and says so three more times although it was heard; each time it wants an answer."""
    answers, asked = 0, 0
    def came(self, b): self.close()
    def gone(self):
        self.net.after(.05, self.repeat)
    def segment(self, seg):
        if self.asked and seg['ack'] == self.nxt and not seg['data'] and not self.ended:
            self.answers += 1
        super().segment(seg)
        self.net.fins = self.answers
    def repeat(self, _):
        if self.asked < 3 and not self.dead:
            self.asked += 1
            self.put(self.fin_at, FIN | ACK)
            self.net.after(.05, self.repeat)

class LastFin(Conn):
    """They end first; its own FIN, which they have acknowledged, comes again: from TIME_WAIT there is an answer."""
    stays, heard = True, False
    def gone(self):
        self.net.last_fin = 0
        self.net.after(.05, lambda _: self.put(self.fin_at, FIN | ACK))
        self.net.after(1, lambda _: self.end())
    def segment(self, seg):
        if self.heard and seg['ack'] == self.nxt:
            self.net.last_fin += 1
        super().segment(seg)
        self.heard = self.fin_at is not None and self.una == self.nxt

class Names(Conn):  # the name server, for answers that are too long for a datagram
    asked = b''
    def came(self, b):
        self.asked += b
        while len(self.asked) >= 2 and len(self.asked) >= 2 + struct.unpack('!H', self.asked[:2])[0]:
            n = struct.unpack('!H', self.asked[:2])[0]
            a = self.net.name(self.asked[2:2 + n], True)
            self.asked = self.asked[2 + n:]
            self.say(struct.pack('!H', len(a)) + a)

class Caller(Conn):  # calls the kernel: says something, wants it back
    def opened(self):
        self.words = stream(self.here[1], self.size)
        self.back = b''
        self.out += self.words
        if self.half:
            self.closing = True
    def came(self, b):
        self.back += b
        if len(self.back) >= self.size and not self.half:
            self.close()
    def finished(self):
        self.done('ok' if self.back == self.words else f'{len(self.back)} of {self.size} bytes, or others')
        self.close()
    def reset(self, seg):
        self.done('refused' if not self.open else 'reset')
        self.end()


SERVICES = {7: Echo, 53: Names, 1001: Sink, 1002: LossySink, 1003: PlainSink, 1004: SmallSink, 1005: ClosingSink, 1011: Source,
            1012: LossySource, 1013: PlainSource, 1021: BadFirst, 1022: Beside, 1023: FinAgain, 1024: LastFin, 1025: Slow}
SHUT, MUTE = 1031, 1032  # nobody there; nobody answers


class Net:
    def __init__(self, sock, to, log):
        self.sock, self.to, self.log = sock, to, log
        self.rng = random.Random(45)
        self.begun = time.monotonic()
        self.timers, self.tick = [], 0
        self.conns, self.pieces = {}, {}
        self.guest_mac, self.mac, self.moved_at = None, 0, 0
        self.ident = 0
        self.seen, self.errors = {}, []
        self.fins = self.last_fin = 0
        self.arps, self.syns = [], []          # when: for SILENT; for MUTE
        self.dhcp_lost = False
        self.expect = None                     # what a command waits for

    def ms(self): return int((time.monotonic() - self.begun) * 1000) + 1000
    def after(self, seconds, f):
        self.tick += 1
        heapq.heappush(self.timers, (time.monotonic() + seconds, self.tick, f))
        return f
    def run_timers(self):
        while self.timers and self.timers[0][0] <= time.monotonic():
            _, _, f = heapq.heappop(self.timers)
            f(f)
        return max(0, self.timers[0][0] - time.monotonic()) if self.timers else 1

    def count(self, what): self.seen[what] = self.seen.get(what, 0) + 1
    def is_wrong(self, what, seg=None):
        if seg is not None:
            what += f' ({seg["from"][1]} -> {seg["to"][1]}, seq {seg["seq"]:#x}, {len(seg["data"])} bytes, flags {seg["flags"]:#x})'
        self.count('wrong')
        if len(self.errors) < 40:
            self.errors.append(f'{(time.monotonic() - self.begun):.3f} {what}')

    # ---- out
    def send_frame(self, kind, b, to=None):
        f = (to or self.guest_mac or b'\xff' * 6) + MACS[self.mac] + struct.pack('!H', kind) + b
        self.log.write(struct.pack('<IIII', *self.stamp(), len(f), len(f)) + f)
        self.sock.sendto(f.ljust(60, b'\0'), self.to)
    def stamp(self):
        t = time.time()
        return int(t), int(t % 1 * 1000000)
    def send_ip(self, src, dst, proto, b, order=None, to=None):
        """In fragments if it is longer than a frame; `order`: what to do with their list."""
        self.ident = (self.ident + 1) & 0xffff
        if len(b) <= 1480:
            return self.send_frame(0x800, ipv4(src, dst, proto, b, self.ident), to)
        parts = [ipv4(src, dst, proto, b[i:i + 1480], self.ident, i >> 3 | (0x2000 if i + 1480 < len(b) else 0)) for i in range(0, len(b), 1480)]
        for p in (order(parts) if order else parts):
            self.send_frame(0x800, p, to)
    def send_udp(self, src, sport, dport, b, **how):
        self.send_ip(src, GUEST, 17, with_sum(src, GUEST, 17, struct.pack('!HHHH', sport, dport, 8 + len(b), 0) + b, 6), **how)
    def send_icmp(self, src, b, **how):
        self.send_ip(src, GUEST, 1, b[:2] + struct.pack('!H', checksum(b)) + b[4:], **how)
    def send_arp(self, op, ip, target):  # 1: who has `target`? 2: here is `ip`
        self.send_frame(0x806, b'\0\1\x08\0\6\4' + struct.pack('!H', op) + MACS[self.mac] + ip + (self.guest_mac if op == 2 else bytes(6)) + target,
                        None if op == 2 else b'\xff' * 6)

    # ---- in
    def frame(self, f):
        self.log.write(struct.pack('<IIII', *self.stamp(), len(f), len(f)) + f)
        self.count('frames')
        if len(f) < 14:
            return self.is_wrong(f'a frame of {len(f)} bytes')
        dst, src, kind = f[:6], f[6:12], struct.unpack('!H', f[12:14])[0]
        if self.guest_mac is None:
            self.guest_mac = src
        if src != self.guest_mac:
            self.is_wrong(f'a frame from {src.hex()}')
        if not dst[0] & 1 and dst != MACS[self.mac]:
            if dst not in MACS or time.monotonic() > self.moved_at + 1:
                self.is_wrong(f'a frame for {dst.hex()}')
            return
        if kind == 0x806:
            return self.arp(f[14:42], dst)
        if kind == 0x800:
            return self.ip(f[14:], dst)
        if kind != 0x86dd:
            self.is_wrong(f'a frame of kind {kind:#x}')

    def arp(self, a, dst):
        if len(a) < 28 or a[:6] != b'\0\1\x08\0\6\4' or a[8:14] != self.guest_mac:
            return self.is_wrong('a strange ARP: ' + a.hex())
        op, sender, target = struct.unpack('!H', a[6:8])[0], a[14:18], a[24:28]
        if op == 2:
            if self.expect and self.expect[0] == 'arp' and sender == GUEST:
                self.expect[1]('ok' if dst == MACS[self.mac] and target == ME else 'wrong: to ' + dst.hex())
            return
        self.count('arp')
        if sender not in (GUEST, bytes(4)):
            self.is_wrong('ARP from ' + '.'.join(map(str, sender)))
        if target == ME:
            self.send_arp(2, ME, sender)
        elif target == SILENT:
            self.arps.append(time.monotonic())
        elif target == LATE:
            self.after(1.5, lambda _: self.send_arp(2, LATE, sender))
        elif target[:3] == ME[:3] and target != GUEST:
            self.is_wrong('ARP for ' + '.'.join(map(str, target)))

    def ip(self, p, mac):
        if len(p) < 20 or p[0] != 0x45:
            return self.is_wrong('an IP header like ' + p[:20].hex())
        n, ident, frag, ttl, proto = struct.unpack('!HHHBB', p[2:10])
        src, dst = p[12:16], p[16:20]
        if not right(p[:20]) or n < 20 or n > len(p) or n > 1500 or ttl == 0 or frag & 0x8000:
            return self.is_wrong(f'an IP header: {p[:20].hex()}, {len(p)} bytes')
        if src != GUEST and not (src == bytes(4) and proto == 17):
            return self.is_wrong('from ' + '.'.join(map(str, src)))
        b = p[20:n]
        if dst in (NARROW, NOWHERE):
            if dst == NOWHERE:
                self.count('unreachable')
                return self.send_icmp(ME, b'\3\1\0\0\0\0\0\0' + p[:n][:548])
            if n > NARROW_MTU:
                if not frag & 0x4000 and proto == 6:
                    self.is_wrong('TCP that may be cut in pieces')
                self.count('too large')
                return self.send_icmp(ME, b'\3\4\0\0\0\0' + struct.pack('!H', NARROW_MTU) + p[:28])
        elif dst not in (ME, LATE) and dst[0] < 224 and dst[3] != 255:
            return self.is_wrong('for ' + '.'.join(map(str, dst)))
        if frag & 0x3fff:
            b = self.piece((src, dst, ident, proto), (frag & 0x1fff) * 8, bool(frag & 0x2000), b)
            if b is None:
                return
        if proto == 6:
            self.tcp(src, dst, b)
        elif proto == 17:
            self.udp(src, dst, b, p[:n])
        elif proto == 1:
            self.icmp(b)
        elif proto != 2:
            self.is_wrong(f'protocol {proto}')

    def piece(self, key, at, more, b):
        self.count('fragments')
        if more and len(b) % 8:
            self.is_wrong(f'a fragment of {len(b)} bytes in the middle')
        d = self.pieces.setdefault(key, {})
        d[at] = b
        if not more:
            d['end'] = at + len(b)
        whole = b''.join(d[k] for k in sorted(k for k in d if k != 'end'))
        if len(whole) == d.get('end'):
            del self.pieces[key]
            return whole
        return None

    def udp(self, src, dst, b, packet):
        sport, dport, n, c = struct.unpack('!HHHH', b[:8])
        if n != len(b) or c == 0 or not right(src + dst + b'\0\x11' + struct.pack('!H', n) + b):
            return self.is_wrong(f'a UDP header {b[:8].hex()} on {len(b)} bytes')
        d = b[8:]
        self.count('udp')
        if dport == 67:
            return self.dhcp(d)
        if dst != ME and dst != LATE and dst != NARROW:
            return
        if dport == 7:
            shuffle = lambda parts: parts[1:] + parts[1:2] + parts[:1]  # the first one last, the second twice
            self.send_udp(dst, 7, sport, d, order=shuffle)
        elif dport == 13:  # first a wrong one
            w = with_sum(dst, GUEST, 17, struct.pack('!HHHH', 13, sport, 8 + len(d), 0) + d, 6)
            self.send_ip(dst, GUEST, 17, w[:-1] + bytes([w[-1] ^ 1]))
            self.after(.05, lambda _: self.send_udp(dst, 13, sport, d.upper()))
        elif dport == 53:
            self.send_udp(dst, 53, sport, self.name(d, False))
        elif dport == 99:
            self.command(d.decode(), lambda answer: self.send_udp(ME, 99, sport, answer.encode()))
        else:
            self.count('refused')
            self.send_icmp(dst, b'\3\3\0\0\0\0\0\0' + packet[:548])

    def dhcp(self, d):
        kind = d[d.index(b'\x35\x01', 240) + 2]
        self.count(f'dhcp {kind}')
        if kind == 1 and not self.dhcp_lost:
            self.dhcp_lost = True  # the first call for a server is not heard
            return
        if kind not in (1, 3):
            return
        r = b'\2\1\6\0' + d[4:8] + b'\0' * 8 + GUEST + ME + b'\0' * 4 + d[28:44] + b'\0' * 192
        r += b'\x63\x82\x53\x63\x35\1' + bytes([2 if kind == 1 else 5]) + b'\x36\4' + ME + b'\1\4\xff\xff\xff\0\3\4' + ME + b'\6\4' + ME + b'\x33\4\0\1\0\0\xff'
        b = with_sum(ME, b'\xff' * 4, 17, struct.pack('!HHHH', 67, 68, 8 + len(r), 0) + r, 6)
        self.send_ip(ME, b'\xff' * 4, 17, b, to=b'\xff' * 6)

    def name(self, q, whole):
        """neighbour.test is this host; many.test has thirty addresses, too many for a datagram."""
        n, labels = 12, []
        while q[n]:
            labels.append(q[n + 1:n + 1 + q[n]].decode())
            n += 1 + q[n]
        kind = struct.unpack('!H', q[n + 1:n + 3])[0]
        name, question = '.'.join(labels), q[12:n + 5]
        self.count('names')
        known = {'neighbour.test': [ME], 'many.test': [bytes([10, 1, 1, i]) for i in range(1, 31)]}.get(name)
        found = known if known and kind == 1 else []
        short = len(found) > 20 and not whole
        flags = 0x8180 | (0 if known else 3) | (0x200 if short else 0)
        found = [] if short else found
        return q[:2] + struct.pack('!HHHHH', flags, 1, len(found), 0, 0) + question + b''.join(b'\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4' + a for a in found)

    def icmp(self, b):
        if not right(b) or len(b) < 8:
            return self.is_wrong('an ICMP message ' + b[:16].hex())
        self.count(f'icmp {b[0]}')
        if b[0] == 8:  # they ask us
            return self.send_icmp(ME, b'\0\0\0\0' + b[4:], order=lambda parts: parts[::-1])
        if self.expect and self.expect[0] == 'icmp':
            self.expect[1](b)

    def tcp(self, src, dst, b):
        if len(b) < 20 or b[12] & 15 or (b[12] >> 4) * 4 not in range(20, min(len(b), 60) + 1) or not right(src + dst + b'\0\6' + struct.pack('!H', len(b)) + b):
            return self.is_wrong(f'a TCP header {b[:20].hex()} on {len(b)} bytes')
        sport, dport, seq, ack, off, flags, window = struct.unpack('!HHIIBBH', b[:16])
        off = (off >> 4) * 4
        seg = {'from': (src, sport), 'to': (dst, dport), 'seq': seq, 'ack': ack, 'flags': flags, 'window': window, 'data': b[off:]}
        o = b[20:off]
        while o and o[0]:
            if o[0] == 1:
                o = o[1:]
                continue
            if len(o) < 2 or o[1] < 2 or o[1] > len(o):
                self.is_wrong('TCP options ' + b[20:off].hex(), seg)
                break
            v = o[2:o[1]]
            if o[0] == 2: seg['mss'] = struct.unpack('!H', v)[0]
            if o[0] == 3: seg['scale'] = v[0]
            if o[0] == 4: seg['sack'] = True
            if o[0] == 8: seg['stamp'] = struct.unpack('!II', v)
            o = o[o[1]:]
        self.count('tcp')
        key = ((dst, dport), (src, sport))
        c = self.conns.get(key)
        if c is None and self.expect and self.expect[0] == 'tcp' and dport == self.expect[2]:
            return self.expect[1](seg)
        if c is None:
            if flags & RST:
                return
            if dport == MUTE:
                self.syns.append(time.monotonic())
                return
            if flags & (SYN | ACK) == SYN and dport in SERVICES and dst in (ME, NARROW):
                if window == 0 or 'mss' not in seg:
                    self.is_wrong('a SYN with a window of 0 or without its MSS', seg)
                self.conns[key] = SERVICES[dport](self, (dst, dport), (src, sport), seg)
                return
            n = (seq + len(seg['data']) + bool(flags & SYN) + bool(flags & FIN)) & MASK
            h = struct.pack('!HHIIBBHHH', dport, sport, ack if flags & ACK else 0, 0 if flags & ACK else n, 0x50, RST if flags & ACK else RST | ACK, 0, 0, 0)
            return self.send_ip(dst, src, 6, with_sum(dst, src, 6, h, 16))
        c.segment(seg)

    # ---- what the program over there asks for (port 99)
    def command(self, line, answer):
        words = line.split()
        if self.expect:
            return  # (it asks again: the answer is still to come)
        def finish(text):
            self.expect = None
            self.answered[line] = text
            answer(text)
        if line in self.answered:
            return answer(self.answered[line])
        getattr(self, 'do_' + words[1])(finish, *words[2:])  # words[0]: a number that makes it unique
    answered = {}

    def wait_for(self, what, seconds, finish, check, *more):
        """`check` is given what comes; it answers None to go on."""
        def look(x):
            r = check(x)
            if r is not None:
                finish(r)
        self.expect = (what, look, *more)
        mine = self.expect
        self.after(seconds, lambda _: self.expect is mine and finish('nothing came'))

    def do_ping(self, finish, size):  # they are asked, in fragments out of order
        data = stream(9, int(size))
        ident = self.rng.getrandbits(16)
        self.wait_for('icmp', 5, finish, lambda b: None if b[0] != 0 else 'ok' if b[4:] == struct.pack('!HH', ident, 7) + data and b[1] == 0 else 'another answer: ' + b[:12].hex())
        self.send_icmp(ME, b'\x08\0\0\0' + struct.pack('!HH', ident, 7) + data, order=lambda parts: parts[::-1])
    def do_pingall(self, finish):  # nobody answers a ping to everybody (icmp_echo_ignore_broadcasts)
        self.wait_for('icmp', .7, lambda t: finish('ok' if t == 'nothing came' else t), lambda b: 'an answer' if b[0] == 0 else None)
        b = b'\x08\0\0\0\0\1\0\1hello'
        b = b[:2] + struct.pack('!H', checksum(b)) + b[4:]
        self.send_ip(ME, b'\xff' * 4, 1, b, to=b'\xff' * 6)
    def do_closed(self, finish, port):  # a datagram for a port that nobody has: ICMP, with what it was about
        sent = with_sum(ME, GUEST, 17, struct.pack('!HHHH', 4000, int(port), 8 + 30, 0) + stream(1, 30), 6)
        def check(b):
            if b[0] != 3: return None
            q = b[8:]
            return 'ok' if b[1] == 3 and q[12:20] == ME + GUEST and q[20:20 + len(sent)] == sent else 'another message: ' + b[:60].hex()
        self.wait_for('icmp', 3, finish, check)
        self.send_ip(ME, GUEST, 17, sent)
    def do_shut(self, finish, port):  # a call to a port where nobody listens; and an acknowledgement for no connection
        def second(seg):
            return 'ok' if seg['flags'] == RST and seg['seq'] == 0x55556666 and not seg['data'] else f'to an ACK: flags {seg["flags"]:#x} seq {seg["seq"]:#x}'
        def first(seg):
            if seg['flags'] != RST | ACK or seg['ack'] != 0x11112223:
                return f'to a SYN: flags {seg["flags"]:#x} ack {seg["ack"]:#x}'
            self.wait_for('tcp', 3, finish, second, 4001)
            self.raw(4001, int(port), 0x33334444, 0x55556666, ACK)
        self.wait_for('tcp', 3, finish, first, 4001)
        self.raw(4001, int(port), 0x11112222, 0, SYN)
    def raw(self, sport, dport, seq, ack, flags):
        self.send_ip(ME, GUEST, 6, with_sum(ME, GUEST, 6, struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 0x50, flags, 1000, 0, 0), 16))
    def do_call(self, finish, port, count, size, half):  # calls it: so many at once, so many bytes there and back
        left, said = [int(count)], []
        def done(what):
            left[0] -= 1
            if what != 'ok':
                said.append(what)
            if left[0] == 0:
                finish('ok' if not said else f'{len(said)} of {count}: {said[0]}')
        self.expect = ('call',)
        mine = self.expect
        self.after(20, lambda _: self.expect is mine and finish(f'{left[0]} of {count} not finished, {said[:1]}'))
        for i in range(int(count)):
            here, there = (ME, 5000 + self.tick % 20000), (GUEST, int(port))
            self.tick += 1
            c = self.conns[(here, there)] = Caller(self, here, there)
            c.size, c.half, c.done = int(size), half == 'half', done
    def do_arp(self, finish):  # who has your address?
        self.wait_for('arp', 3, finish, lambda t: t)
        self.send_arp(1, ME, GUEST)
    def do_move(self, finish):  # this host has another card from now on
        self.mac, self.moved_at = 1 - self.mac, time.monotonic()
        self.send_arp(1, ME, ME)
        finish('ok')
    def do_noise(self, finish):  # frames that mean nothing: nothing may come of them
        good = ipv4(ME, GUEST, 17, with_sum(ME, GUEST, 17, struct.pack('!HHHH', 7, 9, 12, 0) + b'abcd', 6))
        udp = good[20:]
        bad = [good[:2] + b'\xff\xff' + good[4:], good[:10] + b'\0\0' + good[12:], b'\x46' + good[1:], b'\x65' + good[1:], good[:12], b'',
               ipv4(ME, GUEST, 6, b'\0' * 7), ipv4(ME, GUEST, 6, b'\0' * 20), ipv4(ME, GUEST, 17, udp[:5]), ipv4(ME, GUEST, 17, udp[:4] + b'\0\3' + udp[6:]),
               ipv4(ME, GUEST, 1, b'\3\3'), ipv4(ME, GUEST, 200, b'what'), ipv4(ME, ip4('10.9.8.3'), 17, udp), ipv4(ip4('127.0.0.1'), GUEST, 17, udp), ipv4(GUEST, GUEST, 17, udp),
               ipv4(ME, GUEST, 17, bytes(1480), 7, 0x3fff), ipv4(ME, GUEST, 17, bytes(8), 8, 0x2000), ipv4(ME, GUEST, 17, bytes(1), 8, 0x2001), ipv4(ME, GUEST, 17, b'', 9, 0x2000)]
        for b in bad:
            self.send_frame(0x800, b)
        for _ in range(100):
            self.send_frame(self.rng.choice([0x800, 0x806, 0x86dd, 0x88cc, 0x8100, 5]), bytes([self.rng.choice([0x45, 0x60, 0])]) + self.rng.randbytes(self.rng.randrange(1, 1499)), self.rng.choice([None, b'\xff' * 6, b'\1\0\x5e\0\0\1']))
        finish('ok')
    def do_answers(self, finish, what):  # what has been seen of a case
        if what == 'fins': return finish(str(self.fins))
        if what == 'lastfin': return finish(str(self.last_fin))
        when = {'arps': self.arps, 'syns': self.syns}[what]
        finish(f'{len(when)} {int((when[-1] - when[0]) * 1000) if when else 0}')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--kernel', default='build/Image')
    p.add_argument('--image', default='build/ext2.img')
    p.add_argument('--logdir', required=True)
    p.add_argument('--smp', type=int, default=4)
    p.add_argument('--accel', default='tcg', choices=['tcg', 'hvf'])
    p.add_argument('--only', default='', help='the cases of /bin/outside with this in their name')
    p.add_argument('--timeout', type=int, default=240)
    a = p.parse_args()
    logs = Path(a.logdir)
    logs.mkdir(parents=True)
    lock = open(LOCK, 'a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit('another Index regression owns the QEMU test lock')
    here, theirs = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
    for s in (here, theirs):
        s.bind(('127.0.0.1', 0))
    here.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    port = theirs.getsockname()[1]
    theirs.close()  # QEMU's end
    machine = ['virt,gic-version=3', '-accel', 'hvf', '-cpu', 'host'] if a.accel == 'hvf' else ['virt,gic-version=2', '-cpu', 'cortex-a72']
    with tempfile.TemporaryDirectory(prefix='index-peer-', dir='/private/tmp') as tmp, open(logs / 'wire.pcap', 'wb') as pcap:
        pcap.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        img = Path(tmp) / 'disk.img'
        shutil.copyfile(a.image, img)
        (Path(tmp) / 'suite.sh').write_text(f'#!/bin/sh\nsleep 1\n/bin/outside {a.only}\necho OUTSIDE-DONE-$?\n')
        (Path(tmp) / 'inittab').write_text('::sysinit:/bin/sh /index-suite.sh\n')
        (Path(tmp) / 'resolv.conf').write_text('nameserver 10.9.8.1\n')
        for x, y in (('suite.sh', '/index-suite.sh'), ('inittab', '/etc/inittab'), ('resolv.conf', '/etc/resolv.conf')):
            subprocess.run([DEBUGFS, '-w', '-R', f'rm {y}', img], capture_output=True)
            subprocess.run([DEBUGFS, '-w', '-R', f'write {tmp}/{x} {y}', img], capture_output=True, check=True)
        q = subprocess.Popen(
            [QEMU, '-M', *machine, '-m', '1024M', '-smp', str(a.smp), '-display', 'none', '-serial', 'stdio', '-monitor', 'none',
             '-drive', f'file={img},if=none,id=hd0,format=raw,cache=directsync', '-device', 'virtio-blk-device,drive=hd0',
             '-netdev', f'dgram,id=n0,local.type=inet,local.host=127.0.0.1,local.port={port},'
                        f'remote.type=inet,remote.host=127.0.0.1,remote.port={here.getsockname()[1]}',
             '-device', 'virtio-net-pci,netdev=n0', '-kernel', a.kernel],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
        net = Net(here, ('127.0.0.1', port), pcap)
        here.setblocking(False)
        text, end = b'', time.monotonic() + a.timeout
        try:
            while time.monotonic() < end and not re.search(rb'OUTSIDE-DONE-\d+', text) and q.poll() is None:
                ready, _, _ = select.select([q.stdout, here], [], [], min(net.run_timers(), 1))
                if q.stdout in ready:
                    text += os.read(q.stdout.fileno(), 65536)
                if here in ready:
                    for _ in range(64):
                        try:
                            f, _ = here.recvfrom(65536)
                        except BlockingIOError:
                            break
                        net.frame(f)
        finally:
            q.kill()
            q.wait()
    (logs / 'serial.log').write_bytes(text)
    said = [x for x in text.decode(errors='replace').replace('\r', '').splitlines() if x.startswith('  ') or 'OUTSIDE' in x]
    trouble = TROUBLE.findall(text)
    ok = b'OUTSIDE PASS' in text and not trouble and not net.errors
    print('\n'.join(x for x in said if 'loaded ' not in x))
    print('seen:', ', '.join(f'{k} {v}' for k, v in sorted(net.seen.items())))
    for e in net.errors:
        print('WRONG on the wire:', e)
    for t in trouble[:5]:
        print('trouble:', t.decode())
    (logs / 'result.json').write_text(json.dumps({'ok': ok, 'smp': a.smp, 'accel': a.accel, 'seen': net.seen, 'errors': net.errors}, indent=1))
    print(f'NETWORK_PEER {"PASS" if ok else "FAIL"}')
    return not ok


if __name__ == '__main__':
    sys.exit(main())
