#include "index/sister_relay.hpp"
#include "index/event_queue.hpp"

#include "index/cabinet.hpp"
#include "index/esper.hpp"
#include "index/fortis931.hpp" // fortis931_kill_pgrp (pty ISIG line discipline)
#include "index/imaginary_number_district.hpp" // [WD] sr_report
#include "index/item.hpp"
#include "index/linux_abi.hpp" // linux_terminal_hung_up

namespace index {

namespace {

// A terminal has a number, and its rings only while it is there. Whoever has a descriptor of it
// can rely on that; whoever has nothing but the number (/dev/pts/N, a session's terminal) may find
// that it is gone, or another one: under the lock one sees. The lock itself is never reset.
struct Line {
    AntiSkill lock;
    bool live = false;
    SisterRelay r;
};
Cabinet<Line, kMostRelays> g_ptys;
AntiSkill g_numbers_lock; // who has which number; before the locks of the lines, and after them never
[[clang::no_destroy]] Line g_console;
constexpr uint32_t kRingMarks = (kRelayRingBytes + 7) / 8, kRings = 3 * kRelayRingBytes + 2 * kRingMarks;
uint8_t g_console_rings[kRings];

Line *line_of(int idx) { return idx == kConsoleRelay ? &g_console : g_ptys.at(idx); }

// One terminal, and nobody else has it meanwhile. false: there is none with that number.
class Held {
public:
    explicit Held(int idx) : line_(line_of(idx)) {
        if (line_ == nullptr) return;
        flags_ = anti_skill_lock_irqsave(line_->lock);
        if (!line_->live) leave();
    }
    ~Held() { leave(); }
    Held(const Held &) = delete;
    Held &operator=(const Held &) = delete;
    explicit operator bool() const { return line_ != nullptr; }
    SisterRelay &operator*() const { return line_->r; }
    SisterRelay *operator->() const { return &line_->r; }
    void retire() { line_->live = false; } // the last one who had it is gone
    void leave() {
        if (line_ != nullptr) anti_skill_unlock_irqrestore(line_->lock, flags_);
        line_ = nullptr;
    }

private:
    Line *line_;
    uint64_t flags_ = 0;
};

void give_rings(SisterRelay &r, uint8_t *rings) {
    r.m2s = rings;
    r.s2m = rings + kRelayRingBytes;
    r.echo = rings + 2 * kRelayRingBytes;
    r.m2s_end = rings + 3 * kRelayRingBytes;
    r.echo_end = r.m2s_end + kRingMarks;
}

// Each pty ring's `avail` is mutated by BOTH ends on different cores (master
// writes m2s while slave reads it; slave writes s2m while master reads it). A
// plain ++/-- is a torn cross-core RMW -> lost byte counts -> the interactive
// SSH shell loses pty data and hangs (command mode, which allocates no pty, was
// already 8/8 on -smp 8). Lock-free SPSC counter, matching the Antenna/Aiwass/
// Channel rings: the writer's add carries RELEASE (publishing the ring byte),
// readers load with ACQUIRE (in the callers' avail checks). head/tail are
// single-owner.
void put(uint8_t *ring, uint32_t &head, uint32_t &tail, uint32_t &avail,
         uint8_t b) {
    ring[tail] = b;
    tail = (tail + 1) % kRelayRingBytes;
    __atomic_add_fetch(&avail, 1, __ATOMIC_RELEASE);
    (void)head;
}

uint8_t get(uint8_t *ring, uint32_t &head, uint32_t &tail, uint32_t &avail) {
    uint8_t b = ring[head];
    head = (head + 1) % kRelayRingBytes;
    __atomic_sub_fetch(&avail, 1, __ATOMIC_ACQ_REL);
    (void)tail;
    return b;
}

// ACQUIRE-load of a ring's avail (pairs with put's RELEASE add to see the bytes).
inline uint32_t avail_load(const uint32_t &avail) {
    return __atomic_load_n(&avail, __ATOMIC_ACQUIRE);
}

// Linux arm64 termios (asm-generic/termbits.h), shared by both ends.
enum Control { Intr=0, Quit=1, Erase=2, Kill=3, Eof=4, Time=5, Min=6, Start=8, Stop=9, Susp=10,
               Eol=11, Reprint=12, Discard=13, WordErase=14, LiteralNext=15, Eol2=16 };
constexpr uint32_t ISig=1, ICanon=2, IExten=0x8000;
constexpr uint32_t Echo=0x8, EchoE=0x10, EchoK=0x20, EchoNl=0x40, NoFlush=0x80,
                   EchoCtl=0x200, EchoKe=0x800;
constexpr uint32_t OPost=1, ONlCr=4, OCrNl=8, ONoCr=0x10, ONlRet=0x20, TabDelay=0x1800;
constexpr uint32_t IStrip=0x20, INlCr=0x40, IgnCr=0x80, ICrNl=0x100, IUtf8=0x4000;
constexpr uint32_t IXon=0x400, IXany=0x800;

bool canonical(const SisterRelay &r) { return (r.termios[12] & ICanon) != 0; }

bool is_end(const uint8_t *bits, uint32_t pos) {
    return (bits[pos / 8] & (1u << (pos % 8))) != 0;
}

void mark_end(uint8_t *bits, uint32_t pos, bool end) {
    const uint8_t bit = 1u << (pos % 8);
    if (end) bits[pos / 8] |= bit;
    else bits[pos / 8] &= ~bit;
}

// The UTF-8 erase and kill paths may rewind the tail only as far as
// the most recently committed delimiter. An empty EOF still occupies a slot.
uint32_t previous(uint32_t pos) { return (pos + kRelayRingBytes - 1) % kRelayRingBytes; }

uint32_t slave_input(const SisterRelay &r) {
    return canonical(r) ? r.m2s_committed : avail_load(r.m2s_avail);
}

// Under the relay lock. A noncanonical read can consume a single byte
// even below the poll threshold, and time the next one.
bool slave_readable(const SisterRelay &r) {
    if (canonical(r)) return r.m2s_committed != 0;
    const uint32_t minimum = r.termios[17 + Min], tenths = r.termios[17 + Time];
    return avail_load(r.m2s_avail) >= (!tenths && minimum ? minimum : 1u);
}

void reset_line(SisterRelay &r) {
    r.m2s_committed = r.m2s_eofs = 0;
    r.m2s_push = r.m2s_literal = false;
    // New input overwrites the corresponding bit before publication.
}

// A slave newline may need two slots. Older echoes must go first.
bool output_ready(const SisterRelay &r) {
    return !r.stopped && !avail_load(r.echo_avail) &&
           kRelayRingBytes - avail_load(r.s2m_avail) >= 2;
}

bool master_writable(const SisterRelay &r) {
    return !r.master_stopped && avail_load(r.m2s_avail) < kRelayRingBytes;
}

// Return whether this made a previously blocked writer runnable.
bool flush_input_locked(SisterRelay &r, bool master) {
    if (master) {
        const bool full = !output_ready(r);
        r.s2m_head = r.s2m_tail;
        __atomic_store_n(&r.s2m_avail, 0, __ATOMIC_RELEASE);
        r.echo_head = r.echo_tail;
        __atomic_store_n(&r.echo_avail, 0, __ATOMIC_RELEASE);
        const bool space = full && output_ready(r);
        if (space) ++r.s2m_space;
        return space;
    }
    const bool full = avail_load(r.m2s_avail) == kRelayRingBytes;
    r.m2s_head = r.m2s_tail;
    __atomic_store_n(&r.m2s_avail, 0, __ATOMIC_RELEASE);
    reset_line(r);
    const bool space = full && master_writable(r);
    if (space) ++r.m2s_space;
    return space;
}

void typed_room(int idx);
void start_output(SisterRelay &r);
// The master has something to read (the UART has had it already).
void tell_master(int idx) {
    if (idx != kConsoleRelay) (void)item_ring(Thing::master, idx, kHearIn);
}
// Whoever writes on that side may go on: there is room again, or the output is not stopped any
// more. (Outside the relay lock, as all of these: a ring takes the scheduler lock.)
void tell_writers(int idx, bool master) { (void)item_ring(master ? Thing::master : Thing::slave, idx, kHearOut); }

// The serial line has nobody who closes it for good: what the kernel gives a process
// (init's 0 to 2) is not counted, so nothing there is.
bool counted(int idx) { return idx != kConsoleRelay; }

// What Linux gives every new terminal (tty_std_termios).
void plain_settings(SisterRelay &r) {
    *reinterpret_cast<uint32_t *>(r.termios + 0) = ICrNl | IXon;
    *reinterpret_cast<uint32_t *>(r.termios + 4) = OPost | ONlCr;
    *reinterpret_cast<uint32_t *>(r.termios + 8) = 0x00bf; // B38400 | CS8 | CREAD
    *reinterpret_cast<uint32_t *>(r.termios + 12) = ISig | ICanon | IExten | Echo | EchoE | EchoK | EchoCtl | EchoKe;
    static constexpr uint8_t cc[] = {3 /*^C*/, 28 /*^\\*/, 0x7f, 21 /*^U*/, 4 /*^D*/, 0, 1, 0, 17 /*^Q*/, 19 /*^S*/,
                                     26 /*^Z*/, 0, 18 /*^R*/, 15 /*^O*/, 23 /*^W*/, 22 /*^V*/, 0};
    for (uint32_t i = 0; i < sizeof cc; ++i) r.termios[17 + i] = cc[i];
}

// master_refs/slave_refs are read-modify-written from different cores: a fork
// inherits the pty fd and bumps the ref on the forking core (the clone fd-copy
// loop in usermode.cpp) while a concurrent close() drops it on another, and
// SCM_RIGHTS fd passing refs on the sender's core / transfers on the receiver's.
// A plain ++/-- is a torn cross-core RMW. A lost decrement pins the relay (fd
// leak); a lost increment drops the count to 0 while a process still holds the
// slave -- then sr_master_try_read's `slave_refs == 0` EOF test fires
// spuriously and a live interactive SSH session is torn down ("read failed
// rfd9 ... Broken pipe" -> channel drain -> session collapse). Linux keeps
// tty->count / file->f_count atomic for exactly this. Atomic add + CAS
// dec-if-positive (refcount_t style); ACQUIRE load so readers see a coherent
// count.
inline uint16_t ref_inc(uint16_t &v) {
    return __atomic_add_fetch(&v, 1, __ATOMIC_ACQ_REL);
}
inline uint16_t ref_dec(uint16_t &v) {
    uint16_t cur = __atomic_load_n(&v, __ATOMIC_RELAXED);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(&v, &cur, static_cast<uint16_t>(cur - 1),
                                        false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            return static_cast<uint16_t>(cur - 1);
        // CAS failed: `cur` now holds the latest value -- retry.
    }
    return 0;
}
inline uint16_t ref_load(const uint16_t &v) {
    return __atomic_load_n(&v, __ATOMIC_ACQUIRE);
}

// Nobody has it any more, and whoever slept there has been told: the number may be given away
// again.
void clear_away(int idx) {
    Line &line = *g_ptys.at(idx);
    uint64_t flags = anti_skill_lock_irqsave(line.lock);
    uint8_t *const rings = line.r.m2s;
    line.r = SisterRelay{};
    anti_skill_unlock_irqrestore(line.lock, flags);
    dark_matter_free(rings);
    flags = anti_skill_lock_irqsave(g_numbers_lock);
    g_ptys.vacate(idx);
    anti_skill_unlock_irqrestore(g_numbers_lock, flags);
}

} // namespace

void sr_begin() {
    SisterRelay &r = g_console.r;
    give_rings(r, g_console_rings);
    r.master_refs = 1; // the UART's, for good
    r.slave_refs = 1;
    r.slave_locked = false;
    r.era = 1; // 0 is the kernel's own, which is never sent away
    plain_settings(r);
    g_console.live = true;
}

int sr_alloc() {
    auto *const rings = static_cast<uint8_t *>(dark_matter_alloc(kRings));
    if (rings == nullptr) return -12;
    uint64_t flags = anti_skill_lock_irqsave(g_numbers_lock);
    const int idx = g_ptys.take();
    anti_skill_unlock_irqrestore(g_numbers_lock, flags);
    if (idx < 0) {
        dark_matter_free(rings);
        return idx == -12 ? -12 : -28; // -ENOSPC
    }
    Line &line = *g_ptys.at(idx);
    flags = anti_skill_lock_irqsave(line.lock);
    give_rings(line.r, rings);
    line.r.master_refs = 1;
    plain_settings(line.r);
    line.live = true;
    anti_skill_unlock_irqrestore(line.lock, flags);
    return idx;
}
uint32_t sr_count() {
    const uint64_t flags = anti_skill_lock_irqsave(g_numbers_lock);
    const uint32_t n = g_ptys.count();
    anti_skill_unlock_irqrestore(g_numbers_lock, flags);
    return n;
}
int sr_next(int from) {
    const uint64_t flags = anti_skill_lock_irqsave(g_numbers_lock);
    const int idx = g_ptys.next(from);
    anti_skill_unlock_irqrestore(g_numbers_lock, flags);
    return idx;
}

int sr_open_slave(int idx) {
    Held r(idx);
    if (!r || r->slave_locked) return -1;
    if (counted(idx)) ref_inc(r->slave_refs);
    r->slave_ever_opened = true;
    return idx;
}

bool sr_owner(int idx, RelayOwner *now, const RelayOwner *set) {
    Held r(idx);
    if (!r) return false;
    if (now != nullptr) *now = r->owner;
    if (set != nullptr) r->owner = *set;
    return true;
}

bool sr_seat(int idx, RelaySeat *now, const RelaySeat *set) {
    Held r(idx);
    if (!r) return false;
    if (now != nullptr) *now = r->seat;
    if (set != nullptr) r->seat = *set;
    return true;
}
bool sr_sits(int idx, const Number *session) {
    Held r(idx);
    return r && session != nullptr && r->seat.session.get() == session;
}

uint32_t sr_era(int idx) {
    Held r(idx);
    return r ? r->era : 0;
}
void sr_hang_up(int idx) {
    Held r(idx);
    if (!r) return;
    if (++r->era == 0) r->era = 1;
    (void)flush_input_locked(*r, false);
    (void)flush_input_locked(*r, true);
    r->stopped = r->tco_stopped = false;
    ++r->m2s_epoch;
    ++r->s2m_space;
}
uint32_t sr_modes(int idx) {
    Held r(idx);
    return r ? *reinterpret_cast<const uint32_t *>(r->termios + 12) : 0;
}

// (Under the lock of the numbers none of them can go or come: the way through them is short.)
int sr_of_session(const Number *session, bool open, RelaySeat *was, bool leave) {
    if (session == nullptr) return -1;
    int found = -1;
    const auto look = [&](int idx) {
        Held r(idx);
        if (!r || r->seat.session.get() != session) return false;
        if (was != nullptr) *was = r->seat;
        if (leave) r->seat = {};
        if (open && counted(idx)) {
            ref_inc(r->slave_refs);
            r->slave_ever_opened = true;
        }
        found = idx;
        return true;
    };
    if (look(kConsoleRelay)) return found;
    const uint64_t flags = anti_skill_lock_irqsave(g_numbers_lock);
    for (int idx = g_ptys.next(0); idx >= 0 && !look(idx);) idx = g_ptys.next(idx + 1);
    anti_skill_unlock_irqrestore(g_numbers_lock, flags);
    return found;
}

bool sr_size(int idx, RelaySize *now, const RelaySize *set) {
    NumberRef told;
    {
        Held r(idx);
        if (!r) return false;
        RelaySize &size = r->size;
        if (now != nullptr) *now = size;
        if (set != nullptr) {
            if (set->rows != size.rows || set->cols != size.cols || set->xpixel != size.xpixel || set->ypixel != size.ypixel)
                told = r->seat.front;
            size = *set;
        }
    }
    if (told) (void)fortis931_kill_pgrp(told.get(), 28 /*SIGWINCH*/);
    return true;
}

bool sr_slave_locked(int idx) {
    Held r(idx);
    return r && r->slave_locked;
}
bool sr_set_slave_locked(int idx, bool locked) {
    Held r(idx);
    if (r) r->slave_locked = locked;
    return static_cast<bool>(r);
}

bool sr_get_termios(int idx, uint8_t *out, uint32_t len) {
    Held r(idx);
    if (!r || out == nullptr || len > kRelayTermiosBytes) return false;
    for (uint32_t j = 0; j < len; ++j) out[j] = r->termios[j];
    return true;
}

bool sr_set_termios(int idx, const uint8_t *in, uint32_t len, bool flush_input) {
    if (in == nullptr || len > kRelayTermiosBytes) return false;
    Held held(idx);
    if (!held) return false;
    SisterRelay &r = *held;
    const bool was_ready = slave_readable(r);
    const bool was_canon = canonical(r);
    const bool space = flush_input && flush_input_locked(r, false);
    const bool ixon = *reinterpret_cast<const uint32_t *>(r.termios) & IXon;
    const uint64_t written = r.s2m_w, writable = r.s2m_space;
    for (uint32_t j = 0; j < len; ++j) r.termios[j] = in[j];
    if (ixon && !(*reinterpret_cast<const uint32_t *>(r.termios) & IXon))
        start_output(r);
    const bool changed = was_canon != canonical(r);
    if (changed) {
        reset_line(r);
        if (canonical(r) && avail_load(r.m2s_avail)) {
            // N_TTY pushes pending raw input as one record. Do not insert
            // an extra byte or reinterpret control characters retroactively.
            for (uint32_t i = 0; i < kRingMarks; ++i) r.m2s_end[i] = 0;
            mark_end(r.m2s_end, previous(r.m2s_tail), true);
            r.m2s_committed = avail_load(r.m2s_avail);
            r.m2s_push = true;
        }
    }
    // Lowering the threshold can make an already queued byte visible.
    // Report even if no observer polled during the intervening gap.
    const bool exposed = !was_ready && slave_readable(r);
    if (exposed) ++r.m2s_epoch;
    const bool echoed = written != r.s2m_w, resumed = writable != r.s2m_space;
    held.leave();
    if (space) tell_writers(idx, true);
    if (resumed) tell_writers(idx, false);
    if (space) typed_room(idx);
    if (echoed) tell_master(idx);
    if (exposed || changed) (void)item_ring(Thing::slave, idx, kHearIn);
    return true;
}

int sr_queued(int idx, bool master) {
    Held r(idx);
    if (!r) return -9;
    return static_cast<int>(master ? avail_load(r->s2m_avail) : slave_input(*r) - r->m2s_eofs);
}

bool sr_flush_input(int idx, bool master) {
    Held r(idx);
    if (!r) return false;
    const bool space = flush_input_locked(*r, master);
    r.leave();
    if (space) tell_writers(idx, !master);
    if (space) typed_room(idx);
    return true;
}

bool sr_unlock(int idx) { return sr_set_slave_locked(idx, false); }

namespace {

// All output, including echo, goes through the same post-processing and
// publication path. Callers hold the relay lock and wake after releasing it.
bool control(uint8_t c) { return c < 0x20 || c == 0x7f; }

void publish_byte(SisterRelay &r, uint8_t c) {
    if (&r == &g_console.r) imaginary_number_district::put_raw(static_cast<char>(c));
    else put(r.s2m, r.s2m_head, r.s2m_tail, r.s2m_avail, c);
    ++r.s2m_w;
}

// Move (or discard on overrun) exactly one deferred display operation.
// A caret pair, CRLF or visual erase must never be cut in half by overflow.
bool pop_echo(SisterRelay &r, bool publish) {
    if (publish && r.stopped) return false;
    uint32_t n = 0;
    const uint32_t pending = avail_load(r.echo_avail);
    if (!pending) return false;
    do {
        ++n;
    } while (n < pending && !is_end(r.echo_end, (r.echo_head + n - 1) % kRelayRingBytes));
    if (publish && n > kRelayRingBytes - avail_load(r.s2m_avail)) return false;
    for (uint32_t i = 0; i < n; ++i) {
        const uint8_t c = get(r.echo, r.echo_head, r.echo_tail, r.echo_avail);
        if (publish) publish_byte(r, c);
    }
    return true;
}

// Resume only a software stop unless the caller first clears TCOOFF.
// Release deferred echoes before waking a writer or publishing POLLOUT.
void start_output(SisterRelay &r) {
    if (!r.stopped || r.tco_stopped) return;
    r.stopped = false;
    while (pop_echo(r, true)) {}
    if (output_ready(r)) ++r.s2m_space;
}

// Account columns in logical output order, even when the master is slow.
// The bytes have already been rendered under the settings at receipt.
bool output_unit(SisterRelay &r, const char *bytes, uint32_t len, bool echo) {
    const bool defer = r.stopped || avail_load(r.echo_avail) ||
                       len > kRelayRingBytes - avail_load(r.s2m_avail);
    if (defer) {
        if (!echo) return false;
        while (len > kRelayRingBytes - avail_load(r.echo_avail)) {
            if (!pop_echo(r, false)) return false;
        }
    }
    const bool utf8 = *reinterpret_cast<const uint32_t *>(r.termios) & IUtf8;
    for (uint32_t i = 0; i < len; ++i) {
        const uint8_t c = bytes[i];
        if (defer) {
            mark_end(r.echo_end, r.echo_tail, i + 1 == len);
            put(r.echo, r.echo_head, r.echo_tail, r.echo_avail, c);
        } else publish_byte(r, c);
        if (c == '\r') r.column = 0;
        else if (c == '\t') r.column += 8 - (r.column & 7);
        else if (c == '\b' && r.column) --r.column;
        else if (!control(c) && !(utf8 && (c & 0xc0) == 0x80)) ++r.column;
    }
    return true;
}

// (Linux do_output_char)
bool output_char(SisterRelay &r, uint8_t c, bool echo) {
    const auto flags = *reinterpret_cast<const uint32_t *>(r.termios + 4);
    char byte = static_cast<char>(c);
    if (!(flags & OPost)) return output_unit(r, &byte, 1, echo);
    if (c == '\n' && (flags & ONlCr)) return output_unit(r, "\r\n", 2, echo);
    if (c == '\t' && (flags & TabDelay) == TabDelay) return output_unit(r, "        ", 8 - (r.column & 7), echo);
    if (c == '\r') {
        if ((flags & ONoCr) && r.column == 0) return true;
        if (flags & OCrNl) byte = '\n';
    }
    if (!output_unit(r, &byte, 1, echo)) return false;
    if (byte == '\n' && (flags & ONlRet)) r.column = 0;
    return true;
}

void echo_char(SisterRelay &r, uint8_t c, uint32_t local) {
    if ((local & EchoCtl) && control(c) && c != '\t') {
        const char pair[] = {'^', static_cast<char>(c ^ 0x40)};
        output_unit(r, pair, 2, true);
    } else output_char(r, c, true);
}

void erase_display(SisterRelay &r, uint8_t c, uint32_t left, uint32_t local, bool utf8) {
    if (c == '\t') {
        // Count columns back to the previous tab or the start of the
        // editable suffix. The shell prompt may start us mid-tab-stop.
        uint32_t cols = 0, pos = r.m2s_tail;
        while (left) {
            pos = previous(pos);
            const uint8_t b = r.m2s[pos];
            if (b == '\t') break;
            if (control(b)) cols += (local & EchoCtl) ? 2 : 0;
            else if (!utf8 || (b & 0xc0) != 0x80) ++cols;
            --left;
        }
        if (!left) cols += r.canon_column;
        output_unit(r, "\b\b\b\b\b\b\b\b", 8 - (cols & 7), true);
    } else if (!control(c)) output_unit(r, "\b \b", 3, true);
    else if (local & EchoCtl) output_unit(r, "\b \b\b \b", 6, true);
}

// Rewind only uncommitted bytes, using the same word boundary as N_TTY.
void edit_line(SisterRelay &r, Control op, bool utf8, uint32_t local) {
    uint32_t left = avail_load(r.m2s_avail) - r.m2s_committed;
    if (!left) return;
    const bool visual_kill = (local & (EchoE | EchoK | EchoKe)) == (EchoE | EchoK | EchoKe);
    if (op == Kill && (!(local & Echo) || !visual_kill)) {
        r.m2s_tail = (r.m2s_tail + kRelayRingBytes - left) % kRelayRingBytes;
        __atomic_sub_fetch(&r.m2s_avail, left, __ATOMIC_RELEASE);
        if (local & Echo) {
            echo_char(r, r.termios[17 + Kill], local);
            if (local & EchoK) output_char(r, '\n', true);
        }
        return;
    }
    const uint32_t before = left;
    bool word = false;
    while (left) {
        uint32_t pos = r.m2s_tail, width = 0;
        uint8_t c;
        do {
            pos = previous(pos);
            c = r.m2s[pos];
            ++width;
        } while (utf8 && (c & 0xc0) == 0x80 && width < left);
        if (op == WordErase) {
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '_') word = true;
            else if (word) break;
        }
        r.m2s_tail = pos;
        left -= width;
        if (local & Echo) {
            if (op == Erase && !(local & EchoE)) echo_char(r, r.termios[17 + Erase], local);
            else erase_display(r, c, left, local, utf8);
        }
        if (op == Erase) break;
    }
    if (left != before) __atomic_sub_fetch(&r.m2s_avail, before - left, __ATOMIC_RELEASE);
}

// Use the existing relay ring as the N_TTY input queue. Classify at
// reception, since a subsequent TCSETS may remap every special character.
// A signal ends this locked span; delivery takes the scheduler lock.
uint32_t m2s_push(int idx, const uint8_t *buf, uint32_t len, int xchar = -1) {
    Held held(idx);
    if (!held || held->master_stopped) return 0;
    SisterRelay &r = *held;
    const auto input = *reinterpret_cast<const uint32_t *>(r.termios);
    const auto local = *reinterpret_cast<const uint32_t *>(r.termios + 12);
    const bool canon = local & ICanon, extended = local & IExten;
    const uint8_t *cc = r.termios + 17;
    // TCION / TCIOFF on the master transmit a character through the
    // slave line discipline just like a keystroke. Zero disables it.
    if (xchar >= 0) {
        buf = cc + xchar;
        len = *buf ? 1 : 0;
    }
    NumberRef front; // the one that has it when a signal key is typed
    uint32_t n = 0, signal = 0;
    const uint64_t written = r.s2m_w, writable = r.s2m_space;
    bool publish = false, space = false;
    while (n < len) {
        uint8_t c = buf[n];
        if (input & IStrip) c &= 0x7f;
        bool end = false;
        const bool quoted = r.m2s_literal;
        const bool mapped_cr = c == '\r' && (input & ICrNl);
        const auto matches = [&](Control key) { return c && c == cc[key]; };
        // N_TTY handles flow controls before ordinary input. START must
        // still be able to make progress when no data slot is free.
        if (!quoted && (input & IXon) && (matches(Start) || matches(Stop))) {
            if (matches(Start)) start_output(r);
            else r.stopped = true;
            ++n;
            continue;
        }
        if (avail_load(r.m2s_avail) == kRelayRingBytes) break;
        ++n;
        const bool isig = !quoted && (local & ISig) && (matches(Intr) || matches(Quit) || matches(Susp));
        if ((input & IXon) && ((input & IXany) || isig)) start_output(r);
        if (quoted) {
            r.m2s_literal = false;
        } else {
            if (isig) {
                // What was typed before is nobody's any more, nor its echo that had no room
                // yet (Linux isig()). What the master could read already, it still can.
                signal = matches(Intr) ? 2 : matches(Quit) ? 3 : 20;
                front = r.seat.front;
                if (!(local & NoFlush)) {
                    space = flush_input_locked(r, false) || space;
                    r.echo_head = r.echo_tail;
                    __atomic_store_n(&r.echo_avail, 0, __ATOMIC_RELEASE);
                }
                if (local & Echo) echo_char(r, c, local);
                break;
            }
            if (c == '\r') {
                if (input & IgnCr) continue;
                if (input & ICrNl) c = '\n';
            } else if (c == '\n' && (input & INlCr)) {
                c = '\r';
            }
            if (canon) {
                if (matches(Erase) || matches(Kill) || (extended && matches(WordErase))) {
                    edit_line(r, matches(Erase) ? Erase : matches(Kill) ? Kill : WordErase,
                              input & IUtf8, local);
                    continue;
                }
                if (extended && (local & Echo) && matches(Reprint)) {
                    // The line once more, below: something has been printed over it.
                    echo_char(r, c, local);
                    output_char(r, '\n', true);
                    r.canon_column = r.column;
                    for (uint32_t i = r.m2s_committed; i < avail_load(r.m2s_avail); ++i)
                        echo_char(r, r.m2s[(r.m2s_head + i) % kRelayRingBytes], local);
                    continue;
                }
                if (extended && matches(LiteralNext)) {
                    r.m2s_literal = true;
                    if ((local & (Echo | EchoCtl)) == (Echo | EchoCtl))
                        output_unit(r, "^\b", 2, true);
                    continue;
                }
                if (c == '\n') end = true;
                else if (matches(Eof)) {
                    end = true;
                    c = 0;
                    ++r.m2s_eofs;
                } else end = matches(Eol) || (extended && matches(Eol2));
            }
        }
        // Echo at receive time, independently of whether a complete line is
        // available. A marked zero is EOF, a quoted or ordinary NUL is data.
        // N_TTY gives a canonical delimiter or a translated CR special
        // treatment. A plain noncanonical LF goes through ECHOCTL like
        // other input bytes, as does a literal-next LF.
        if (c == '\n' && !quoted && (canon || mapped_cr)) {
            if ((local & Echo) || (canon && (local & EchoNl))) output_char(r, c, true);
        } else if ((local & Echo) && !(end && !c)) {
            if (canon && avail_load(r.m2s_avail) == r.m2s_committed)
                r.canon_column = r.column;
            echo_char(r, c, local);
        }
        if (canon) {
            // Without a complete record no reader can free a slot. Preserve
            // the last slot for a delimiter, processing edits even on overflow.
            // If there IS a record, exert normal backpressure (SSH paste).
            if (!end && !r.m2s_committed && avail_load(r.m2s_avail) == kRelayRingBytes - 1)
                continue;
            mark_end(r.m2s_end, r.m2s_tail, end);
        }
        put(r.m2s, r.m2s_head, r.m2s_tail, r.m2s_avail, c);
        if (end) r.m2s_committed = avail_load(r.m2s_avail);
        publish |= !canon || end;
    }
    if (publish) ++r.m2s_epoch;
    // Dropping an old deferred operation may have exposed a smaller one.
    while (pop_echo(r, true)) {}
    const bool echoed = r.s2m_w != written, resumed = r.s2m_space != writable;
    held.leave();
    if (resumed) tell_writers(idx, false);
    if (space) tell_writers(idx, true);
    if (echoed) tell_master(idx);
    if (publish) (void)item_ring(Thing::slave, idx, kHearIn);
    if (front) (void)fortis931_kill_pgrp(front.get(), static_cast<int>(signal));
    return n;
}

} // namespace

int sr_flow(int idx, bool master, uint64_t action) {
    if (line_of(idx) == nullptr) return -9;
    if (action > 3) return -22;
    if (master && action >= 2) {
        m2s_push(idx, nullptr, 0, action == 2 ? Stop : Start);
        return 0;
    }
    Held held(idx);
    if (!held) return -9;
    SisterRelay &r = *held;
    const uint64_t written = r.s2m_w, sw = r.s2m_space, mw = r.m2s_space;
    if (master) {
        const bool ready = master_writable(r);
        r.master_stopped = action == 0;
        if (!ready && master_writable(r)) ++r.m2s_space;
    } else if (action == 0) { // TCOOFF
        r.tco_stopped = r.stopped = true;
    } else if (action == 1) { // TCOON only cancels an explicit stop
        if (r.tco_stopped) {
            r.tco_stopped = false;
            start_output(r);
        }
    } else {
        // Like tty_send_xchar, send a single priority byte without
        // post-processing or cancelling an existing software stop.
        const uint8_t c = r.termios[17 + (action == 2 ? Stop : Start)];
        if (c && !r.tco_stopped && avail_load(r.s2m_avail) < kRelayRingBytes)
            publish_byte(r, c);
    }
    const bool sent = written != r.s2m_w;
    const bool resumed = sw != r.s2m_space, let_in = mw != r.m2s_space;
    held.leave();
    if (resumed) tell_writers(idx, false);
    if (let_in) tell_writers(idx, true);
    if (sent) tell_master(idx);
    return 0;
}

int64_t sr_master_write(int idx, const uint8_t *buf, uint32_t len) {
    if (!Held(idx)) return -9;
    uint32_t total = 0;
    while (total < len) {
        const uint32_t n = m2s_push(idx, buf + total, len - total);
        if (!n) return total ? static_cast<int64_t>(total) : -11;
        total += n;
    }
    return total;
}

namespace {
// There is room for what is typed at the serial line: what had none is still in the UART, which
// does not ask twice. (Not from sr_master_write(): that is where it comes in. And never under
// g_esper_lock, so not by who polls: before_looking() in kinuhata.cpp.)
void typed_room(int idx) {
    if (idx == kConsoleRelay) imaginary_number_district::take_typed();
}
} // namespace

bool sr_master_write_ready(int idx) {
    Held r(idx);
    return !r || master_writable(*r);
}
bool sr_slave_write_ready(int idx) {
    Held r(idx);
    return !r || ref_load(r->master_refs) == 0 || output_ready(*r);
}

int64_t sr_slave_write(int idx, const uint8_t *buf, uint32_t len) {
    // Output post-processing (termios c_oflag OPOST|ONLCR): the slave end (the
    // shell) writes bare '\n'; the tty line discipline expands it to "\r\n" on
    // the way to the master so a raw client terminal returns to column 0.
    // Without this, multi-line output (e.g. `ls`) staircases down the screen.
    // Mirrors Linux n_tty do_output_char(). c_oflag is the 2nd u32 of termios.
    // Serialize the free-snapshot + ONLCR expansion tail RMW against a second
    // shared-fd writer; drop BEFORE the wake.
    Held held(idx);
    if (!held) return -9;
    SisterRelay &r = *held;
    // Nobody will ever read it: the master is closed (Linux: EIO). The ring
    // used to go on filling and then answer 0 for ever -- a program writing to
    // the terminal of a session that had gone spun on that.
    if (ref_load(r.master_refs) == 0) return -5;
    // Nothing fits (two bytes of room is the unit: a newline may need both):
    // "would block", never 0 -- see sr_master_write. With two bytes free at
    // least one input byte is accepted below.
    if (len != 0 && !output_ready(r)) return -11;
    uint32_t consumed = 0; // input bytes accepted (the write() return value)
    if (idx == kConsoleRelay) {
        imaginary_number_district::Turn turn; // no line of the kernel's comes in the middle of it
        while (consumed < len && output_char(r, buf[consumed], false)) ++consumed;
    } else {
        while (consumed < len && output_char(r, buf[consumed], false)) ++consumed;
    }
    held.leave();
    if (consumed) tell_master(idx);
    return consumed;
}

int64_t sr_master_try_read(int idx, uint8_t *buf, uint32_t cap, bool *peer_gone) {
    // EOF only after a slave was actually opened *and* then fully closed;
    // before the first open we keep blocking so the slave still has a chance
    // to wire up (parent reading immediately after fork+exec).
    // Serialize the av-snapshot + head RMW so two shared masters can't tear
    // s2m_head / double-read a byte.
    Held held(idx);
    if (!held) return -9;
    SisterRelay &r = *held;
    if (peer_gone) *peer_gone = (r.slave_ever_opened && ref_load(r.slave_refs) == 0 &&
                                  avail_load(r.s2m_avail) == 0);
    const uint32_t av = avail_load(r.s2m_avail);
    if (av == 0) return 0;
    const bool was_full = !output_ready(r);
    uint32_t n = cap > av ? av : cap;
    for (uint32_t i = 0; i < n; ++i) buf[i] = get(r.s2m, r.s2m_head, r.s2m_tail, r.s2m_avail);
    const uint64_t written = r.s2m_w;
    while (pop_echo(r, true)) {}
    const bool echoed = r.s2m_w != written;
    const bool space = was_full && output_ready(r);
    if (space) ++r.s2m_space;
    r.s2m_r += n; // [WD] total shell output the master side (sshd) read out
    held.leave();
    if (echoed) tell_master(idx);
    if (space) tell_writers(idx, false);
    return static_cast<int64_t>(n);
}

bool sr_slave_has_input(int idx) {
    Held r(idx);
    return !r || ref_load(r->master_refs) == 0 || slave_input(*r) != 0;
}

int64_t sr_slave_try_read(int idx, uint8_t *buf, uint32_t cap, bool *finished,
                          uint32_t *need) {
    if (imaginary_number_district::typed_waits()) typed_room(idx);
    // Serialize the av-snapshot + head RMW against a second shared-slave reader.
    Held held(idx);
    if (!held) return -9;
    SisterRelay &r = *held;
    const uint32_t av = slave_input(r);
    *finished = !av && ref_load(r.master_refs) == 0;
    if (av == 0) return 0;
    const bool was_full = avail_load(r.m2s_avail) == kRelayRingBytes;
    if (need && !canonical(r) && av > cap) {
        *need = av;
        return 0;
    }
    uint32_t n = cap > av ? av : cap;
    bool eof = false;
    if (canonical(r)) {
        // Peek one record. EOF immediately AFTER an exactly filled buffer
        // terminates this record too, without a spurious empty next read.
        n = 0;
        bool end = false;
        while (n < av) {
            const uint32_t pos = (r.m2s_head + n) % kRelayRingBytes;
            const bool marked = is_end(r.m2s_end, pos);
            if (marked && r.m2s[pos] == 0 && !r.m2s_push) { eof = true; break; }
            if (n == cap && !need) break;
            ++n;
            if (marked) { end = true; break; }
        }
        if (n > cap) {
            // The remaining iovecs have not been checked yet. A competing
            // reader can change the head, so repeat this peek on retry.
            *need = n;
            return 0;
        }
        r.m2s_committed -= n + eof;
        if (end) r.m2s_push = false;
        *finished = true;
    }
    for (uint32_t i = 0; i < n; ++i) buf[i] = get(r.m2s, r.m2s_head, r.m2s_tail, r.m2s_avail);
    if (eof) {
        get(r.m2s, r.m2s_head, r.m2s_tail, r.m2s_avail);
        --r.m2s_eofs;
    }
    const bool space = was_full && (n || eof) && master_writable(r);
    if (space) ++r.m2s_space;
    held.leave();
    if (space) tell_writers(idx, true);
    if (space) typed_room(idx);
    return static_cast<int64_t>(n);
}

// poll/epoll readiness for the master end (what sshd's pty relay polls). The
// old stub returned "always readable+writable", which made non-blocking sshd
// spin-read an empty master (and Index parked it) so the channel relay never
// got to forward the client's input. Real readiness mirrors antenna_poll.
uint32_t sr_poll_master(int idx, PollStamp *stamp) {
    Held r(idx);
    if (!r) return 0x20; // POLLNVAL
    // POLLOUT while the master->slave ring has room. (It was always set --
    // "never full in practice"; it is, whenever the program is not reading.)
    if (stamp) *stamp = {r->s2m_w, r->m2s_space};
    uint32_t re = master_writable(*r) ? 0x4 : 0;
    if (avail_load(r->s2m_avail) > 0) re |= 0x1;    // POLLIN: slave wrote output
    if (r->slave_ever_opened && ref_load(r->slave_refs) == 0) // slave hung up -> read() sees EOF
        re |= 0x1 | 0x10;                           // POLLIN | POLLHUP
    return re;
}
uint32_t sr_poll_slave(int idx, PollStamp *stamp) {
    Held r(idx);
    if (!r) return 0x20;
    if (stamp) *stamp = {r->m2s_epoch, r->s2m_space};
    uint32_t re = output_ready(*r) ? 0x4 : 0;
    if (slave_readable(*r)) re |= 0x1;
    if (ref_load(r->master_refs) == 0) re |= 0x1 | 0x10;  // master closed -> EOF
    return re;
}

void sr_close_master(int idx) {
    Held r(idx);
    if (!r || ref_load(r->master_refs) == 0 || ref_dec(r->master_refs) != 0) return;
    // Hung up: nobody sits here any more.
    const RelaySeat was = r->seat;
    r->seat = {};
    if (canonical(*r)) flush_input_locked(*r, false);
    const bool last = ref_load(r->slave_refs) == 0;
    if (last) r.retire();
    r.leave();
    // (Whoever slept there is told before the number can belong to another one.)
    (void)item_ring(Thing::slave, idx, kHearIn | kHearOut | kHearEnd);
    if (last) clear_away(idx);
    if (was.session) linux_terminal_hung_up(was);
}

void sr_close_slave(int idx) {
    if (!counted(idx)) return;
    Held r(idx);
    if (!r || ref_load(r->slave_refs) == 0 || ref_dec(r->slave_refs) != 0) return;
    const bool last = ref_load(r->master_refs) == 0;
    if (last) r.retire();
    r.leave();
    (void)item_ring(Thing::master, idx, kHearIn | kHearEnd);
    if (last) clear_away(idx);
}

void sr_master_inc_ref(int idx) {
    Held r(idx);
    if (r && ref_load(r->master_refs) > 0) ref_inc(r->master_refs);
}

void sr_slave_inc_ref(int idx) {
    if (!counted(idx)) return;
    Held r(idx);
    if (r && ref_load(r->slave_refs) > 0) ref_inc(r->slave_refs);
}

void sr_report() {
    namespace district = imaginary_number_district;
    district::writeln("[WD] SisterRelays (pty):");
    for (int idx = kConsoleRelay; idx >= 0; idx = sr_next(idx == kConsoleRelay ? 0 : idx + 1)) {
        Held r(idx);
        if (!r) continue;
        const uint32_t m2s = avail_load(r->m2s_avail), s2m = avail_load(r->s2m_avail);
        const uint32_t mrefs = ref_load(r->master_refs), srefs = ref_load(r->slave_refs);
        const bool sopened = r->slave_ever_opened;
        const uint64_t s2m_w = r->s2m_w, s2m_r = r->s2m_r;
        const uint32_t front = r->seat.front.machine(), session = r->seat.session.machine();
        r.leave();
        district::write("[WD]   [");
        district::dec(static_cast<uint64_t>(idx));
        district::write("] m2s="); district::dec(m2s); // client->shell input
        district::write(" s2m="); district::dec(s2m);  // shell->client output (prompt!)
        district::write(" mref="); district::dec(mrefs);
        district::write(" sref="); district::dec(srefs);
        district::write(" sopened="); district::dec(sopened ? 1u : 0u);
        district::write(" s2m_w="); district::dec(s2m_w);   // shell wrote
        district::write(" s2m_r="); district::dec(s2m_r);   // sshd read
        district::write(" front="); district::dec(front);
        district::write(" session="); district::dec(session);
        district::write("\n");
    }
}

} // namespace index
