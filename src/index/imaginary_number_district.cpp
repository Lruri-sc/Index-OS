#include "index/imaginary_number_district.hpp"

#include "drivers/aleister.hpp"
#include "drivers/ramfb.hpp" // canvas_putc: mirror the console onto the framebuffer
#include "index/anti_skill.hpp"
#include "index/esper.hpp"
#include "index/fortis931.hpp"
#include "index/usermode.hpp"

namespace index::imaginary_number_district {

namespace {

drivers::ElectroMaster g_line;
bool g_ready = false;
// Once the RX IRQ is armed, the IRQ handler is the SOLE consumer of the PL011
// hardware RX FIFO -- it drains every byte into g_input_ring. The read path must
// then read ONLY from the ring; if try_read also popped the hardware FIFO (the
// pre-IRQ boot fallback below) it would be a second concurrent consumer of the
// same FIFO, racing the IRQ across cores and duplicating/dropping bytes (seen as
// scrambled keystrokes under SMP). This flag gates the direct-FIFO fallback off
// the moment the IRQ owns the FIFO. (Linux likewise: once the UART is in
// interrupt mode, the ISR is the only thing that touches the RX register.)
bool g_rx_irq_on = false;
uint32_t g_fg_pgrp = 0; // 0 = none (job control off / pre-tcsetpgrp)
bool g_isig = true;     // matches default termios (ISIG on)
char g_vintr = 3;       // Ctrl-C
char g_vsusp = 26;      // Ctrl-Z (VSUSP) -> SIGTSTP (job-control stop)

// Serializes whole output items (a string, a number) so concurrent prints from
// multiple cores cannot interleave mid-token into garbage. Lines from different
// cores may still alternate -- like printk on SMP -- but never shred a token.
AntiSkill g_console_lock;

// The console is currently LOCK-FREE: g_console_locking is never set true.
// Reason: the AntiSkill spinlock (ldaxr/stxr + wfe) hangs under Apple HVF when
// taken in the early-boot window (before enable_irq / SMP bring-up) -- the banner
// printed but the next locked write spun forever. Taking it only AFTER SMP is up
// instead deadlocked the boot core against the secondaries already parked on wfe.
// Boot prints are single-core; EL0 prints go through syscalls. The only cost of
// lock-free is that simultaneous prints from different cores MAY interleave a
// token (printk-on-SMP style) -- never a crash. enable_locking() is retained for
// when the underlying pre-IRQ wfe-under-HVF issue is root-caused. See utm-deploy.
bool g_console_locking = false;

uint64_t console_lock() {
    return g_console_locking ? anti_skill_lock_irqsave(g_console_lock) : 0;
}

void console_unlock(uint64_t flags) {
    if (g_console_locking) {
        anti_skill_unlock_irqrestore(g_console_lock, flags);
    }
}

// kmsg ring: every emitted byte lands here so `dmesg` / /proc/kmsg can replay.
// Lock-piggyback: writers already hold g_console_lock, so the ring is updated
// without a separate lock.
constexpr uint32_t kKmsgSize = 16384;
char g_kmsg[kKmsgSize];
uint32_t g_kmsg_head = 0;   // next write offset
uint32_t g_kmsg_bytes = 0;  // total bytes written (capped at kKmsgSize)

void kmsg_put(char c) {
    g_kmsg[g_kmsg_head] = c;
    g_kmsg_head = (g_kmsg_head + 1) % kKmsgSize;
    if (g_kmsg_bytes < kKmsgSize) ++g_kmsg_bytes;
}

char hex_digit(uint8_t value) {
    return value < 10 ? char('0' + value) : char('a' + value - 10);
}

// Unlocked emit primitives: only ever called while g_console_lock is held, so
// they must NOT take the lock themselves (AntiSkill is not recursive). Every
// byte sent to the UART also lands in the kmsg ring.
void emit_char(char c) {
    drivers::electro_master_putc(g_line, c);
    kmsg_put(c);
    drivers::canvas_putc(c); // mirror to the framebuffer console (no-op until enabled)
}

void emit_str(const char *s) {
    drivers::electro_master_write(g_line, s);
    for (const char *p = s; *p; ++p) { kmsg_put(*p); drivers::canvas_putc(*p); }
}

void emit_hex(uint64_t value) {
    emit_str("0x");
    for (int shift = 60; shift >= 0; shift -= 4) {
        emit_char(hex_digit(uint8_t((value >> shift) & 0xf)));
    }
}

void emit_dec(uint64_t value) {
    char buf[21];
    uint32_t pos = 0;
    if (value == 0) {
        emit_char('0');
        return;
    }
    while (value && pos < sizeof(buf)) {
        buf[pos++] = char('0' + (value % 10));
        value /= 10;
    }
    while (pos) {
        emit_char(buf[--pos]);
    }
}

} // namespace

void init(const drivers::ElectroMaster &line) {
    g_line = line;
    g_ready = line.kind != drivers::ElectroMasterKind::none && line.base != 0;
}

bool ready() {
    return g_ready;
}

void putc(char c) {
    if (!g_ready) {
        return;
    }
    const uint64_t flags = console_lock();
    emit_char(c);
    console_unlock(flags);
}

void write(const char *s) {
    if (!g_ready) {
        return;
    }
    const uint64_t flags = console_lock();
    emit_str(s);
    console_unlock(flags);
}

void writeln(const char *s) {
    if (!g_ready) {
        return;
    }
    const uint64_t flags = console_lock();
    emit_str(s);
    emit_char('\n');
    console_unlock(flags);
}

void hex(uint64_t value) {
    if (!g_ready) {
        return;
    }
    const uint64_t flags = console_lock();
    emit_hex(value);
    console_unlock(flags);
}

void dec(uint64_t value) {
    if (!g_ready) {
        return;
    }
    const uint64_t flags = console_lock();
    emit_dec(value);
    console_unlock(flags);
}

namespace {

// Kernel-side console input ring. The PL011 RX IRQ drains the hardware FIFO
// into this software ring; read syscalls consume from the ring. Two reasons
// the ring exists instead of read-directly-from-PL011:
//   1. The IRQ path needs to *inspect* each byte (VINTR / Ctrl-C) and consume
//      it BEFORE handing it to userland, so it can deliver SIGINT to the
//      foreground process group regardless of whether anyone is reading.
//   2. PL011's RX FIFO is only 32 bytes; under heavy paste the IRQ can drain
//      it into a bigger software buffer the userland reader can take its time
//      with.
// Producer = the PL011 RX IRQ (routed to the boot core); consumer = the read()
// syscall, which since the EL0-SMP migration runs on ANY core. That makes this a
// genuine cross-core producer/consumer: g_input_size is incremented by push and
// decremented by pop from different cores (a non-atomic read-modify-write on
// both sides = a lost-update race), and ring slots written on the boot core are
// read on another with no barrier. A short irqsave spinlock serialises push/pop
// -- the natural granularity for one shared device, and irqsave so the RX IRQ
// can never deadlock against a consumer holding the lock on the same core. (The
// lock is a leaf: push/pop never call out while holding it, so it never nests
// with g_esper_lock -- the IRQ's SIGINT/ipc_wake happen outside input_push.)
// Before this, burst input raced and bytes were dropped/reordered: a quickly
// typed command could arrive scrambled (e.g. "stress.sh" -> "strress.hs").
constexpr uint32_t kInputRingSize = 256;
char g_input_ring[kInputRingSize];
uint32_t g_input_head = 0;
uint32_t g_input_tail = 0;
uint32_t g_input_size = 0;
AntiSkill g_input_lock;

// ---- evdev mirror: /dev/input/event0 sees every console keystroke as a Linux
// input_event stream (EV_KEY press + release + EV_SYN report). A serial console
// gives ASCII bytes, not scancodes, so the key `code` carries the ASCII value --
// a structurally-valid evdev keyboard backed by the real console input. Shares
// g_input_lock (both the byte ring and this queue are filled under it from the
// PL011 RX IRQ and drained from the read/ioctl syscall path).
struct EvdevEv { uint64_t sec, usec; uint16_t type, code; int32_t value; }; // 24B, matches struct input_event
constexpr int kEvdevCap = 256;
EvdevEv g_evdev_q[kEvdevCap];
int g_ev_head = 0, g_ev_tail = 0, g_ev_size = 0;
static void ev_push_locked(uint16_t type, uint16_t code, int32_t value) {
    if (g_ev_size >= kEvdevCap) { g_ev_tail = (g_ev_tail + 1) % kEvdevCap; --g_ev_size; }
    g_evdev_q[g_ev_head] = EvdevEv{0, 0, type, code, value};
    g_ev_head = (g_ev_head + 1) % kEvdevCap;
    ++g_ev_size;
}

void input_push(char c) {
    const uint64_t f = anti_skill_lock_irqsave(g_input_lock);
    if (g_input_size >= kInputRingSize) {
        // Drop oldest -- the alternative is dropping the new byte, but losing
        // the most recent keystroke is more confusing for an interactive user.
        g_input_tail = (g_input_tail + 1) % kInputRingSize;
        --g_input_size;
    }
    g_input_ring[g_input_head] = c;
    g_input_head = (g_input_head + 1) % kInputRingSize;
    ++g_input_size;
    // Mirror to the evdev queue (under the same lock): press, release, SYN_REPORT.
    ev_push_locked(1 /*EV_KEY*/, static_cast<uint16_t>(static_cast<unsigned char>(c)), 1);
    ev_push_locked(1 /*EV_KEY*/, static_cast<uint16_t>(static_cast<unsigned char>(c)), 0);
    ev_push_locked(0 /*EV_SYN*/, 0, 0);
    anti_skill_unlock_irqrestore(g_input_lock, f);
}

int input_pop() {
    const uint64_t f = anti_skill_lock_irqsave(g_input_lock);
    if (g_input_size == 0) {
        anti_skill_unlock_irqrestore(g_input_lock, f);
        return -1;
    }
    const char c = g_input_ring[g_input_tail];
    g_input_tail = (g_input_tail + 1) % kInputRingSize;
    --g_input_size;
    anti_skill_unlock_irqrestore(g_input_lock, f);
    return static_cast<int>(static_cast<uint8_t>(c));
}

} // namespace

// Drain up to `cap` bytes of queued input_events into dst (24 bytes each); returns
// the byte count (0 if empty). External (called by /dev/input/event0 read) -- the
// anon-namespace queue/lock above are in this same TU so still reachable.
int evdev_read(void *dst, int cap) {
    auto *d = static_cast<uint8_t *>(dst);
    const uint64_t f = anti_skill_lock_irqsave(g_input_lock);
    int n = 0;
    while (g_ev_size > 0 && n + 24 <= cap) {
        const EvdevEv e = g_evdev_q[g_ev_tail];
        g_ev_tail = (g_ev_tail + 1) % kEvdevCap; --g_ev_size;
        for (int i = 0; i < 8; ++i) d[n + i] = (e.sec >> (i * 8)) & 0xff;
        for (int i = 0; i < 8; ++i) d[n + 8 + i] = (e.usec >> (i * 8)) & 0xff;
        d[n + 16] = e.type & 0xff; d[n + 17] = (e.type >> 8) & 0xff;
        d[n + 18] = e.code & 0xff; d[n + 19] = (e.code >> 8) & 0xff;
        for (int i = 0; i < 4; ++i) d[n + 20 + i] = (static_cast<uint32_t>(e.value) >> (i * 8)) & 0xff;
        n += 24;
    }
    anti_skill_unlock_irqrestore(g_input_lock, f);
    return n;
}

// Pending queued input_event count (for non-blocking read / poll readiness).
int evdev_avail() {
    const uint64_t f = anti_skill_lock_irqsave(g_input_lock);
    const int s = g_ev_size;
    anti_skill_unlock_irqrestore(g_input_lock, f);
    return s;
}

int try_read() {
    if (!g_ready) {
        return -1;
    }
    // Ring first. The direct-PL011 fallback is ONLY for the pre-IRQ boot path
    // (read_blocking before enable_rx_irq). Once the IRQ owns the FIFO, never
    // touch the hardware register here -- doing so would race the IRQ's drain
    // across cores (the dual-consumer bug). Empty ring + IRQ on == genuinely no
    // data: return -1 so the caller parks and the IRQ wakes it after input_push.
    const int from_ring = input_pop();
    if (from_ring >= 0) return from_ring;
    if (g_rx_irq_on) return -1;
    return drivers::electro_master_try_read(g_line);
}

bool has_input() {
    if (!g_ready) {
        return false;
    }
    const uint64_t f = anti_skill_lock_irqsave(g_input_lock);
    const bool nonempty = g_input_size > 0;
    anti_skill_unlock_irqrestore(g_input_lock, f);
    if (nonempty) return true;
    // After the IRQ owns the FIFO, the ring is authoritative: don't peek the
    // hardware (a byte sitting in the FIFO is drained + wakes us via the IRQ).
    if (g_rx_irq_on) return false;
    return drivers::electro_master_has_input(g_line);
}

namespace {

// QEMU 'virt' machine UART0 is SPI 1 -> GIC INTID 32 + 1 = 33. The PL011's
// RX IRQ raises this whenever a character lands in the FIFO (RXIM) or the
// FIFO becomes non-empty long enough to trip the RX timeout (RTIM).
constexpr uint32_t kUartIntId = 33;

void pl011_rx_irq(void *) {
    // Drain the entire RX FIFO into the software ring; each byte goes through
    // a VINTR filter first. When ISIG is enabled and the byte matches VINTR
    // (default 0x03 = Ctrl-C), the byte is CONSUMED -- it does NOT enter the
    // ring -- and SIGINT is delivered to every Esper in the foreground pgrp.
    // That's how real Linux makes Ctrl-C interrupt a backgrounded `sleep 30`:
    // the TTY layer turns the keystroke into a signal long before the shell
    // gets around to reading the byte.
    bool delivered = false;
    for (;;) {
        const int ch = drivers::electro_master_try_read(g_line);
        if (ch < 0) break;
        const char c = static_cast<char>(ch);
        if (g_isig && c == g_vintr && g_fg_pgrp != 0) {
            fortis931_kill_pgrp(g_fg_pgrp, /*SIGINT*/2);
            delivered = true;
            continue; // consume the byte; never let userland read it
        }
        if (g_isig && c == g_vsusp && g_fg_pgrp != 0) {
            fortis931_kill_pgrp(g_fg_pgrp, /*SIGTSTP*/20); // Ctrl-Z stops the fg job
            delivered = true;
            continue;
        }
        input_push(c);
    }
    drivers::electro_master_clear_rx_irq(g_line);
    linux_ipc_wake(Esper::IpcWaitKind::ConsoleRead, -1);
    (void)delivered;
}

} // namespace

void enable_rx_irq() {
    if (!g_ready) return;
    // Drain any byte already sitting in the FIFO into the ring BEFORE handing the
    // FIFO to the IRQ, so nothing typed during the boot->IRQ handover is stranded
    // (after g_rx_irq_on flips, try_read won't touch the hardware FIFO anymore).
    for (;;) {
        const int ch = drivers::electro_master_try_read(g_line);
        if (ch < 0) break;
        input_push(static_cast<char>(ch));
    }
    drivers::electro_master_enable_rx_irq(g_line);
    drivers::aleister_register(kUartIntId, pl011_rx_irq, nullptr);
    drivers::aleister_enable(kUartIntId, 0x80);
    g_rx_irq_on = true; // from here the IRQ is the sole hardware-FIFO consumer
}

void set_fg_pgrp(uint32_t pgrp) { g_fg_pgrp = pgrp; }
uint32_t get_fg_pgrp() { return g_fg_pgrp; }
void set_console_isig(bool on, char vintr) { g_isig = on; g_vintr = vintr; }
void set_console_vsusp(char vsusp) { g_vsusp = vsusp; }
bool console_isig() { return g_isig; }
char console_vintr() { return g_vintr; }

char read_blocking() {
    while (true) {
        const int ch = try_read();
        if (ch >= 0) {
            return static_cast<char>(ch);
        }
        asm volatile("yield");
    }
}

void enable_locking() { g_console_locking = true; }

void banner() {
    writeln("");
    writeln("Index kernel (arm-Index / UTM port)");
    writeln("  codename : Index Librorum Prohibitorum");
    writeln("  target   : UTM ARM64 virt (QEMU) + DTB");
    writeln("  district : Imaginary Number District");
}

uint32_t kmsg_size() { return g_kmsg_bytes; }

uint32_t kmsg_read(char *out, uint32_t cap) {
    if (out == nullptr || cap == 0 || g_kmsg_bytes == 0) return 0;
    const uint32_t n = (g_kmsg_bytes < cap) ? g_kmsg_bytes : cap;
    // Oldest byte: if the ring hasn't wrapped (bytes < size), it's at index 0.
    // Once wrapped, it's at head (the next slot to overwrite). Either way the
    // logical oldest is (head - bytes) mod size.
    const uint32_t start = (g_kmsg_head + kKmsgSize - g_kmsg_bytes) % kKmsgSize;
    for (uint32_t i = 0; i < n; ++i) {
        out[i] = g_kmsg[(start + i) % kKmsgSize];
    }
    return n;
}

} // namespace index::imaginary_number_district
