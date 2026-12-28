#include "index/lateran.hpp"
#include "index/imaginary_number_district.hpp"

#include "arch/aarch64/cpu.hpp"
#include "drivers/aleister.hpp"
#include "drivers/ramfb.hpp" // canvas_putc: mirror the console onto the framebuffer
#include "index/anti_skill.hpp"
#include "index/artificial_heaven.hpp" // kMaxCpus
#include "index/esper.hpp"
#include "index/item.hpp"
#include "index/kinuhata.hpp"
#include "index/sister_relay.hpp"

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
bool g_to_terminal = false;
bool g_typed_waits = false; // the terminal had no room for more

// The line has one speaker at a time (Turn). Nothing else is locked by who has it.
AntiSkill g_speaker;
// What a CPU says is kept until the line is complete, and goes out in one piece.
struct Line {
    uint32_t length;
    char text[252];
};
Line g_lines[kMaxCpus];

// The kernel's log, for dmesg and /proc/kmsg: what the kernel has said. (Not what programs
// print: anybody may read this.) Whoever has the line writes here.
char g_kmsg[kKmsgSize];
uint32_t g_kmsg_head = 0;   // next write offset
uint32_t g_kmsg_bytes = 0;  // total bytes written (capped at kKmsgSize)
uint64_t g_kmsg_total = 0;  // (not capped)

void kmsg_put(char c) {
    g_kmsg[g_kmsg_head] = c;
    g_kmsg_head = (g_kmsg_head + 1) % kKmsgSize;
    if (g_kmsg_bytes < kKmsgSize) ++g_kmsg_bytes;
    ++g_kmsg_total;
}

char hex_digit(uint8_t value) {
    return value < 10 ? char('0' + value) : char('a' + value - 10);
}

// (With interrupts masked.)
void flush_line(Line &l) {
    const uint32_t n = l.length;
    if (n == 0) return;
    l.length = 0;
    Turn turn;
    for (uint32_t i = 0; i < n; ++i) {
        drivers::electro_master_putc(g_line, l.text[i]);
        kmsg_put(l.text[i]);
        drivers::canvas_putc(l.text[i]); // the same on the screen, if there is one
    }
}
void say(const char *s, uint32_t n) {
    if (!g_ready) return;
    const uint64_t flags = arch::read_daif();
    arch::disable_irq();
    Line &l = g_lines[arch::this_cpu_id() % kMaxCpus];
    for (uint32_t i = 0; i < n; ++i) {
        l.text[l.length++] = s[i];
        if (s[i] == '\n' || l.length == sizeof(l.text)) flush_line(l);
    }
    arch::write_daif(flags);
}
uint32_t length_of(const char *s) {
    uint32_t n = 0;
    while (s[n] != 0) ++n;
    return n;
}

} // namespace

void init(const drivers::ElectroMaster &line) {
    g_line = line;
    g_ready = line.kind != drivers::ElectroMasterKind::none && line.base != 0;
}

bool ready() {
    return g_ready;
}

Turn::Turn() : flags(arch::read_daif()) {
    arch::disable_irq();
    // One CPU has nobody to wait for, and before the MMU is on it could not (mmu_on). Nor
    // does a CPU wait for itself: what goes wrong while it speaks is reported all the same.
    if (!arch::mmu_on() || anti_skill_mine(g_speaker)) return;
    // Whoever takes as long as this has died in the middle of a word.
    for (uint32_t tries = 0; !mine && tries < 1u << 26; ++tries) mine = anti_skill_trylock(g_speaker);
}
Turn::~Turn() {
    if (mine) anti_skill_unlock(g_speaker);
    arch::write_daif(flags);
}

void put_raw(char c) {
    if (!g_ready) return;
    Turn turn;
    drivers::electro_master_put(g_line, c);
    drivers::canvas_putc(c);
}

void put_text(const char *text, uint64_t length) {
    if (!g_ready) return;
    Turn turn;
    for (uint64_t i = 0; i < length; ++i) {
        if (text[i] == '\n') put_raw('\r');
        put_raw(text[i]);
    }
}

void putc(char c) { say(&c, 1); }
void write(const char *s) { say(s, length_of(s)); }
void writeln(const char *s) {
    write(s);
    putc('\n');
}
void hex(uint64_t value) {
    char text[18] = {'0', 'x'};
    for (uint32_t i = 0; i < 16; ++i) text[2 + i] = hex_digit(static_cast<uint8_t>(value >> (60 - 4 * i) & 0xf));
    say(text, sizeof(text));
}
void dec(uint64_t value) {
    char text[20];
    uint32_t at = sizeof(text);
    do text[--at] = static_cast<char>('0' + value % 10);
    while ((value /= 10) != 0);
    say(text + at, sizeof(text) - at);
}

void flush() {
    const uint64_t flags = arch::read_daif();
    arch::disable_irq();
    if (g_ready) flush_line(g_lines[arch::this_cpu_id() % kMaxCpus]);
    arch::write_daif(flags);
}

namespace {

// What was typed while no process was there to read it: the kernel's own shell takes it
// from here, and the terminal at the start of the first process. Filled by the UART's
// interrupt on the boot core, read on any; the lock is a leaf.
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
uint64_t g_ev_keys = 0; // that there have been
void ev_push_locked(const LateranTime &when, uint16_t type, uint16_t code, int32_t value) {
    if (g_ev_size >= kEvdevCap) { g_ev_tail = (g_ev_tail + 1) % kEvdevCap; --g_ev_size; }
    g_evdev_q[g_ev_head] = EvdevEv{static_cast<uint64_t>(when.seconds), when.nanos / 1000, type, code, value};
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
    anti_skill_unlock_irqrestore(g_input_lock, f);
}
// The key as /dev/input/event0 reports it: press, release, SYN_REPORT.
void evdev_push(char c) {
    const LateranTime now = lateran_now();
    const uint64_t f = anti_skill_lock_irqsave(g_input_lock);
    const auto code = static_cast<uint16_t>(static_cast<unsigned char>(c));
    ev_push_locked(now, 1 /*EV_KEY*/, code, 1);
    ev_push_locked(now, 1 /*EV_KEY*/, code, 0);
    ev_push_locked(now, 0 /*EV_SYN*/, 0, 0);
    ++g_ev_keys;
    anti_skill_unlock_irqrestore(g_input_lock, f);
    (void)item_ring(Thing::keys, 0, kHearIn);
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

bool evdev_poll(PollStamp *stamp) {
    const uint64_t f = anti_skill_lock_irqsave(g_input_lock);
    const bool any = g_ev_size != 0;
    if (stamp != nullptr) stamp->input = g_ev_keys;
    anti_skill_unlock_irqrestore(g_input_lock, f);
    return any;
}

int try_read() {
    if (!g_ready) {
        return -1;
    }
    flush(); // (a prompt has no end of the line)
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

namespace {

// QEMU 'virt' machine UART0 is SPI 1 -> GIC INTID 32 + 1 = 33. The PL011's
// RX IRQ raises this whenever a character lands in the FIFO (RXIM) or the
// FIFO becomes non-empty long enough to trip the RX timeout (RTIM).
constexpr uint32_t kUartIntId = 33;

// The UART's FIFO has one reader at a time, and its bytes go on in the order they came.
// (Before g_esper_lock and the relay's: what is typed wakes readers and sends signals.)
AntiSkill g_rx_lock;

} // namespace

void take_typed() {
    if (!g_ready) return;
    const uint64_t f = anti_skill_lock_irqsave(g_rx_lock);
    for (;;) {
        const bool room = !g_to_terminal || sr_master_write_ready(kConsoleRelay);
        __atomic_store_n(&g_typed_waits, !room, __ATOMIC_RELEASE);
        if (!room) break;
        const int ch = drivers::electro_master_try_read(g_line);
        if (ch < 0) break;
        const auto byte = static_cast<uint8_t>(ch);
        evdev_push(static_cast<char>(ch));
        if (g_to_terminal) (void)sr_master_write(kConsoleRelay, &byte, 1);
        else input_push(static_cast<char>(ch));
    }
    anti_skill_unlock_irqrestore(g_rx_lock, f);
}

bool typed_waits() { return __atomic_load_n(&g_typed_waits, __ATOMIC_ACQUIRE); }

void typed_to_terminal(bool on) {
    const uint64_t f = anti_skill_lock_irqsave(g_rx_lock);
    g_to_terminal = on;
    for (int ch; on && sr_master_write_ready(kConsoleRelay) && (ch = input_pop()) >= 0;) {
        const auto byte = static_cast<uint8_t>(ch);
        (void)sr_master_write(kConsoleRelay, &byte, 1);
    }
    anti_skill_unlock_irqrestore(g_rx_lock, f);
}

namespace {
bool pl011_rx_irq(void *) {
    // The latches first, the FIFO after them. The UART latches "there is something"
    // when the FIFO stops being empty: cleared after the FIFO was read to its end, the
    // latch of a byte that had come in between was gone, that byte stayed where it was,
    // and with the FIFO never empty again no interrupt ever came. (Cleared too early
    // costs at most one interrupt for nothing.)
    drivers::electro_master_clear_rx_irq(g_line);
    take_typed();
    return true;
}
} // namespace

void enable_rx_irq() {
    if (!g_ready) return;
    // What was typed before goes on now, so that nothing is stranded (after g_rx_irq_on
    // flips, try_read won't touch the hardware FIFO anymore): after the UART's latches
    // have been cleared, see pl011_rx_irq.
    drivers::electro_master_enable_rx_irq(g_line);
    take_typed();
    drivers::aleister_register(kUartIntId, pl011_rx_irq, nullptr, "uart-pl011");
    drivers::aleister_enable(kUartIntId, 0x80);
    g_rx_irq_on = true; // from here the IRQ is the sole hardware-FIFO consumer
}

char read_blocking() {
    while (true) {
        const int ch = try_read();
        if (ch >= 0) {
            return static_cast<char>(ch);
        }
        asm volatile("yield");
    }
}

void banner() {
    writeln("");
    writeln("Index kernel (arm-Index / UTM port)");
    writeln("  codename : Index Librorum Prohibitorum");
    writeln("  target   : UTM ARM64 virt (QEMU) + DTB");
    writeln("  district : Imaginary Number District");
}

uint32_t kmsg_size() { return g_kmsg_bytes; }
uint64_t kmsg_total() { return __atomic_load_n(&g_kmsg_total, __ATOMIC_RELAXED); }

uint32_t kmsg_read(char *out, uint32_t cap, uint32_t from) {
    if (out == nullptr || cap == 0 || g_kmsg_bytes <= from) return 0;
    Turn turn; // (nobody says anything meanwhile)
    const uint32_t left = g_kmsg_bytes - from;
    const uint32_t n = (left < cap) ? left : cap;
    // Oldest byte: if the ring hasn't wrapped (bytes < size), it's at index 0.
    // Once wrapped, it's at head (the next slot to overwrite). Either way the
    // logical oldest is (head - bytes) mod size.
    const uint32_t start = (g_kmsg_head + kKmsgSize - left) % kKmsgSize;
    for (uint32_t i = 0; i < n; ++i) {
        out[i] = g_kmsg[(start + i) % kKmsgSize];
    }
    return n;
}

} // namespace index::imaginary_number_district
