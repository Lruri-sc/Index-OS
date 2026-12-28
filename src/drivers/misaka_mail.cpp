#include "drivers/misaka_mail.hpp"

#include "arch/aarch64/cpu.hpp"
#include "drivers/aleister.hpp"
#include "drivers/underground.hpp"
#include "index/mmio.hpp"
#include "index/railgun.hpp"
#include "index/teleport.hpp"

namespace index::drivers {

namespace {

using index::mmio::read16;
using index::mmio::read32;
using index::mmio::read8;
using index::mmio::write16;
using index::mmio::write32;
using index::mmio::write8;

// virtio 1.1: the common configuration (4.1.4.3), the status (2.1), the features.
constexpr uint64_t kDeviceFeatureSel = 0x00, kDeviceFeature = 0x04, kDriverFeatureSel = 0x08, kDriverFeature = 0x0c,
                   kDeviceStatus = 0x14, kQueueSelect = 0x16, kQueueSize = 0x18, kQueueEnable = 0x1c,
                   kQueueNotifyOff = 0x1e, kQueueDesc = 0x20, kQueueDriver = 0x28, kQueueDevice = 0x30;
constexpr uint8_t kAcknowledge = 1, kDriver = 2, kDriverOk = 4, kFeaturesOk = 8;
constexpr uint64_t kFeatMac = 1ull << 5, kFeatEventIdx = 1ull << 29, kFeatVersion1 = 1ull << 32;

constexpr uint32_t kRingMax = 256;  // (as many as Linux's driver has with this device)
constexpr uint32_t kWaiting = 1000; // letters that find the ring full may wait (Linux txqueuelen)
constexpr uint32_t kLead = 2;       // so that the IP header of what comes in lies at a multiple of four

struct Desc {
    uint64_t address;
    uint32_t len;
    uint16_t flags, next;
};
struct Used {
    uint32_t id, len;
};
struct RingMemory { // (what stands behind the rings, the event indices, lies where the real size ends)
    alignas(4096) Desc desc[kRingMax];
    alignas(4096) uint16_t avail[2 + kRingMax + 1]; // flags, idx, ring, used_event
    alignas(4096) uint16_t used[2 + 4 * kRingMax + 1]; // flags, idx, ring of Used, avail_event
};
bool g_event_idx = false; // both sides say in the ring which one they want to be called for
struct Ring {
    RingMemory *mem;
    uint16_t number, size = 0;
    uint16_t given = 0, told = 0; // descriptors handed to the device, and as far as it knows
    uint16_t taken = 0;           // those that have come back
    uint64_t bell = 0;
    Letter *held[kRingMax] = {};  // by descriptor

    uint16_t back() const { return __atomic_load_n(&mem->used[1], __ATOMIC_ACQUIRE); } // the device's idx
    void call_at(uint16_t idx) { // "interrupt when you have used that one"
        __atomic_store_n(&mem->avail[g_event_idx ? 2 + size : 0], g_event_idx ? idx : 0, __ATOMIC_RELAXED);
    }
    void call_never() {
        __atomic_store_n(&mem->avail[g_event_idx ? 2 + size : 0], static_cast<uint16_t>(g_event_idx ? taken - 1 : 1), __ATOMIC_RELAXED);
    }
};
RingMemory g_in_memory, g_out_memory;
Ring g_in{&g_in_memory, 0}, g_out{&g_out_memory, 1};
uint16_t g_free[kRingMax]; // g_out's descriptors that nobody uses
uint32_t g_frees = 0;
Letter *g_queue = nullptr, **g_queue_end = &g_queue; // has to wait for one
uint32_t g_queued = 0;
uint32_t g_owned = 0; // letters in g_out whose owner wants to have the room back

MisakaMail g_mail;
uint64_t g_isr = 0;
bool g_listens = false, g_called = false;

uint64_t phys(const volatile void *p) { return reinterpret_cast<uint64_t>(p) & ~kHighHalfBase; }

// The line is a level: reading the status lowers it. What there is to do is done behind the
// interrupt (net_beat()).
bool net_irq(void *) {
    if (read8(g_isr) == 0) return false;
    g_called = true;
    return true;
}
// Does it call? (If somebody else holds the line up for good, one has to look at the clock instead.)
bool listens() { return g_listens && !aleister_gave_up(g_mail.line); }

void set_up(uint64_t common, const VirtioPciCfg &cfg, Ring &r) {
    write16(common + kQueueSelect, r.number);
    const uint16_t offered = read16(common + kQueueSize);
    r.size = offered < kRingMax ? offered : static_cast<uint16_t>(kRingMax);
    write16(common + kQueueSize, r.size);
    const auto address = [&](uint64_t at, const void *p) {
        write32(common + at, static_cast<uint32_t>(phys(p)));
        write32(common + at + 4, static_cast<uint32_t>(phys(p) >> 32));
    };
    address(kQueueDesc, r.mem->desc);
    address(kQueueDriver, r.mem->avail);
    address(kQueueDevice, r.mem->used);
    r.bell = cfg.notify + static_cast<uint64_t>(read16(common + kQueueNotifyOff)) * cfg.notify_mult;
    write16(common + kQueueEnable, 1);
}

void give(Ring &r, uint16_t id, Letter *l, uint64_t address, uint32_t len, bool to_be_written) {
    r.held[id] = l;
    r.mem->desc[id] = {address, len, static_cast<uint16_t>(to_be_written ? 2 : 0), 0};
    r.mem->avail[2 + r.given % r.size] = id;
    ++r.given;
    __atomic_store_n(&r.mem->avail[1], r.given, __ATOMIC_RELEASE);
}
void give_empty(uint16_t id, Letter *l) {
    give(g_in, id, l, phys(l->bytes() + kLead), l->room - kLead, true);
}

void tell(Ring &r) {
    if (r.given == r.told) return;
    asm volatile("dmb ish" ::: "memory"); // (first the index, then the look at what the device wants)
    const uint16_t event = __atomic_load_n(&r.mem->used[2 + 4 * r.size], __ATOMIC_RELAXED);
    const bool wanted = g_event_idx ? static_cast<uint16_t>(r.given - event - 1) < static_cast<uint16_t>(r.given - r.told)
                                    : (__atomic_load_n(&r.mem->used[0], __ATOMIC_RELAXED) & 1) == 0;
    r.told = r.given;
    if (wanted) write16(r.bell, r.number);
}

const Used &used(const Ring &r, uint16_t idx) { return reinterpret_cast<const Used *>(&r.mem->used[2])[idx % r.size]; }

void put_out(Letter *l) {
    uint8_t *head = l->begin() - kMailHead;
    __builtin_memset(head, 0, kMailHead);
    if (l->owner != nullptr) ++g_owned;
    give(g_out, g_free[--g_frees], l, phys(head), l->len + kMailHead, false);
}
// What has gone out is freed, what waits takes its place.
void reap() {
    while (g_out.taken != g_out.back()) {
        const uint16_t id = static_cast<uint16_t>(used(g_out, g_out.taken).id % g_out.size);
        ++g_out.taken;
        Letter *l = g_out.held[id];
        if (l == nullptr) continue;
        g_out.held[id] = nullptr;
        g_free[g_frees++] = id;
        if (l->owner != nullptr) --g_owned;
        letter_free(l);
    }
    while (g_queue != nullptr && g_frees != 0) {
        Letter *l = g_queue;
        g_queue = l->next;
        if (g_queue == nullptr) g_queue_end = &g_queue;
        --g_queued;
        put_out(l);
    }
}
// An interrupt for what has gone is wanted only if somebody waits for it; and then not for each,
// but when three quarters have. (As long as none has ever come, the next letter shows whether any do.)
bool out_matters() { return g_queue != nullptr || g_owned != 0 || (listens() && !g_called); }
void when_out() {
    const uint16_t under_way = static_cast<uint16_t>(g_out.given - g_out.taken);
    if (!out_matters() || under_way == 0) return g_out.call_never();
    g_out.call_at(static_cast<uint16_t>(g_out.taken + under_way * 3 / 4));
    asm volatile("dmb ish" ::: "memory");
}

} // namespace

const MisakaMail &misaka_mail_probe() {
    const PciAddr dev = underground_find(0x1af4, 0x1000, 0x1041);
    const VirtioPciCfg cfg = dev.valid ? underground_virtio_cfg(dev) : VirtioPciCfg{};
    if (!cfg.valid || cfg.device == 0) return g_mail;
    const uint64_t common = cfg.common;
    write8(common + kDeviceStatus, 0);
    for (uint32_t i = 0; i < 1000000 && read8(common + kDeviceStatus) != 0; ++i) {}
    write8(common + kDeviceStatus, kAcknowledge);
    write8(common + kDeviceStatus, kAcknowledge | kDriver);
    uint64_t offered = 0;
    for (uint32_t half = 0; half < 2; ++half) {
        write32(common + kDeviceFeatureSel, half);
        offered |= static_cast<uint64_t>(read32(common + kDeviceFeature)) << (32 * half);
    }
    if ((offered & kFeatVersion1) == 0) return g_mail;
    const uint64_t wanted = offered & (kFeatMac | kFeatEventIdx | kFeatVersion1);
    for (uint32_t half = 0; half < 2; ++half) {
        write32(common + kDriverFeatureSel, half);
        write32(common + kDriverFeature, static_cast<uint32_t>(wanted >> (32 * half)));
    }
    write8(common + kDeviceStatus, kAcknowledge | kDriver | kFeaturesOk);
    if ((read8(common + kDeviceStatus) & kFeaturesOk) == 0) return g_mail;
    g_event_idx = (wanted & kFeatEventIdx) != 0;
    if ((wanted & kFeatMac) != 0) for (uint32_t i = 0; i < 6; ++i) g_mail.mac[i] = read8(cfg.device + i);
    else { // it leaves the choice to us: one that is nobody else's
        const uint32_t r = net_random();
        g_mail.mac[0] = 0x52; g_mail.mac[1] = 0x54;
        for (uint32_t i = 0; i < 4; ++i) g_mail.mac[2 + i] = static_cast<uint8_t>(r >> (8 * i));
    }

    set_up(common, cfg, g_in);
    set_up(common, cfg, g_out);
    if (g_in.size == 0 || g_out.size == 0) return g_mail;
    for (uint32_t i = 0; i < g_out.size; ++i) g_free[g_frees++] = static_cast<uint16_t>(g_out.size - 1 - i);
    g_in.call_never(); // (not yet)
    g_out.call_never();
    write8(common + kDeviceStatus, kAcknowledge | kDriver | kFeaturesOk | kDriverOk);
    for (uint16_t id = 0; id < g_in.size; ++id) {
        Letter *l = letter_new(kLetterRoom);
        if (l == nullptr) break;
        give_empty(id, l);
    }
    tell(g_in);

    g_isr = cfg.isr;
    const uint32_t pin = underground_cfg_read8(dev, 0x3d);
    // (The board's four lines, which the slots take turns with: interrupts 35 to 38.)
    if (g_isr != 0 && pin >= 1 && pin <= 4) g_mail.line = 35 + (dev.dev + pin - 1) % 4;
    g_mail.in_ring = g_in.size;
    g_mail.out_ring = g_out.size;
    g_mail.present = true;
    return g_mail;
}

void misaka_mail_listen() {
    if (!g_mail.present || g_mail.line == 0) return;
    const PciAddr dev = underground_find(0x1af4, 0x1000, 0x1041);
    (void)read8(g_isr); // what it had to say until now
    underground_line(dev, true);
    aleister_register(g_mail.line, net_irq, nullptr, "virtio-net");
    aleister_enable(g_mail.line, 0x40);
    g_listens = true;
    g_in.call_at(g_in.taken);
}

const MisakaMail &misaka_mail_status() { return g_mail; }

bool misaka_mail_send(Letter *l) {
    if (!g_mail.present) {
        letter_free(l);
        return false;
    }
    if (g_frees == 0 || static_cast<uint16_t>(g_out.given - g_out.taken) > g_out.size / 2) reap();
    if (g_queue == nullptr && g_frees != 0) {
        put_out(l);
        return true;
    }
    if (g_queued >= kWaiting) {
        letter_free(l);
        return false;
    }
    l->next = nullptr;
    *g_queue_end = l;
    g_queue_end = &l->next;
    ++g_queued;
    return true;
}

void misaka_mail_ring() {
    if (!g_mail.present) return;
    if (out_matters()) {
        when_out();
        if (g_out.taken != g_out.back()) { // some have come back in the meantime
            reap();
            when_out();
        }
    }
    tell(g_out);
    tell(g_in);
}

Letter *misaka_mail_take() {
    if (!g_mail.present) return nullptr;
    for (;;) {
        if (g_in.taken == g_in.back()) {
            if (!listens()) return nullptr;
            g_in.call_at(g_in.taken);
            asm volatile("dmb ish" ::: "memory");
            if (g_in.taken == g_in.back()) return nullptr;
        }
        const Used u = used(g_in, g_in.taken);
        ++g_in.taken;
        const uint16_t id = static_cast<uint16_t>(u.id % g_in.size);
        Letter *l = g_in.held[id];
        if (l == nullptr) continue;
        Letter *fresh = u.len > kMailHead && u.len <= l->room - kLead ? letter_new(kLetterRoom) : nullptr;
        give_empty(id, fresh != nullptr ? fresh : l); // (nothing in it, or no memory: it goes back)
        if (fresh == nullptr) continue;
        l->next = nullptr;
        l->owner = nullptr;
        l->at = kLead + kMailHead;
        l->len = u.len - kMailHead;
        return l;
    }
}

bool misaka_mail_stirs() {
    if (!g_mail.present) return false;
    return g_in.taken != g_in.back() || ((g_queue != nullptr || g_owned != 0) && g_out.taken != g_out.back());
}
bool misaka_mail_calls() { return g_called && listens(); }

} // namespace index::drivers
