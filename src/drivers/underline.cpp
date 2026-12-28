#include "drivers/underline.hpp"

#include "arch/aarch64/cpu.hpp"
#include "drivers/aleister.hpp"
#include "drivers/underground.hpp"
#include "index/anti_skill.hpp"
#include "index/esper.hpp" // esper_goes_on()
#include "index/imaginary_number_district.hpp"
#include "index/mmio.hpp"
#include "index/system_scan.hpp"
#include "index/teleport.hpp"

namespace index::drivers {

namespace {

namespace district = index::imaginary_number_district;
using namespace index::mmio;
using Part = Errand::Part;

// ---- the queue (virtio 1.1, 2.6) ---------------------------------------------------
constexpr uint32_t kQueueMax = 256; // (what the device offers at the most, by default)
constexpr uint32_t kPage = 4096;
constexpr uint16_t kNext = 1, kToBeWritten = 2, kIndirect = 4;

struct Used {
    uint32_t id, len;
};
// Descriptors, what is given, and from the next page on what is back: in this order, one behind the
// other, because the old transport is told only where it begins.
alignas(kPage) uint8_t g_queue[3 * kPage];
Part *g_desc = nullptr;
uint16_t *g_given = nullptr;         // flags, idx, ring
volatile uint16_t *g_used = nullptr; // flags, idx, ring of Used
uint16_t g_size = 0, g_taken = 0;    // places; answers that have been looked at
uint16_t g_free = 0, g_first = 0;    // descriptors that are nobody's, chained by `next`
Errand *g_out[kQueueMax] = {};       // by their first descriptor
uint64_t g_bell = 0, g_calls_at = 0, g_isr = 0;

Underline g_disk;
AntiSkill g_desk;                       // for all of this
Errand *g_waits = nullptr, **g_waits_end = &g_waits; // in front of the queue
Errand *g_back = nullptr, **g_back_end = &g_back;    // their senders are to be told
uint32_t g_told = 0;                    // those sent and not back yet whose senders will be
uint32_t g_calls = 0;                   // and for so many of them it is to call
bool g_answers = false;                 // it has answered before

bool g_power_fails = false;             // the tests' power loss
uint64_t g_pieces = 0, g_pieces_left = 0;
uint32_t g_piece = 0;

// (Those that are looked at without the lock, too, are changed like this.)
template <typename T> void becomes(T &what, T value) { __atomic_store_n(&what, value, __ATOMIC_RELAXED); }

uint64_t phys(const volatile void *p) { return reinterpret_cast<uint64_t>(p) & ~kHighHalfBase; }
uint16_t answers() { return __atomic_load_n(&g_used[1], __ATOMIC_ACQUIRE); }
const volatile Used &answer(uint16_t n) { return reinterpret_cast<const volatile Used *>(&g_used[2])[n % g_size]; }
void ring() {
    if (g_disk.transport == UnderlineTransport::pci) write16(g_bell, 0);
    else write32(g_bell, 0);
}

// Is it to call when something is back? (Also as long as somebody has not been told of what is back already.)
void say_whether() { __atomic_store_n(&g_given[0], g_calls != 0 || g_back != nullptr ? 0 : 1, __ATOMIC_RELAXED); }

void lay_out(uint16_t size) {
    __builtin_memset(g_queue, 0, sizeof(g_queue));
    g_size = size;
    g_desc = reinterpret_cast<Part *>(g_queue);
    g_given = reinterpret_cast<uint16_t *>(g_queue + size * sizeof(Part));
    const uint32_t end = size * sizeof(Part) + 2 * (3u + size);
    g_used = reinterpret_cast<volatile uint16_t *>(g_queue + ((end + kPage - 1) & ~(kPage - 1)));
    for (uint16_t i = 0; i < size; ++i) g_desc[i].next = static_cast<uint16_t>(i + 1);
    g_free = size;
    g_first = g_taken = 0;
    g_given[0] = 1; // (no interrupts until somebody wants one)
}

// Gives `e` to the disk. False: there is no room.
bool give(Errand &e) {
    const uint32_t n = 1 + e.parts + 1;
    if (g_free < (g_disk.indirect ? 1 : n)) return false;
    const uint16_t first = g_first;
    if (g_disk.indirect) {
        g_first = g_desc[first].next;
        g_desc[first].address = phys(e.table);
        g_desc[first].bytes = n * static_cast<uint32_t>(sizeof(Part));
        g_desc[first].flags = kIndirect;
        --g_free;
    } else {
        uint16_t at = first;
        for (uint32_t i = 0; i < n; ++i, at = g_desc[at].next) {
            g_desc[at].address = e.table[i].address;
            g_desc[at].bytes = e.table[i].bytes;
            g_desc[at].flags = e.table[i].flags;
        }
        g_first = at;
        g_free = static_cast<uint16_t>(g_free - n);
    }
    g_out[first] = &e;
    say_whether();
    const uint16_t idx = g_given[1];
    g_given[2 + idx % g_size] = first;
    __atomic_store_n(&g_given[1], static_cast<uint16_t>(idx + 1), __ATOMIC_RELEASE);
    e.begun = scan_cycles();
    return true;
}

// What has come back; and what has waited for a place gets it. (Then say_whether().)
void collect() {
    bool more = false;
    while (g_taken != answers()) {
        const uint16_t first = static_cast<uint16_t>(answer(g_taken).id % g_size);
        becomes(g_taken, static_cast<uint16_t>(g_taken + 1));
        Errand *const e = g_out[first];
        if (e == nullptr) continue;
        g_out[first] = nullptr;
        uint16_t last = first;
        for (uint32_t n = g_disk.indirect ? 1 : 2 + e->parts; g_free++, --n != 0;) last = g_desc[last].next;
        g_desc[last].next = g_first;
        g_first = first;
        g_answers = true;
        e->ok = e->answer == 0;
        if (e->what != Haul::flush) scan_disk(e->what == Haul::write, e->sectors(), scan_cycles() - e->begun);
        if (e->done == nullptr) {
            __atomic_store_n(&e->back, 1, __ATOMIC_RELEASE); // (from now on it is not ours any more)
            continue;
        }
        becomes(g_told, g_told - 1);
        g_calls -= e->calls;
        e->next = nullptr;
        becomes(*g_back_end, e);
        g_back_end = &e->next;
    }
    while (g_waits != nullptr && give(*g_waits)) {
        g_waits = g_waits->next;
        if (g_waits == nullptr) g_waits_end = &g_waits;
        more = true;
    }
    if (more) ring();
}
// The same for whoever can tell the senders: these are for him to tell.
Errand *takes_back() {
    collect();
    Errand *const e = g_back;
    becomes(g_back, static_cast<Errand *>(nullptr));
    g_back_end = &g_back;
    say_whether();
    return e;
}
void tells(Errand *e) {
    while (e != nullptr) {
        Errand *const next = e->next; // (with that it is somebody else's)
        e->done(*e);
        e = next;
    }
}
// (Either the disk sees now that it is to call, or its answer is seen here: virtio 1.1, 2.6.8.)
bool has_answered() {
    arch::dmb_ish();
    return answers() != g_taken;
}

// ---- the tests' power loss ----------------------------------------------------------
[[noreturn]] void dark() {
    while (g_free != g_size || g_waits != nullptr) { // what was sent before gets there
        collect();
        ring();
    }
    district::write("\n[JohannsPen] CRASH-INJECT: simulated power loss after ");
    district::dec(g_pieces);
    district::writeln(" device write(s)");
    // This CPU never returns, and it has the lock: nothing reaches the disk from here on.
    asm volatile("msr daifset, #0xf");
    for (;;) asm volatile("wfi");
}
// How much of `e` gets there? False: nothing.
bool power_for(Errand &e) {
    uint64_t n = e.sectors() / g_piece;
    if (n <= g_pieces_left) {
        g_pieces += n;
        g_pieces_left -= n;
        return true;
    }
    n = g_pieces_left;
    g_pieces += n;
    g_pieces_left = 0;
    if (n == 0) return false;
    uint32_t bytes = static_cast<uint32_t>(n) * g_piece * kUnderlineSectorSize, i = 0;
    for (; bytes > e.table[1 + i].bytes; ++i) bytes -= e.table[1 + i].bytes;
    e.table[1 + i].bytes = bytes;
    e.parts = i + 1;
    return true;
}

void finish_table(Errand &e) {
    e.head.type = static_cast<uint32_t>(e.what);
    e.head.reserved = 0;
    e.head.sector = e.sector;
    e.answer = 0xff;
    e.table[0] = {phys(&e.head), sizeof(e.head), kNext, 1};
    const uint16_t way = e.what == Haul::read ? kToBeWritten | kNext : kNext;
    for (uint32_t i = 1; i <= e.parts; ++i) {
        e.table[i].flags = way;
        e.table[i].next = static_cast<uint16_t>(i + 1);
    }
    e.table[1 + e.parts] = {phys(&e.answer), 1, kToBeWritten, 0};
}

// ---- the two transports ---------------------------------------------------------------
constexpr uint8_t kAcknowledge = 1, kDriver = 2, kDriverOk = 4, kFeaturesOk = 8;
constexpr uint64_t kSegMax = 1ull << 2, kFlush = 1ull << 9, kFeatIndirect = 1ull << 28, kVersion1 = 1ull << 32;
constexpr uint64_t kWanted = kSegMax | kFlush | kFeatIndirect | kVersion1;

uint16_t size_of(uint32_t offered) { // a power of two
    uint32_t n = kQueueMax;
    while (n > offered) n /= 2;
    return static_cast<uint16_t>(n);
}
void settled(uint64_t features, uint32_t seg_max) {
    g_disk.keeps = (features & kFlush) != 0;
    g_disk.indirect = (features & kFeatIndirect) != 0;
    uint32_t parts = g_disk.indirect ? kErrandParts : g_size - 2u;
    if ((features & kSegMax) != 0 && seg_max != 0 && seg_max < parts) parts = seg_max;
    g_disk.parts = parts < kErrandParts ? parts : kErrandParts;
    g_disk.queue = g_size;
    g_disk.present = true;
}

// virtio-mmio (4.2), the old register layout too.
constexpr uint64_t kMmioBase = 0x0a000000, kMmioStride = 0x200;
constexpr uint32_t kMmioPlaces = 32, kMmioLine = 48; // the board's interrupt of the first place
constexpr uint64_t kMagicValue = 0x000, kVersion = 0x004, kDeviceId = 0x008, kDeviceFeatures = 0x010, kDeviceFeaturesSel = 0x014,
                   kDriverFeatures = 0x020, kDriverFeaturesSel = 0x024, kGuestPageSize = 0x028, kQueueSel = 0x030,
                   kQueueNumMax = 0x034, kQueueNum = 0x038, kQueueAlign = 0x03c, kQueuePfn = 0x040, kQueueReady = 0x044,
                   kQueueNotify = 0x050, kInterruptStatus = 0x060, kInterruptAck = 0x064, kStatus = 0x070, kQueueDescLow = 0x080,
                   kQueueDriverLow = 0x090, kQueueDeviceLow = 0x0a0, kConfig = 0x100;

bool set_up_mmio(uint64_t base, bool old) {
    write32(base + kStatus, 0);
    write32(base + kStatus, kAcknowledge);
    write32(base + kStatus, kAcknowledge | kDriver);
    uint64_t features = 0;
    for (uint32_t half = 0; half < (old ? 1 : 2); ++half) {
        write32(base + kDeviceFeaturesSel, half);
        features |= static_cast<uint64_t>(read32(base + kDeviceFeatures)) << (32 * half);
    }
    features &= kWanted;
    if (!old && (features & kVersion1) == 0) return false;
    for (uint32_t half = 0; half < (old ? 1 : 2); ++half) {
        write32(base + kDriverFeaturesSel, half);
        write32(base + kDriverFeatures, static_cast<uint32_t>(features >> (32 * half)));
    }
    uint32_t status = kAcknowledge | kDriver;
    if (old) {
        write32(base + kGuestPageSize, kPage);
    } else {
        write32(base + kStatus, status |= kFeaturesOk);
        if ((read32(base + kStatus) & kFeaturesOk) == 0) return false;
    }
    write32(base + kQueueSel, 0);
    const uint32_t offered = read32(base + kQueueNumMax);
    if (offered < 4) return false;
    lay_out(size_of(offered));
    write32(base + kQueueNum, g_size);
    if (old) {
        write32(base + kQueueAlign, kPage);
        write32(base + kQueuePfn, static_cast<uint32_t>(phys(g_queue) / kPage));
    } else {
        const auto address = [&](uint64_t at, const volatile void *p) {
            write32(base + at, static_cast<uint32_t>(phys(p)));
            write32(base + at + 4, static_cast<uint32_t>(phys(p) >> 32));
        };
        address(kQueueDescLow, g_desc);
        address(kQueueDriverLow, g_given);
        address(kQueueDeviceLow, g_used);
        write32(base + kQueueReady, 1);
    }
    write32(base + kStatus, status | kDriverOk);
    g_disk.transport = UnderlineTransport::mmio;
    g_disk.capacity_sectors = read32(base + kConfig) | static_cast<uint64_t>(read32(base + kConfig + 4)) << 32;
    g_bell = base + kQueueNotify;
    g_calls_at = base;
    settled(features, read32(base + kConfig + 12));
    return true;
}

// virtio-pci (4.1), its common configuration (4.1.4.3).
constexpr uint64_t kDeviceFeatureSel = 0x00, kDeviceFeature = 0x04, kDriverFeatureSel = 0x08, kDriverFeature = 0x0c,
                   kDeviceStatus = 0x14, kQueueSelect = 0x16, kQueueSize = 0x18, kQueueEnable = 0x1c,
                   kQueueNotifyOff = 0x1e, kQueueDesc = 0x20, kQueueDriver = 0x28, kQueueDevice = 0x30;
PciAddr g_place;

bool set_up_pci() {
    g_place = underground_find(0x1af4, 0x1001, 0x1042);
    const VirtioPciCfg cfg = g_place.valid ? underground_virtio_cfg(g_place) : VirtioPciCfg{};
    if (!cfg.valid) return false;
    const uint64_t common = cfg.common;
    write8(common + kDeviceStatus, 0);
    for (uint32_t i = 0; i < 1000000 && read8(common + kDeviceStatus) != 0; ++i) {}
    write8(common + kDeviceStatus, kAcknowledge);
    write8(common + kDeviceStatus, kAcknowledge | kDriver);
    uint64_t features = 0;
    for (uint32_t half = 0; half < 2; ++half) {
        write32(common + kDeviceFeatureSel, half);
        features |= static_cast<uint64_t>(read32(common + kDeviceFeature)) << (32 * half);
    }
    features &= kWanted;
    if ((features & kVersion1) == 0) return false;
    for (uint32_t half = 0; half < 2; ++half) {
        write32(common + kDriverFeatureSel, half);
        write32(common + kDriverFeature, static_cast<uint32_t>(features >> (32 * half)));
    }
    write8(common + kDeviceStatus, kAcknowledge | kDriver | kFeaturesOk);
    if ((read8(common + kDeviceStatus) & kFeaturesOk) == 0) return false;

    write16(common + kQueueSelect, 0);
    const uint16_t offered = read16(common + kQueueSize);
    if (offered < 4) return false;
    lay_out(size_of(offered));
    write16(common + kQueueSize, g_size);
    const auto address = [&](uint64_t at, const volatile void *p) {
        write32(common + at, static_cast<uint32_t>(phys(p)));
        write32(common + at + 4, static_cast<uint32_t>(phys(p) >> 32));
    };
    address(kQueueDesc, g_desc);
    address(kQueueDriver, g_given);
    address(kQueueDevice, g_used);
    g_bell = cfg.notify + static_cast<uint64_t>(read16(common + kQueueNotifyOff)) * cfg.notify_mult;
    write16(common + kQueueEnable, 1);
    write8(common + kDeviceStatus, kAcknowledge | kDriver | kFeaturesOk | kDriverOk);
    g_disk.transport = UnderlineTransport::pci;
    if (cfg.device != 0) g_disk.capacity_sectors = read32(cfg.device) | static_cast<uint64_t>(read32(cfg.device + 4)) << 32;
    g_isr = cfg.isr;
    settled(features, cfg.device != 0 ? read32(cfg.device + 12) : 0);
    return true;
}

// The line is a level, and asking what it is about lowers it. What there is to do is done behind the
// interrupt (underline_finish()).
bool on_call(void *) {
    if (g_disk.transport == UnderlineTransport::pci) return read8(g_isr) != 0;
    const uint32_t what = read32(g_calls_at + kInterruptStatus);
    if (what != 0) write32(g_calls_at + kInterruptAck, what);
    return what != 0;
}

} // namespace

bool Errand::add(const volatile void *bytes, uint32_t n) {
    const uint64_t at = phys(bytes);
    if (parts != 0 && table[parts].address + table[parts].bytes == at) {
        table[parts].bytes += n;
        return true;
    }
    if (parts >= g_disk.parts) return false;
    table[++parts] = {at, n, 0, 0};
    return true;
}
uint32_t Errand::sectors() const {
    uint32_t n = 0;
    for (uint32_t i = 1; i <= parts; ++i) n += table[i].bytes;
    return n / kUnderlineSectorSize;
}

const Underline &underline_status() { return g_disk; }

const Underline &underline_probe() {
    g_disk = Underline{};
    for (uint32_t i = 0; i < kMmioPlaces; ++i) {
        const uint64_t base = kMmioBase + i * kMmioStride;
        if (read32(base + kMagicValue) != 0x74726976 || read32(base + kDeviceId) != 2) continue; // "virt", a disk
        if (set_up_mmio(base, read32(base + kVersion) == 1)) {
            g_disk.line = kMmioLine + i;
            return g_disk;
        }
    }
    if (set_up_pci()) {
        const uint32_t pin = underground_cfg_read8(g_place, 0x3d);
        // (The board's four lines, which the slots take turns with: interrupts 35 to 38.)
        if (g_isr != 0 && pin >= 1 && pin <= 4) g_disk.line = 35 + (g_place.dev + pin - 1) % 4;
    }
    return g_disk;
}

void underline_listen() {
    if (!g_disk.present || g_disk.line == 0) return;
    (void)on_call(nullptr); // what it had to say until now
    if (g_disk.transport == UnderlineTransport::pci) underground_line(g_place, true);
    aleister_register(g_disk.line, on_call, nullptr, "virtio-blk");
    aleister_enable(g_disk.line, 0x40);
}

void underline_send(Errand &e) {
    if (e.what == Haul::read) scan_asks(e.sectors());
    finish_table(e);
    e.next = nullptr;
    __atomic_store_n(&e.back, 0, __ATOMIC_RELAXED);
    const uint64_t flags = anti_skill_lock_irqsave(g_desk);
    const bool dies = g_power_fails && e.what == Haul::write && g_pieces_left < e.sectors() / g_piece;
    const bool goes = !g_power_fails || e.what != Haul::write || power_for(e);
    if (dies && goes) finish_table(e);
    if (goes) {
        if (e.done != nullptr) {
            becomes(g_told, g_told + 1);
            g_calls += e.calls;
        }
        if (g_waits != nullptr || !give(e)) {
            // (Those who have the places may be some for which it does not call, and they may be back. Their senders cannot be told
            // here, whoever sends may have any lock: for that it calls with the next one.)
            *g_waits_end = &e;
            g_waits_end = &e.next;
            for (say_whether(); has_answered(); say_whether()) collect();
        }
        ring();
    }
    if (dies) dark();
    anti_skill_unlock_irqrestore(g_desk, flags);
}

// Whoever waits looks into the memory where the answers come, and rings again now and then: on Apple's
// hypervisor a CPU that never leaves the guest keeps the thread waiting that brings them.
constexpr uint64_t kPatience = 200000000; // looks; then it is said that we wait
void underline_round(uint64_t &looks) {
    if (looks == 0) esper_goes_on(); // (whom this call has woken does not wait for the disk)
    if (answers() != __atomic_load_n(&g_taken, __ATOMIC_RELAXED) || __atomic_load_n(&g_back, __ATOMIC_RELAXED) != nullptr) {
        const uint64_t flags = anti_skill_lock_irqsave(g_desk);
        Errand *const e = takes_back();
        anti_skill_unlock_irqrestore(g_desk, flags);
        tells(e);
    } else if (looks % 256 == 255) {
        ring();
    }
    if (++looks % kPatience == 0) district::write("[UNDERLINE] the disk has not answered yet\n");
}
bool underline_wait(Errand &e) {
    for (uint64_t looks = 0; __atomic_load_n(&e.back, __ATOMIC_ACQUIRE) == 0; underline_round(looks))
        if (looks >= kPatience - 1 && !g_answers) return false; // it never has: there is no such disk
    return e.ok;
}

bool underline_calls(const Errand &e) {
    const uint64_t flags = anti_skill_lock_irqsave(g_desk);
    bool out = false;
    for (uint32_t i = 0; i < g_size && !out; ++i) {
        if (g_out[i] != &e) continue;
        out = true;
        if (!g_out[i]->calls && g_out[i]->done != nullptr) ++g_calls;
        g_out[i]->calls = true;
    }
    for (Errand *w = g_waits; w != nullptr && !out; w = w->next) {
        if (w != &e) continue;
        out = true;
        if (!w->calls && w->done != nullptr) ++g_calls;
        w->calls = true;
    }
    say_whether();
    out = out && !has_answered();
    anti_skill_unlock_irqrestore(g_desk, flags);
    return !out;
}

bool underline_stirs() {
    if (__atomic_load_n(&g_back, __ATOMIC_RELAXED) != nullptr) return true;
    return __atomic_load_n(&g_told, __ATOMIC_RELAXED) != 0 && answers() != __atomic_load_n(&g_taken, __ATOMIC_RELAXED);
}

void underline_finish() {
    for (uint32_t round = 0; round < 8 && underline_stirs(); ++round) {
        const uint64_t flags = anti_skill_lock_irqsave(g_desk);
        Errand *const e = takes_back();
        anti_skill_unlock_irqrestore(g_desk, flags);
        tells(e);
    }
}

static bool one(Haul what, uint64_t sector, const void *buffer, uint32_t bytes) {
    if (!g_disk.present) return false;
    Errand e;
    e.what = what;
    e.sector = sector;
    e.add(buffer, bytes);
    underline_send(e);
    return underline_wait(e);
}
bool underline_read(const Underline &, uint64_t sector, void *buffer, uint32_t bytes) { return one(Haul::read, sector, buffer, bytes); }
bool underline_write(const Underline &, uint64_t sector, const void *buffer, uint32_t bytes) {
    return one(Haul::write, sector, buffer, bytes);
}

void underline_lose_power(uint64_t pieces, uint32_t sectors) {
    const uint64_t flags = anti_skill_lock_irqsave(g_desk);
    g_power_fails = true;
    g_pieces = 0;
    g_pieces_left = pieces;
    g_piece = sectors;
    anti_skill_unlock_irqrestore(g_desk, flags);
}
void underline_keep_power() { g_power_fails = false; }
uint64_t underline_pieces() { return g_pieces; }

} // namespace index::drivers
