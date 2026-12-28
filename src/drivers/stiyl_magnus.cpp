#include "drivers/stiyl_magnus.hpp"

#include "index/imaginary_number_district.hpp"
#include "index/mmio.hpp"
#include "index/teleport.hpp"

namespace index::drivers {

namespace {

using index::mmio::read32;
using index::mmio::write32;

// virtio-mmio bus (shared with Underline / MisakaMail). 32 transport slots,
// each 0x200 bytes, at MMIO base 0xa000000 on QEMU's `virt` machine.
constexpr uint64_t kMmioBase = 0x0a000000;
constexpr uint64_t kMmioStride = 0x200;
constexpr uint32_t kMmioSlots = 32;
constexpr uint32_t kMagic = 0x74726976; // "virt"
constexpr uint32_t kDeviceId9p = 9;

// virtio-mmio register offsets (legacy + modern transports).
constexpr uint64_t kMagicValue = 0x000;
constexpr uint64_t kVersion = 0x004;
constexpr uint64_t kDeviceId = 0x008;
constexpr uint64_t kDriverFeaturesSel = 0x024;
constexpr uint64_t kDriverFeatures = 0x020;
constexpr uint64_t kGuestPageSize = 0x028; // legacy only
constexpr uint64_t kQueueSel = 0x030;
constexpr uint64_t kQueueNumMax = 0x034;
constexpr uint64_t kQueueNum = 0x038;
constexpr uint64_t kQueueAlign = 0x03c; // legacy
constexpr uint64_t kQueuePfn = 0x040;   // legacy
constexpr uint64_t kQueueReady = 0x044; // modern
constexpr uint64_t kQueueNotify = 0x050;
constexpr uint64_t kStatus = 0x070;
constexpr uint64_t kQueueDescLow = 0x080;   // modern
constexpr uint64_t kQueueDescHigh = 0x084;
constexpr uint64_t kQueueDriverLow = 0x090;
constexpr uint64_t kQueueDriverHigh = 0x094;
constexpr uint64_t kQueueDeviceLow = 0x0a0;
constexpr uint64_t kQueueDeviceHigh = 0x0a4;
[[maybe_unused]] constexpr uint64_t kConfig = 0x100;

constexpr uint32_t kStatusAck = 1;
constexpr uint32_t kStatusDriver = 2;
constexpr uint32_t kStatusDriverOk = 4;
constexpr uint32_t kStatusFeaturesOk = 8;

constexpr uint16_t kDescNext = 1;
constexpr uint16_t kDescWrite = 2; // device writes (i.e. guest reads) this desc

constexpr uint32_t kQueueSize = 8;
constexpr uint32_t kQueueAlignBytes = 4096;

struct virtq_desc {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
};
struct virtq_avail {
    uint16_t flags;
    uint16_t idx;
    uint16_t ring[kQueueSize];
    uint16_t used_event;
};
struct virtq_used_elem { uint32_t id; uint32_t len; };
struct virtq_used {
    uint16_t flags;
    uint16_t idx;
    virtq_used_elem ring[kQueueSize];
    uint16_t avail_event;
};

alignas(4096) uint8_t g_queue[2 * kQueueAlignBytes];
virtq_desc *const g_desc = reinterpret_cast<virtq_desc *>(g_queue);
virtq_avail *const g_avail =
    reinterpret_cast<virtq_avail *>(g_queue + sizeof(virtq_desc) * kQueueSize);
virtq_used *const g_used = reinterpret_cast<virtq_used *>(g_queue + kQueueAlignBytes);
uint16_t g_last_used = 0;

// 9P message buffers (request out, reply in). 8 KiB each holds a full Tread
// reply at the negotiated msize without spilling.
constexpr uint32_t kBufSize = 8192;
alignas(8) uint8_t g_tx[kBufSize];
alignas(8) uint8_t g_rx[kBufSize];

StiylMagnus g_dev;

uint64_t phys(const volatile void *p) {
    return reinterpret_cast<uint64_t>(p) & ~index::kHighHalfBase;
}

void zero(void *p, uint32_t n) {
    auto *b = static_cast<uint8_t *>(p);
    for (uint32_t i = 0; i < n; ++i) b[i] = 0;
}

bool setup_legacy(uint64_t base) {
    write32(base + kStatus, 0);
    write32(base + kStatus, kStatusAck);
    write32(base + kStatus, kStatusAck | kStatusDriver);
    write32(base + kDriverFeaturesSel, 0);
    write32(base + kDriverFeatures, 0);
    write32(base + kGuestPageSize, kQueueAlignBytes);
    write32(base + kQueueSel, 0);
    if (read32(base + kQueueNumMax) < kQueueSize) return false;
    write32(base + kQueueNum, kQueueSize);
    write32(base + kQueueAlign, kQueueAlignBytes);
    write32(base + kQueuePfn, static_cast<uint32_t>(phys(g_queue) / kQueueAlignBytes));
    write32(base + kStatus, kStatusAck | kStatusDriver | kStatusDriverOk);
    return true;
}

bool setup_modern(uint64_t base) {
    write32(base + kStatus, 0);
    write32(base + kStatus, kStatusAck);
    write32(base + kStatus, kStatusAck | kStatusDriver);
    write32(base + kDriverFeaturesSel, 1);
    write32(base + kDriverFeatures, 1u); // VIRTIO_F_VERSION_1 (bit 32)
    write32(base + kDriverFeaturesSel, 0);
    write32(base + kDriverFeatures, 0u);
    write32(base + kStatus, kStatusAck | kStatusDriver | kStatusFeaturesOk);
    if ((read32(base + kStatus) & kStatusFeaturesOk) == 0) return false;
    write32(base + kQueueSel, 0);
    if (read32(base + kQueueNumMax) < kQueueSize) return false;
    write32(base + kQueueNum, kQueueSize);
    write32(base + kQueueDescLow, static_cast<uint32_t>(phys(g_desc)));
    write32(base + kQueueDescHigh, static_cast<uint32_t>(phys(g_desc) >> 32));
    write32(base + kQueueDriverLow, static_cast<uint32_t>(phys(g_avail)));
    write32(base + kQueueDriverHigh, static_cast<uint32_t>(phys(g_avail) >> 32));
    write32(base + kQueueDeviceLow, static_cast<uint32_t>(phys(g_used)));
    write32(base + kQueueDeviceHigh, static_cast<uint32_t>(phys(g_used) >> 32));
    write32(base + kQueueReady, 1);
    write32(base + kStatus, kStatusAck | kStatusDriver | kStatusFeaturesOk | kStatusDriverOk);
    return true;
}

// Submit a 9P request: txlen bytes from g_tx, expect reply written into g_rx up to rxcap bytes. Returns the length of
// the reply. It is waited for, however long the host takes: until it comes g_rx is the host's, and a request that is given
// up has its answer taken for that of the next. (Only a device that has never answered is not waited for.)
uint32_t txn(uint32_t txlen, uint32_t rxcap) {
    g_desc[0].addr = phys(g_tx);
    g_desc[0].len = txlen;
    g_desc[0].flags = kDescNext;
    g_desc[0].next = 1;
    g_desc[1].addr = phys(g_rx);
    g_desc[1].len = rxcap;
    g_desc[1].flags = kDescWrite;
    g_desc[1].next = 0;

    g_avail->ring[g_avail->idx % kQueueSize] = 0;
    asm volatile("dsb sy" ::: "memory");
    g_avail->idx = g_avail->idx + 1;
    asm volatile("dsb sy" ::: "memory");

    write32(g_dev.notify_addr, 0);

    static bool answers = false; // it has answered before
    for (uint64_t spin = 0;; ++spin) {
        if (spin == 200000000ULL) {
            if (!answers) return 0;
            index::imaginary_number_district::write("[StiylMagnus] the host has not answered yet\n");
            spin = 0;
        }
        if (*static_cast<volatile uint16_t *>(&g_used->idx) == g_last_used) continue;
        asm volatile("dsb sy" ::: "memory");
        const uint16_t slot = (g_used->idx - 1) % kQueueSize;
        const uint32_t rlen = g_used->ring[slot].len; // (as the device says: no more than there is room for)
        g_last_used = g_used->idx;
        asm volatile("dsb sy" ::: "memory");
        answers = true;
        return rlen < rxcap ? rlen : rxcap;
    }
}

// --- 9P2000.L message construction helpers. ---------------------------------
// Wire format: little-endian u8/u16/u32/u64 + (u16 len, char[len]) strings.

void wr16(uint32_t &o, uint16_t v) { g_tx[o++] = v & 0xff; g_tx[o++] = v >> 8; }
void wr32(uint32_t &o, uint32_t v) { wr16(o, v); wr16(o, v >> 16); }
void wr64(uint32_t &o, uint64_t v) { wr32(o, static_cast<uint32_t>(v));
                                     wr32(o, static_cast<uint32_t>(v >> 32)); }
void wrname(uint32_t &o, const char *s, uint32_t n) {
    wr16(o, static_cast<uint16_t>(n));
    __builtin_memcpy(g_tx + o, s, n);
    o += n;
}
void wrstr(uint32_t &o, const char *s) {
    uint32_t n = 0;
    while (s[n]) ++n;
    wrname(o, s, n);
}
void wrhdr(uint32_t txlen, uint8_t type, uint16_t tag) {
    g_tx[0] = txlen & 0xff;
    g_tx[1] = (txlen >> 8) & 0xff;
    g_tx[2] = (txlen >> 16) & 0xff;
    g_tx[3] = (txlen >> 24) & 0xff;
    g_tx[4] = type;
    g_tx[5] = tag & 0xff;
    g_tx[6] = tag >> 8;
}
void wrtime(uint32_t &o, const LateranTime &t) {
    wr64(o, static_cast<uint64_t>(t.seconds));
    wr64(o, t.nanos);
}
uint8_t  rd8(uint32_t &o)  { return g_rx[o++]; }
uint16_t rd16(uint32_t &o) { uint16_t a = g_rx[o++]; a |= uint16_t(g_rx[o++]) << 8; return a; }
uint32_t rd32(uint32_t &o) { uint32_t a = rd16(o); a |= uint32_t(rd16(o)) << 16; return a; }
uint64_t rd64(uint32_t &o) { uint64_t a = rd32(o); a |= uint64_t(rd32(o)) << 32; return a; }

LateranTime rdtime(uint32_t &o) {
    const uint64_t seconds = rd64(o);
    return {static_cast<int64_t>(seconds), static_cast<uint32_t>(rd64(o))};
}

constexpr uint8_t kRlerror = 7;
// (What answers a request has the number behind its own.)
constexpr uint8_t kTlopen = 12, kTlcreate = 14, kTsymlink = 16, kTreadlink = 22, kTgetattr = 24, kTsetattr = 26,
                  kTreaddir = 40, kTlink = 70, kTmkdir = 72, kTrenameat = 74, kTversion = 100, kTattach = 104,
                  kTwalk = 110, kTread = 116, kTwrite = 118, kTclunk = 120, kTremove = 122;

// What went wrong last: as the host says it, in Linux's numbers.
uint32_t g_error = 0;

// Sends the request whose body has been put into g_tx up to `o`. True: its answer has come, with at least `least` bytes
// behind its head; `*r` bytes altogether.
bool ask(uint32_t o, uint8_t type, uint32_t least, uint32_t *r) {
    wrhdr(o, type, 1);
    *r = txn(o, kBufSize);
    if (*r >= 7 + least && g_rx[4] == type + 1) return true;
    uint32_t at = 7;
    g_error = *r >= 11 && g_rx[4] == kRlerror ? rd32(at) : 0;
    if (g_error == 0 || g_error > 4095) g_error = 5; // EIO
    return false;
}

// How the last request went, or the way to where it was to go.
Outcome how(bool good) { return {good ? 0 : -static_cast<int64_t>(g_error)}; }

// L_OPEN flags subset we use (Linux open(2) flags forwarded over 9P2000.L).
constexpr uint32_t kLOpenRdonly = 0;
constexpr uint32_t kLOpenWronly = 1;
constexpr uint32_t kLOpenCreat  = 0x40;
constexpr uint32_t kLOpenExcl   = 0x80;
constexpr uint32_t kLOpenTrunc  = 0x200;

// What Tsetattr is to change (Linux struct iattr).
constexpr uint32_t kSetMode = 1, kSetUid = 2, kSetGid = 4, kSetSize = 8, kSetAtime = 0x10, kSetMtime = 0x20,
                   kSetAtimeTo = 0x80, kSetMtimeTo = 0x100;
// 9P2000.L getattr request mask (we want size + mode + nlink + ...).
constexpr uint64_t kGetattrBasic = 0x000007ffULL;

// The root stays open as fid 1. Everything else is walked to from there for one call, and let go of at its end.
constexpr uint32_t kRootFid    = 1;
constexpr uint32_t kScratchFid = 2;
constexpr uint32_t kOtherFid   = 3;

// Negotiate 9P2000.L and request msize. Sets g_dev.msize on success.
bool do_version() {
    uint32_t o = 7;
    wr32(o, kBufSize);                // requested msize
    wrstr(o, "9P2000.L");
    wrhdr(o, kTversion, 0xffff);
    const uint32_t r = txn(o, kBufSize);
    if (r < 7) return false;
    if (g_rx[4] != kTversion + 1) return false;
    uint32_t ro = 7;
    const uint32_t msize = rd32(ro);
    const uint16_t vlen = rd16(ro);
    // Reject anything that isn't 9P2000.L (or a prefix match, which means the
    // server downgraded -- we don't support that yet).
    if (vlen < 8) return false;
    static const char want[] = "9P2000.L";
    for (uint32_t i = 0; i < 8; ++i) {
        if (g_rx[ro + i] != static_cast<uint8_t>(want[i])) return false;
    }
    // Clamp the server's negotiated msize to our actual transport buffer: a
    // (malicious/buggy) 9P server could reply with msize > kBufSize, and msize
    // bounds later request/response framing into the fixed g_tx/g_rx[kBufSize].
    // Real 9P clients clamp to their own buffer the same way (RX writes are also
    // virtq-descriptor-bounded, but don't rely on that alone).
    g_dev.msize = (msize < kBufSize) ? msize : kBufSize;
    return msize >= 4096; // (what most_bytes() is reckoned with; Linux wants as much)
}

// Attach to the host's exported root (mount_tag in QEMU -virtfs / fsdev).
// `afid` = NOFID (0xffffffff) since we don't authenticate.
bool do_attach() {
    uint32_t o = 7;
    wr32(o, kRootFid);                // fid
    wr32(o, 0xffffffffu);             // afid (NOFID -- no auth)
    wrstr(o, "crowley");              // uname
    wrstr(o, "");                     // aname (root of export)
    wr32(o, 0);                       // n_uname (uid, 0 = crowley/root)
    wrhdr(o, kTattach, 1);
    const uint32_t r = txn(o, kBufSize);
    if (r < 7 || g_rx[4] != kTattach + 1) return false;
    g_dev.root_fid = kRootFid;
    return true;
}

void do_clunk(uint32_t fid) {
    uint32_t o = 7;
    wr32(o, fid);
    wrhdr(o, kTclunk, 1);
    (void)txn(o, kBufSize);
}

// Leads `fid` from the root to `path`. One request has room for 16 names, so there may be several. True: it is there,
// and has to be let go of with do_clunk().
bool do_walk(const char *path, uint32_t fid) {
    const char *p = path;
    bool begun = false;
    do {
        uint32_t o = 7, count = 0, r = 0;
        wr32(o, begun ? fid : kRootFid);
        wr32(o, fid);
        const uint32_t how_many = o;
        wr16(o, 0);
        for (; count < 16; ++count) {
            while (*p == '/') ++p;
            const char *const name = p;
            while (*p != 0 && *p != '/') ++p;
            if (p == name) break;
            wrname(o, name, static_cast<uint32_t>(p - name));
        }
        while (*p == '/') ++p;
        g_tx[how_many] = static_cast<uint8_t>(count);
        // The answer has one entry for each step that was made: when that is not all of them, `fid` is where it was.
        uint32_t at = 7;
        if (!ask(o, kTwalk, 2, &r) || rd16(at) != count) {
            if (at != 7) g_error = 2; // ENOENT
            if (begun) do_clunk(fid);
            return false;
        }
        begun = true;
    } while (*p != 0);
    return true;
}

// The way to something for as long as this lives.
struct There {
    uint32_t fid;
    bool ok;
    explicit There(const char *path, uint32_t f = kScratchFid) : fid(f), ok(g_dev.present && path != nullptr && do_walk(path, f)) {}
    ~There() { if (ok) do_clunk(fid); }
    There(const There &) = delete;
    There &operator=(const There &) = delete;
};

// The directory that `path` is in, and its last name. (Every path is in one, and a root has no name.)
struct Parent {
    char dir[kLateranPath];
    const char *leaf;
    explicit Parent(const char *path) : leaf(path) {
        uint32_t n = 0;
        for (; path[n] != 0 && n + 1 < sizeof(dir); ++n) dir[n] = path[n];
        dir[n] = 0;
        for (uint32_t i = 0; i < n; ++i)
            if (dir[i] == '/') leaf = path + i + 1;
        dir[leaf - path] = 0;
    }
};

// The host's number for a file, in the 32 bits there are for one here (0 is none).
uint32_t number_from(uint64_t path) {
    const uint32_t n = static_cast<uint32_t>(path ^ path >> 32);
    return n != 0 ? n : 1;
}

bool do_getattr(uint32_t fid, LateranEntry *out) {
    uint32_t o = 7, r = 0;
    wr32(o, fid);
    wr64(o, kGetattrBasic);
    if (!ask(o, kTgetattr, 121, &r)) return false;
    uint32_t at = 7 + 8 + 5; // (which of all this is valid, and the kind and version of the file)
    *out = LateranEntry{};
    out->ino = number_from(rd64(at)); // (0 for all of them made any two files of the host's the same one to `cp`)
    out->mode = rd32(at);
    out->uid = rd32(at);
    out->gid = rd32(at);
    out->nlink = static_cast<uint32_t>(rd64(at));
    at += 8; // st_rdev
    out->size = rd64(at);
    at += 8; // st_blksize
    out->blocks512 = rd64(at);
    out->atime = rdtime(at);
    out->mtime = rdtime(at);
    out->ctime = rdtime(at);
    out->is_dir = (out->mode & kTypeMask) == kTypeDir;
    return true;
}

bool do_lopen(uint32_t fid, uint32_t flags) {
    uint32_t o = 7, r = 0;
    wr32(o, fid);
    wr32(o, flags);
    return ask(o, kTlopen, 0, &r);
}

// How many bytes go into one request beside what is around them.
uint32_t most_bytes() { return g_dev.msize - 24; }

// [offset, offset + len) of an open file. How much of it there was; -1: nothing could be read.
int64_t do_read(uint32_t fid, uint64_t offset, char *buf, uint32_t len) {
    uint32_t done = 0;
    while (done < len) {
        const uint32_t want = len - done < most_bytes() ? len - done : most_bytes();
        uint32_t o = 7, r = 0;
        wr32(o, fid);
        wr64(o, offset + done);
        wr32(o, want);
        if (!ask(o, kTread, 4, &r)) return done != 0 ? static_cast<int64_t>(done) : -1;
        uint32_t at = 7;
        uint32_t got = rd32(at);
        if (got > r - at) got = r - at; // (no more than has come, whatever it says)
        if (got > want) got = want;
        __builtin_memcpy(buf + done, g_rx + at, got);
        done += got;
        if (got < want) break;
    }
    return done;
}

// 9P2000.L Treaddir returns a packed stream of {qid(13), u64 offset, u8 type,
// u16 nlen, char name[nlen]}.
//
// Its offsets are good for as long as the directory stays open there, and no longer: QEMU
// on macOS begins again at the first name when it is given one of an earlier time. So the
// names have an order of their own here, by a number made of each, and the position is that
// number: all of them go by, and the next ones behind `*at` stay.
uint32_t do_readdir(uint32_t fid, uint64_t *at, LateranEntry *out, uint32_t max) {
    uint32_t total = 0;
    uint64_t offset = 0;
    for (;;) {
        uint32_t o = 7;
        wr32(o, fid);
        wr64(o, offset);
        wr32(o, most_bytes());
        uint32_t r = 0;
        if (!ask(o, kTreaddir, 4, &r)) break;
        uint32_t ro = 7;
        const uint32_t blen = rd32(ro);
        if (blen == 0) break; // EOF
        uint32_t end = ro + blen;
        const uint64_t before = offset;
        // blen is the host-supplied body length; clamp it to the bytes we
        // actually received (r <= kBufSize) and guard the u32 wrap, or a
        // malicious/buggy 9p server drives the dirent loop past g_rx[] -> OOB
        // read (stale BSS leaked into dirent names). Same class as the TCP
        // ip_total bound in handle_inbound.
        if (end < ro || end > r) end = r;
        while (ro + 24 <= end) {
            const uint8_t qtype = g_rx[ro];
            ro += 5;
            const uint64_t path = rd64(ro);      // the rest of the qid
            const uint64_t entry_off = rd64(ro);
            const uint32_t kind = rd8(ro);       // as in st_mode, or 0
            const uint16_t nlen = rd16(ro);
            if (ro + nlen > end) break;
            // Without "." and "..": lateran_names() has its own.
            const bool dot =
                (nlen == 1 && g_rx[ro] == '.') ||
                (nlen == 2 && g_rx[ro] == '.' && g_rx[ro + 1] == '.');
            uint64_t number = 14695981039346656037ULL; // FNV-1a
            for (uint32_t i = 0; i < nlen; ++i) number = (number ^ g_rx[ro + i]) * 1099511628211ULL;
            number = (number >> 5) + 1;
            if (!dot && number > *at && (total < max || number < out[max - 1].after)) {
                uint32_t place = total < max ? total++ : max - 1;
                for (; place != 0 && out[place - 1].after > number; --place) out[place] = out[place - 1];
                LateranEntry &e = out[place];
                e = LateranEntry{};
                const uint32_t copy = nlen < sizeof(e.name) - 1 ? nlen : sizeof(e.name) - 1;
                for (uint32_t i = 0; i < copy; ++i) e.name[i] = static_cast<char>(g_rx[ro + i]);
                e.name[copy] = 0;
                // (QEMU says nothing by the qid, and by the kind only what the host has there: when owners and links are kept
                // beside the files, that they are not known. Every file that is a directory would be a wrong answer.)
                e.mode = (kind != 0 ? kind << 12 : (qtype & 0x80) != 0 ? kTypeDir : (qtype & 0x02) != 0 ? kTypeLink : 0) & kTypeMask;
                e.is_dir = e.mode == kTypeDir;
                e.nlink = 1;
                e.ino = number_from(path);
                e.after = number;
            }
            ro += nlen;
            offset = entry_off;
        }
        if (offset == before) break; // (it does not get on: that would go on for ever)
    }
    if (total != 0) *at = out[total - 1].after;
    return total;
}

// The same the other way round.
int64_t do_write(uint32_t fid, uint64_t offset, const char *buf, uint32_t len) {
    uint32_t done = 0;
    while (done < len) {
        const uint32_t want = len - done < most_bytes() ? len - done : most_bytes();
        uint32_t o = 7, r = 0;
        wr32(o, fid);
        wr64(o, offset + done);
        wr32(o, want);
        __builtin_memcpy(g_tx + o, buf + done, want);
        if (!ask(o + want, kTwrite, 4, &r)) break;
        uint32_t at = 7;
        const uint32_t got = rd32(at);
        done += got < want ? got : want;
        if (got < want) break;
    }
    return done != 0 || len == 0 ? static_cast<int64_t>(done) : g_error == 28 ? -28 : -1;
}

struct Attributes {
    uint32_t which = 0, mode = 0, uid = 0, gid = 0;
    uint64_t size = 0;
    LateranTime atime = {}, mtime = {};
};
bool do_setattr(uint32_t fid, const Attributes &a) {
    uint32_t o = 7, r = 0;
    wr32(o, fid);
    wr32(o, a.which);
    wr32(o, a.mode);
    wr32(o, a.uid);
    wr32(o, a.gid);
    wr64(o, a.size);
    wrtime(o, a.atime);
    wrtime(o, a.mtime);
    return ask(o, kTsetattr, 0, &r);
}

// What has just been made belongs to whoever makes it. (Not every host can be told: then it is root's.)
void do_own(const char *path) {
    const LateranCreate &by = lateran_create();
    if (by.uid == 0 && by.gid == 0) return;
    if (const There at(path); at.ok) (void)do_setattr(at.fid, {.which = kSetUid | kSetGid, .uid = by.uid, .gid = by.gid});
}

bool init_after_bring_up() {
    if (!do_version()) return false;
    if (!do_attach()) return false;
    return true;
}

} // namespace

const StiylMagnus &stiyl_magnus_status() { return g_dev; }

StiylMagnus stiyl_magnus_probe() {
    namespace district = imaginary_number_district;
    zero(g_queue, sizeof(g_queue));
    for (uint32_t i = 0; i < kMmioSlots; ++i) {
        const uint64_t base = kMmioBase + i * kMmioStride;
        if (read32(base + kMagicValue) != kMagic) continue;
        if (read32(base + kDeviceId) != kDeviceId9p) continue;
        const uint32_t version = read32(base + kVersion);
        const bool ok = (version == 1) ? setup_legacy(base) : setup_modern(base);
        if (!ok) continue;
        g_last_used = g_used->idx;
        g_dev.base = base;
        g_dev.notify_addr = base + kQueueNotify;
        g_dev.present = true;
        if (!init_after_bring_up()) {
            district::write("  StiylMagnus(9p)   : transport up, 9P handshake failed\n");
            g_dev.present = false;
        }
        return g_dev;
    }
    return g_dev;
}

int64_t stiyl_pread(const char *path, uint64_t off, char *buf, uint32_t len) {
    const There at(path);
    return at.ok && do_lopen(at.fid, kLOpenRdonly) ? do_read(at.fid, off, buf, len) : -1;
}

int64_t stiyl_pwrite(const char *path, uint64_t off, const char *buf, uint32_t len) {
    const There at(path);
    return at.ok && do_lopen(at.fid, kLOpenWronly) ? do_write(at.fid, off, buf, len) : -1;
}

int64_t stiyl_write_file(const char *path, const char *buf, uint32_t len) {
    // One that is there already is opened, not made: QEMU gives what it is told to make the mode it is told, too.
    if (const There at(path); at.ok) return do_lopen(at.fid, kLOpenWronly | kLOpenTrunc) ? do_write(at.fid, 0, buf, len) : -1;
    const Parent in(path);
    int64_t done = -1;
    if (const There at(in.dir); at.ok) {
        // (With this the way to the directory becomes the way to the file, open.)
        uint32_t o = 7, r = 0;
        wr32(o, at.fid);
        wrstr(o, in.leaf);
        wr32(o, kLOpenWronly | kLOpenCreat | kLOpenExcl);
        wr32(o, lateran_create_mode(0644));
        wr32(o, lateran_create().gid);
        done = ask(o, kTlcreate, 0, &r) ? do_write(at.fid, 0, buf, len) : how(false).no;
    }
    if (done >= 0) do_own(path);
    return done;
}

bool stiyl_stat(const char *path, LateranEntry *out) {
    const There at(path);
    return at.ok && do_getattr(at.fid, out);
}

bool stiyl_is_dir(const char *path) {
    LateranEntry e;
    return stiyl_stat(path, &e) && e.is_dir;
}

uint32_t stiyl_names(const char *path, uint64_t *at, LateranEntry *out, uint32_t max) {
    if (max == 0) return 0;
    const There dir(path);
    return dir.ok && do_lopen(dir.fid, kLOpenRdonly) ? do_readdir(dir.fid, at, out, max) : 0;
}

Outcome stiyl_unlink(const char *path) {
    There at(path);
    if (!at.ok) return how(false);
    at.ok = false; // (this lets go of it as well, whatever becomes of the file)
    uint32_t o = 7, r = 0;
    wr32(o, at.fid);
    return how(ask(o, kTremove, 0, &r));
}

bool stiyl_truncate(const char *path, uint64_t new_size) {
    const There at(path);
    return at.ok && do_setattr(at.fid, {.which = kSetSize, .size = new_size});
}
// (The type goes with it, as Linux sends it: QEMU keeps the number as it is told, and without a
// type the thing would be neither a file nor a directory from then on.)
Outcome stiyl_chmod(const char *path, uint32_t mode) {
    const There at(path);
    LateranEntry e;
    return how(at.ok && do_getattr(at.fid, &e) &&
               do_setattr(at.fid, {.which = kSetMode, .mode = (e.mode & kTypeMask) | (mode & 07777u)}));
}
Outcome stiyl_chown(const char *path, uint32_t uid, uint32_t gid) {
    const There at(path);
    return how(at.ok && do_setattr(at.fid, {.which = (uid != ~0u ? kSetUid : 0) | (gid != ~0u ? kSetGid : 0), .uid = uid, .gid = gid}));
}
Outcome stiyl_utime(const char *path, const LateranTime &atime, const LateranTime &mtime) {
    const There at(path);
    return how(at.ok && do_setattr(at.fid, {.which = (atime.omitted() ? 0 : kSetAtime | kSetAtimeTo) | (mtime.omitted() ? 0 : kSetMtime | kSetMtimeTo),
                                            .atime = atime, .mtime = mtime}));
}

Outcome stiyl_mkdir(const char *path) {
    const Parent in(path);
    Outcome made = {-2};
    if (const There at(in.dir); at.ok) {
        uint32_t o = 7, r = 0;
        wr32(o, at.fid);
        wrstr(o, in.leaf);
        wr32(o, lateran_create_mode(0755));
        wr32(o, lateran_create().gid);
        made = how(ask(o, kTmkdir, 0, &r));
    }
    if (made.good()) do_own(path);
    return made;
}

Outcome stiyl_symlink(const char *target, const char *path) {
    const Parent in(path);
    Outcome made = {-2};
    if (const There at(in.dir); at.ok) {
        uint32_t o = 7, r = 0;
        wr32(o, at.fid);
        wrstr(o, in.leaf);
        wrstr(o, target);
        wr32(o, lateran_create().gid);
        made = how(ask(o, kTsymlink, 0, &r));
    }
    if (made.good()) do_own(path);
    return made;
}

int32_t stiyl_readlink(const char *path, char *out, uint32_t cap) {
    const There at(path);
    if (!at.ok) return -1;
    uint32_t o = 7, r = 0;
    wr32(o, at.fid);
    if (!ask(o, kTreadlink, 2, &r)) return -1;
    uint32_t from = 7;
    const uint32_t n = rd16(from);
    if (n + 1 > cap || n > r - from) return -1;
    __builtin_memcpy(out, g_rx + from, n);
    out[n] = 0;
    return static_cast<int32_t>(n);
}

int64_t stiyl_link(const char *path, const char *to) {
    const Parent in(to);
    const There at(path), dir(in.dir, kOtherFid);
    if (!at.ok || !dir.ok) return -2;
    uint32_t o = 7, r = 0;
    wr32(o, dir.fid);
    wr32(o, at.fid);
    wrstr(o, in.leaf);
    return ask(o, kTlink, 0, &r) ? 0 : -static_cast<int64_t>(g_error);
}

int64_t stiyl_rename(const char *path, const char *to) {
    const Parent from(path), in(to);
    const There at(from.dir), dir(in.dir, kOtherFid);
    if (!at.ok || !dir.ok) return -2;
    uint32_t o = 7, r = 0;
    wr32(o, at.fid);
    wrstr(o, from.leaf);
    wr32(o, dir.fid);
    wrstr(o, in.leaf);
    return ask(o, kTrenameat, 0, &r) ? 0 : -static_cast<int64_t>(g_error);
}

} // namespace index::drivers
