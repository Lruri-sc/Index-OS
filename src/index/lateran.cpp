#include "index/lateran.hpp"
#include "index/imaginary_number_district.hpp"

#include "arch/aarch64/cpu.hpp" // arch::this_cpu_id for the re-entrant FsGuard
#include "index/artificial_heaven.hpp" // kMaxCpus
#include "drivers/stiyl_magnus.hpp"
#include "drivers/underline.hpp"
#include "index/dark_matter.hpp"
#include "index/event_queue.hpp" // linux_timerfd_now_ns
#include "index/anti_skill.hpp" // serialise the shared ext2/lateran block scratch
#include "index/ext2.hpp"
#include "index/personal_reality_v2.hpp" // pr2_held
#include "index/pilgrimage.hpp"
#include "index/procfs.hpp"
#include "index/shahon.hpp"    // what of a file is mapped
#include "index/testament.hpp" // tmpfs (in-memory) mounts: /tmp, /dev/shm

namespace {
// "/host" / "/host/foo" -> "/foo" / "" routed to StiylMagnus (virtio-9p).
// Returns nullptr if not a /host path.
const char *strip_host_prefix(const char *path) {
    if (path == nullptr || path[0] != '/') return nullptr;
    if (path[1] != 'h' || path[2] != 'o' || path[3] != 's' || path[4] != 't') {
        return nullptr;
    }
    if (path[5] == 0) return "";       // "/host"
    if (path[5] == '/') return path + 5; // "/host/foo" -> "/foo"
    return nullptr;
}
} // namespace

namespace index {

namespace {

// Lateran is the disk archive; it now detects the on-disk format at mount and
// routes the public API to either the ext2 backend (real Unix paths +
// metadata) or the legacy FAT16 backend below.
enum class Backend { none, fat, ext2 };
Backend g_backend = Backend::none;

constexpr uint32_t kSector = 512;

struct Layout {
    bool mounted = false;
    uint16_t bytes_per_sector = 0;
    uint8_t sectors_per_cluster = 0;
    uint16_t reserved = 0;
    uint8_t num_fats = 0;
    uint16_t root_entries = 0;
    uint16_t fat_size = 0;
    uint32_t fat_start = 0;
    uint32_t root_start = 0;
    uint32_t root_sectors = 0;
    uint32_t data_start = 0;
};

Layout g_fs;
alignas(16) uint8_t g_sector[kSector]; // scratch for one sector

uint16_t rd16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t rd32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

bool read_sector(uint32_t sector) {
    return drivers::underline_read(drivers::underline_status(), sector, g_sector);
}

bool write_sector(uint32_t sector) {
    return drivers::underline_write(drivers::underline_status(), sector, g_sector);
}

void wr16(uint8_t *p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}

void wr32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

char up(char c) {
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c;
}

bool ci_equal(const char *a, const char *b) {
    while (*a && *b) {
        if (up(*a) != up(*b)) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == *b;
}

// Convert a raw 11-byte 8.3 directory name into "NAME.EXT".
void format_83(const uint8_t *raw, char out[13]) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < 8 && raw[i] != ' '; ++i) {
        out[n++] = static_cast<char>(raw[i]);
    }
    if (raw[8] != ' ') {
        out[n++] = '.';
        for (uint32_t i = 8; i < 11 && raw[i] != ' '; ++i) {
            out[n++] = static_cast<char>(raw[i]);
        }
    }
    out[n] = 0;
}

// Next cluster in the chain, or >= 0xFFF8 for end-of-chain.
uint16_t fat_next(uint16_t cluster) {
    const uint32_t byte = static_cast<uint32_t>(cluster) * 2;
    const uint32_t sector = g_fs.fat_start + byte / kSector;
    if (!read_sector(sector)) {
        return 0xFFFF;
    }
    return rd16(&g_sector[byte % kSector]);
}

// --- write primitives (#7b) -----------------------------------------------

// Set FAT[cluster] = value in every FAT copy (FAT16 keeps num_fats mirrors).
bool fat_set(uint16_t cluster, uint16_t value) {
    const uint32_t byte = static_cast<uint32_t>(cluster) * 2;
    const uint32_t off = byte % kSector;
    for (uint8_t f = 0; f < g_fs.num_fats; ++f) {
        const uint32_t sector = g_fs.fat_start + static_cast<uint32_t>(f) * g_fs.fat_size + byte / kSector;
        if (!read_sector(sector)) return false;
        wr16(&g_sector[off], value);
        if (!write_sector(sector)) return false;
    }
    return true;
}

// Number of data clusters on the volume (cluster numbers run 2..total+1).
uint32_t total_clusters() {
    const uint64_t cap = drivers::underline_status().capacity_sectors;
    if (cap <= g_fs.data_start) return 0;
    return static_cast<uint32_t>((cap - g_fs.data_start) / g_fs.sectors_per_cluster);
}

uint32_t cluster_first_sector(uint16_t cluster) {
    return g_fs.data_start + (static_cast<uint32_t>(cluster) - 2) * g_fs.sectors_per_cluster;
}

// Find a free cluster, mark it end-of-chain, zero its data sectors, return it.
// Returns 0 if the volume is full.
uint16_t alloc_cluster() {
    const uint32_t total = total_clusters();
    for (uint32_t c = 2; c < total + 2 && c < 0xFFF8; ++c) {
        if (fat_next(static_cast<uint16_t>(c)) == 0) {
            if (!fat_set(static_cast<uint16_t>(c), 0xFFFF)) return 0;
            for (uint32_t i = 0; i < kSector; ++i) g_sector[i] = 0;
            for (uint8_t s = 0; s < g_fs.sectors_per_cluster; ++s) {
                write_sector(cluster_first_sector(static_cast<uint16_t>(c)) + s);
            }
            return static_cast<uint16_t>(c);
        }
    }
    return 0;
}

// Free a whole cluster chain (set each FAT entry back to 0).
void free_chain(uint16_t cluster) {
    uint32_t guard = 0;
    while (cluster >= 2 && cluster < 0xFFF8 && guard++ < 100000) {
        const uint16_t next = fat_next(cluster);
        fat_set(cluster, 0);
        cluster = next;
    }
}

// Convert "name.ext" into a raw 11-byte space-padded uppercase 8.3 field.
void to_83(const char *name, uint8_t *raw) {
    for (uint32_t i = 0; i < 11; ++i) raw[i] = ' ';
    uint32_t i = 0, j = 0;
    while (name[i] && name[i] != '.' && j < 8) raw[j++] = static_cast<uint8_t>(up(name[i++]));
    while (name[i] && name[i] != '.') ++i;
    if (name[i] == '.') {
        ++i;
        uint32_t k = 8;
        while (name[i] && k < 11) raw[k++] = static_cast<uint8_t>(up(name[i++]));
    }
}

// A directory is either the fixed-location root, or a subdirectory that lives
// in a cluster chain (start cluster). Generalising the directory operations
// over this lets the same code serve both.
struct DirLoc {
    bool is_root = true;
    uint16_t cluster = 0; // start cluster for subdirectories
};

// Return the Nth 512-byte sector of a directory, or false if past its end.
// For the root that's a fixed run of sectors; for a subdirectory it walks the
// cluster chain. (fat_next reloads g_sector, so callers must read the returned
// sector afterwards -- which they do.)
bool dir_nth_sector(const DirLoc &d, uint32_t n, uint32_t *out) {
    if (d.is_root) {
        if (n >= g_fs.root_sectors) return false;
        *out = g_fs.root_start + n;
        return true;
    }
    const uint32_t spc = g_fs.sectors_per_cluster;
    uint16_t c = d.cluster;
    for (uint32_t i = 0; i < n / spc; ++i) {
        c = fat_next(c);
        if (c < 2 || c >= 0xFFF8) return false;
    }
    if (c < 2 || c >= 0xFFF8) return false;
    *out = cluster_first_sector(c) + (n % spc);
    return true;
}

// Find entry `name` in directory `d`; report the sector + byte offset.
bool dir_find(const DirLoc &d, const char *name, uint32_t *out_sector, uint32_t *out_off) {
    for (uint32_t n = 0;; ++n) {
        uint32_t sec = 0;
        if (!dir_nth_sector(d, n, &sec)) return false;
        if (!read_sector(sec)) return false;
        for (uint32_t e = 0; e < kSector / 32; ++e) {
            const uint8_t *ent = &g_sector[e * 32];
            if (ent[0] == 0x00) return false; // end of directory
            if (ent[0] == 0xE5) continue;
            const uint8_t attr = ent[11];
            if (attr == 0x0F || (attr & 0x08)) continue; // LFN / volume label
            char disp[13];
            format_83(ent, disp);
            if (ci_equal(disp, name)) {
                *out_sector = sec;
                *out_off = e * 32;
                return true;
            }
        }
    }
}

// Find a free (0x00 or 0xE5) slot in directory `d`. For a subdirectory that is
// full, extend it by one cluster and use that cluster's first slot. The root
// directory has a fixed size and cannot grow.
bool dir_free_slot(const DirLoc &d, uint32_t *out_sector, uint32_t *out_off) {
    uint16_t last_cluster = d.cluster;
    for (uint32_t n = 0;; ++n) {
        uint32_t sec = 0;
        if (!dir_nth_sector(d, n, &sec)) break;
        if (!read_sector(sec)) return false;
        for (uint32_t e = 0; e < kSector / 32; ++e) {
            const uint8_t *ent = &g_sector[e * 32];
            if (ent[0] == 0x00 || ent[0] == 0xE5) {
                *out_sector = sec;
                *out_off = e * 32;
                return true;
            }
        }
        if (!d.is_root) {
            // remember the last cluster so we can extend after the scan
            const uint32_t spc = g_fs.sectors_per_cluster;
            if ((n + 1) % spc == 0) last_cluster = fat_next(last_cluster);
        }
    }
    if (d.is_root) {
        return false; // root full, cannot grow
    }
    // Extend the subdirectory: link a fresh cluster onto the chain.
    uint16_t tail = d.cluster;
    uint32_t guard = 0;
    while (fat_next(tail) < 0xFFF8 && fat_next(tail) >= 2 && guard++ < 100000) {
        tail = fat_next(tail);
    }
    const uint16_t nc = alloc_cluster();
    if (nc == 0) return false;
    fat_set(tail, nc);
    *out_sector = cluster_first_sector(nc);
    *out_off = 0;
    return true;
}

// Resolve a path to its parent directory + leaf name. "a/b/c.txt" yields the
// directory for "a/b" and leaf "c.txt"; "file.txt" yields root + "file.txt".
// Leading slashes are ignored (no real cwd; all paths are from root). Returns
// false if an intermediate component is missing or not a directory.
bool resolve_parent(const char *path, DirLoc *parent, char *leaf, uint32_t leafcap) {
    DirLoc cur;
    const char *p = path;
    while (*p == '/') ++p;
    for (;;) {
        char comp[16];
        uint32_t ci = 0;
        while (*p && *p != '/' && ci + 1 < sizeof(comp)) comp[ci++] = *p++;
        comp[ci] = 0;
        while (*p == '/') ++p;
        if (*p == 0) {
            uint32_t i = 0;
            for (; comp[i] && i + 1 < leafcap; ++i) leaf[i] = comp[i];
            leaf[i] = 0;
            *parent = cur;
            return leaf[0] != 0;
        }
        // Intermediate component: must be an existing subdirectory.
        uint32_t dsec = 0, doff = 0;
        if (!dir_find(cur, comp, &dsec, &doff)) return false;
        if (!read_sector(dsec)) return false;
        const uint8_t *ent = &g_sector[doff];
        if (!(ent[11] & 0x10)) return false; // not a directory
        cur.is_root = false;
        cur.cluster = rd16(&ent[26]);
    }
}

// The entry of `name`, which lies in g_sector then. nullptr: there is none.
const uint8_t *fat_entry(const char *name) {
    DirLoc parent;
    char leaf[16];
    uint32_t sector = 0, off = 0;
    if (!g_fs.mounted || !resolve_parent(name, &parent, leaf, sizeof(leaf)) || !dir_find(parent, leaf, &sector, &off) ||
        !read_sector(sector)) return nullptr;
    return &g_sector[off];
}

int64_t fat_pread(const char *name, uint64_t off, char *buf, uint32_t len) {
    const uint8_t *const entry = fat_entry(name);
    if (entry == nullptr || (entry[11] & 0x10) != 0) return -1; // (a directory)
    uint16_t cluster = rd16(&entry[26]);
    const uint32_t size = rd32(&entry[28]), unit = g_fs.sectors_per_cluster * kSector;
    if (off >= size) return 0;
    if (len > size - off) len = static_cast<uint32_t>(size - off);
    uint32_t done = 0;
    uint64_t begin = 0; // of this cluster in the file
    for (uint32_t guard = 0; done < len && cluster >= 2 && cluster < 0xFFF8 && guard < 100000; ++guard) {
        while (done < len && off + done < begin + unit) {
            const uint32_t in = static_cast<uint32_t>(off + done - begin), at = in % kSector;
            if (!read_sector(cluster_first_sector(cluster) + in / kSector)) return done != 0 ? static_cast<int64_t>(done) : -1;
            const uint32_t n = len - done < kSector - at ? len - done : kSector - at;
            __builtin_memcpy(buf + done, &g_sector[at], n);
            done += n;
        }
        begin += unit;
        if (done < len) cluster = fat_next(cluster);
    }
    return done;
}

int64_t fat_write_file(const char *name, const char *buf, uint32_t len) {
    DirLoc parent;
    char leaf[16];
    if (!g_fs.mounted || !resolve_parent(name, &parent, leaf, sizeof(leaf))) {
        return -1; // a path component is missing / not a directory
    }
    // Find the existing entry (free its old chain) or claim a fresh slot.
    uint32_t dsec = 0, doff = 0;
    if (dir_find(parent, leaf, &dsec, &doff)) {
        if (!read_sector(dsec)) return -1;
        free_chain(rd16(&g_sector[doff + 26]));
    } else if (!dir_free_slot(parent, &dsec, &doff)) {
        return -1; // directory full
    }

    // Allocate a cluster chain and write the data into it.
    uint16_t first = 0, prev = 0;
    uint32_t written = 0;
    while (written < len) {
        const uint16_t c = alloc_cluster();
        if (c == 0) {
            if (first != 0) free_chain(first); // disk full: roll back
            return -28;
        }
        if (first == 0) {
            first = c;
        } else {
            fat_set(prev, c); // link previous cluster to this one
        }
        prev = c;
        for (uint8_t s = 0; s < g_fs.sectors_per_cluster && written < len; ++s) {
            uint32_t n = len - written;
            if (n > kSector) n = kSector;
            for (uint32_t i = 0; i < kSector; ++i) {
                g_sector[i] = i < n ? static_cast<uint8_t>(buf[written + i]) : 0;
            }
            if (!write_sector(cluster_first_sector(c) + s)) return -1;
            written += n;
        }
    }

    // Write the directory entry (8.3 leaf name, archive attr, first cluster, size).
    if (!read_sector(dsec)) return -1;
    uint8_t *ent = &g_sector[doff];
    to_83(leaf, ent);
    ent[11] = 0x20; // ATTR_ARCHIVE
    for (uint32_t i = 12; i < 26; ++i) ent[i] = 0; // clear reserved + time/date
    wr16(&ent[26], first);
    wr32(&ent[28], len);
    if (!write_sector(dsec)) return -1;
    return static_cast<int64_t>(len);
}

// (Each file there is written anew as a whole.)
int64_t fat_pwrite(const char *name, uint64_t off, const char *buf, uint32_t len) {
    const uint8_t *const entry = fat_entry(name);
    if (entry != nullptr && (entry[11] & 0x10) != 0) return -1;
    const uint32_t size = entry != nullptr ? rd32(&entry[28]) : 0;
    if (off > kDarkMatterMost || off + len > kDarkMatterMost || size > kDarkMatterMost) return -27; // -EFBIG
    const uint32_t end = off + len > size ? static_cast<uint32_t>(off + len) : size;
    auto *const all = static_cast<char *>(dark_matter_alloc(end != 0 ? end : 1));
    if (all == nullptr) return -12;
    __builtin_memset(all, 0, end);
    int64_t n = fat_pread(name, 0, all, size) == size || size == 0 ? 0 : -1;
    __builtin_memcpy(all + off, buf, len);
    if (n == 0) n = fat_write_file(name, all, end);
    dark_matter_free(all);
    return n < 0 ? n : static_cast<int64_t>(len);
}

} // namespace

namespace {

// Whole-layer serialization. ext2 (g_blk/g_ind/g_ind2), the FAT path
// (g_sector), AND the virtio-blk request ring inside underline_read are all
// SHARED file-scope state, so two EL0 FS syscalls on different cores would
// shred each other's block scratch / device ring mid-operation -- the SMP
// "No such file" / corrupted-read race that made init's sshd respawn and
// per-connection sshd-session exec fail intermittently. One spinlock around
// every public Lateran entry makes each whole operation atomic w.r.t. the
// others. Re-entrant on the same CPU (tracked via g_lateran_owner) so
// lateran_stat() can call lateran_is_dir()/_read_file() without self-deadlock.
//
// Deliberately NOT irqsave: the lock can be held for a while (underline_read
// polls up to ~2e8 spins per block), and masking IRQs that long starves the
// 100 Hz network_tick that drains TCP RX -- which stalled SSH KEX on -smp >1.
// Leaving IRQs enabled is safe here: esper_preempt never preempts EL1 (the FS
// syscall holding this lock can't be switched out mid-section), and no IRQ
// handler touches the FS, so there is no same-core re-entrant or self-deadlock
// path. underline_read polls memory (DMA-updated used ring), so it completes
// fine with IRQs enabled.
AntiSkill g_lateran_lock;
int32_t g_lateran_owner = -1; // CPU currently inside Lateran, -1 = none (read by others without the lock)

using FsGuard = LateranSection;

} // namespace

bool lateran_held() { return __atomic_load_n(&g_lateran_owner, __ATOMIC_RELAXED) == static_cast<int32_t>(arch::this_cpu_id()); }
bool lateran_enter() {
    if (lateran_held()) return false;
    if (pr2_held()) { // the wrong way round (shahon.hpp): sooner or later two CPUs wait for each other
        imaginary_number_district::write("[SHAHON] the file system with the VM lock held, from ");
        imaginary_number_district::hex(reinterpret_cast<uint64_t>(__builtin_return_address(0)));
        imaginary_number_district::writeln("");
    }
    anti_skill_lock(g_lateran_lock);
    __atomic_store_n(&g_lateran_owner, static_cast<int32_t>(arch::this_cpu_id()), __ATOMIC_RELAXED);
    return true;
}
void lateran_leave(bool entered) {
    if (!entered) return;
    __atomic_store_n(&g_lateran_owner, -1, __ATOMIC_RELAXED);
    anti_skill_unlock(g_lateran_lock);
}

// ---- a file, and the copy of it that is mapped ----------------------------------
int64_t lateran_raw_pread(const LateranHandle &h, uint64_t off, char *buf, uint32_t len, bool touched) {
    if (h.fs == kLateranHandleTmpfs) return tmpfs_pread_h(h.id, off, buf, len);
    if (h.fs == kLateranHandleExt2) return ext2_pread_ino(h.id, off, buf, len, touched);
    return -1;
}
int64_t lateran_raw_pwrite(const LateranHandle &h, uint64_t off, const char *buf, uint32_t len) {
    if (h.fs == kLateranHandleTmpfs) return tmpfs_pwrite_h(h.id, off, buf, len);
    if (h.fs == kLateranHandleExt2) return ext2_pwrite_ino(h.id, off, buf, len);
    return -1;
}
bool lateran_raw_size(const LateranHandle &h, uint64_t *size) {
    if (h.fs == kLateranHandleTmpfs) return tmpfs_size_h(h.id, size);
    if (h.fs == kLateranHandleExt2) return ext2_size_ino(h.id, size);
    return false;
}
bool lateran_raw_last(const LateranHandle &h) { return h.fs == kLateranHandleExt2 && ext2_last_user(h.id); }

LateranTime lateran_now() {
    const uint64_t now = linux_timerfd_now_ns(true);
    return {static_cast<int64_t>(now / 1000000000u), static_cast<uint32_t>(now % 1000000000u)};
}

namespace {

// What is at `path`, if it is of that type, without a reference: for as long as the lock is
// held.
bool handle_at(const char *path, LateranHandle *out, uint32_t type = kTypeFile) {
    LateranEntry st;
    *out = LateranHandle{};
    if (path == nullptr || strip_host_prefix(path) != nullptr || procfs_owns_path(path)) return false;
    if (!(tmpfs_owns_path(path) ? tmpfs_stat(path, &st) : g_backend == Backend::ext2 && ext2_stat(path, &st))) return false;
    if ((st.mode & kTypeMask) == type) *out = st.handle;
    return out->fs != 0;
}

// What is in the file: a page that has been stored to through a mapping, and has not
// been written back, comes from there.
int64_t read_handle(const LateranHandle &h, uint64_t off, char *buf, uint32_t len) {
    const Shahon *copy = shahon_find(h);
    uint32_t n = len;
    if (copy == nullptr || len == 0 || (shahon_newer(copy, off, n) == nullptr && n == len))
        return lateran_raw_pread(h, off, buf, len);
    uint64_t size = 0;
    if (!lateran_raw_size(h, &size)) return -1;
    if (off >= size) return 0;
    if (len > size - off) len = static_cast<uint32_t>(size - off);
    uint32_t done = 0;
    while (done < len) {
        n = len - done;
        if (const uint8_t *newer = shahon_newer(copy, off + done, n)) {
            __builtin_memcpy(buf + done, newer, n);
        } else {
            const int64_t got = lateran_raw_pread(h, off + done, buf + done, n);
            if (got <= 0) return done != 0 ? done : got;
            n = static_cast<uint32_t>(got);
        }
        done += n;
    }
    return done;
}

// A time for the disk, which has 32 bits for the seconds. -1: it is not to be changed.
int64_t disk_time(const LateranTime &t) {
    return t.omitted() ? -1 : t.seconds < 0 ? 0 : t.seconds > 0xffffffffll ? 0xffffffffll : t.seconds;
}

// A file that is about to be changed, and what its copy has to hear about it.
struct Change {
    Shahon *copy;
    uint64_t size = 0; // before
    explicit Change(const LateranHandle &h) : copy(shahon_find(h)) {
        if (copy != nullptr) lateran_raw_size(h, &size);
    }
    // Each takes the result of the change, and returns it.
    int64_t wrote(uint64_t off, int64_t n) const {
        if (copy != nullptr && n > 0) shahon_written(copy, size, off, static_cast<uint64_t>(n));
        return n;
    }
    int64_t resized(uint64_t to, int64_t result) const {
        if (copy != nullptr && result == 0) shahon_resized(copy, size, to);
        return result;
    }
    int64_t replaced(int64_t n) const {
        if (n >= 0) resized(static_cast<uint64_t>(n), 0);
        return wrote(0, n);
    }
};

} // namespace

const char *lateran_anchored(const char *path, LateranHandle *at) {
    if (path == nullptr || path[0] != '/' || path[1] != '/' || (path[2] != '1' && path[2] != '2') || path[3] != ':') return nullptr;
    at->fs = static_cast<uint8_t>(path[2] - '0');
    at->id = 0;
    const char *p = path + 4;
    while (*p >= '0' && *p <= '9') at->id = at->id * 10 + static_cast<uint32_t>(*p++ - '0');
    return p;
}

uint32_t lateran_anchor(char *to, const LateranHandle &at) {
    uint32_t n = 0;
    to[n++] = '/';
    to[n++] = '/';
    to[n++] = static_cast<char>('0' + at.fs);
    to[n++] = ':';
    char digits[10];
    uint32_t k = 0, id = at.id;
    do digits[k++] = static_cast<char>('0' + id % 10); while ((id /= 10) != 0);
    while (k != 0) to[n++] = digits[--k];
    to[n] = 0;
    return n;
}

bool lateran_mount() {
    g_backend = Backend::none;
    g_fs.mounted = false;
    if (!drivers::underline_status().present) {
        return false;
    }
    // Prefer ext2 (real Unix filesystem); fall back to FAT16.
    if (ext2_mount()) {
        g_backend = Backend::ext2;
        return true;
    }
    if (!read_sector(0)) {
        return false;
    }
    if (g_sector[510] != 0x55 || g_sector[511] != 0xAA) {
        return false; // no boot signature
    }

    Layout fs;
    fs.bytes_per_sector = rd16(&g_sector[11]);
    fs.sectors_per_cluster = g_sector[13];
    fs.reserved = rd16(&g_sector[14]);
    fs.num_fats = g_sector[16];
    fs.root_entries = rd16(&g_sector[17]);
    fs.fat_size = rd16(&g_sector[22]);

    if (fs.bytes_per_sector != kSector || fs.sectors_per_cluster == 0 ||
        fs.num_fats == 0 || fs.fat_size == 0 || fs.root_entries == 0) {
        return false;
    }

    fs.fat_start = fs.reserved;
    fs.root_start = fs.reserved + static_cast<uint32_t>(fs.num_fats) * fs.fat_size;
    fs.root_sectors = (static_cast<uint32_t>(fs.root_entries) * 32 + kSector - 1) / kSector;
    fs.data_start = fs.root_start + fs.root_sectors;
    fs.mounted = true;

    g_fs = fs;
    g_backend = Backend::fat;
    return true;
}

bool lateran_mounted() {
    return g_backend != Backend::none;
}

const char *lateran_format() {
    switch (g_backend) {
    case Backend::ext2: return "ext2";
    case Backend::fat: return "FAT16";
    default: return "none";
    }
}

uint32_t lateran_list(LateranEntry *out, uint32_t max) {
    FsGuard _g;
    if (g_backend == Backend::ext2) {
        uint64_t at = 0;
        return ext2_names("/", &at, out, max);
    }
    if (!g_fs.mounted) {
        return 0;
    }
    uint32_t count = 0;
    for (uint32_t s = 0; s < g_fs.root_sectors && count < max; ++s) {
        if (!read_sector(g_fs.root_start + s)) {
            break;
        }
        for (uint32_t e = 0; e < kSector / 32 && count < max; ++e) {
            const uint8_t *ent = &g_sector[e * 32];
            if (ent[0] == 0x00) {
                return count; // end of directory
            }
            if (ent[0] == 0xE5) {
                continue; // deleted
            }
            const uint8_t attr = ent[11];
            if (attr == 0x0F || (attr & 0x08) || (attr & 0x10)) {
                continue; // long-name, volume label, or subdirectory
            }
            format_83(ent, out[count].name);
            out[count].first_cluster = rd16(&ent[26]);
            out[count].size = rd32(&ent[28]);
            out[count].is_dir = (attr & 0x10) != 0;
            out[count].uid = 0;
            out[count].gid = 0;
            // Synthesise a Unix mode: dir 0755 / file 0644, read-only attr (0x01)
            // strips the write bits. S_IFDIR=040000, S_IFREG=0100000.
            {
                uint32_t base = out[count].is_dir ? (0040000u | 0755u) : (0100000u | 0644u);
                if (attr & 0x01) base &= ~0222u; // FAT read-only -> no write bits
                out[count].mode = base;
            }
            ++count;
        }
    }
    return count;
}

// Is this one of procfs's files? (tmpfs comes first: something may be mounted
// there.) What is in them is put together without the file system's lock, from
// what other locks guard -- the scheduler's among them, whose holders may be waiting
// for the file system.
bool procfs_path(const char *path) {
    if (!procfs_owns_path(path)) return false;
    FsGuard _g;
    return !tmpfs_owns_path(path) && strip_host_prefix(path) == nullptr;
}

int64_t lateran_pread(const char *name, uint64_t off, char *buf, uint32_t len) {
    if (procfs_path(name)) return procfs_read(name, off, buf, len);
    FsGuard _g;
    LateranHandle file;
    if (handle_at(name, &file)) return read_handle(file, off, buf, len);
    if (tmpfs_owns_path(name)) return -1; // a directory, or nothing
    if (const char *sub = strip_host_prefix(name)) return drivers::stiyl_pread(sub, off, buf, len);
    return g_backend == Backend::fat ? fat_pread(name, off, buf, len) : -1;
}

int64_t lateran_pwrite(const char *name, uint64_t off, const char *buf, uint32_t len) {
    FsGuard _g;
    LateranHandle file;
    handle_at(name, &file); // none: it is made now, and nobody has it mapped
    const Change change(file);
    if (tmpfs_owns_path(name)) return tmpfs_pwrite(name, off, buf, len);
    if (const char *sub = strip_host_prefix(name)) return drivers::stiyl_pwrite(sub, off, buf, len);
    if (g_backend == Backend::ext2) return change.wrote(off, ext2_pwrite(name, off, buf, len));
    return g_backend == Backend::fat ? fat_pwrite(name, off, buf, len) : -1;
}

// O_APPEND. Finding the end of the file and writing there happen under ONE
// hold of the filesystem lock, so two appenders -- two descriptions, two
// processes -- can never pick the same offset. (The lock is re-entrant on a
// CPU; the calls below take it again.)
int64_t lateran_pwrite_append(const char *name, const char *buf, uint32_t len, uint64_t *landed) {
    if (procfs_path(name)) return -1; // (nothing appends to those)
    FsGuard _g;
    LateranEntry st;
    if (!lateran_stat(name, &st)) return -1;
    if (landed != nullptr) *landed = st.size;
    return lateran_pwrite(name, st.size, buf, len);
}

// ---- creation attributes (see lateran.hpp) ------------------------------------
namespace {
LateranCreate g_create[kMaxCpus];
LateranCreate &create_slot() {
    const uint32_t cpu = arch::this_cpu_id();
    return g_create[cpu < kMaxCpus ? cpu : 0];
}
} // namespace
void lateran_set_create(uint32_t uid, uint32_t gid, uint32_t mode) {
    LateranCreate &c = create_slot();
    c.uid = uid;
    c.gid = gid;
    c.mode = mode;
}
void lateran_reset_create() { create_slot() = LateranCreate{}; }
const LateranCreate &lateran_create() { return create_slot(); }
uint32_t lateran_create_mode(uint32_t fallback) {
    const uint32_t m = create_slot().mode;
    return m == kLateranDefaultMode ? fallback : (m & 07777u);
}

// ---- handles (see lateran.hpp) ----------------------------------------------
bool lateran_handle_open(const char *path, LateranHandle *out, uint32_t type) {
    FsGuard _g;
    if (handle_at(path, out, type) && lateran_handle_dup(*out)) return true;
    *out = LateranHandle{};
    return false;
}

bool lateran_lookup(const LateranHandle &dir, const char *name, LateranEntry *out) {
    FsGuard _g;
    return dir.fs == kLateranHandleTmpfs ? tmpfs_lookup(dir.id, name, out)
         : dir.fs == kLateranHandleExt2 && ext2_lookup(dir.id, name, out);
}

bool lateran_above(const LateranHandle &dir, LateranHandle *up) {
    FsGuard _g;
    const LateranHandle from = dir;
    *up = {from.fs, 0};
    if (from.fs == kLateranHandleTmpfs) return tmpfs_above(from.id, &up->id);
    if (from.fs == kLateranHandleExt2) up->id = ext2_above(from.id);
    return up->id != 0;
}

bool lateran_called(const LateranHandle &dir, const LateranHandle &what, char *name) {
    FsGuard _g;
    if (dir.fs != what.fs) return false;
    return dir.fs == kLateranHandleTmpfs ? tmpfs_called(dir.id, what.id, name)
         : dir.fs == kLateranHandleExt2 && ext2_called(dir.id, what.id, name);
}

bool lateran_moved_to(const LateranHandle &what, LateranHandle *dir) {
    FsGuard _g;
    *dir = {what.fs, what.fs == kLateranHandleTmpfs ? tmpfs_moved_to(what.id) : what.fs == kLateranHandleExt2 ? ext2_moved_to(what.id) : 0};
    return dir->id != 0;
}
int32_t lateran_handle_readlink(const LateranHandle &h, char *out, uint32_t cap) {
    FsGuard _g;
    return h.fs == kLateranHandleTmpfs ? tmpfs_readlink_h(h.id, out, cap)
         : h.fs == kLateranHandleExt2 ? ext2_readlink_ino(h.id, out, cap) : -1;
}

bool lateran_handle_dup(const LateranHandle &h) {
    if (h.fs == 0) return false;
    FsGuard _g;
    if (h.fs == kLateranHandleTmpfs) return tmpfs_pin(h.id);
    if (h.fs == kLateranHandleExt2) return ext2_pin(h.id);
    return false;
}

bool lateran_pins_ready() {
    FsGuard _g;
    return g_backend != Backend::ext2 || ext2_pins_ready();
}

void lateran_handle_close(const LateranHandle &h) {
    if (h.fs == 0) return;
    FsGuard _g;
    if (h.fs == kLateranHandleTmpfs) tmpfs_unpin(h.id);
    else if (h.fs == kLateranHandleExt2) ext2_unpin(h.id);
}

void lateran_handle_writer(const LateranHandle &h, bool writes, bool on) {
    if (h.fs == 0 || !writes) return;
    FsGuard _g;
    uint32_t *count = h.fs == kLateranHandleTmpfs ? tmpfs_writers(h.id) : ext2_writers(h.id);
    if (count != nullptr) *count += on ? 1 : ~0u;
}

bool lateran_handle_writers(const LateranHandle &h) {
    if (h.fs == 0) return false;
    FsGuard _g;
    const uint32_t *count = h.fs == kLateranHandleTmpfs ? tmpfs_writers(h.id) : ext2_writers(h.id);
    return count != nullptr && *count != 0;
}

int64_t lateran_handle_pread(const LateranHandle &h, uint64_t off, char *buf, uint32_t len) {
    FsGuard _g;
    return read_handle(h, off, buf, len);
}

int64_t lateran_handle_pwrite(const LateranHandle &h, uint64_t off, const char *buf, uint32_t len) {
    FsGuard _g;
    const Change change(h);
    return change.wrote(off, lateran_raw_pwrite(h, off, buf, len));
}

int64_t lateran_handle_append(const LateranHandle &h, const char *buf, uint32_t len, uint64_t *landed) {
    FsGuard _g;
    uint64_t end = 0;
    if (!lateran_raw_size(h, &end)) return -1;
    if (landed != nullptr) *landed = end;
    return lateran_handle_pwrite(h, end, buf, len);
}

bool lateran_handle_size(const LateranHandle &h, uint64_t *size) {
    FsGuard _g;
    return lateran_raw_size(h, size);
}

bool lateran_handle_stat(const LateranHandle &h, LateranEntry *out) {
    FsGuard _g;
    if (h.fs == kLateranHandleTmpfs) return tmpfs_stat_h(h.id, out);
    if (h.fs == kLateranHandleExt2) return ext2_stat_ino(h.id, out);
    return false;
}

int64_t lateran_handle_truncate(const LateranHandle &h, uint64_t new_size) {
    FsGuard _g;
    const Change change(h);
    if (h.fs == kLateranHandleTmpfs) return tmpfs_truncate_h(h.id, new_size);
    if (h.fs == kLateranHandleExt2) {
        if (new_size > ext2_max_file_size()) return -27;
        return change.resized(new_size, ext2_truncate_ino(h.id, new_size) ? 0 : -5);
    }
    return -5;
}

int64_t lateran_handle_reserve(const LateranHandle &h, uint64_t off, uint64_t len, bool keep) {
    FsGuard _g;
    return h.fs == kLateranHandleTmpfs ? tmpfs_reserve_h(h.id, off, len, keep) : -95;
}
int64_t lateran_handle_hole(const LateranHandle &h, uint64_t off, uint64_t len) {
    FsGuard _g;
    return h.fs == kLateranHandleTmpfs ? tmpfs_hole_h(h.id, off, len) : -95;
}
void lateran_handle_ahead(const LateranHandle &h, uint64_t off, uint64_t len) {
    FsGuard _g;
    if (h.fs == kLateranHandleExt2) ext2_ahead_ino(h.id, off, len);
}
bool lateran_handle_here(const LateranHandle &h, uint64_t off, uint32_t len) {
    FsGuard _g;
    return h.fs != kLateranHandleExt2 || ext2_here_ino(h.id, off, len);
}
int64_t lateran_handle_seals(const LateranHandle &h) {
    FsGuard _g;
    return h.fs == kLateranHandleTmpfs ? tmpfs_seals_h(h.id) : -22;
}
int64_t lateran_handle_seal(const LateranHandle &h, uint32_t seals) {
    FsGuard _g;
    return h.fs == kLateranHandleTmpfs ? tmpfs_seal_h(h.id, seals) : -22;
}
int64_t lateran_handle_sealed(const LateranHandle &h, uint32_t seals) {
    FsGuard _g;
    return h.fs == kLateranHandleTmpfs ? tmpfs_sealed_h(h.id, seals) : -22;
}
int64_t lateran_handle_seek(const LateranHandle &h, uint64_t off, bool data) {
    FsGuard _g;
    uint64_t size = 0;
    if (!lateran_raw_size(h, &size) || off >= size) return -6;
    if (h.fs != kLateranHandleTmpfs) return static_cast<int64_t>(data ? off : size); // (no holes are told of)
    const int64_t at = tmpfs_seek_h(h.id, off, data);
    return at < 0 ? -6 : at;
}

Outcome lateran_handle_chmod(const LateranHandle &h, uint32_t mode) {
    FsGuard _g;
    if (h.fs == kLateranHandleTmpfs) return tmpfs_chmod_h(h.id, mode);
    if (h.fs == kLateranHandleExt2) return ext2_chmod_ino(h.id, mode);
    return {-30}; // -EROFS
}

Outcome lateran_handle_chown(const LateranHandle &h, uint32_t uid, uint32_t gid) {
    FsGuard _g;
    if (h.fs == kLateranHandleTmpfs) return tmpfs_chown_h(h.id, uid, gid);
    if (h.fs == kLateranHandleExt2) return ext2_chown_ino(h.id, uid, gid);
    return {-30}; // -EROFS
}

Outcome lateran_handle_utime(const LateranHandle &h, const LateranTime &atime, const LateranTime &mtime) {
    FsGuard _g;
    if (h.fs == kLateranHandleTmpfs) return tmpfs_utime_h(h.id, atime, mtime);
    if (h.fs == kLateranHandleExt2) return ext2_utime_ino(h.id, disk_time(atime), disk_time(mtime));
    return {-30}; // -EROFS
}

bool lateran_disk_stats(Ext2FsStats *out) {
    FsGuard _g;
    return ext2_fs_stats(out);
}

bool lateran_changed(const LateranHandle &h, PenTicket *in) {
    if (h.fs != kLateranHandleExt2) return false;
    FsGuard _g;
    *in = ext2_changed(h.id);
    return true;
}
PenTicket lateran_last_change() {
    FsGuard _g;
    return pen_now();
}

void lateran_mark_clean() {
    FsGuard _g;
    ext2_mark_clean();
}

int64_t lateran_write_file(const char *name, const char *buf, uint32_t len) {
    FsGuard _g;
    LateranHandle file;
    handle_at(name, &file); // none: it is made now, and nobody has it mapped
    const Change change(file);
    if (tmpfs_owns_path(name)) return change.replaced(tmpfs_write_file(name, buf, len));
    if (const char *sub = strip_host_prefix(name)) {
        return drivers::stiyl_write_file(sub, buf, len);
    }
    if (g_backend == Backend::ext2) {
        return change.replaced(ext2_write_file(name, buf, len));
    }
    return fat_write_file(name, buf, len);
}

Outcome lateran_unlink(const char *name) {
    FsGuard _g;
    // unlinkat ignores AT_REMOVEDIR, so this removes both files and empty dirs.
    if (tmpfs_owns_path(name)) return tmpfs_unlink(name);
    if (const char *sub = strip_host_prefix(name)) {
        return drivers::stiyl_unlink(sub);
    }
    if (g_backend == Backend::ext2) {
        return ext2_unlink(name);
    }
    if (!g_fs.mounted) return {-5};
    DirLoc parent;
    char leaf[16];
    uint32_t dsec = 0, doff = 0;
    if (!resolve_parent(name, &parent, leaf, sizeof(leaf)) || !dir_find(parent, leaf, &dsec, &doff)) return {-2};
    if (!read_sector(dsec)) return {-5};
    const uint16_t first = rd16(&g_sector[doff + 26]);
    g_sector[doff] = 0xE5; // mark entry deleted
    if (!write_sector(dsec)) return {-5};
    free_chain(first);
    return {};
}

Outcome lateran_mkdir(const char *path) {
    FsGuard _g;
    if (tmpfs_owns_path(path)) return tmpfs_mkdir(path);
    if (const char *sub = strip_host_prefix(path)) return drivers::stiyl_mkdir(sub);
    if (g_backend == Backend::ext2) {
        return ext2_mkdir(path);
    }
    if (!g_fs.mounted) return {-5};
    DirLoc parent;
    char leaf[16];
    if (!resolve_parent(path, &parent, leaf, sizeof(leaf))) return {-2};
    uint32_t dsec = 0, doff = 0;
    if (dir_find(parent, leaf, &dsec, &doff)) return {-17};
    // Allocate the new directory's first cluster and lay down "." and "..".
    const uint16_t nc = alloc_cluster();
    if (nc == 0) return {-28};
    for (uint32_t i = 0; i < kSector; ++i) g_sector[i] = 0;
    // "." -> this directory; ".." -> parent (cluster 0 if parent is root).
    uint8_t *dot = &g_sector[0];
    for (uint32_t i = 0; i < 11; ++i) dot[i] = ' ';
    dot[0] = '.';
    dot[11] = 0x10; // ATTR_DIRECTORY
    wr16(&dot[26], nc);
    uint8_t *dotdot = &g_sector[32];
    for (uint32_t i = 0; i < 11; ++i) dotdot[i] = ' ';
    dotdot[0] = '.';
    dotdot[1] = '.';
    dotdot[11] = 0x10;
    wr16(&dotdot[26], parent.is_root ? 0 : parent.cluster);
    if (!write_sector(cluster_first_sector(nc))) return {-5};

    // Create the directory entry in the parent.
    if (!dir_free_slot(parent, &dsec, &doff)) {
        free_chain(nc);
        return {-28};
    }
    if (!read_sector(dsec)) return {-5};
    uint8_t *ent = &g_sector[doff];
    to_83(leaf, ent);
    ent[11] = 0x10; // ATTR_DIRECTORY
    for (uint32_t i = 12; i < 26; ++i) ent[i] = 0;
    wr16(&ent[26], nc);
    wr32(&ent[28], 0); // directories report size 0
    if (!write_sector(dsec)) return {-5};
    return {};
}

// lstat: ext2 reports the symlink's own inode; other backends (tmpfs/9p/proc)
// fall back to follow-stat (their symlink use is incidental).
bool lateran_stat_nofollow(const char *path, LateranEntry *out) {
    {
        FsGuard _g;
        if (!tmpfs_owns_path(path) && strip_host_prefix(path) == nullptr &&
            !procfs_owns_path(path) && g_backend == Backend::ext2) {
            return ext2_stat_nofollow(path, out);
        }
    }
    return lateran_stat(path, out);
}

bool lateran_stat(const char *path, LateranEntry *out) {
    if (procfs_path(path)) {
        if (out == nullptr || !procfs_stat(path, out)) return false;
        out->dev = kProcDev;
        return true;
    }
    FsGuard _g;
    if (tmpfs_owns_path(path)) return tmpfs_stat(path, out);
    if (const char *sub = strip_host_prefix(path)) {
        if (!drivers::stiyl_stat(sub, out)) return false;
        if (out != nullptr) out->dev = kHostDev;
        return true;
    }
    if (g_backend == Backend::ext2) return ext2_stat(path, out);
    // FAT fallback: synthesise mode/size from the existing helpers; times are 0.
    if (out == nullptr) return false;
    if (lateran_is_dir(path)) {
        out->is_dir = true;
        out->size = 0;
        out->mode = 0x4000u | 0755u;
    } else {
        const uint8_t *const entry = fat_entry(path);
        if (entry == nullptr) return false;
        out->is_dir = false;
        out->size = rd32(&entry[28]);
        out->mode = 0x8000u | 0644u;
    }
    out->uid = 0; out->gid = 0;
    out->atime = out->mtime = out->ctime = {};
    out->first_cluster = 0;
    out->name[0] = 0;
    return true;
}

int32_t lateran_readlink(const char *path, char *out, uint32_t cap) {
    FsGuard _g;
    if (tmpfs_owns_path(path)) return tmpfs_readlink(path, out, cap);
    if (const char *sub = strip_host_prefix(path)) return drivers::stiyl_readlink(sub, out, cap);
    if (procfs_owns_path(path)) {
        const uint32_t n = procfs_text_link(path, out, cap); // (takes no lock)
        return n != 0 ? static_cast<int32_t>(n < cap ? n : cap) : -1;
    }
    if (g_backend == Backend::ext2) return ext2_readlink(path, out, cap);
    return -1; // FAT has no symlinks
}

uint32_t lateran_link_max(const char *path) {
    FsGuard _g;
    Ext2FsStats disk = {};
    return !tmpfs_owns_path(path) && g_backend == Backend::ext2 && ext2_fs_stats(&disk) ? disk.block_size : 4096;
}
Outcome lateran_symlink(const char *target, const char *path) {
    FsGuard _g;
    if (tmpfs_owns_path(path)) return tmpfs_symlink(target, path);
    if (const char *sub = strip_host_prefix(path)) return drivers::stiyl_symlink(target, sub);
    if (g_backend == Backend::ext2) return ext2_symlink(target, path);
    return {-1};
}

Outcome lateran_mknod(const char *path, uint32_t type) {
    FsGuard _g;
    if (tmpfs_owns_path(path)) return tmpfs_mknod(path, type);
    if (strip_host_prefix(path) != nullptr || procfs_owns_path(path)) return {-1};
    if (g_backend == Backend::ext2) return ext2_mknod(path, type);
    return {-1};
}

// Called with both leaves looked up, before changing either one. The
// permission callback re-enters Lateran for stat, so callers cannot assume
// an ext2 scratch inode is still resident on return.
int64_t LateranRename::check(bool source_dir, bool exists, bool target_dir, bool into, bool over, bool same) {
    const bool swap = flags == kRenameExchange;
    if (flags == kRenameNoReplace && exists) return -17; // EEXIST, even the same inode
    if (swap && !exists) return -2;
    if (swap && new_slash && !target_dir) return -20;
    if (!source_dir && (old_slash || (!swap && new_slash))) return -20;
    if (into) return -22;             // EINVAL: a directory into itself
    if (over) return swap ? -22 : -39; // ENOTEMPTY: what is in it is just being moved
    if (same) return 1;
    is_dir = source_dir;
    other_dir = target_dir;
    int64_t no = dir_denied(actor, old_path, true);
    if (no == 0) no = dir_denied(actor, new_path, exists);
    if (no == 0 && exists && !swap && source_dir != target_dir) no = source_dir ? -20 : -21; // ENOTDIR / EISDIR
    return no != 0 ? no : busy ? -16 : 0;
}

// On /host. What is there may change at any time: in the end it is the host that says whether it goes, and that nothing
// is replaced or changes places is more than anybody here can promise (Linux v9fs_vfs_rename()).
static int64_t rename_on_host(LateranRename &move, const char *from, const char *to) {
    LateranEntry old, there;
    if (*from == 0 || *to == 0) return -16; // the root
    if (!drivers::stiyl_stat(from, &old)) return -2;
    const bool exists = drivers::stiyl_stat(to, &there);
    const auto above = [](const char *dir, const char *path) {
        for (; *dir != 0; ++dir, ++path) if (*dir != *path) return false;
        return *path == '/';
    };
    const int64_t no = move.check(old.is_dir, exists, exists && there.is_dir, above(from, to), above(to, from), false);
    return no != 0 ? no : move.flags != 0 ? -22 : drivers::stiyl_rename(from, to);
}

int64_t lateran_rename(LateranRename &move) {
    FsGuard _g;
    LateranHandle old_dir, new_dir;
    const char *from = lateran_anchored(move.old_path, &old_dir), *to = lateran_anchored(move.new_path, &new_dir);
    if (from == nullptr && to == nullptr) { // in /proc or /sys, where nothing moves, or on /host
        const char *const here = strip_host_prefix(move.old_path), *const there = strip_host_prefix(move.new_path);
        if ((here != nullptr) != (there != nullptr)) return -18; // -EXDEV
        return here != nullptr ? rename_on_host(move, here, there) : -30; // -EROFS
    }
    if (old_dir.fs != new_dir.fs) return -18;
    if (*from == 0 || *to == 0) return -16; // a root
    return old_dir.fs == kLateranHandleTmpfs ? tmpfs_rename(move) : ext2_rename(move);
}

// [JohannsPen] Attach the ext2 journal (create / replay as needed). Must run
// once the block write path is live, before the first process touches the disk.
void lateran_journal_init() {
    FsGuard _g;
    if (g_backend == Backend::ext2) ext2_journal_init();
}

// [JohannsPen] introspection + the power-loss test hook (prctl 'IDJP').
int64_t lateran_journal_ctl(uint64_t op, uint64_t arg) {
    FsGuard _g;
    if (g_backend != Backend::ext2) return -38; // -ENOSYS
    return ext2_journal_ctl(op, arg);
}

int64_t lateran_truncate(const char *path, uint64_t new_size) {
    FsGuard _g;
    LateranHandle file;
    if (handle_at(path, &file)) return lateran_handle_truncate(file, new_size);
    if (tmpfs_owns_path(path)) return -2;
    const char *sub = strip_host_prefix(path);
    return sub != nullptr && drivers::stiyl_truncate(sub, new_size) ? 0 : -2;
}

Outcome lateran_chmod(const char *path, uint32_t new_mode) {
    FsGuard _g;
    if (tmpfs_owns_path(path)) return tmpfs_chmod(path, new_mode);
    if (const char *sub = strip_host_prefix(path)) return drivers::stiyl_chmod(sub, new_mode);
    if (g_backend == Backend::ext2) return ext2_chmod(path, new_mode);
    return {-30}; // -EROFS
}

Outcome lateran_chown(const char *path, uint32_t uid, uint32_t gid) {
    FsGuard _g;
    if (tmpfs_owns_path(path)) return tmpfs_chown(path, uid, gid);
    if (const char *sub = strip_host_prefix(path)) return drivers::stiyl_chown(sub, uid, gid);
    if (g_backend == Backend::ext2) return ext2_chown(path, uid, gid);
    return {-30}; // -EROFS
}

// In the order of Linux do_linkat() and vfs_link().
int64_t lateran_link(const LateranLink &link) {
    LateranSection section;
    const char *from = link.target, *to = link.link_path;
    if (procfs_path(from) || procfs_path(to)) section.leave(); // (locks that come before ours)
    const auto there = [](const char *path, LateranEntry *st) {
        if (lateran_stat_nofollow(path, st)) return true;
        st->is_dir = lateran_is_dir(path);
        return st->is_dir;
    };
    LateranEntry old = {}, existing = {};
    if (!there(from, &old)) return -2;
    if (there(to, &existing)) return -17;          // -EEXIST: a link that leads nowhere is something, too
    if (link.new_slash) return -2;
    const bool tmp = tmpfs_owns_path(from), host = strip_host_prefix(from) != nullptr, proc = procfs_path(from);
    if (tmp != tmpfs_owns_path(to) || host != (strip_host_prefix(to) != nullptr) || proc != procfs_path(to)) return -18;
    const int64_t denied = link.dir_denied(link.actor, to, false);
    if (denied != 0) return denied;
    if (tmp) return tmpfs_link(from, to);
    if (old.is_dir || proc) return -1; // -EPERM
    if (host) return drivers::stiyl_link(strip_host_prefix(from), strip_host_prefix(to));
    if (g_backend != Backend::ext2) return -1;
    return ext2_link(from, to);
}

Outcome lateran_utime(const char *path, const LateranTime &atime, const LateranTime &mtime) {
    FsGuard _g;
    if (tmpfs_owns_path(path)) return tmpfs_utime(path, atime, mtime);
    if (const char *sub = strip_host_prefix(path)) return drivers::stiyl_utime(sub, atime, mtime);
    if (g_backend == Backend::ext2) return ext2_utime(path, disk_time(atime), disk_time(mtime));
    return {-30}; // -EROFS
}

bool lateran_is_dir(const char *path) {
    if (procfs_path(path)) return procfs_is_dir(path);
    FsGuard _g;
    if (LateranEntry st; tmpfs_owns_path(path)) return tmpfs_stat(path, &st) && st.is_dir;
    if (const char *sub = strip_host_prefix(path)) {
        return drivers::stiyl_is_dir(sub);
    }
    if (g_backend == Backend::ext2) {
        return ext2_is_dir(path);
    }
    if (!g_fs.mounted) return false;
    if (path == nullptr) return true;
    const char *p = path;
    while (*p == '/') ++p;
    if (*p == 0) return true; // root
    DirLoc parent;
    char leaf[16];
    if (!resolve_parent(path, &parent, leaf, sizeof(leaf))) return false;
    uint32_t dsec = 0, doff = 0;
    if (!dir_find(parent, leaf, &dsec, &doff)) return false;
    if (!read_sector(dsec)) return false;
    return (g_sector[doff + 11] & 0x10) != 0;
}

// (A position is the number of an entry.)
static uint32_t fat_names(const char *path, uint64_t *at, LateranEntry *out, uint32_t max) {
    if (!g_fs.mounted) return 0;
    // An empty path / "/" lists the root; otherwise resolve `path` as a dir.
    DirLoc d; // defaults to root
    if (path != nullptr && path[0] != 0) {
        const char *p = path;
        while (*p == '/') ++p;
        if (*p != 0) {
            DirLoc parent;
            char leaf[16];
            if (!resolve_parent(path, &parent, leaf, sizeof(leaf))) return 0;
            uint32_t dsec = 0, doff = 0;
            if (!dir_find(parent, leaf, &dsec, &doff)) return 0;
            if (!read_sector(dsec)) return 0;
            if (!(g_sector[doff + 11] & 0x10)) return 0; // not a directory
            d.is_root = false;
            d.cluster = rd16(&g_sector[doff + 26]);
        }
    }
    constexpr uint32_t kInSector = kSector / 32;
    for (uint32_t count = 0;;) {
        uint32_t sec = 0;
        if (count == max || !dir_nth_sector(d, static_cast<uint32_t>(*at / kInSector), &sec) || !read_sector(sec)) return count;
        do {
            const uint8_t *ent = &g_sector[*at % kInSector * 32];
            if (ent[0] == 0x00) return count; // end of directory
            ++*at;
            const uint8_t attr = ent[11];
            if (ent[0] == 0xE5 || attr == 0x0F || (attr & 0x08)) continue; // deleted / LFN / volume label
            LateranEntry &e = out[count++];
            e = LateranEntry{};
            format_83(ent, e.name);
            e.first_cluster = rd16(&ent[26]);
            e.size = rd32(&ent[28]);
            e.is_dir = (attr & 0x10) != 0;
            e.mode = e.is_dir ? (0040000u | 0755u) : (0100000u | 0644u);
            if (attr & 0x01) e.mode &= ~0222u;
            e.after = *at;
        } while (*at % kInSector != 0 && count < max);
    }
}

uint32_t lateran_names(const char *path, uint64_t *at, LateranEntry *out, uint32_t max) {
    const bool proc = procfs_path(path);
    LateranSection section;
    if (proc) section.leave(); // (what is in there is for others to guard)
    const bool tmp = !proc && tmpfs_owns_path(path);
    const char *host = proc || tmp ? nullptr : strip_host_prefix(path);
    if (!proc && !tmp && host == nullptr)
        return g_backend == Backend::ext2 ? ext2_names(path, at, out, max) : fat_names(path, at, out, max);

    // The disk has "." and ".." among its entries. In front of the others' come these.
    constexpr uint64_t kDots = 2;
    uint32_t count = 0;
    for (; *at < kDots && count < max; ++count) {
        LateranEntry &e = out[count];
        LateranHandle up;
        char dir[kLateranPath];
        uint32_t n = 0;
        for (; path[n] != 0 && n + 1 < sizeof(dir); ++n) dir[n] = path[n];
        if (*at == 1 && !tmp) {
            while (n > 1 && path[n - 1] != '/') --n;
            if (n > 1) --n;
        }
        dir[n] = 0;
        if (!lateran_stat(dir, &e)) {
            e = LateranEntry{};
            e.is_dir = true;
            e.mode = 0040755;
        }
        if (*at == 1 && tmp && lateran_above(e.handle, &up)) (void)lateran_handle_stat(up, &e);
        for (uint32_t i = 0; i < sizeof(e.name); ++i) e.name[i] = i <= *at ? '.' : 0;
        e.after = ++*at;
    }
    if (count == max) return count;
    uint64_t rest = *at - kDots;
    const uint32_t n = proc ? procfs_names(path, &rest, out + count, max - count)
                     : tmp  ? tmpfs_names(path, &rest, out + count, max - count)
                            : drivers::stiyl_names(host, &rest, out + count, max - count);
    for (uint32_t i = 0; i < n; ++i) out[count + i].after += kDots;
    *at = rest + kDots;
    return count + n;
}

} // namespace index
