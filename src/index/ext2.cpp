#include "index/ext2.hpp"

#include "drivers/underline.hpp"
#include "index/idol_theory.hpp"
#include "index/imaginary_number_district.hpp"

namespace index {

namespace {

// On-disk little-endian field readers.
uint16_t rd16(const uint8_t *p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t rd32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
void wr16(uint8_t *p, uint16_t v) { p[0] = static_cast<uint8_t>(v); p[1] = static_cast<uint8_t>(v >> 8); }
void wr32(uint8_t *p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v); p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16); p[3] = static_cast<uint8_t>(v >> 24);
}

constexpr uint32_t kSector = 512;
constexpr uint32_t kMaxBlock = 4096; // largest block size we support

struct Super {
    bool mounted = false;
    uint32_t block_size = 0;
    uint32_t inode_size = 0;
    uint32_t inodes_per_group = 0;
    uint32_t blocks_per_group = 0;
    uint32_t first_data_block = 0;
    uint32_t inode_count = 0;
    uint32_t block_count = 0;
    uint32_t group_count = 0;
    uint32_t gd_block = 0; // block where the group-descriptor table starts
    // The uid genext2fs stamped on every base-rootfs file = the host builder's
    // account (e.g. 501). Index treats THAT uid as root (0) so the host-built
    // system files (and sshd's /var/empty privsep dir) read as uid 0 without a
    // destructive re-chown of the deployed image, while genuinely non-root-owned
    // files keep their real uid -> real multi-user permission checks. Cached from
    // the root dir's (inode 2) owner at mount. host_gid is the matching group
    // (genext2fs stamps e.g. 501:20) -> also mapped to 0 so system files read
    // gid 0 (sshd's strict-mode checks on host keys / privsep dir expect that).
    uint16_t host_uid = 0;
    uint16_t host_gid = 0;
    // Crash-safety dirty bit. The ext2 superblock s_state (offset 58) has bit 0
    // (EXT2_VALID_FS) SET when the FS was cleanly unmounted. mount caches it then
    // CLEARS it on disk (marks "in use"); a clean poweroff (reboot syscall ->
    // ext2_mark_clean) sets it again. So if was_clean is false at the next mount,
    // the FS was not cleanly unmounted (a crash) -- Index logs it. Index is also
    // write-THROUGH (write_block hits the disk immediately), so synced data is
    // already durable; full transaction atomicity (a journal) is the next piece.
    bool was_clean = true;
};

Super g_sb;
alignas(16) uint8_t g_blk[kMaxBlock];   // general block scratch (data / dir)
alignas(16) uint8_t g_ind[kMaxBlock];   // single-indirect block scratch
alignas(16) uint8_t g_ind2[kMaxBlock];  // double-indirect mid scratch
alignas(16) uint8_t g_ind3[kMaxBlock];  // triple-indirect leaf scratch (write path)
// Dedicated block/inode-BITMAP scratch for the allocators (alloc_block /
// free_block / alloc_inode / free_inode). MUST be distinct from g_ind/g_ind2/
// g_ind3: inode_set_block holds an index table in those buffers and then calls
// alloc_block for a child index block -- if the allocator reused g_ind it would
// clobber the table mid-build and corrupt the file (double/triple-indirect).
alignas(16) uint8_t g_bmp[kMaxBlock];
// Dedicated group-descriptor-block scratch for read_gd / write_gd. MUST be
// distinct from g_blk AND g_ind/g_ind2/g_ind3 for the SAME reason as g_bmp:
// alloc_block / free_block call write_gd to persist the group's free counts,
// and those allocators run *inside* inode_set_block while it holds an index
// table in g_ind (and a data block in g_blk). write_gd used to borrow g_ind,
// which silently overwrote the half-built double/triple-indirect top table
// with the group-descriptor block -> garbage block pointers -> short writes /
// file corruption on any file large enough to need a 2nd mid table (>~512 KiB
// at 1 KiB blocks). Isolating GD I/O here keeps the allocator self-contained.
alignas(16) uint8_t g_gd[kMaxBlock];
// Write-staging buffer for batched sequential writes (ext2_pwrite fast path):
// data for a run of physically-contiguous freshly-allocated blocks is staged
// here and written in ONE virtio request (the user buffer can't be DMA'd --
// its pages aren't physically contiguous). 128 KiB = 128 blocks at 1 KiB.
constexpr uint32_t kWStageBytes = 128 * 1024;
alignas(16) uint8_t g_wstage[kWStageBytes];
alignas(16) uint8_t g_inode[256];       // one inode


// [BLKCACHE] Direct-mapped buffer cache. ext2 had no block cache, so every
// read_block hit the virtio-blk spin-poll (underline_read) -- class loading and
// repeated inode/indirect/dir-block reads re-fetched the same blocks thousands
// of times. A 2 MB direct-mapped cache turns the repeats into a memcpy. Write-
// through (write_block updates the line) keeps it coherent with the disk. Safe
// under the FsGuard that serializes all Lateran/ext2 access -- the same single-
// threading the g_blk/g_ind scratch buffers above already rely on.
constexpr uint32_t kBlkCacheN = 8192; // 8192 lines * 4 KB = 32 MB. The old 2 MB
// (512 lines) direct-mapped cache thrashed on java: rt.jar's blocks collided
// heavily into 512 lines, so the same blocks missed + re-read off disk ~10x
// (measured 91804 reads = 358 MB for a 33 MB jar). 32 MB keeps the jar working
// set resident -> ~10x fewer disk reads (and far less virtio-blk busy-poll, which
// dominates java startup). 32 MB BSS is fine in a 1 GB guest. Paired with a 4 KB
// block ext2 image so each 4 KB cache line holds exactly one block (no waste).
struct BlkCacheLine { uint32_t block; bool valid; };
BlkCacheLine g_bc_meta[kBlkCacheN];
alignas(16) uint8_t g_bc_data[kBlkCacheN][kMaxBlock];
void bc_copy(uint8_t *d, const uint8_t *s, uint32_t n) { for (uint32_t i = 0; i < n; ++i) d[i] = s[i]; }

// Current wall-clock seconds for inode timestamps. ext2 stores i_atime/i_ctime/
// i_mtime as u32 seconds since the Unix epoch at offsets 8/12/16.
uint32_t now_epoch_u32() {
    const uint64_t s = idol_theory_epoch_seconds();
    return s > 0xffffffffull ? 0xffffffffu : static_cast<uint32_t>(s);
}

void stamp_inode_all(uint32_t t) {
    wr32(&g_inode[8], t);  // i_atime
    wr32(&g_inode[12], t); // i_ctime
    wr32(&g_inode[16], t); // i_mtime
}

const drivers::Underline &disk() { return drivers::underline_status(); }

// Read a whole filesystem block into `dst`.
bool read_block(uint32_t block, uint8_t *dst) {
    static uint32_t g_ra_last = 0xFFFFFFFFu; // last block requested (seq detection)
    const uint32_t bs = g_sb.block_size;
    const uint32_t idx = block % kBlkCacheN;
    if (g_bc_meta[idx].valid && g_bc_meta[idx].block == block) {
        bc_copy(dst, g_bc_data[idx], bs); // hit: skip the virtio-blk spin-poll
        g_ra_last = block;                // track for sequential detection
        return true;
    }
    const uint32_t spb = bs / kSector;
    // ADAPTIVE READ-AHEAD: only prefetch when access is SEQUENTIAL (this block
    // immediately follows the previous read_block). ls -laR / find do RANDOM meta
    // access (inode + dir blocks scattered); blind read-ahead there fetches 8x and
    // wastes 7/8, making ls SLOWER (measured 3s->5s). Sequential streams (class/jar
    // /file data) get one main-loop round-trip serving many blocks instead of the
    // ~300us virtio-blk busy-poll per block (no completion IRQ). Mirrors Linux's
    // sequential-detection readahead. Staging is static -- FsGuard serializes ext2.
    const bool sequential = (block == g_ra_last + 1);
    g_ra_last = block;
    if (sequential) {
        constexpr uint32_t kReadAhead = 8; // 8 * 4 KB = 32 KB window
        static uint8_t g_ra[kReadAhead * kMaxBlock];
        uint32_t n = kReadAhead;
        if (block + n > g_sb.block_count)
            n = (block < g_sb.block_count) ? (g_sb.block_count - block) : 1;
        if (n > 1 &&
            drivers::underline_read(disk(), static_cast<uint64_t>(block) * spb, g_ra, n * bs)) {
            for (uint32_t k = 0; k < n; ++k) {
                const uint32_t b = block + k;
                const uint32_t i = b % kBlkCacheN;
                bc_copy(g_bc_data[i], g_ra + k * bs, bs);
                g_bc_meta[i].block = b;
                g_bc_meta[i].valid = true;
            }
            g_ra_last = block + n - 1; // extend the run to the window end
            bc_copy(dst, g_ra, bs);    // requested block is first in the window
            return true;
        }
    }
    // Single-block read (random access, or read-ahead skipped/failed).
    if (!drivers::underline_read(disk(), static_cast<uint64_t>(block) * spb, dst, bs)) {
        return false;
    }
    bc_copy(g_bc_data[idx], dst, bs); // fill the line
    g_bc_meta[idx].block = block;
    g_bc_meta[idx].valid = true;
    return true;
}

bool write_block(uint32_t block, const uint8_t *src) {
    const uint32_t spb = g_sb.block_size / kSector;
    // One multi-sector request for the whole block (NOT a per-sector loop): each
    // request costs a doorbell + busy-poll round-trip, which dominates writes.
    if (!drivers::underline_write(disk(), static_cast<uint64_t>(block) * spb, src,
                                  g_sb.block_size)) {
        return false;
    }
    const uint32_t idx = block % kBlkCacheN; // write-through: keep the line coherent
    bc_copy(g_bc_data[idx], src, g_sb.block_size);
    g_bc_meta[idx].block = block;
    g_bc_meta[idx].valid = true;
    return true;
}

// Write `nblocks` physically-CONTIGUOUS blocks from `src` in ONE virtio request
// and refresh the cache lines. `src` must be a kernel static buffer (physically
// contiguous). This is the data path for batched sequential writes.
bool write_blocks_raw(uint32_t block, const uint8_t *src, uint32_t nblocks) {
    if (nblocks == 0) return true;
    const uint32_t bs = g_sb.block_size;
    const uint32_t spb = bs / kSector;
    if (!drivers::underline_write(disk(), static_cast<uint64_t>(block) * spb, src,
                                  nblocks * bs)) {
        return false;
    }
    for (uint32_t k = 0; k < nblocks; ++k) {
        const uint32_t b = block + k;
        const uint32_t idx = b % kBlkCacheN;
        bc_copy(g_bc_data[idx], src + k * bs, bs);
        g_bc_meta[idx].block = b;
        g_bc_meta[idx].valid = true;
    }
    return true;
}

// Read the group descriptor for group `g` into the 32-byte `out`. Uses the
// dedicated g_gd scratch (see its declaration) so GD reads never clobber g_blk
// (data) or g_ind (index tables) in the alloc/free paths that run mid-build.
bool read_gd(uint32_t g, uint8_t *out) {
    const uint64_t byte = static_cast<uint64_t>(g_sb.gd_block) * g_sb.block_size + g * 32;
    const uint32_t blk = static_cast<uint32_t>(byte / g_sb.block_size);
    const uint32_t off = static_cast<uint32_t>(byte % g_sb.block_size);
    if (!read_block(blk, g_gd)) return false;
    for (uint32_t i = 0; i < 32; ++i) out[i] = g_gd[off + i];
    return true;
}

// Read inode `ino` (1-based) into g_inode. Returns false on error.
bool read_inode(uint32_t ino) {
    if (ino == 0) return false;
    const uint32_t grp = (ino - 1) / g_sb.inodes_per_group;
    const uint32_t idx = (ino - 1) % g_sb.inodes_per_group;
    uint8_t gd[32];
    if (!read_gd(grp, gd)) return false;
    const uint32_t inode_table = rd32(&gd[8]);
    const uint64_t byte = static_cast<uint64_t>(inode_table) * g_sb.block_size +
                          static_cast<uint64_t>(idx) * g_sb.inode_size;
    const uint32_t blk = static_cast<uint32_t>(byte / g_sb.block_size);
    const uint32_t off = static_cast<uint32_t>(byte % g_sb.block_size);
    if (!read_block(blk, g_blk)) return false;
    const uint32_t n = g_sb.inode_size < sizeof(g_inode) ? g_sb.inode_size : sizeof(g_inode);
    for (uint32_t i = 0; i < n; ++i) g_inode[i] = g_blk[off + i];
    return true;
}

// Map a file's logical block number to its physical block (0 = hole/sparse).
// Supports direct, single-indirect and double-indirect (enough for multi-MB
// files at any supported block size). The current inode is in g_inode.
uint32_t map_block(uint32_t lbn) {
    const uint8_t *iblock = &g_inode[40];
    const uint32_t per = g_sb.block_size / 4; // u32 entries per indirect block
    if (lbn < 12) {
        return rd32(&iblock[lbn * 4]);
    }
    lbn -= 12;
    if (lbn < per) {
        const uint32_t ind = rd32(&iblock[12 * 4]);
        if (ind == 0 || !read_block(ind, g_ind)) return 0;
        return rd32(&g_ind[lbn * 4]);
    }
    lbn -= per;
    if (lbn < per * per) {
        const uint32_t dind = rd32(&iblock[13 * 4]);
        if (dind == 0 || !read_block(dind, g_ind2)) return 0;
        const uint32_t mid = rd32(&g_ind2[(lbn / per) * 4]);
        if (mid == 0 || !read_block(mid, g_ind)) return 0;
        return rd32(&g_ind[(lbn % per) * 4]);
    }
    lbn -= per * per;
    if (lbn < per * per * per) {
        // Triple-indirect (i_block[14]). Required for files past the double-
        // indirect limit (= per*per blocks): at 1 KiB blocks that's only 64 MiB,
        // so the JDK's 143 MiB lib/modules jimage spills here -- without this the
        // high pages read as zeros and javac dies with "magic value 0". Three
        // sequential block reads; g_ind2 holds the top then the mid level (the
        // top pointer is extracted before it is overwritten), g_ind the leaf.
        const uint32_t tind = rd32(&iblock[14 * 4]);
        if (tind == 0 || !read_block(tind, g_ind2)) return 0;
        const uint32_t dind = rd32(&g_ind2[(lbn / (per * per)) * 4]);
        if (dind == 0 || !read_block(dind, g_ind2)) return 0;
        const uint32_t mid = rd32(&g_ind2[((lbn / per) % per) * 4]);
        if (mid == 0 || !read_block(mid, g_ind)) return 0;
        return rd32(&g_ind[(lbn % per) * 4]);
    }
    return 0; // beyond triple-indirect (>16 GiB at 1 KiB blocks) -- unreachable
}

uint16_t inode_mode() { return rd16(&g_inode[0]); }
uint32_t inode_size() { return rd32(&g_inode[4]); }
bool inode_is_dir() { return (inode_mode() & 0xF000) == 0x4000; }
bool inode_is_symlink() { return (inode_mode() & 0xF000) == 0xA000; }

// Read a symlink's target string from the current g_inode into `out` (NUL-
// terminated). Returns the length, or -1 if this inode isn't a symlink or the
// target is too large for `cap`. Fast symlinks (size <= 60) store the target
// inline in i_block; slow ones in regular data blocks.
int32_t inode_read_symlink(char *out, uint32_t cap) {
    if (!inode_is_symlink()) return -1;
    const uint32_t size = inode_size();
    // `size >= cap` is the overflow-safe form of `size + 1 > cap`: it rejects the
    // size==cap boundary (out[size] needs a NUL slot) AND a corrupt on-disk inode
    // with i_size==0xFFFFFFFF (where size+1 wraps to 0 and slips past the guard
    // into the block path -> block_size+1 bytes written into a smaller caller buf).
    if (size == 0 || size >= cap) return -1;
    if (size <= 60) {
        for (uint32_t i = 0; i < size; ++i) out[i] = static_cast<char>(g_inode[40 + i]);
        out[size] = 0;
        return static_cast<int32_t>(size);
    }
    const uint32_t pb = map_block(0);
    if (pb == 0 || !read_block(pb, g_blk)) return -1;
    const uint32_t lim = size < g_sb.block_size ? size : g_sb.block_size;
    for (uint32_t i = 0; i < lim; ++i) out[i] = static_cast<char>(g_blk[i]);
    out[lim] = 0;
    return static_cast<int32_t>(lim);
}

// Find `name` in the directory inode currently in g_inode; return its inode
// number, or 0 if not present. ext2 file_type in the dirent is optional
// (genext2fs omits it), so callers must read the target inode for the type.
uint32_t dir_lookup(const char *name) {
    const uint32_t size = inode_size();
    const uint32_t bs = g_sb.block_size;
    for (uint32_t lbn = 0; lbn * bs < size; ++lbn) {
        const uint32_t pb = map_block(lbn);
        if (pb == 0 || !read_block(pb, g_blk)) continue;
        uint32_t off = 0;
        while (off + 8 <= bs) {
            const uint32_t e_ino = rd32(&g_blk[off]);
            const uint16_t rec = rd16(&g_blk[off + 4]);
            const uint8_t nlen = g_blk[off + 6];
            if (rec == 0) break;
            // Validate the dirent against the block bound before reading its
            // name: a corrupt/malicious ext2 image can set name_len so that
            // off+8+nlen runs past the block scratch g_blk -> over-read of
            // adjacent kernel memory. Mirrors Linux ext2_check_dir_entry
            // (name_len + 8 <= rec_len, entry within the block). Skip the whole
            // block on a malformed entry rather than trusting it.
            if (static_cast<uint32_t>(off) + 8u + nlen > bs ||
                rec < 8u + nlen) {
                break;
            }
            if (e_ino != 0) {
                bool eq = true;
                for (uint32_t i = 0; i < nlen && eq; ++i) {
                    if (g_blk[off + 8 + i] != static_cast<uint8_t>(name[i])) eq = false;
                }
                if (eq && name[nlen] == 0) {
                    return e_ino;
                }
            }
            off += rec;
        }
    }
    return 0;
}

// rmdir precondition: a directory is removable only when it contains nothing
// but "." and "..". Operates on the CURRENT g_inode (caller read_inode()s the
// target dir first). Bounds-checked exactly like dir_lookup.
bool dir_is_empty() {
    const uint32_t size = inode_size();
    const uint32_t bs = g_sb.block_size;
    for (uint32_t lbn = 0; lbn * bs < size; ++lbn) {
        const uint32_t pb = map_block(lbn);
        if (pb == 0 || !read_block(pb, g_blk)) continue;
        uint32_t off = 0;
        while (off + 8 <= bs) {
            const uint32_t e_ino = rd32(&g_blk[off]);
            const uint16_t rec = rd16(&g_blk[off + 4]);
            const uint8_t nlen = g_blk[off + 6];
            if (rec == 0) break;
            if (static_cast<uint32_t>(off) + 8u + nlen > bs || rec < 8u + nlen) break;
            if (e_ino != 0) {
                const bool dot = (nlen == 1 && g_blk[off + 8] == '.');
                const bool dotdot =
                    (nlen == 2 && g_blk[off + 8] == '.' && g_blk[off + 9] == '.');
                if (!dot && !dotdot) return false;
            }
            off += rec;
        }
    }
    return true;
}

// [DENTRY CACHE] Resolved abs-path -> inode. ls -laR / find stat thousands of
// files; without this EVERY stat re-walks the full path from root
// (resolve_from(2,...)), re-running dir_lookup for /usr, /usr/lib, ... each time
// = O(files x depth x dir_entries) of pure CPU (`ls -laR /usr/lib/jvm` measured
// 5s, ALL path resolution -- the block cache already hits, warm was still 5s).
// Caches path->inode + a parent-dir shortcut: a stat of /d/fileN, when /d is hot,
// costs ONE dir_lookup instead of re-walking from /. Mirrors Linux's dcache.
// Wholesale-invalidated on any namespace mutation (create/unlink/rename/mkdir).
constexpr uint32_t kDentryN = 128;
struct DentryLine { char path[192]; uint32_t ino; bool valid; };
DentryLine g_dentry[kDentryN];
uint32_t g_dentry_clock = 0;

// Chroot prefix for absolute-symlink re-rooting (set per path resolution by the
// linux_abi layer, which knows the caller's chroot; empty = no chroot). Read in
// resolve_from. ext2 ops are serialised by FsGuard so a file-scope value is safe.
char g_chroot_prefix[128] = {0};
bool dentry_streq(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
uint32_t dentry_get(const char *path) {
    for (uint32_t i = 0; i < kDentryN; ++i)
        if (g_dentry[i].valid && dentry_streq(g_dentry[i].path, path)) return g_dentry[i].ino;
    return 0;
}
void dentry_put(const char *path, uint32_t ino) {
    uint32_t len = 0;
    while (path[len] && len < sizeof(g_dentry[0].path) - 1) ++len;
    if (path[len] != 0) return; // too long to cache
    const uint32_t idx = (g_dentry_clock++) % kDentryN; // round-robin eviction
    for (uint32_t i = 0; i <= len; ++i) g_dentry[idx].path[i] = path[i];
    g_dentry[idx].ino = ino;
    g_dentry[idx].valid = true;
}
void dentry_invalidate_all() {
    for (uint32_t i = 0; i < kDentryN; ++i) g_dentry[i].valid = false;
}

// Resolve an absolute (or root-relative) path to its inode number, starting
// from `start_ino`. Leaves g_inode holding the resolved inode on success.
// Follows up to ~8 symlinks (anti-loop). If `nofollow_last` is true the final
// component is returned as-is even if it's a symlink (used by readlink).
uint32_t resolve_from(uint32_t start_ino, const char *path, uint32_t depth,
                      bool nofollow_last) {
    if (depth > 8) return 0;
    uint32_t parent = start_ino;
    if (!read_inode(parent)) return 0;
    const char *p = path;
    while (*p == '/') {
        ++p;
        parent = 2; // absolute restart at root
    }
    if (!read_inode(parent)) return 0;
    while (*p) {
        char comp[256];
        uint32_t n = 0;
        while (*p && *p != '/' && n + 1 < sizeof(comp)) comp[n++] = *p++;
        comp[n] = 0;
        const char *rest = p;
        while (*rest == '/') ++rest;
        if (!inode_is_dir()) return 0; // intermediate is not a directory
        const uint32_t next = dir_lookup(comp);
        if (next == 0) {
            return 0;
        }
        if (!read_inode(next)) return 0;
        const bool last = (*rest == 0);

        if (inode_is_symlink() && !(last && nofollow_last)) {
            char target[256];
            const int32_t tlen = inode_read_symlink(target, sizeof(target));
            if (tlen <= 0) return 0;
            // Rebuild the path: [chroot prefix +] target + "/" + rest (if any).
            char newp[768];
            uint32_t np = 0;
            // An ABSOLUTE symlink target inside a chroot must re-root under the
            // jail, not the real filesystem root. Index prefixes chrooted paths
            // textually (resolve_path), so the same prefix has to be re-applied
            // to an absolute symlink's target -- otherwise /usr/bin/awk ->
            // /etc/alternatives/awk -> /usr/bin/mawk (the dpkg alternatives chain)
            // escaped the chroot, resolved nothing, and execve/stat failed ENOENT
            // (awk/pager/editor/vi and friends all unusable inside apt's chroot).
            if (target[0] == '/' && g_chroot_prefix[0] != 0) {
                for (uint32_t k = 0; g_chroot_prefix[k] != 0 && np + 1 < sizeof(newp); ++k)
                    newp[np++] = g_chroot_prefix[k];
            }
            for (int32_t k = 0; k < tlen && np + 1 < sizeof(newp); ++k) newp[np++] = target[k];
            if (*rest) {
                if (np > 0 && newp[np - 1] != '/' && np + 1 < sizeof(newp)) newp[np++] = '/';
                while (*rest && np + 1 < sizeof(newp)) newp[np++] = *rest++;
            }
            newp[np] = 0;
            // Absolute target restarts from the real root (the prefix above turned
            // it into a full jailed path); relative continues from the directory
            // the symlink lived in (i.e. `parent`).
            const uint32_t restart = (target[0] == '/') ? 2 : parent;
            return resolve_from(restart, newp, depth + 1, nofollow_last);
        }

        parent = next;
        p = rest;
    }
    return parent;
}

// Public-style entry: absolute paths only (the wrapper expectation). Uses the
// dentry cache: exact-hit returns immediately; else a parent-dir shortcut
// resolves just the leaf when the parent is hot; else a full walk from root (and
// caches the result). Every return path read_inode()s the inode it returns so
// g_inode is left correct (callers rely on it).
uint32_t resolve(const char *path) {
    const uint32_t hit = dentry_get(path);
    if (hit != 0 && read_inode(hit)) return hit; // exact hit
    // Parent-dir shortcut: split into parent + leaf; if the parent is cached,
    // resolve the leaf with a single dir_lookup instead of re-walking from root.
    int32_t slash = -1;
    for (uint32_t i = 0; path[i]; ++i) if (path[i] == '/') slash = static_cast<int32_t>(i);
    if (slash > 0) {
        char parentp[256], leaf[256]; // NAME_MAX+1 leaf (was 64); long apt paths
        if (static_cast<uint32_t>(slash) < sizeof(parentp)) {
            for (int32_t i = 0; i < slash; ++i) parentp[i] = path[i];
            parentp[slash] = 0;
            uint32_t ln = 0;
            for (uint32_t i = static_cast<uint32_t>(slash) + 1; path[i] && ln + 1 < sizeof(leaf); ++i)
                leaf[ln++] = path[i];
            leaf[ln] = 0;
            const uint32_t pino = dentry_get(parentp);
            if (pino != 0 && ln > 0 && read_inode(pino) && inode_is_dir()) {
                const uint32_t lino = dir_lookup(leaf);
                if (lino != 0 && read_inode(lino) && !inode_is_symlink()) {
                    dentry_put(path, lino);
                    return lino; // g_inode already on the leaf
                }
            }
        }
    }
    const uint32_t ino = resolve_from(2, path, 0, false);
    if (ino != 0) dentry_put(path, ino);
    return ino;
}

} // namespace

// fsck-lite: on mount, verify the superblock's free-block count matches the actual
// free (clear) bits across the per-group block bitmaps. A mismatch means allocator
// accounting drifted -- the part24/30/31 cross-link corruption class -- so a crash
// that left the FS inconsistent is surfaced immediately instead of spreading
// silently. Read-only (no write-path touch), so it cannot itself corrupt anything.
// This is the safe, verifiable half of ext2 crash-safety; full journaling (write
// atomicity) is the separate XL write-path piece.
void ext2_check_consistency(const uint8_t *sb) {
    const uint32_t sb_free = rd32(&sb[12]); // s_free_blocks_count
    uint64_t counted_free = 0;
    static uint8_t gd[32];
    static uint8_t bmp[kMaxBlock];
    for (uint32_t g = 0; g < g_sb.group_count; ++g) {
        if (!read_gd(g, gd)) return;            // can't scan -> stay quiet, no false alarm
        const uint32_t bbm = rd32(&gd[0]);      // bg_block_bitmap block number
        if (bbm == 0 || !read_block(bbm, bmp)) return;
        const uint32_t first = g_sb.first_data_block + g * g_sb.blocks_per_group;
        if (first >= g_sb.block_count) break;
        uint32_t nblocks = g_sb.blocks_per_group;
        if (first + nblocks > g_sb.block_count) nblocks = g_sb.block_count - first;
        for (uint32_t i = 0; i < nblocks; ++i)
            if ((bmp[i >> 3] & (1u << (i & 7))) == 0) ++counted_free; // clear bit = free block
    }
    if (counted_free == sb_free) {
        imaginary_number_district::write("[ext2] fsck-lite: block accounting consistent (free=");
        imaginary_number_district::hex(sb_free);
        imaginary_number_district::write(")\n");
    } else {
        imaginary_number_district::write("[ext2] fsck-lite WARNING: free-block mismatch sb=");
        imaginary_number_district::hex(sb_free);
        imaginary_number_district::write(" bitmaps=");
        imaginary_number_district::hex(counted_free);
        imaginary_number_district::write(" -- filesystem may be inconsistent (host fsck advised)\n");
    }
}

bool ext2_mount() {
    g_sb.mounted = false;
    if (!disk().present) return false;
    // The superblock lives at byte offset 1024 (sectors 2..3).
    uint8_t sb[1024];
    if (!drivers::underline_read(disk(), 2, sb) || !drivers::underline_read(disk(), 3, sb + 512)) {
        return false;
    }
    if (rd16(&sb[56]) != 0xEF53) {
        return false; // not ext2
    }
    Super s;
    s.inode_count = rd32(&sb[0]);
    s.block_count = rd32(&sb[4]);
    s.first_data_block = rd32(&sb[20]);
    s.block_size = 1024u << rd32(&sb[24]);
    s.blocks_per_group = rd32(&sb[32]);
    s.inodes_per_group = rd32(&sb[40]);
    s.inode_size = rd16(&sb[88]);
    if (s.inode_size == 0) s.inode_size = 128; // rev 0 default
    if (s.block_size == 0 || s.block_size > kMaxBlock || s.blocks_per_group == 0 ||
        s.inodes_per_group == 0) {
        return false;
    }
    s.group_count = (s.block_count - s.first_data_block + s.blocks_per_group - 1) / s.blocks_per_group;
    s.gd_block = s.first_data_block + 1; // GD table follows the superblock block
    s.mounted = true;
    g_sb = s;
    // Cache the host-builder uid/gid -> mapped to root. NOTE: genext2fs stamps the
    // ROOT inode (2) as 0:0 but the COPIED files (e.g. /bin) as the builder's
    // account (501:20), so read /bin, not /. On a -U-squashed image /bin is already
    // 0 -> host_uid 0 -> the clamp is a harmless no-op.
    if (resolve("/bin") != 0) { g_sb.host_uid = rd16(&g_inode[2]); g_sb.host_gid = rd16(&g_inode[24]); }
    // Crash-safety: was the FS cleanly unmounted (s_state bit0 = EXT2_VALID_FS)?
    // The "in use" mark (clear VALID) is deferred to the first FS modification
    // (sb_adjust) rather than done here -- the block WRITE path isn't ready this
    // early in boot, and a read-only-mounted FS that crashes is consistent anyway.
    g_sb.was_clean = (rd16(&sb[58]) & 0x1u) != 0;
    imaginary_number_district::write(
        g_sb.was_clean ? "[ext2] filesystem state: clean\n"
                       : "[ext2] WARNING: filesystem was not cleanly unmounted -- "
                         "write-through keeps synced data intact; host fsck for a full check\n");
    ext2_check_consistency(sb); // fsck-lite: bitmap free-count vs superblock (read-only)
    return true;
}

bool ext2_mounted() { return g_sb.mounted; }
bool ext2_was_clean() { return g_sb.was_clean; }
// Mark the FS cleanly unmounted (s_state |= EXT2_VALID_FS). Call on clean shutdown.
void ext2_mark_clean() {
    if (!g_sb.mounted) return;
    alignas(16) static uint8_t sb[1024];
    if (!drivers::underline_read(disk(), 2, sb, 1024)) return;
    wr16(&sb[58], rd16(&sb[58]) | 0x1u);
    drivers::underline_write(disk(), 2, sb, 1024);
}

// Tell the resolver the caller's chroot prefix so absolute symlink targets
// re-root inside the jail (see resolve_from). Pass "" / nullptr for no chroot.
void ext2_set_chroot_prefix(const char *p) {
    uint32_t i = 0;
    if (p != nullptr) {
        for (; p[i] != 0 && i + 1 < sizeof(g_chroot_prefix); ++i) g_chroot_prefix[i] = p[i];
    }
    g_chroot_prefix[i] = 0;
}

int64_t ext2_read_file(const char *path, char *buf, uint32_t cap) {
    if (!g_sb.mounted) return -1;
    const uint32_t ino = resolve(path);
    if (ino == 0) return -1;
    if (inode_is_dir()) return -1; // not a regular file
    const uint32_t size = inode_size();
    const uint32_t want = size < cap ? size : cap;
    const uint32_t bs = g_sb.block_size;
    uint32_t done = 0;
    for (uint32_t lbn = 0; done < want; ++lbn) {
        const uint32_t pb = map_block(lbn);
        uint32_t n = want - done;
        if (n > bs) n = bs;
        if (pb == 0) {
            for (uint32_t i = 0; i < n; ++i) buf[done + i] = 0; // sparse hole
        } else {
            if (!read_block(pb, g_blk)) break;
            for (uint32_t i = 0; i < n; ++i) buf[done + i] = static_cast<char>(g_blk[i]);
        }
        done += n;
    }
    return static_cast<int64_t>(done);
}

// Like ext2_read_file but reads `len` bytes starting at byte `offset` -- the
// demand-paging primitive (file-backed mmap faults one page at a time instead
// of slurping the whole file into the kernel heap). Seeks to offset/block_size,
// honors the in-block offset, never crosses a block boundary per iteration, and
// clamps to the file size. Returns bytes read (0 at/past EOF), -1 on error.
// Read by inode (no path resolution). The block-reading body below is shared
// with ext2_pread; once g_inode holds the target inode it is identical.
static int64_t ext2_pread_resident(uint64_t offset, char *buf, uint32_t len) {
    if (inode_is_dir()) return -1; // not a regular file
    const uint32_t size = inode_size();
    if (offset >= size) return 0; // at or past EOF
    const uint64_t avail = size - offset;
    uint32_t want = (len < avail) ? len : static_cast<uint32_t>(avail);
    const uint32_t bs = g_sb.block_size;
    uint32_t done = 0;
    while (done < want) {
        const uint64_t cur = offset + done;
        const uint32_t lbn = static_cast<uint32_t>(cur / bs);
        const uint32_t boff = static_cast<uint32_t>(cur % bs); // byte offset within the block
        const uint32_t pb = map_block(lbn);
        uint32_t n = want - done;
        if (n > bs - boff) n = bs - boff; // stay within this block per iteration
        if (pb == 0) {
            for (uint32_t i = 0; i < n; ++i) buf[done + i] = 0; // sparse hole
        } else {
            if (!read_block(pb, g_blk)) break;
            for (uint32_t i = 0; i < n; ++i) buf[done + i] = static_cast<char>(g_blk[boff + i]);
        }
        done += n;
    }
    return static_cast<int64_t>(done);
}

int64_t ext2_pread(const char *path, uint64_t offset, char *buf, uint32_t len) {
    if (!g_sb.mounted) return -1;
    const uint32_t ino = resolve(path);
    if (ino == 0) return -1;
    return ext2_pread_resident(offset, buf, len); // g_inode = the resolved file
}

// Read by inode (no path walk). Demand-paged mmap faults cache the inode at
// mmap time and read it this way: re-walking the path on every fault raced with
// concurrent directory writes (a sibling dpkg unpack) and transiently returned
// -1, after which the fault handler mapped a ZERO code page -> waitpid@plt
// jumped into zeros = SIGILL. By-inode reads are immune to directory churn.
int64_t ext2_pread_ino(uint32_t ino, uint64_t offset, char *buf, uint32_t len) {
    if (!g_sb.mounted || ino == 0) return -1;
    if (!read_inode(ino)) return -1;
    return ext2_pread_resident(offset, buf, len);
}

// Resolve a path to its ext2 inode number (0 on failure) for the mmap-time cache.
uint32_t ext2_resolve_ino(const char *path) {
    if (!g_sb.mounted) return 0;
    return resolve(path);
}

bool ext2_is_dir(const char *path) {
    if (!g_sb.mounted) return false;
    if (path == nullptr || path[0] == 0) return true;
    const char *p = path;
    while (*p == '/') ++p;
    if (*p == 0) return true; // root
    if (resolve(path) == 0) return false;
    return inode_is_dir();
}

int32_t ext2_readlink(const char *path, char *out, uint32_t cap) {
    if (!g_sb.mounted || path == nullptr || out == nullptr || cap == 0) return -1;
    if (resolve_from(2, path, 0, /*nofollow_last=*/true) == 0) return -1;
    if (!inode_is_symlink()) return -1;
    return inode_read_symlink(out, cap);
}

uint32_t ext2_list_dir(const char *path, LateranEntry *out, uint32_t max) {
    if (!g_sb.mounted) return 0;
    // Resolve the directory (empty/"/" = root inode 2). After this g_inode holds
    // the directory inode -- pass 1 must not call read_inode so it stays valid.
    const char *p = (path == nullptr) ? "" : path;
    while (*p == '/') ++p;
    if (*p == 0) {
        if (!read_inode(2)) return 0;
    } else if (resolve(path) == 0) {
        return 0;
    }
    if (!inode_is_dir()) return 0;

    const uint32_t size = inode_size();
    const uint32_t bs = g_sb.block_size;
    // Pass 1: collect (inode, name) for every entry without reading child
    // inodes (which would clobber g_inode/g_blk). Stash the inode number in
    // first_cluster temporarily.
    uint32_t count = 0;
    for (uint32_t lbn = 0; lbn * bs < size && count < max; ++lbn) {
        const uint32_t pb = map_block(lbn);
        if (pb == 0 || !read_block(pb, g_blk)) continue;
        uint32_t off = 0;
        while (off + 8 <= bs && count < max) {
            const uint32_t e_ino = rd32(&g_blk[off]);
            const uint16_t rec = rd16(&g_blk[off + 4]);
            const uint8_t nlen = g_blk[off + 6];
            if (rec == 0) break;
            if (rec < 8 || off + rec > bs) break; // corrupt on-disk rec_len -> stop
            if (e_ino != 0 && nlen > 0) {
                uint32_t cn = 0;
                // Bound the name read by the BLOCK too (off+8+cn < bs): a corrupt
                // name_len must not read past g_blk into adjacent kernel memory and
                // leak it into the returned directory-entry name.
                for (; cn < nlen && cn + 1 < sizeof(out[count].name) && off + 8 + cn < bs; ++cn) {
                    out[count].name[cn] = static_cast<char>(g_blk[off + 8 + cn]);
                }
                out[count].name[cn] = 0;
                out[count].first_cluster = static_cast<uint16_t>(e_ino); // temp
                out[count].size = e_ino; // stash full inode no. in size temporarily
                ++count;
            }
            off += rec;
        }
    }
    // Pass 2: fill real metadata from each child inode.
    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t e_ino = out[i].size; // recover stashed inode number
        if (read_inode(e_ino)) {
            out[i].is_dir = inode_is_dir();
            out[i].size = inode_size();
            out[i].uid = rd16(&g_inode[2]);
            out[i].gid = rd16(&g_inode[24]);
            out[i].mode = inode_mode();
            out[i].atime = rd32(&g_inode[8]);
            out[i].ctime = rd32(&g_inode[12]);
            out[i].mtime = rd32(&g_inode[16]);
        } else {
            out[i].is_dir = false;
            out[i].size = 0;
            out[i].uid = 0;
            out[i].gid = 0;
            out[i].mode = 0100644;
            out[i].atime = out[i].mtime = out[i].ctime = 0;
        }
        out[i].first_cluster = 0;
    }
    return count;
}

bool ext2_fs_stats(Ext2FsStats *out) {
    if (!g_sb.mounted || out == nullptr) return false;
    // Superblock at byte 1024 holds the live free counters at offsets 12/16.
    uint8_t sb[1024];
    if (!drivers::underline_read(disk(), 2, sb) ||
        !drivers::underline_read(disk(), 3, sb + 512)) {
        return false;
    }
    out->block_size   = g_sb.block_size;
    out->total_blocks = g_sb.block_count;
    out->free_blocks  = rd32(&sb[12]);
    out->total_inodes = g_sb.inode_count;
    out->free_inodes  = rd32(&sb[16]);
    out->namelen_max  = 255;
    return true;
}

// lstat: identical to ext2_stat but does NOT follow a final symlink, so the
// caller sees the link's own inode (S_IFLNK mode, size = target length, its
// own ino/ctime). glibc ldconfig keys its aux-cache on (ino,ctime,size,dev)
// from lstat -- reporting the TARGET's identity for a symlink (or zeros)
// collides ids across files and trips insert_to_aux_cache's abort().
bool ext2_stat_nofollow(const char *path, LateranEntry *out) {
    if (!g_sb.mounted || path == nullptr || out == nullptr) return false;
    const uint32_t ino = resolve_from(2, path, 0, /*nofollow_last=*/true);
    if (ino == 0) return false;
    out->is_dir = inode_is_dir();
    out->size = inode_size();
    { const uint16_t u = rd16(&g_inode[2]), g = rd16(&g_inode[24]);
      out->uid = (u == g_sb.host_uid) ? 0 : u;   // host-builder uid -> root
      out->gid = (g == g_sb.host_gid) ? 0 : g; }
    out->mode = inode_mode();
    out->atime = rd32(&g_inode[8]);
    out->ctime = rd32(&g_inode[12]);
    out->mtime = rd32(&g_inode[16]);
    out->nlink = rd16(&g_inode[26]);
    out->first_cluster = 0;
    out->name[0] = 0;
    out->ino = ino;
    return true;
}

bool ext2_stat(const char *path, LateranEntry *out) {
    if (!g_sb.mounted || path == nullptr || out == nullptr) return false;
    const uint32_t ino = resolve(path);
    if (ino == 0) return false;
    out->is_dir = inode_is_dir();
    out->size = inode_size();
    // Real i_uid/i_gid, with the host-builder uid (g_sb.host_uid, what genext2fs
    // stamped on the base rootfs) mapped to root(0) -- so system files and sshd's
    // privsep dir read uid 0 while non-root-owned files keep their real uid. This
    // is what makes openat's owner/group permission classes work for real users.
    { const uint16_t u = rd16(&g_inode[2]), g = rd16(&g_inode[24]);
      out->uid = (u == g_sb.host_uid) ? 0 : u;   // host-builder uid -> root
      out->gid = (g == g_sb.host_gid) ? 0 : g; }
    out->mode = inode_mode();
    out->atime = rd32(&g_inode[8]);
    out->ctime = rd32(&g_inode[12]);
    out->mtime = rd32(&g_inode[16]);
    out->nlink = rd16(&g_inode[26]);
    out->first_cluster = 0;
    out->name[0] = 0;
    out->ino = ino;
    return true;
}

// --- write side -----------------------------------------------------------

namespace {

uint32_t roundup4(uint32_t x) { return (x + 3u) & ~3u; }

// Adjust the superblock's free-block / free-inode counters (at byte 1024).
void sb_adjust(int32_t dblocks, int32_t dinodes) {
    alignas(16) static uint8_t sb[1024]; // static: DMA needs phys-contiguous kernel memory
    if (!drivers::underline_read(disk(), 2, sb, 1024)) {
        return;
    }
    wr32(&sb[12], rd32(&sb[12]) + static_cast<uint32_t>(dblocks));
    wr32(&sb[16], rd32(&sb[16]) + static_cast<uint32_t>(dinodes));
    // Crash-safety dirty bit: any FS modification clears EXT2_VALID_FS, so an
    // unclean power-off leaves the FS marked dirty for the next mount to detect.
    // A clean reboot (ext2_mark_clean) re-sets it. (Cheap: sb_adjust already writes
    // the superblock.) This runs at runtime, when the block write path is ready.
    wr16(&sb[58], rd16(&sb[58]) & ~uint16_t(0x1));
    drivers::underline_write(disk(), 2, sb, 1024);
}

// Write a 32-byte group descriptor back.
bool write_gd(uint32_t g, const uint8_t *gd) {
    const uint64_t byte = static_cast<uint64_t>(g_sb.gd_block) * g_sb.block_size + g * 32;
    const uint32_t blk = static_cast<uint32_t>(byte / g_sb.block_size);
    const uint32_t off = static_cast<uint32_t>(byte % g_sb.block_size);
    if (!read_block(blk, g_gd)) return false; // dedicated GD scratch (NOT g_ind:
    for (uint32_t i = 0; i < 32; ++i) g_gd[off + i] = gd[i]; // it holds the index
    return write_block(blk, g_gd);            // table mid-build in inode_set_block)
}

// Write g_inode back to inode `ino`'s on-disk slot.
bool write_inode(uint32_t ino) {
    const uint32_t grp = (ino - 1) / g_sb.inodes_per_group;
    const uint32_t idx = (ino - 1) % g_sb.inodes_per_group;
    uint8_t gd[32];
    if (!read_gd(grp, gd)) return false;
    const uint32_t inode_table = rd32(&gd[8]);
    const uint64_t byte = static_cast<uint64_t>(inode_table) * g_sb.block_size +
                          static_cast<uint64_t>(idx) * g_sb.inode_size;
    const uint32_t blk = static_cast<uint32_t>(byte / g_sb.block_size);
    const uint32_t off = static_cast<uint32_t>(byte % g_sb.block_size);
    if (!read_block(blk, g_ind)) return false;
    for (uint32_t i = 0; i < g_sb.inode_size; ++i) g_ind[off + i] = g_inode[i];
    return write_block(blk, g_ind);
}

// Allocate a free block (data) from the bitmaps. Returns its block number or 0.
// Round-robin hint: the group we last allocated from. Starting every scan at
// group 0 made large writes pathologically slow -- a big pre-populated rootfs
// (629 MB) fills the early groups, so each allocation re-read O(groups) group
// descriptors before reaching free space. With 1024+ allocations for a ~1MB file
// (apt's package cache) that is O(blocks * groups) and appeared to hang. Resuming
// the scan from the last successful group makes sequential allocation ~O(1)/block.
uint32_t g_alloc_hint = 0;
uint32_t alloc_block() {
    for (uint32_t s = 0; s < g_sb.group_count; ++s) {
        const uint32_t g = (g_alloc_hint + s) % g_sb.group_count;
        uint8_t gd[32];
        if (!read_gd(g, gd)) return 0;
        if (rd16(&gd[12]) == 0) continue; // no free blocks in this group
        const uint32_t bbmp = rd32(&gd[0]);
        if (!read_block(bbmp, g_bmp)) return 0;
        for (uint32_t i = 0; i < g_sb.blocks_per_group; ++i) {
            const uint32_t bno = g_sb.first_data_block + g * g_sb.blocks_per_group + i;
            if (bno >= g_sb.block_count) break;
            if (!(g_bmp[i / 8] & (1u << (i % 8)))) {
                g_bmp[i / 8] |= static_cast<uint8_t>(1u << (i % 8));
                if (!write_block(bbmp, g_bmp)) return 0;
                wr16(&gd[12], static_cast<uint16_t>(rd16(&gd[12]) - 1));
                write_gd(g, gd);
                sb_adjust(-1, 0);
                // Zero the freshly allocated block (reuse g_bmp -- bitmap already
                // persisted above -- so we never touch g_blk/g_ind here).
                for (uint32_t b = 0; b < g_sb.block_size; ++b) g_bmp[b] = 0;
                write_block(bno, g_bmp);
                g_alloc_hint = g; // resume here next time
                return bno;
            }
        }
    }
    return 0;
}

// Allocate up to `want` physically-CONTIGUOUS free blocks (first-fit run, may
// return fewer -- the caller loops). ONE bitmap write + ONE gd write + ONE
// sb_adjust for the whole run, vs alloc_block's per-block set (~6 sector
// round-trips each). NOTE: unlike alloc_block this does NOT zero the blocks on
// disk -- only use it for data blocks the caller immediately overwrites in
// full (the batched ext2_pwrite path).
uint32_t alloc_block_run(uint32_t want, uint32_t *start) {
    if (want == 0) return 0;
    for (uint32_t s = 0; s < g_sb.group_count; ++s) {
        const uint32_t g = (g_alloc_hint + s) % g_sb.group_count;
        uint8_t gd[32];
        if (!read_gd(g, gd)) return 0;
        if (rd16(&gd[12]) == 0) continue; // no free blocks in this group
        const uint32_t bbmp = rd32(&gd[0]);
        if (!read_block(bbmp, g_bmp)) return 0;
        for (uint32_t i = 0; i < g_sb.blocks_per_group; ++i) {
            const uint32_t bno = g_sb.first_data_block + g * g_sb.blocks_per_group + i;
            if (bno >= g_sb.block_count) break;
            if (g_bmp[i / 8] & (1u << (i % 8))) continue;
            // free bit at i: extend the run
            uint32_t run = 1;
            while (run < want && i + run < g_sb.blocks_per_group &&
                   bno + run < g_sb.block_count &&
                   !(g_bmp[(i + run) / 8] & (1u << ((i + run) % 8)))) {
                ++run;
            }
            for (uint32_t k = 0; k < run; ++k) {
                g_bmp[(i + k) / 8] |= static_cast<uint8_t>(1u << ((i + k) % 8));
            }
            if (!write_block(bbmp, g_bmp)) return 0;
            wr16(&gd[12], static_cast<uint16_t>(rd16(&gd[12]) - run));
            write_gd(g, gd);
            sb_adjust(-static_cast<int32_t>(run), 0);
            g_alloc_hint = g;
            *start = bno;
            return run;
        }
    }
    return 0;
}

void free_block(uint32_t bno) {
    if (bno < g_sb.first_data_block) return;
    const uint32_t rel = bno - g_sb.first_data_block;
    const uint32_t g = rel / g_sb.blocks_per_group;
    const uint32_t i = rel % g_sb.blocks_per_group;
    uint8_t gd[32];
    if (!read_gd(g, gd)) return;
    const uint32_t bbmp = rd32(&gd[0]);
    if (!read_block(bbmp, g_bmp)) return;
    if (g_bmp[i / 8] & (1u << (i % 8))) {
        g_bmp[i / 8] &= static_cast<uint8_t>(~(1u << (i % 8)));
        write_block(bbmp, g_bmp);
        wr16(&gd[12], static_cast<uint16_t>(rd16(&gd[12]) + 1));
        write_gd(g, gd);
        sb_adjust(1, 0);
    }
}

// Batched block free -- the free-side mirror of alloc_block_run. free_block
// costs ~3 write round-trips PER BLOCK (bitmap + gd + sb); deleting or
// overwriting a large file paid that thousands of times. The batch keeps the
// current group's bitmap in g_bmp across fb_add() calls, clears bits in
// memory, and flushes ONE bitmap write + ONE gd write per touched group plus
// ONE sb_adjust total at fb_end(). CONSTRAINT: between fb_begin and fb_end the
// caller must not invoke anything that uses g_bmp (alloc_block / free_block /
// alloc_inode / free_inode) -- the free walks only read index tables into
// g_ind/g_ind2/g_ind3, which is fine.
struct FreeBatch {
    uint32_t cur_group = 0xFFFFFFFFu;
    uint32_t cur_bbmp = 0;
    uint32_t group_freed = 0;
    uint32_t total_freed = 0;
};
FreeBatch g_fb;

void fb_flush_group() {
    if (g_fb.cur_group == 0xFFFFFFFFu) return;
    if (g_fb.group_freed != 0) {
        write_block(g_fb.cur_bbmp, g_bmp);
        uint8_t gd[32];
        if (read_gd(g_fb.cur_group, gd)) {
            wr16(&gd[12], static_cast<uint16_t>(rd16(&gd[12]) + g_fb.group_freed));
            write_gd(g_fb.cur_group, gd);
        }
        g_fb.total_freed += g_fb.group_freed;
    }
    g_fb.cur_group = 0xFFFFFFFFu;
    g_fb.group_freed = 0;
}

void fb_begin() {
    g_fb.cur_group = 0xFFFFFFFFu;
    g_fb.group_freed = 0;
    g_fb.total_freed = 0;
}

void fb_add(uint32_t bno) {
    if (bno < g_sb.first_data_block) return;
    const uint32_t rel = bno - g_sb.first_data_block;
    const uint32_t g = rel / g_sb.blocks_per_group;
    const uint32_t i = rel % g_sb.blocks_per_group;
    if (g != g_fb.cur_group) {
        fb_flush_group();
        uint8_t gd[32];
        if (!read_gd(g, gd)) return;
        g_fb.cur_bbmp = rd32(&gd[0]);
        if (!read_block(g_fb.cur_bbmp, g_bmp)) return;
        g_fb.cur_group = g;
    }
    if (g_bmp[i / 8] & (1u << (i % 8))) {
        g_bmp[i / 8] &= static_cast<uint8_t>(~(1u << (i % 8)));
        ++g_fb.group_freed;
    }
}

void fb_end() {
    fb_flush_group();
    if (g_fb.total_freed != 0) sb_adjust(static_cast<int32_t>(g_fb.total_freed), 0);
}

// Allocate a free inode. `is_dir` updates the group's used-dirs count. Returns
// the inode number or 0.
uint32_t alloc_inode(bool is_dir) {
    for (uint32_t g = 0; g < g_sb.group_count; ++g) {
        uint8_t gd[32];
        if (!read_gd(g, gd)) return 0;
        if (rd16(&gd[14]) == 0) continue; // no free inodes
        const uint32_t ibmp = rd32(&gd[4]);
        if (!read_block(ibmp, g_bmp)) return 0;
        for (uint32_t i = 0; i < g_sb.inodes_per_group; ++i) {
            if (!(g_bmp[i / 8] & (1u << (i % 8)))) {
                g_bmp[i / 8] |= static_cast<uint8_t>(1u << (i % 8));
                if (!write_block(ibmp, g_bmp)) return 0;
                wr16(&gd[14], static_cast<uint16_t>(rd16(&gd[14]) - 1));
                if (is_dir) wr16(&gd[16], static_cast<uint16_t>(rd16(&gd[16]) + 1));
                write_gd(g, gd);
                sb_adjust(0, -1);
                return g * g_sb.inodes_per_group + i + 1;
            }
        }
    }
    return 0;
}

void free_inode(uint32_t ino, bool was_dir) {
    const uint32_t g = (ino - 1) / g_sb.inodes_per_group;
    const uint32_t i = (ino - 1) % g_sb.inodes_per_group;
    uint8_t gd[32];
    if (!read_gd(g, gd)) return;
    const uint32_t ibmp = rd32(&gd[4]);
    if (!read_block(ibmp, g_bmp)) return;
    if (g_bmp[i / 8] & (1u << (i % 8))) {
        g_bmp[i / 8] &= static_cast<uint8_t>(~(1u << (i % 8)));
        write_block(ibmp, g_bmp);
        wr16(&gd[14], static_cast<uint16_t>(rd16(&gd[14]) + 1));
        if (was_dir && rd16(&gd[16]) > 0) wr16(&gd[16], static_cast<uint16_t>(rd16(&gd[16]) - 1));
        write_gd(g, gd);
        sb_adjust(0, 1);
    }
}

// Resolve a path to (parent dir inode, leaf). Leaves g_inode = parent inode.
bool resolve_parent(const char *path, uint32_t *parent_ino, char *leaf, uint32_t cap) {
    uint32_t ino = 2;
    if (!read_inode(ino)) return false;
    const char *p = path;
    while (*p == '/') ++p;
    if (*p == 0) return false; // no leaf (it's the root)
    for (;;) {
        char comp[256];
        uint32_t n = 0;
        while (*p && *p != '/' && n + 1 < sizeof(comp)) comp[n++] = *p++;
        comp[n] = 0;
        while (*p == '/') ++p;
        if (*p == 0) {
            uint32_t i = 0;
            for (; comp[i] && i + 1 < cap; ++i) leaf[i] = comp[i];
            leaf[i] = 0;
            *parent_ino = ino;
            read_inode(ino); // ensure g_inode = parent
            return leaf[0] != 0;
        }
        if (!inode_is_dir()) return false;
        uint32_t next = dir_lookup(comp);
        if (next == 0 || !read_inode(next)) return false;
        // Follow an INTERMEDIATE symlink so creating a file through it works.
        // Modern Ubuntu usr-merges /bin /sbin /lib into symlinks -> usr/* , so
        // dpkg creating '/bin/nano.dpkg-new' must chase /bin -> usr/bin to find
        // the real parent dir. Without this, resolve_parent hit the symlink,
        // saw "not a directory", and failed ENOENT -> nano/htop (anything under
        // /bin) couldn't unpack. resolve_from follows symlinks; reuse it on the
        // target, rebased on the directory that holds the link for relative ones.
        uint32_t sl_depth = 0;
        while (inode_is_symlink() && sl_depth++ < 8) {
            char tgt[256];
            const int32_t tl = inode_read_symlink(tgt, sizeof(tgt));
            if (tl <= 0) return false;
            const uint32_t r = (tgt[0] == '/') ? resolve_from(2, tgt, 0, false)
                                               : resolve_from(ino, tgt, 0, false);
            if (r == 0 || !read_inode(r)) return false;
            next = r;
        }
        ino = next;
    }
}

bool inode_set_block(uint32_t lbn, uint32_t db, uint32_t *idx); // fwd: add_dirent grows dirs past 12 blocks via indirect

// Insert a directory entry (name -> ino, type) into directory `dir_ino`. Splits
// an existing entry's slack, or appends a new directory block if needed.
bool add_dirent(uint32_t dir_ino, const char *name, uint32_t ino, uint8_t type) {
    uint32_t nlen = 0;
    while (name[nlen]) ++nlen;
    const uint32_t need = roundup4(8 + nlen);
    const uint32_t bs = g_sb.block_size;
    if (!read_inode(dir_ino)) return false;
    const uint32_t dsize = inode_size();
    for (uint32_t lbn = 0; lbn * bs < dsize; ++lbn) {
        const uint32_t pb = map_block(lbn);
        if (pb == 0 || !read_block(pb, g_blk)) continue;
        uint32_t off = 0;
        while (off + 8 <= bs) {
            const uint32_t e_ino = rd32(&g_blk[off]);
            const uint16_t rec = rd16(&g_blk[off + 4]);
            const uint8_t en = g_blk[off + 6];
            if (rec == 0) break;
            // Guard corrupt on-disk rec_len: it must be at least the 8-byte header
            // and must not span past the block. Otherwise the split math below (and
            // the `rec - used` below) walks off / underflows -> OOB write into g_blk.
            if (rec < 8 || off + rec > bs) break;
            const uint32_t used = (e_ino == 0) ? 0 : roundup4(8 + en);
            // used > rec means a corrupt name_len; `rec - used` is unsigned and would
            // underflow to ~65535 and wrongly pass the fit test -> OOB write. Skip.
            if (used <= rec && rec - used >= need) {
                // Split: shrink the existing entry, place the new one in the slack.
                uint32_t noff = off;
                uint16_t nrec = rec;
                if (e_ino != 0) {
                    wr16(&g_blk[off + 4], static_cast<uint16_t>(used));
                    noff = off + used;
                    nrec = static_cast<uint16_t>(rec - used);
                }
                wr32(&g_blk[noff], ino);
                wr16(&g_blk[noff + 4], nrec);
                g_blk[noff + 6] = static_cast<uint8_t>(nlen);
                g_blk[noff + 7] = type;
                for (uint32_t i = 0; i < nlen; ++i) g_blk[noff + 8 + i] = static_cast<uint8_t>(name[i]);
                return write_block(pb, g_blk);
            }
            off += rec;
        }
    }
    // No slack: append a fresh directory block.
    const uint32_t nb = alloc_block();
    if (nb == 0) return false;
    for (uint32_t i = 0; i < bs; ++i) g_blk[i] = 0;
    wr32(&g_blk[0], ino);
    wr16(&g_blk[4], static_cast<uint16_t>(bs));
    g_blk[6] = static_cast<uint8_t>(nlen);
    g_blk[7] = type;
    for (uint32_t i = 0; i < nlen; ++i) g_blk[8 + i] = static_cast<uint8_t>(name[i]);
    if (!write_block(nb, g_blk)) return false;
    // Link the new block into the dir inode at logical block `lbn`, growing the
    // i_block map via direct OR indirect slots as needed. A directory that
    // exceeds 12 blocks (e.g. /var/lib/dpkg/info after a base image with 100s of
    // packages -- genext2fs builds it with indirect dir blocks) must keep
    // growing: the old code wrote only direct slots and refused lbn>=12, so
    // dpkg's md5sums/.list creation failed ENOENT once info filled 12 blocks.
    // inode_set_block mirrors map_block (which dir_lookup/the slack scan already
    // use to READ those blocks), so reads and writes agree. g_blk holds the new
    // dir block but is already persisted above; inode_set_block uses the
    // g_ind/g_ind2/g_ind3 + g_bmp scratch, so no aliasing.
    if (!read_inode(dir_ino)) return false;
    const uint32_t lbn = dsize / bs;
    uint32_t idx = 0; // index blocks newly allocated (for i_blocks accounting)
    if (!inode_set_block(lbn, nb, &idx)) return false;
    wr32(&g_inode[4], dsize + bs);
    const uint32_t iblocks = rd32(&g_inode[28]) + (1 + idx) * (bs / kSector);
    wr32(&g_inode[28], iblocks);
    return write_inode(dir_ino);
}

// Free all data blocks of the inode currently in g_inode (direct + single
// indirect). Used by truncate / unlink.
void free_inode_blocks() {
    // A FAST SYMLINK stores its target string INLINE in the 60-byte i_block[]
    // area (i_size <= 60, no data blocks) -- those bytes are the target text,
    // NOT block pointers. Walking them as block pointers frees random blocks,
    // INCLUDING every group's bitmap + inode-table blocks -> catastrophic FS
    // corruption (dpkg unpacks many symlinks; freeing one shredded the whole
    // disk's metadata, destroying base binaries like /usr/bin/dash and apt's
    // method code pages -> SIGSEGV). A fast symlink owns no data blocks, so
    // there is nothing to free. (ext2_symlink stores <=60-char targets inline.)
    const uint16_t mode_ = rd16(&g_inode[0]);
    const uint32_t size_ = rd32(&g_inode[4]);
    if ((mode_ & 0xF000u) == 0xA000u && size_ <= 60u) return; // S_IFLNK fast symlink
    const uint32_t per = g_sb.block_size / 4;
    fb_begin(); // batched frees: one bitmap+gd write per group, one sb_adjust
    for (uint32_t i = 0; i < 12; ++i) {
        const uint32_t b = rd32(&g_inode[40 + i * 4]);
        if (b) fb_add(b);
    }
    // single-indirect (i_block[12])
    const uint32_t ind = rd32(&g_inode[40 + 12 * 4]);
    if (ind) {
        if (read_block(ind, g_ind2)) {
            for (uint32_t i = 0; i < per; ++i) {
                const uint32_t b = rd32(&g_ind2[i * 4]);
                if (b) fb_add(b);
            }
        }
        fb_add(ind);
    }
    // double-indirect (i_block[13]): g_ind2 = top table, g_ind = leaf table.
    const uint32_t dind = rd32(&g_inode[40 + 13 * 4]);
    if (dind) {
        if (read_block(dind, g_ind2)) {
            for (uint32_t i = 0; i < per; ++i) {
                const uint32_t mid = rd32(&g_ind2[i * 4]);
                if (mid == 0) continue;
                if (read_block(mid, g_ind)) {
                    for (uint32_t j = 0; j < per; ++j) {
                        const uint32_t b = rd32(&g_ind[j * 4]);
                        if (b) fb_add(b);
                    }
                }
                fb_add(mid);
            }
        }
        fb_add(dind);
    }
    // triple-indirect (i_block[14]): g_ind2 = top, g_ind3 = mid, g_ind = leaf.
    const uint32_t tind = rd32(&g_inode[40 + 14 * 4]);
    if (tind) {
        if (read_block(tind, g_ind2)) {
            for (uint32_t i = 0; i < per; ++i) {
                const uint32_t d2 = rd32(&g_ind2[i * 4]);
                if (d2 == 0) continue;
                if (read_block(d2, g_ind3)) {
                    for (uint32_t j = 0; j < per; ++j) {
                        const uint32_t mid = rd32(&g_ind3[j * 4]);
                        if (mid == 0) continue;
                        if (read_block(mid, g_ind)) {
                            for (uint32_t k = 0; k < per; ++k) {
                                const uint32_t b = rd32(&g_ind[k * 4]);
                                if (b) fb_add(b);
                            }
                        }
                        fb_add(mid);
                    }
                }
                fb_add(d2);
            }
        }
        fb_add(tind);
    }
    fb_end();
}

// Write-side of map_block: install physical block `db` as the current g_inode's
// logical block `lbn`, allocating single/double/triple-indirect index blocks as
// needed. Mirrors map_block's level layout exactly so reads and writes agree.
// *idx counts newly-allocated INDEX blocks (for i_blocks accounting; the caller
// counts data blocks). Index blocks are read-modify-written per call -- simple
// and correct; whole-file writes here are not the hot path. Returns false on
// disk-full / IO error. Buffers: g_ind/g_ind2/g_ind3 for the up-to-3 index
// levels (g_blk, which holds the data block, is untouched).
bool inode_set_block(uint32_t lbn, uint32_t db, uint32_t *idx) {
    uint8_t *iblock = &g_inode[40];
    const uint32_t per = g_sb.block_size / 4;
    const uint32_t bs = g_sb.block_size;
    if (lbn < 12) { wr32(&iblock[lbn * 4], db); return true; }
    lbn -= 12;
    if (lbn < per) { // single-indirect, i_block[12]
        uint32_t ind = rd32(&iblock[12 * 4]);
        if (ind == 0) {
            ind = alloc_block(); if (ind == 0) return false; ++*idx;
            for (uint32_t i = 0; i < bs; ++i) g_ind[i] = 0;
            wr32(&iblock[12 * 4], ind);
        } else if (!read_block(ind, g_ind)) return false;
        wr32(&g_ind[lbn * 4], db);
        return write_block(ind, g_ind);
    }
    lbn -= per;
    if (lbn < per * per) { // double-indirect, i_block[13]: g_ind=top, g_ind2=leaf
        uint32_t dind = rd32(&iblock[13 * 4]);
        bool top_dirty = false;
        if (dind == 0) {
            dind = alloc_block(); if (dind == 0) return false; ++*idx; top_dirty = true;
            for (uint32_t i = 0; i < bs; ++i) g_ind[i] = 0;
            wr32(&iblock[13 * 4], dind);
        } else if (!read_block(dind, g_ind)) return false;
        const uint32_t ti = lbn / per, li = lbn % per;
        uint32_t mid = rd32(&g_ind[ti * 4]);
        if (mid == 0) {
            mid = alloc_block(); if (mid == 0) return false; ++*idx;
            for (uint32_t i = 0; i < bs; ++i) g_ind2[i] = 0;
            wr32(&g_ind[ti * 4], mid); top_dirty = true;
        } else if (!read_block(mid, g_ind2)) return false;
        wr32(&g_ind2[li * 4], db);
        if (!write_block(mid, g_ind2)) return false;
        if (top_dirty && !write_block(dind, g_ind)) return false;
        return true;
    }
    lbn -= per * per;
    if (lbn < per * per * per) { // triple, i_block[14]: g_ind=top,g_ind2=mid,g_ind3=leaf
        uint32_t tind = rd32(&iblock[14 * 4]);
        bool top_dirty = false;
        if (tind == 0) {
            tind = alloc_block(); if (tind == 0) return false; ++*idx; top_dirty = true;
            for (uint32_t i = 0; i < bs; ++i) g_ind[i] = 0;
            wr32(&iblock[14 * 4], tind);
        } else if (!read_block(tind, g_ind)) return false;
        const uint32_t ai = lbn / (per * per), bi = (lbn / per) % per, ci = lbn % per;
        uint32_t d2 = rd32(&g_ind[ai * 4]);
        bool mid_dirty = false;
        if (d2 == 0) {
            d2 = alloc_block(); if (d2 == 0) return false; ++*idx;
            for (uint32_t i = 0; i < bs; ++i) g_ind2[i] = 0;
            wr32(&g_ind[ai * 4], d2); top_dirty = true;
        } else if (!read_block(d2, g_ind2)) return false;
        uint32_t mid = rd32(&g_ind2[bi * 4]);
        if (mid == 0) {
            mid = alloc_block(); if (mid == 0) return false; ++*idx;
            for (uint32_t i = 0; i < bs; ++i) g_ind3[i] = 0;
            wr32(&g_ind2[bi * 4], mid); mid_dirty = true;
        } else if (!read_block(mid, g_ind3)) return false;
        wr32(&g_ind3[ci * 4], db);
        if (!write_block(mid, g_ind3)) return false;
        if (mid_dirty && !write_block(d2, g_ind2)) return false;
        if (top_dirty && !write_block(tind, g_ind)) return false;
        return true;
    }
    return false; // beyond triple-indirect (>16 GiB at 1 KiB blocks)
}

// Install `count` CONTIGUOUS mappings (db..db+count-1 at lbn..lbn+count-1) with
// per-leaf-table batched writes: each touched index table is read once, filled
// for the whole span, written once -- vs inode_set_block's read-modify-write
// per entry (2 sector round-trips per block, the other half of the old write
// wall). Mirrors map_block's level layout exactly. Same buffer discipline as
// inode_set_block: g_ind = top/single leaf, g_ind2 = double leaf / triple mid,
// g_ind3 = triple leaf; alloc_block inside is safe (g_bmp + g_gd dedicated).
bool inode_set_block_run(uint32_t lbn, uint32_t db, uint32_t count, uint32_t *idx) {
    uint8_t *iblock = &g_inode[40];
    const uint32_t per = g_sb.block_size / 4;
    const uint32_t bs = g_sb.block_size;
    while (count > 0) {
        if (lbn < 12) { // direct: in-inode, no table I/O (inode written by caller)
            wr32(&iblock[lbn * 4], db);
            ++lbn; ++db; --count;
            continue;
        }
        uint32_t l = lbn - 12;
        if (l < per) { // single-indirect leaf, i_block[12]
            uint32_t ind = rd32(&iblock[12 * 4]);
            if (ind == 0) {
                ind = alloc_block(); if (ind == 0) return false; ++*idx;
                for (uint32_t i = 0; i < bs; ++i) g_ind[i] = 0;
                wr32(&iblock[12 * 4], ind);
            } else if (!read_block(ind, g_ind)) return false;
            uint32_t n = per - l; if (n > count) n = count;
            for (uint32_t k = 0; k < n; ++k) wr32(&g_ind[(l + k) * 4], db + k);
            if (!write_block(ind, g_ind)) return false;
            lbn += n; db += n; count -= n;
            continue;
        }
        l -= per;
        if (l < per * per) { // double-indirect, i_block[13]: g_ind=top, g_ind2=leaf
            uint32_t dind = rd32(&iblock[13 * 4]);
            bool top_dirty = false;
            if (dind == 0) {
                dind = alloc_block(); if (dind == 0) return false; ++*idx; top_dirty = true;
                for (uint32_t i = 0; i < bs; ++i) g_ind[i] = 0;
                wr32(&iblock[13 * 4], dind);
            } else if (!read_block(dind, g_ind)) return false;
            const uint32_t ti = l / per, li = l % per;
            uint32_t mid = rd32(&g_ind[ti * 4]);
            if (mid == 0) {
                mid = alloc_block(); if (mid == 0) return false; ++*idx;
                for (uint32_t i = 0; i < bs; ++i) g_ind2[i] = 0;
                wr32(&g_ind[ti * 4], mid); top_dirty = true;
            } else if (!read_block(mid, g_ind2)) return false;
            uint32_t n = per - li; if (n > count) n = count;
            for (uint32_t k = 0; k < n; ++k) wr32(&g_ind2[(li + k) * 4], db + k);
            if (!write_block(mid, g_ind2)) return false;
            if (top_dirty && !write_block(dind, g_ind)) return false;
            lbn += n; db += n; count -= n;
            continue;
        }
        l -= per * per;
        if (l < per * per * per) { // triple, i_block[14]: g_ind=top,g_ind2=mid,g_ind3=leaf
            uint32_t tind = rd32(&iblock[14 * 4]);
            bool top_dirty = false;
            if (tind == 0) {
                tind = alloc_block(); if (tind == 0) return false; ++*idx; top_dirty = true;
                for (uint32_t i = 0; i < bs; ++i) g_ind[i] = 0;
                wr32(&iblock[14 * 4], tind);
            } else if (!read_block(tind, g_ind)) return false;
            const uint32_t ai = l / (per * per), bi = (l / per) % per, ci = l % per;
            uint32_t d2 = rd32(&g_ind[ai * 4]);
            bool mid_dirty = false;
            if (d2 == 0) {
                d2 = alloc_block(); if (d2 == 0) return false; ++*idx;
                for (uint32_t i = 0; i < bs; ++i) g_ind2[i] = 0;
                wr32(&g_ind[ai * 4], d2); top_dirty = true;
            } else if (!read_block(d2, g_ind2)) return false;
            uint32_t mid = rd32(&g_ind2[bi * 4]);
            if (mid == 0) {
                mid = alloc_block(); if (mid == 0) return false; ++*idx;
                for (uint32_t i = 0; i < bs; ++i) g_ind3[i] = 0;
                wr32(&g_ind2[bi * 4], mid); mid_dirty = true;
            } else if (!read_block(mid, g_ind3)) return false;
            uint32_t n = per - ci; if (n > count) n = count;
            for (uint32_t k = 0; k < n; ++k) wr32(&g_ind3[(ci + k) * 4], db + k);
            if (!write_block(mid, g_ind3)) return false;
            if (mid_dirty && !write_block(d2, g_ind2)) return false;
            if (top_dirty && !write_block(tind, g_ind)) return false;
            lbn += n; db += n; count -= n;
            continue;
        }
        return false; // beyond triple-indirect
    }
    return true;
}

} // namespace

// Owner stamped onto newly-created inodes. The syscall layer sets this to the
// caller's euid/egid right before a create so a non-root user owns what it makes;
// default 0/0 (crowley) means no behaviour change while logged in as root. A
// rewrite of an EXISTING file preserves that file's owner instead.
static uint16_t g_create_uid = 0;
static uint16_t g_create_gid = 0;
void ext2_set_create_owner(uint32_t uid, uint32_t gid) {
    g_create_uid = static_cast<uint16_t>(uid);
    g_create_gid = static_cast<uint16_t>(gid);
}

int64_t ext2_write_file(const char *path, const char *buf, uint32_t len) {
    if (!g_sb.mounted) return -1;
    dentry_invalidate_all(); // path->inode may change (create); keep cache coherent
    uint32_t parent_ino = 0;
    char leaf[256];
    if (!resolve_parent(path, &parent_ino, leaf, sizeof(leaf))) return -1;
    if (!inode_is_dir()) return -1; // parent isn't a directory

    // Existing file? Truncate it (free old blocks) and reuse the inode.
    const uint32_t existing = dir_lookup(leaf);
    uint32_t ino = existing;
    bool is_new = false;
    if (existing != 0) {
        if (!read_inode(existing)) return -1;
        if (inode_is_dir()) return -1; // refuse to overwrite a directory
        free_inode_blocks();
    } else {
        ino = alloc_inode(false);
        if (ino == 0) return -1;
        is_new = true;
    }

    // Owner: a rewrite preserves the existing file's owner; a new file gets the
    // caller's euid/egid (ext2_set_create_owner). Captured BEFORE the inode zero
    // because for an existing file g_inode still holds the old inode here.
    const uint16_t own_uid = is_new ? g_create_uid : rd16(&g_inode[2]);
    const uint16_t own_gid = is_new ? g_create_gid : rd16(&g_inode[24]);
    // Build the inode and allocate/write the data blocks (direct + 1 indirect).
    for (uint32_t i = 0; i < g_sb.inode_size; ++i) g_inode[i] = 0;
    wr16(&g_inode[0], 0x8000 | 0644); // S_IFREG | rw-r--r--
    wr16(&g_inode[2], own_uid);       // i_uid
    wr16(&g_inode[24], own_gid);      // i_gid
    wr16(&g_inode[26], 1);            // links_count
    stamp_inode_all(now_epoch_u32()); // atime/ctime/mtime
    const uint32_t bs = g_sb.block_size;
    uint32_t blocks_used = 0;
    uint32_t written = 0;
    for (uint32_t lbn = 0; written < len; ++lbn) {
        const uint32_t db = alloc_block();
        if (db == 0) { /* disk full: best-effort, stop */ break; }
        ++blocks_used;
        uint32_t n = len - written;
        if (n > bs) n = bs;
        for (uint32_t i = 0; i < bs; ++i) g_blk[i] = i < n ? static_cast<uint8_t>(buf[written + i]) : 0;
        if (!write_block(db, g_blk)) break;
        // Install db at logical block lbn -- direct / single / double / triple
        // indirect, allocating index blocks as needed (mirrors map_block). This
        // is what lets guest-written files exceed the old 268 KiB single-indirect
        // cap (busybox cp / apt packages were silently truncated before).
        if (!inode_set_block(lbn, db, &blocks_used)) break;
        written += n;
    }
    wr32(&g_inode[4], written);                      // i_size
    wr32(&g_inode[28], blocks_used * (bs / kSector)); // i_blocks (512-byte units)
    if (!write_inode(ino)) return -1;

    if (is_new && !add_dirent(parent_ino, leaf, ino, 1 /*EXT2_FT_REG_FILE*/)) {
        return -1;
    }
    return static_cast<int64_t>(written);
}

// Incremental write at an arbitrary offset: write `len` bytes from `buf` at byte
// offset `off` of file `path`, extending as needed. Unlike ext2_write_file (which
// rewrites the WHOLE file -- O(n^2) for chunked writes and capped by the caller's
// RAM buffer), this touches only the affected blocks: existing blocks are read-
// modify-written, new blocks allocated on demand via inode_set_block (direct /
// single / double / triple indirect). This is what makes large guest writes
// practical (apt .deb downloads, dpkg-extracted binaries). Creates the file if
// absent. Returns bytes written, or -1 on error. Buffers: g_inode = the file's
// inode; g_blk = the data block; g_ind/g_ind2/g_ind3 = index tables (map_block /
// inode_set_block); g_bmp = the allocator -- all distinct, so no self-clobber.
int64_t ext2_pwrite(const char *path, uint64_t off, const char *buf, uint32_t len) {
    if (!g_sb.mounted) return -1;
    uint32_t parent_ino = 0;
    char leaf[256];
    if (!resolve_parent(path, &parent_ino, leaf, sizeof(leaf))) return -1;
    if (!inode_is_dir()) return -1;
    uint32_t ino = dir_lookup(leaf);
    const bool is_new = (ino == 0);
    if (is_new) {
        dentry_invalidate_all();
        ino = alloc_inode(false);
        if (ino == 0) return -1;
        for (uint32_t i = 0; i < g_sb.inode_size; ++i) g_inode[i] = 0;
        wr16(&g_inode[0], 0x8000 | 0644); // S_IFREG | rw-r--r--
        wr16(&g_inode[2], g_create_uid);  // i_uid (creator's euid)
        wr16(&g_inode[24], g_create_gid); // i_gid (creator's egid)
        wr16(&g_inode[26], 1);            // links_count
        stamp_inode_all(now_epoch_u32());
    } else {
        if (!read_inode(ino)) return -1;
        if (inode_is_dir()) return -1; // refuse to write a directory
    }
    const uint32_t bs = g_sb.block_size;
    const uint64_t cur_size = rd32(&g_inode[4]);
    uint64_t blocks512 = rd32(&g_inode[28]);
    uint32_t added = 0; // newly-allocated data + index blocks (for i_blocks)
    uint64_t pos = off;
    uint32_t srcoff = 0;
    while (srcoff < len) {
        const uint32_t lbn = static_cast<uint32_t>(pos / bs);
        const uint32_t boff = static_cast<uint32_t>(pos % bs);
        // BATCHED FAST PATH: block-aligned full-block writes into unmapped
        // (fresh/hole) blocks -- the sequential-extract hot path (dpkg/tar/cp).
        // Allocate a contiguous run in one bitmap pass, stage the data, write it
        // as ONE virtio request, install the mappings with per-table batched
        // writes. Per 128 staged blocks this is ~5 requests where the per-block
        // path needed ~600 (alloc 6 + zero 1 + data 1 + index 2, each x128).
        if (boff == 0 && len - srcoff >= bs && map_block(lbn) == 0) {
            uint32_t maxblks = (len - srcoff) / bs;
            const uint32_t stage_cap = kWStageBytes / bs;
            if (maxblks > stage_cap) maxblks = stage_cap;
            // run length = consecutive unmapped lbns (sparse middles stay exact)
            uint32_t want = 1;
            while (want < maxblks && map_block(lbn + want) == 0) ++want;
            uint32_t start_db = 0;
            const uint32_t got = alloc_block_run(want, &start_db);
            if (got == 0) break; // disk full -- best-effort short write
            const uint32_t nbytes = got * bs;
            for (uint32_t i = 0; i < nbytes; ++i) g_wstage[i] = static_cast<uint8_t>(buf[srcoff + i]);
            if (!write_blocks_raw(start_db, g_wstage, got)) break;
            added += got;
            uint32_t idx = 0;
            if (!inode_set_block_run(lbn, start_db, got, &idx)) break;
            added += idx;
            pos += nbytes;
            srcoff += nbytes;
            continue;
        }
        uint32_t chunk = bs - boff;
        if (chunk > len - srcoff) chunk = len - srcoff;
        uint32_t db = map_block(lbn);
        bool newblk = false;
        if (db == 0) {
            db = alloc_block();
            if (db == 0) break; // disk full -- best-effort short write
            newblk = true; ++added;
            for (uint32_t i = 0; i < bs; ++i) g_blk[i] = 0; // zero-fill hole/partial
        } else if (!read_block(db, g_blk)) break;
        for (uint32_t i = 0; i < chunk; ++i) g_blk[boff + i] = static_cast<uint8_t>(buf[srcoff + i]);
        if (!write_block(db, g_blk)) break;
        if (newblk) {
            uint32_t idx = 0;
            if (!inode_set_block(lbn, db, &idx)) break;
            added += idx;
        }
        pos += chunk;
        srcoff += chunk;
    }
    uint64_t newsize = off + srcoff;
    if (newsize < cur_size) newsize = cur_size;
    wr32(&g_inode[4], static_cast<uint32_t>(newsize));
    if (added) blocks512 += static_cast<uint64_t>(added) * (bs / kSector);
    wr32(&g_inode[28], static_cast<uint32_t>(blocks512));
    stamp_inode_all(now_epoch_u32());
    if (!write_inode(ino)) return -1;
    if (is_new && !add_dirent(parent_ino, leaf, ino, 1 /*EXT2_FT_REG_FILE*/)) return -1;
    return static_cast<int64_t>(srcoff);
}

bool ext2_symlink(const char *target, const char *path) {
    if (!g_sb.mounted || target == nullptr || path == nullptr) return false;
    uint32_t tlen = 0;
    while (target[tlen]) ++tlen;
    if (tlen == 0 || tlen > 255) return false; // ext2 symlink upper bound is 255 anyway
    uint32_t parent_ino = 0;
    char leaf[256];
    if (!resolve_parent(path, &parent_ino, leaf, sizeof(leaf))) return false;
    if (!inode_is_dir()) return false;
    if (dir_lookup(leaf) != 0) return false; // already exists

    const uint32_t ino = alloc_inode(false);
    if (ino == 0) return false;

    const uint32_t bs = g_sb.block_size;
    uint32_t blk = 0;
    if (tlen > 60) {
        blk = alloc_block();
        if (blk == 0) { free_inode(ino, false); return false; }
    }

    for (uint32_t i = 0; i < g_sb.inode_size; ++i) g_inode[i] = 0;
    wr16(&g_inode[0], 0xA000 | 0777); // S_IFLNK, mode rwxrwxrwx (the kernel ignores symlink mode bits)
    wr16(&g_inode[26], 1);            // links_count
    stamp_inode_all(now_epoch_u32());
    wr32(&g_inode[4], tlen);          // i_size = target length
    if (tlen <= 60) {
        // Fast symlink: inline in i_block (offset 40, 15 * 4 = 60 bytes).
        for (uint32_t i = 0; i < tlen; ++i) g_inode[40 + i] = static_cast<uint8_t>(target[i]);
        wr32(&g_inode[28], 0); // no data blocks
    } else {
        for (uint32_t i = 0; i < bs; ++i) g_blk[i] = (i < tlen) ? static_cast<uint8_t>(target[i]) : 0;
        if (!write_block(blk, g_blk)) {
            free_block(blk); free_inode(ino, false);
            return false;
        }
        wr32(&g_inode[40], blk);
        wr32(&g_inode[28], bs / kSector);
    }
    if (!write_inode(ino)) {
        if (blk) free_block(blk);
        free_inode(ino, false);
        return false;
    }
    if (!add_dirent(parent_ino, leaf, ino, 7 /*EXT2_FT_SYMLINK*/)) {
        if (blk) free_block(blk);
        free_inode(ino, false);
        return false;
    }
    return true;
}

bool ext2_mkdir(const char *path) {
    if (!g_sb.mounted) return false;
    dentry_invalidate_all(); // new dir entry; keep dentry cache coherent
    uint32_t parent_ino = 0;
    char leaf[256];
    if (!resolve_parent(path, &parent_ino, leaf, sizeof(leaf))) return false;
    if (!inode_is_dir()) return false;
    if (dir_lookup(leaf) != 0) return false; // already exists

    const uint32_t ino = alloc_inode(true);
    if (ino == 0) return false;
    const uint32_t db = alloc_block();
    if (db == 0) { free_inode(ino, true); return false; }
    const uint32_t bs = g_sb.block_size;

    // Directory data block: "." (-> self) then ".." (-> parent), the second
    // entry's rec_len filling the rest of the block.
    for (uint32_t i = 0; i < bs; ++i) g_blk[i] = 0;
    wr32(&g_blk[0], ino); wr16(&g_blk[4], 12); g_blk[6] = 1; g_blk[7] = 2; g_blk[8] = '.';
    wr32(&g_blk[12], parent_ino); wr16(&g_blk[16], static_cast<uint16_t>(bs - 12));
    g_blk[18] = 2; g_blk[19] = 2; g_blk[20] = '.'; g_blk[21] = '.';
    if (!write_block(db, g_blk)) return false;

    // The directory inode: mode 0755, size = one block, links 2 (self + "."),
    // one direct block.
    for (uint32_t i = 0; i < g_sb.inode_size; ++i) g_inode[i] = 0;
    wr16(&g_inode[0], 0x4000 | 0755); // S_IFDIR
    wr16(&g_inode[2], g_create_uid);  // i_uid (creator's euid)
    wr16(&g_inode[24], g_create_gid); // i_gid (creator's egid)
    wr16(&g_inode[26], 2);            // links: the dir's own entry + "."
    stamp_inode_all(now_epoch_u32());
    wr32(&g_inode[4], bs);
    wr32(&g_inode[28], bs / kSector);
    wr32(&g_inode[40], db);
    if (!write_inode(ino)) return false;

    // Bump the parent's link count (its new ".." back-reference).
    if (read_inode(parent_ino)) {
        wr16(&g_inode[26], static_cast<uint16_t>(rd16(&g_inode[26]) + 1));
        write_inode(parent_ino);
    }
    return add_dirent(parent_ino, leaf, ino, 2 /*EXT2_FT_DIR*/);
}

namespace {

// Strip the directory entry `leaf` from `dir_ino`. Folds the freed space into
// the previous entry's rec_len (or clears the inode field if it was first).
// Returns true if the entry was found and removed.
bool remove_dirent(uint32_t dir_ino, const char *leaf) {
    if (!read_inode(dir_ino)) return false;
    const uint32_t bs = g_sb.block_size;
    const uint32_t dsize = inode_size();
    uint32_t leaf_len = 0;
    while (leaf[leaf_len]) ++leaf_len;
    for (uint32_t lbn = 0; lbn * bs < dsize; ++lbn) {
        const uint32_t pb = map_block(lbn);
        if (pb == 0 || !read_block(pb, g_blk)) continue;
        uint32_t off = 0, prev = 0xFFFFFFFF;
        while (off + 8 <= bs) {
            const uint32_t e_ino = rd32(&g_blk[off]);
            const uint16_t rec = rd16(&g_blk[off + 4]);
            const uint8_t en = g_blk[off + 6];
            if (rec == 0) break;
            // Same bounds guard the other dir parsers enforce: a corrupt rec_len
            // (< header, or spanning past the block) would make `off += rec`
            // walk off the end, and reading g_blk[off+8+i] for the name compare
            // over-read past g_blk into the adjacent g_ind scratch. Skip the block.
            if (rec < 8 || off + rec > bs || off + 8u + en > bs) break;
            if (e_ino != 0 && en == leaf_len) {
                bool eq = true;
                for (uint32_t i = 0; i < en && eq; ++i) {
                    if (g_blk[off + 8 + i] != static_cast<uint8_t>(leaf[i])) eq = false;
                }
                if (eq) {
                    if (prev != 0xFFFFFFFF) {
                        wr16(&g_blk[prev + 4], static_cast<uint16_t>(rd16(&g_blk[prev + 4]) + rec));
                    } else {
                        wr32(&g_blk[off], 0); // first in block: zero ino
                    }
                    write_block(pb, g_blk);
                    return true;
                }
            }
            prev = off;
            off += rec;
        }
    }
    return false;
}

// Free blocks at logical positions [start_lbn, end_lbn) -- the i_block array's
// direct + indirect entries get cleared as we walk. Used by truncate and the
// post-unlink reclaim path. Does NOT touch i_size or i_blocks; the caller
// updates those.
void free_blocks_range(uint32_t start_lbn, uint32_t end_lbn) {
    const uint32_t bs = g_sb.block_size;
    const uint32_t per = bs / 4;
    fb_begin(); // batched frees (one bitmap+gd write per group, one sb_adjust)
    // ---- direct (lbn 0..11) + single-indirect (lbn 12..12+per-1) ----
    // Bound the per-lbn loop at the single-indirect end; the double/triple tiers
    // below are walked table-at-a-time (a large-file truncate spans millions of
    // logical blocks -- iterating each would be O(n)).
    const uint32_t single_end = (end_lbn < 12 + per) ? end_lbn : 12 + per;
    bool ind_loaded = false, ind_dirty = false;
    uint32_t ind = 0;
    for (uint32_t lbn = start_lbn; lbn < single_end; ++lbn) {
        if (lbn < 12) {
            const uint32_t b = rd32(&g_inode[40 + lbn * 4]);
            if (b) { fb_add(b); wr32(&g_inode[40 + lbn * 4], 0); }
        } else { // lbn in [12, 12+per)
            // Load the single-indirect table ONCE for the whole range (it used
            // to be read+written per block -- O(n) table rewrites on truncate).
            if (!ind_loaded) {
                ind = rd32(&g_inode[40 + 12 * 4]);
                if (ind == 0 || !read_block(ind, g_ind)) { ind = 0; }
                ind_loaded = true;
            }
            if (ind != 0) {
                const uint32_t k = lbn - 12;
                const uint32_t b = rd32(&g_ind[k * 4]);
                if (b) { fb_add(b); wr32(&g_ind[k * 4], 0); ind_dirty = true; }
            }
        }
    }
    if (ind != 0 && ind_dirty) write_block(ind, g_ind);
    // If we cleared the whole indirect block, drop it too.
    if (start_lbn <= 12 && end_lbn >= 12 + per) {
        const uint32_t whole = rd32(&g_inode[40 + 12 * 4]);
        if (whole) { fb_add(whole); wr32(&g_inode[40 + 12 * 4], 0); }
    }
    // ---- double-indirect (i_block[13]) and triple-indirect (i_block[14]) ----
    // The old range-free stopped at single-indirect: truncating a file that used
    // these tiers (>~268 KiB with 1 KiB blocks) freed NONE of their blocks and
    // left i_block[13]/[14] pointing at them -> (a) leaked every double/triple
    // data + index block, and (b) a later re-grow read the STALE still-allocated
    // pointer via map_block, resurrecting pre-truncate data (stale disclosure).
    // Free every leaf data block whose logical lbn falls in [start_lbn,end_lbn),
    // clear its slot, and reclaim any index table that becomes fully empty
    // (clearing the parent slot) -- so map_block later returns 0 and the re-grow
    // allocates a fresh zeroed block. g_ind2/g_ind3/g_ind buffer roles mirror
    // free_inode_blocks (top/mid/leaf); the single-indirect pass above is done
    // with g_ind by here, so no aliasing.
    //
    // Free the in-range leaf data blocks of one leaf table (block `mid`, whose
    // first logical block is `lbn_lo`); free+clear the leaf table itself iff it
    // ends fully empty. Returns true if the leaf table was reclaimed.
    auto free_leaf = [&](uint32_t mid, uint32_t lbn_lo) -> bool {
        if (mid == 0 || !read_block(mid, g_ind)) return false;
        bool dirty = false;
        for (uint32_t j = 0; j < per; ++j) {
            const uint32_t lbn = lbn_lo + j;
            if (lbn < start_lbn || lbn >= end_lbn) continue;
            const uint32_t b = rd32(&g_ind[j * 4]);
            if (b) { fb_add(b); wr32(&g_ind[j * 4], 0); dirty = true; }
        }
        bool empty = true;
        for (uint32_t j = 0; j < per; ++j) if (rd32(&g_ind[j * 4]) != 0) { empty = false; break; }
        if (empty) { fb_add(mid); return true; }
        if (dirty) write_block(mid, g_ind);
        return false;
    };
    // double-indirect: i_block[13] -> top table (g_ind2), each slot -> a leaf.
    {
        const uint32_t base2 = 12 + per;
        if (end_lbn > base2) {
            const uint32_t dind = rd32(&g_inode[40 + 13 * 4]);
            if (dind != 0 && read_block(dind, g_ind2)) {
                bool top_dirty = false;
                for (uint32_t i = 0; i < per; ++i) {
                    const uint32_t lbn_lo = base2 + i * per;
                    if (lbn_lo + per <= start_lbn || lbn_lo >= end_lbn) continue;
                    const uint32_t mid = rd32(&g_ind2[i * 4]);
                    if (mid == 0) continue;
                    if (free_leaf(mid, lbn_lo)) { wr32(&g_ind2[i * 4], 0); top_dirty = true; }
                }
                bool top_empty = true;
                for (uint32_t i = 0; i < per; ++i) if (rd32(&g_ind2[i * 4]) != 0) { top_empty = false; break; }
                if (top_empty) { fb_add(dind); wr32(&g_inode[40 + 13 * 4], 0); }
                else if (top_dirty) write_block(dind, g_ind2);
            }
        }
    }
    // triple-indirect: i_block[14] -> top (g_ind2) -> mid tables (g_ind3) -> leaves.
    {
        const uint32_t base3 = 12 + per + per * per;
        if (end_lbn > base3) {
            const uint32_t tind = rd32(&g_inode[40 + 14 * 4]);
            if (tind != 0 && read_block(tind, g_ind2)) {
                bool top_dirty = false;
                for (uint32_t i = 0; i < per; ++i) {
                    const uint32_t d2_lo = base3 + i * per * per;
                    if (d2_lo + per * per <= start_lbn || d2_lo >= end_lbn) continue;
                    const uint32_t d2 = rd32(&g_ind2[i * 4]);
                    if (d2 == 0 || !read_block(d2, g_ind3)) continue;
                    bool mid_dirty = false;
                    for (uint32_t j = 0; j < per; ++j) {
                        const uint32_t lbn_lo = d2_lo + j * per;
                        if (lbn_lo + per <= start_lbn || lbn_lo >= end_lbn) continue;
                        const uint32_t mid = rd32(&g_ind3[j * 4]);
                        if (mid == 0) continue;
                        if (free_leaf(mid, lbn_lo)) { wr32(&g_ind3[j * 4], 0); mid_dirty = true; }
                    }
                    bool mid_empty = true;
                    for (uint32_t j = 0; j < per; ++j) if (rd32(&g_ind3[j * 4]) != 0) { mid_empty = false; break; }
                    if (mid_empty) { fb_add(d2); wr32(&g_ind2[i * 4], 0); top_dirty = true; }
                    else if (mid_dirty) write_block(d2, g_ind3);
                }
                bool top_empty = true;
                for (uint32_t i = 0; i < per; ++i) if (rd32(&g_ind2[i * 4]) != 0) { top_empty = false; break; }
                if (top_empty) { fb_add(tind); wr32(&g_inode[40 + 14 * 4], 0); }
                else if (top_dirty) write_block(tind, g_ind2);
            }
        }
    }
    fb_end();
}

} // namespace

bool ext2_unlink(const char *path) {
    if (!g_sb.mounted) return false;
    dentry_invalidate_all(); // path removed (inode freed/reused); must drop cache
    uint32_t parent_ino = 0;
    char leaf[256];
    if (!resolve_parent(path, &parent_ino, leaf, sizeof(leaf))) return false;
    const uint32_t ino = dir_lookup(leaf);
    if (ino == 0) return false;
    if (!read_inode(ino)) return false;
    const bool was_dir = inode_is_dir();
    // rmdir of a directory: (a) POSIX refuses a non-empty dir -- removing its
    // dirent would orphan every child inode; (b) a dir's links_count is 2
    // (parent entry + "." self-link), so the generic "decrement once, free at
    // 0" path below never freed it -- EVERY removed dir leaked its inode + data
    // block (apt's tmp.ci create/remove cycle exhausts inodes over a real
    // multi-package install). Free a dir outright once empty, and give the
    // parent back the ".." backref link mkdir() added.
    if (was_dir && !dir_is_empty()) return false; // -ENOTEMPTY
    if (!remove_dirent(parent_ino, leaf)) return false;

    if (was_dir) {
        if (read_inode(ino)) {
            wr16(&g_inode[26], 0);
            write_inode(ino);
            free_inode_blocks();
            free_inode(ino, true);
        }
        if (read_inode(parent_ino)) {
            uint16_t pl = rd16(&g_inode[26]);
            if (pl > 2) { wr16(&g_inode[26], pl - 1); write_inode(parent_ino); }
        }
        return true;
    }
    // Regular file / symlink: drop a link; free the inode + data at zero.
    if (read_inode(ino)) {
        uint16_t links = rd16(&g_inode[26]);
        if (links > 0) --links;
        wr16(&g_inode[26], links);
        write_inode(ino);
        if (links == 0) {
            free_inode_blocks();
            free_inode(ino, false);
        }
    }
    return true;
}

bool ext2_rename(const char *old_path, const char *new_path) {
    if (!g_sb.mounted) return false;
    dentry_invalidate_all(); // old path -> inode mapping changes; must drop cache
    // Resolve both parents + leaves.
    uint32_t old_parent = 0, new_parent = 0;
    char old_leaf[256], new_leaf[256];
    if (!resolve_parent(old_path, &old_parent, old_leaf, sizeof(old_leaf))) return false;
    if (!resolve_parent(new_path, &new_parent, new_leaf, sizeof(new_leaf))) return false;
    if (!read_inode(old_parent)) return false;
    const uint32_t ino = dir_lookup(old_leaf);
    if (ino == 0) return false;
    if (!read_inode(ino)) return false;
    const bool is_dir = inode_is_dir();

    // If the new name already exists, unlink it first (POSIX semantics:
    // rename atomically replaces).
    if (!read_inode(new_parent)) return false;
    const uint32_t existing = dir_lookup(new_leaf);
    if (existing != 0) {
        if (existing == ino) {
            // Same file -- nothing to do (e.g., rename("a", "a")).
            return true;
        }
        // POSIX: refuse to replace a NON-EMPTY directory (ENOTEMPTY). Silently
        // clobbering it here orphaned the target's children (lost inodes/blocks)
        // -- a real data-loss / conformance hole. read_inode loads `existing`;
        // dir_is_empty() then inspects it before we touch anything.
        if (read_inode(existing) && inode_is_dir() && !dir_is_empty()) return false;
        // Remove the existing entry from new_parent.
        if (!read_inode(new_parent)) return false; // dir_is_empty left `existing` loaded
        if (!remove_dirent(new_parent, new_leaf)) return false;
        if (read_inode(existing)) {
            const bool ex_dir = inode_is_dir();
            if (ex_dir) {
                // An empty dir (guaranteed by the dir_is_empty guard above) has
                // links 2 ("." + its parent's entry). Replacing it removes BOTH,
                // so free it outright and drop new_parent's ".." backref -- the old
                // "decrement by 1" left links at 1 so the inode + data block LEAKED
                // (mirrors ext2_unlink's rmdir handling).
                wr16(&g_inode[26], 0);
                write_inode(existing);
                free_inode_blocks(); // g_inode still holds `existing`
                free_inode(existing, true);
                if (read_inode(new_parent)) {
                    uint16_t pl = rd16(&g_inode[26]);
                    if (pl > 0) wr16(&g_inode[26], static_cast<uint16_t>(pl - 1));
                    write_inode(new_parent);
                }
            } else {
                uint16_t links = rd16(&g_inode[26]);
                if (links > 0) --links;
                wr16(&g_inode[26], links);
                write_inode(existing);
                if (links == 0) {
                    free_inode_blocks();
                    free_inode(existing, false);
                }
            }
        }
    }

    // Add the destination entry FIRST, then remove the source -- soft-updates
    // ordering. With write-through, a crash (or a failed add_dirent) between the two
    // then leaves the inode reachable under BOTH names (link count off by one, which
    // fsck/our consistency check tolerates as a recoverable orphan) rather than under
    // NEITHER name (the file silently lost, which the old remove-then-add order did
    // on any add_dirent failure -- not just on a crash).
    if (!add_dirent(new_parent, new_leaf, ino, is_dir ? 2 : 1)) return false;
    if (!remove_dirent(old_parent, old_leaf)) return false;
    // Moving a DIRECTORY to a different parent: its ".." backref migrates. Rewrite
    // the moved dir's ".." to point at new_parent (else `cd ..` lands in the OLD
    // parent), and shift the ".." link credit from old_parent to new_parent (the
    // count bookkeeping mkdir maintains). Files and same-parent renames are
    // untouched.
    if (is_dir && old_parent != new_parent) {
        if (read_inode(ino)) {
            const uint32_t pb0 = map_block(0);
            // mkdir/genext2fs lay "." at off 0 (rec_len 12) and ".." at off 12.
            if (pb0 != 0 && read_block(pb0, g_blk) && g_blk[12 + 6] == 2 &&
                g_blk[12 + 8] == '.' && g_blk[12 + 9] == '.') {
                wr32(&g_blk[12], new_parent);
                write_block(pb0, g_blk);
            }
        }
        if (read_inode(old_parent)) {
            uint16_t l = rd16(&g_inode[26]);
            if (l > 0) wr16(&g_inode[26], static_cast<uint16_t>(l - 1));
            write_inode(old_parent);
        }
        if (read_inode(new_parent)) {
            wr16(&g_inode[26], static_cast<uint16_t>(rd16(&g_inode[26]) + 1));
            write_inode(new_parent);
        }
    }
    return true;
}

bool ext2_truncate(const char *path, uint64_t new_size) {
    if (!g_sb.mounted) return false;
    dentry_invalidate_all(); // conservative: size/blocks change under the path
    const uint32_t ino = resolve(path);
    if (ino == 0) return false;
    if (inode_is_dir()) return false;
    // A fast symlink (target inline in i_block[], <=60 bytes, no data blocks)
    // has no blocks to free; its i_block[] is the target text, not pointers --
    // the same catastrophe free_inode_blocks guards against. Refuse truncate.
    if ((rd16(&g_inode[0]) & 0xF000u) == 0xA000u && inode_size() <= 60u) return false;
    const uint32_t bs = g_sb.block_size;
    const uint32_t old_size = inode_size();
    const uint32_t new_blocks = static_cast<uint32_t>((new_size + bs - 1) / bs);
    const uint32_t old_blocks = (old_size + bs - 1) / bs;
    if (new_blocks < old_blocks) {
        free_blocks_range(new_blocks, old_blocks);
    }
    wr32(&g_inode[4], static_cast<uint32_t>(new_size));
    wr32(&g_inode[28], new_blocks * (bs / kSector));
    wr32(&g_inode[16], now_epoch_u32()); // mtime
    wr32(&g_inode[12], now_epoch_u32()); // ctime
    return write_inode(ino);
}

bool ext2_chmod(const char *path, uint32_t new_mode) {
    if (!g_sb.mounted) return false;
    const uint32_t ino = resolve(path);
    if (ino == 0) return false;
    // Preserve the file-type bits (top 4 of the 16-bit mode), replace the
    // permission bits.
    const uint16_t cur = rd16(&g_inode[0]);
    const uint16_t out = static_cast<uint16_t>((cur & 0xF000) | (new_mode & 0x0FFF));
    wr16(&g_inode[0], out);
    wr32(&g_inode[12], now_epoch_u32()); // ctime tracks metadata changes
    return write_inode(ino);
}

bool ext2_chown(const char *path, uint32_t uid, uint32_t gid) {
    if (!g_sb.mounted) return false;
    const uint32_t ino = resolve(path);
    if (ino == 0) return false;
    if (uid != 0xffffffffu) wr16(&g_inode[2], static_cast<uint16_t>(uid));
    if (gid != 0xffffffffu) wr16(&g_inode[24], static_cast<uint16_t>(gid));
    wr32(&g_inode[12], now_epoch_u32());
    return write_inode(ino);
}

bool ext2_link(const char *target, const char *link_path) {
    if (!g_sb.mounted) return false;
    const uint32_t ino = resolve(target);
    if (ino == 0) return false;
    if (inode_is_dir()) return false; // POSIX forbids hard-linking directories
    // Validate the destination BEFORE bumping i_links_count: the old order
    // persisted nlink+1 to disk, then bailed if the parent was unresolvable / the
    // name already existed -- leaving a permanent on-disk link-count inflation
    // (and, once nlink never reaches 0, an inode + data-block leak on the final
    // unlink). Resolve the parent + reject a pre-existing name first.
    uint32_t parent = 0;
    char leaf[256];
    if (!resolve_parent(link_path, &parent, leaf, sizeof(leaf))) return false;
    if (!inode_is_dir()) return false;
    if (dir_lookup(leaf) != 0) return false; // already exists
    // Now bump the count (before add_dirent, so a partial failure keeps the file
    // reachable rather than dropping it -- the intended "residual +1" fallback).
    if (!read_inode(ino)) return false;
    uint16_t links = rd16(&g_inode[26]);
    wr16(&g_inode[26], static_cast<uint16_t>(links + 1));
    wr32(&g_inode[12], now_epoch_u32());
    write_inode(ino);
    return add_dirent(parent, leaf, ino, 1 /*EXT2_FT_REG_FILE*/);
}

bool ext2_utime(const char *path, int64_t atime, int64_t mtime) {
    if (!g_sb.mounted) return false;
    const uint32_t ino = resolve(path);
    if (ino == 0) return false;
    if (atime >= 0) wr32(&g_inode[8], static_cast<uint32_t>(atime));
    if (mtime >= 0) wr32(&g_inode[16], static_cast<uint32_t>(mtime));
    wr32(&g_inode[12], now_epoch_u32()); // ctime always touches
    return write_inode(ino);
}

} // namespace index
