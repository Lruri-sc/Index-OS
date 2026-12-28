#include "index/ext2.hpp"

#include "drivers/underline.hpp"
#include "index/dark_matter.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/johanns_pen.hpp"
#include "index/kazakiri.hpp"
#include "index/perfect_memory.hpp"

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
    // s_state (offset 58), bit 0 (EXT2_VALID_FS): the volume was put away properly. The first thing
    // that is changed clears it, ext2_mark_clean() sets it. Was it set when the volume was mounted, and
    // is it now?
    bool was_clean = true, is_clean = true;
    // INCOMPAT_FILETYPE (s_feature_incompat bit 1): only then is byte 7 of a
    // directory entry a file type. Without the feature that byte is the HIGH
    // byte of a 16-bit name_len and must stay 0 -- genext2fs volumes are built
    // without it, and Index used to stamp a type into every entry it created
    // there ("Entry 'x' has filetype set" from e2fsck, for every file).
    bool has_filetype = false;
    uint64_t max_file_size = 0;
};

Super g_sb;
uint32_t *g_tables = nullptr; // for each group: the first block of its inode table. (That never changes.)
uint32_t g_journal_ino = 0; // /.journal, once it is one: nobody else writes it
// Pieces of the volume that an operation is at work on. (The blocks themselves are in memory, too:
// perfect_memory.hpp. Everything here is under the lock of the file system.)
alignas(16) uint8_t g_blk[kMaxBlock]; // a block
alignas(16) uint8_t g_inode[256];     // one inode

// Current wall-clock seconds for inode timestamps. ext2 stores i_atime/i_ctime/
// i_mtime as u32 seconds since the Unix epoch at offsets 8/12/16.
uint32_t now_epoch_u32() {
    const int64_t s = lateran_now().seconds;
    return s > 0xffffffffll ? 0xffffffffu : static_cast<uint32_t>(s);
}

void stamp_inode_all(uint32_t t) {
    wr32(&g_inode[8], t);  // i_atime
    wr32(&g_inode[12], t); // i_ctime
    wr32(&g_inode[16], t); // i_mtime
}
void stamp_changed(uint32_t t) { // what it holds is another now
    wr32(&g_inode[12], t);
    wr32(&g_inode[16], t);
}

const drivers::Underline &disk() { return drivers::underline_status(); }

// ---- blocks ------------------------------------------------------------------------
//
// To look at one: look(), for the moment (perfect_memory.hpp). What an operation
// changes of the volume's own (everything but the contents of files) goes through the journal:
// all of it is undone if the operation fails (johanns_pen.hpp).
// nullptr: the disk does not deliver it; or there is no memory for it: then an operation is done again.
const uint8_t *look(uint32_t block) {
    const uint8_t *const b = folio_look(block);
    if (b == nullptr && block < g_sb.block_count && folio_if_here(block) == nullptr) pen_no_memory();
    return b;
}
bool read_block(uint32_t block, uint8_t *dst) {
    const uint8_t *const b = look(block);
    if (b != nullptr) __builtin_memcpy(dst, b, g_sb.block_size);
    return b != nullptr;
}

// The superblock is at byte 1024.
const uint8_t *super_look() {
    const uint8_t *const b = look(1024 / g_sb.block_size);
    return b != nullptr ? b + 1024 % g_sb.block_size : nullptr;
}
uint8_t *super_change() {
    uint8_t *const b = pen_change(1024 / g_sb.block_size, PenBlock::edit);
    if (b == nullptr) return nullptr;
    uint8_t *const sb = b + 1024 % g_sb.block_size;
    wr16(&sb[58], rd16(&sb[58]) & static_cast<uint16_t>(~1u)); // in use (s_state)
    return sb;
}

// The 32 bytes about group `g`.
constexpr uint32_t kGroupBytes = 32;
uint32_t group_block(uint32_t g) { return g_sb.gd_block + g * kGroupBytes / g_sb.block_size; }
const uint8_t *group_look(uint32_t g) {
    const uint8_t *const b = look(group_block(g));
    return b != nullptr ? b + g * kGroupBytes % g_sb.block_size : nullptr;
}
uint8_t *group_change(uint32_t g) {
    uint8_t *const b = pen_change(group_block(g), PenBlock::edit);
    return b != nullptr ? b + g * kGroupBytes % g_sb.block_size : nullptr;
}
void add16(uint8_t *p, int32_t n) { wr16(p, static_cast<uint16_t>(rd16(p) + n)); }

// Where inode `ino` is: which block, and at which byte of it. False: there is none of that number.
bool inode_place(uint32_t ino, uint32_t *block, uint32_t *at) {
    if (ino == 0 || ino > g_sb.inode_count) return false;
    const uint32_t table = g_tables[(ino - 1) / g_sb.inodes_per_group];
    if (table == 0) return false;
    const uint64_t byte = static_cast<uint64_t>((ino - 1) % g_sb.inodes_per_group) * g_sb.inode_size;
    *block = table + static_cast<uint32_t>(byte / g_sb.block_size);
    *at = static_cast<uint32_t>(byte % g_sb.block_size);
    return true;
}
uint32_t inode_bytes() { return g_sb.inode_size < sizeof(g_inode) ? g_sb.inode_size : static_cast<uint32_t>(sizeof(g_inode)); }

// Read inode `ino` (1-based) into g_inode. Returns false on error. (Whoever wants one wants the ones beside it, too:
// they have been made one after the other. So 32 KiB of the table are fetched at once.)
bool read_inode(uint32_t ino) {
    uint32_t block = 0, at = 0;
    if (!inode_place(ino, &block, &at)) return false;
    const uint8_t *b = folio_here(block, 1);
    if (b == nullptr) {
        const uint32_t some = 32 * 1024 / g_sb.block_size, bytes = g_sb.inodes_per_group * g_sb.inode_size;
        const uint32_t index = (ino - 1) % g_sb.inodes_per_group * g_sb.inode_size / g_sb.block_size, table = block - index;
        const uint32_t from = index - index % some, all = (bytes + g_sb.block_size - 1) / g_sb.block_size;
        (void)folios_want(table + from, all - from < some ? all - from : some);
        folios_here();
        b = look(block);
    }
    if (b != nullptr) __builtin_memcpy(g_inode, b + at, inode_bytes());
    return b != nullptr;
}

// ---- which blocks of the volume a file has -----------------------------------------
//
// The first twelve the inode notes itself. Then come a table (a block with nothing but the numbers
// of others), a table of tables, and one of those.
struct Way {
    uint32_t tables = 0; // so many are to be gone through
    uint32_t at[4] = {}; // the entry: of the inode's fifteen, and then of each table
    uint32_t room = 0;   // from the last one on so many are next to one another. 0: a file cannot have that block
};
Way way_to(uint32_t lbn) {
    const uint32_t per = g_sb.block_size / 4;
    Way w;
    if (lbn < 12) {
        w.at[0] = lbn;
        w.room = 12 - lbn;
        return w;
    }
    lbn -= 12;
    w.tables = 1;
    w.at[0] = 12;
    w.room = per - lbn % per;
    for (uint32_t span = per; w.tables < 3 && lbn >= span; span *= per) {
        lbn -= span;
        ++w.tables;
        ++w.at[0];
    }
    for (uint32_t i = w.tables; i != 0; --i, lbn /= per) w.at[i] = lbn % per;
    if (lbn != 0) w.room = 0;
    return w;
}
uint8_t *inode_entry(uint32_t i) { return &g_inode[40 + 4 * i]; }

// Which block of the volume is the block `lbn` of the file whose inode is in g_inode? 0: none, it is a hole.
constexpr uint32_t kUnreadable = 0xFFFFFFFF; // a table cannot be read. (There is no block of this number, either.)
// `n` of them, from `lbn` on. (Many stand in one table: that is looked at once for all of these.)
void map_blocks(uint32_t lbn, uint32_t n, uint32_t *at) {
    for (uint32_t i = 0, some; i < n; i += some) {
        const Way w = way_to(lbn + i);
        some = w.room != 0 && w.room < n - i ? w.room : n - i;
        const uint8_t *entries = w.room != 0 ? inode_entry(w.at[0]) : nullptr;
        uint32_t none = 0; // what all of them say when there is no such table
        for (uint32_t t = 1; t <= w.tables && entries != nullptr; ++t) {
            const uint32_t table = rd32(entries);
            entries = table != 0 ? look(table) : nullptr;
            if (entries != nullptr) entries += 4 * w.at[t];
            else if (table != 0) none = kUnreadable;
        }
        for (uint32_t k = 0; k < some; ++k) at[i + k] = entries != nullptr ? rd32(entries + 4 * k) : none;
    }
}
uint32_t map_block(uint32_t lbn) {
    uint32_t at;
    map_blocks(lbn, 1, &at);
    return at;
}

uint16_t inode_mode() { return rd16(&g_inode[0]); }
// Offset 108 is i_size_high ONLY on regular files. For directories it
// belongs to i_dir_acl. The length is distinct from i_blocks (sectors).
bool inode_is_regular() { return (inode_mode() & 0xF000) == 0x8000; }
uint64_t inode_size() {
    uint64_t size = rd32(&g_inode[4]);
    if (inode_is_regular()) size |= static_cast<uint64_t>(rd32(&g_inode[108])) << 32;
    return size;
}

// Linux ext2_max_size: a dense file must fit the block tree and its sector
// count must also cover the indirect tables. With 1/2 KiB blocks the tree
// is the tighter limit; with 4 KiB blocks it is the 32-bit i_blocks.
uint64_t max_regular_bytes(uint32_t bs) {
    const uint64_t n = bs / 4;
    const uint64_t tree = 12 + n + n*n + n*n*n;
    const uint64_t budget = UINT32_MAX / (bs / kSector);
    if (tree + 3 + 2*n + n*n <= budget) return tree * bs;
    const uint64_t tail = budget - (12 + n + n*n);
    const uint64_t tables = 3 + n + (tail + n - 1) / n + (tail + n*n - 1) / (n*n);
    return (budget - tables) * bs;
}
bool inode_is_dir() { return (inode_mode() & 0xF000) == 0x4000; }
bool inode_is_symlink() { return (inode_mode() & 0xF000) == 0xA000; }

// Read a symlink's target string from the current g_inode into `out` (NUL-
// terminated). Returns the length, or -1 if this inode isn't a symlink or the
// target is too large for `cap`. A short target lies in the inode itself, where the numbers of
// the blocks would be, a longer one in a block. Which it is the blocks say, as on Linux
// (ext2_inode_is_fast_symlink()), and not the length: e2fsck wants less than 60 bytes in the
// inode, but genext2fs and this kernel used to put 60 there, too.
constexpr uint32_t kLinkInInode = 60;
bool link_in_inode() {
    return inode_is_symlink() && rd32(&g_inode[28]) == (rd32(&g_inode[104]) != 0 ? g_sb.block_size / kSector : 0);
}
int32_t inode_read_symlink(char *out, uint32_t cap) {
    if (!inode_is_symlink()) return -1;
    const uint32_t size = inode_size();
    // `size >= cap` is the overflow-safe form of `size + 1 > cap`: it rejects the
    // size==cap boundary (out[size] needs a NUL slot) AND a corrupt on-disk inode
    // with i_size==0xFFFFFFFF (where size+1 wraps to 0 and slips past the guard
    // into the block path -> block_size+1 bytes written into a smaller caller buf).
    if (size == 0 || size >= cap) return -1;
    if (link_in_inode()) {
        if (size > kLinkInInode) return -1;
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

// Sends for those of `n` blocks that are missing (0: a hole), in as few errands as their places allow. Were there any?
bool want_blocks(const uint32_t *at, uint32_t n, bool ahead) {
    bool missing = false;
    for (uint32_t i = 0, k; i < n; i += k) {
        k = 1;
        if (at[i] == 0) continue;
        while (i + k < n && at[i + k] == at[i] + k) ++k;
        if (ahead) folios_ahead(at[i], k);
        else missing |= folios_want(at[i], k);
    }
    return missing;
}
// Whoever goes through a directory (g_inode) and comes to its block `lbn` has the next ones fetched with it.
void walk_on(uint32_t lbn) {
    constexpr uint32_t kSome = 16;
    if (lbn % kSome != 0) return;
    uint32_t at[kSome], n = 0;
    if (const auto end = static_cast<uint32_t>(inode_size() / g_sb.block_size); lbn < end) n = end - lbn < kSome ? end - lbn : kSome;
    map_blocks(lbn, n, at);
    if (n > 1 && want_blocks(at, n, /*ahead=*/false)) folios_here();
}

// Find `name` in the directory inode currently in g_inode; return its inode
// number, or 0 if not present (`*whole`: every block of it could be read). ext2
// file_type in the dirent is optional (genext2fs omits it), so callers must read the
// target inode for the type.
uint32_t dir_lookup(const char *name, uint32_t len, bool *whole) {
    const uint32_t size = inode_size();
    const uint32_t bs = g_sb.block_size;
    *whole = true;
    for (uint32_t lbn = 0; lbn * bs < size; ++lbn) {
        walk_on(lbn);
        const uint32_t pb = map_block(lbn);
        const uint8_t *const at = pb != 0 ? look(pb) : nullptr;
        if (at == nullptr) {
            *whole = false;
            continue;
        }
        uint32_t off = 0;
        while (off + 8 <= bs) {
            const uint32_t e_ino = rd32(&at[off]);
            const uint16_t rec = rd16(&at[off + 4]);
            const uint8_t nlen = at[off + 6];
            // Validate the dirent against the block bound before reading its
            // name: a corrupt/malicious ext2 image can set name_len so that
            // off+8+nlen runs past the block -> over-read of adjacent kernel
            // memory. Mirrors Linux ext2_check_dir_entry (name_len + 8 <=
            // rec_len, entry within the block). Skip the whole block on a
            // malformed entry rather than trusting it.
            if (rec == 0 || off + 8u + nlen > bs || rec < 8u + nlen) {
                *whole = false;
                break;
            }
            if (e_ino != 0 && nlen == len) {
                uint32_t i = 0;
                while (i < len && at[off + 8 + i] == static_cast<uint8_t>(name[i])) ++i;
                if (i == len) return e_ino;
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
        if (pb == 0) continue;
        const uint8_t *const at = look(pb);
        if (at == nullptr) return false; // (nobody knows)
        uint32_t off = 0;
        while (off + 8 <= bs) {
            const uint32_t e_ino = rd32(&at[off]);
            const uint16_t rec = rd16(&at[off + 4]);
            const uint8_t nlen = at[off + 6];
            if (off + 8u + nlen > bs || rec < 8u + nlen) return false; // (nor here)
            if (e_ino != 0) {
                const bool dot = nlen == 1 && at[off + 8] == '.';
                const bool dotdot = nlen == 2 && at[off + 8] == '.' && at[off + 9] == '.';
                if (!dot && !dotdot) return false;
            }
            off += rec;
        }
    }
    return true;
}

// ---- names -------------------------------------------------------------------------
// Which name in which directory is which inode: the answers of the last look-ups, by
// directory and name, and among them that there is no such name (`ino` 0; whoever looks for
// a program along $PATH, or for a library, asks mostly for those). `ls -laR` looks up every
// name of every directory, and a path is gone name by name: without this each of them
// reads through a directory. (They used to be kept by path, and all of them were dropped
// whenever a name came or went, wherever that was.) A name that comes or goes takes its own
// line with it (add_dirent, remove_dirent), a directory that goes all of its lines, and a
// transaction that fails all there are.
struct DentryLine {
    uint32_t dir = 0; // 0: there is nothing in it
    uint32_t ino = 0;
    uint32_t hash = 0;
    char name[180] = {};
};
constexpr uint32_t kDentryN = 128, kDentryWays = 4;
DentryLine g_dentry[kDentryN];
uint32_t g_dentry_clock = 0;

// The line of that name; with `make`, a new one if there is none. nullptr: none, or a name
// that is not kept: ".", "..", and what is too long.
DentryLine *dentry(uint32_t dir, const char *name, uint32_t len, bool make = false) {
    if (len >= sizeof(DentryLine::name) || (name[0] == '.' && (len == 1 || (len == 2 && name[1] == '.')))) return nullptr;
    uint32_t hash = 2166136261u ^ dir; // (FNV-1a)
    for (uint32_t i = 0; i < len; ++i) hash = (hash ^ static_cast<uint8_t>(name[i])) * 16777619u;
    hash ^= hash >> 15;
    DentryLine *const ways = &g_dentry[hash % (kDentryN / kDentryWays) * kDentryWays];
    for (uint32_t i = 0; i < kDentryWays; ++i) {
        DentryLine &line = ways[i];
        if (line.dir != dir || line.hash != hash) continue;
        uint32_t k = 0;
        while (k < len && line.name[k] == name[k]) ++k;
        if (k == len && line.name[k] == 0) return &line;
    }
    if (!make) return nullptr;
    DentryLine &line = ways[g_dentry_clock++ % kDentryWays];
    line.dir = dir;
    line.hash = hash;
    for (uint32_t i = 0; i < len; ++i) line.name[i] = name[i];
    line.name[len] = 0;
    return &line;
}
void dentry_drop(uint32_t dir, const char *name) {
    uint32_t len = 0;
    while (name[len] != 0) ++len;
    if (DentryLine *line = dentry(dir, name, len)) line->dir = 0;
}
// The directory `dir` is no more, and its number may be another's soon. (0: all of them.)
void dentry_forget(uint32_t dir) {
    for (DentryLine &line : g_dentry) if (dir == 0 || line.dir == dir) line.dir = 0;
}
void dentry_clear() { dentry_forget(0); }

// The inode called `name` in the directory `dir`, or 0. (g_inode is anything after this.)
uint32_t entry_in(uint32_t dir, const char *name, uint32_t len) {
    if (const DentryLine *line = dentry(dir, name, len)) return line->ino;
    if (!read_inode(dir) || !inode_is_dir()) return 0;
    bool whole = false;
    const uint32_t ino = dir_lookup(name, len, &whole);
    if (ino == 0 && !whole) pen_fails(); // (nobody knows: an operation must not go on as if there were no such name)
    else if (DentryLine *line = dentry(dir, name, len, /*make=*/true)) line->ino = ino;
    return ino;
}
uint32_t entry_in(uint32_t dir, const char *name) {
    uint32_t len = 0;
    while (name[len] != 0) ++len;
    return entry_in(dir, name, len);
}

// The next name of a path: `*p` goes behind it, `*len` is how long it is. 0: that was all.
const char *next_name(const char **p, uint32_t *len) {
    while (**p == '/') ++*p;
    const char *const name = *p;
    while (**p != 0 && **p != '/') ++*p;
    *len = static_cast<uint32_t>(*p - name);
    return name;
}

// A path of the kernel's own, from the root on (what is left of it behind a link: from `dir`
// on). Links are followed, a last one unless `itself`.
uint32_t resolve_plain(uint32_t dir, const char *path, bool itself, uint32_t depth = 0) {
    if (*path == '/') dir = 2;
    for (const char *p = path;;) {
        uint32_t len = 0;
        const char *const name = next_name(&p, &len);
        if (len == 0) return read_inode(dir) ? dir : 0;
        const uint32_t next = entry_in(dir, name, len);
        if (next == 0 || !read_inode(next)) return 0;
        uint32_t more = 0;
        while (p[more] == '/') ++more;
        if (inode_is_symlink() && !(itself && p[more] == 0)) {
            char to[2 * kLateranPath];
            const int32_t says = depth < 8 ? inode_read_symlink(to, 256) : -1;
            if (says <= 0) return 0;
            uint32_t n = static_cast<uint32_t>(says);
            for (; *p != 0; ++p) {
                if (n + 1 >= sizeof(to)) return 0;
                to[n++] = *p;
            }
            to[n] = 0;
            return resolve_plain(dir, to, itself, depth + 1);
        }
        dir = next;
    }
}

// The inode at `path`, or 0; g_inode holds it then. Whoever comes with an anchored path
// (lateran.hpp) has gone along it already: name by name, and nothing is followed.
uint32_t resolve(const char *path, bool itself = false) {
    LateranHandle from;
    const char *p = lateran_anchored(path, &from);
    if (p == nullptr) return resolve_plain(2, path, itself);
    uint32_t ino = from.fs == kLateranHandleExt2 ? from.id : 0;
    while (ino != 0) {
        uint32_t len = 0;
        const char *const name = next_name(&p, &len);
        if (len == 0) break;
        ino = entry_in(ino, name, len);
    }
    return ino != 0 && read_inode(ino) ? ino : 0;
}
// The last name itself, also if it is a link.
uint32_t resolve_name(const char *path) { return resolve(path, /*itself=*/true); }

// ---- open inodes: a file outlives its last name ---------------------------
//
// unlink() removes a NAME. The file itself -- the inode and its blocks -- must
// stay for as long as something has it open (a descriptor, a mapping): that is
// what tmpfile(), "create a scratch file and unlink it at once", and replacing
// a file by rename() while programs still read the old one all rest on.
//
// g_open_inos counts the users of each open inode (ext2_pin / ext2_unpin, on
// behalf of the open files, genten.cpp). When the link count
// of a pinned inode drops to 0, the inode is NOT freed: it goes on the orphan
// list, in the standard on-disk form -- the superblock's s_last_orphan is the
// head, each orphan's i_dtime the next (ext3's convention; e2fsck understands
// it on a plain ext2 volume too). The last unpin takes it off the list and
// frees it. Orphans left by a power loss are released at the next mount
// (orphan_sweep), since nothing has them open any more.
//
// A directory is kept the same way while somebody is in it (rmdir), and the one it had been
// in is kept for it: there is a way up.
//
// All of this runs under the filesystem lock and inside journal transactions,
// like every other metadata change.
struct OpenIno {
    OpenIno *next = nullptr; // under the same head
    uint32_t ino = 0;
    uint32_t count = 0;
    uint32_t writers = 0; // open file descriptions that may write it
    uint32_t above = 0;   // of a directory that was removed: what it was in (pinned)
    uint32_t moved = 0;   // the directory a rename() has put it into: there is its name now
    PenTicket changed = 0; // the last transaction that has changed it (or an earlier one than that, never)
    // Somebody reads it from one end to the other:
    uint64_t read_to = 0;  // so far
    uint32_t ahead = 0;    // up to this block it has been sent for
    uint32_t window = 0;   // these many of them the last time; 0: nobody does
    uint32_t strays = 0;   // more pages of it that programs have come to were missing than were here
    uint32_t stray = 0xFFFFFFFF; // the last block of these that was
    bool orphan = false;   // hint only: the inode's own link count is the truth
};
OpenIno *g_open_inos[1024] = {};
OpenIno **open_ino_place(uint32_t ino) { // where it is noted, or would be
    OpenIno **at = &g_open_inos[ino * 0x9E3779B1u >> 22];
    while (*at != nullptr && (*at)->ino != ino) at = &(*at)->next;
    return at;
}
OpenIno *open_ino_find(uint32_t ino) { return *open_ino_place(ino); }

// It has been changed: whoever wants to know that it is on the disk waits for this transaction.
void has_changed(uint32_t ino) {
    if (OpenIno *const o = open_ino_find(ino)) o->changed = pen_now();
}

// So much is sent for at once (Linux: read_ahead_kb).
constexpr uint32_t kReach = 128 * 1024;

// Somebody reads `n` bytes of the file (g_inode) from `offset` on; `missed`: some of that was not here. Whoever goes from one end of
// a file to the other -- something is missing just behind what was read last, or at the beginning -- will want the rest soon, too. That
// is sent for in windows: the next one, twice as large, when the reader comes to the last (Linux mm/readahead.c).
void read_on(OpenIno &o, uint64_t offset, uint32_t n, uint64_t size, bool missed) {
    constexpr uint32_t kFirst = 16 * 1024;
    const FoliosNoMatter whether; // (if a table is missing that is sent for, and what is behind it the next time)
    const uint32_t bs = g_sb.block_size;
    const bool on = offset == o.read_to || offset == 0;
    o.read_to = offset + n;
    const auto next = static_cast<uint32_t>((o.read_to + bs - 1) / bs), end = static_cast<uint32_t>((size + bs - 1) / bs);
    if (missed) {
        o.window = !on ? 0 : (n < kFirst / 4 ? kFirst : n > kReach / 4 ? kReach : 4 * n) / bs;
        o.ahead = next;
    } else if (!on || o.window == 0 || next + o.window <= o.ahead) {
        return;
    } else {
        o.window = 2 * o.window < kReach / bs ? 2 * o.window : kReach / bs;
        if (o.ahead < next) o.ahead = next;
    }
    if (o.ahead >= end) return;
    uint32_t at[kReach / 1024], k = end - o.ahead < o.window ? end - o.ahead : o.window;
    map_blocks(o.ahead, k, at);
    for (uint32_t i = 0; i < k; ++i)
        if (at[i] == kUnreadable) k = i;
    o.ahead += k;
    (void)want_blocks(at, k, /*ahead=*/true);
}
// A program has come to the block `lbn` in its memory. If that is missing what lies around it is sent for, too, unless that has
// been in vain for long (Linux do_sync_mmap_readahead()).
void read_around(OpenIno &o, uint32_t lbn, uint32_t block, uint64_t size) {
    constexpr uint32_t kInVain = 100;
    if (block == 0 || block == kUnreadable) return;
    if (folio_comes(block)) {
        if (o.strays != 0 && o.stray != lbn) --o.strays; // (the last one that was missing is come for a second time)
        return;
    }
    const FoliosNoMatter whether;
    o.stray = lbn;
    if (o.strays < 10 * kInVain) ++o.strays;
    if (o.strays > kInVain) return;
    const uint32_t bs = g_sb.block_size, most = kReach / bs, first = lbn > most / 2 ? lbn - most / 2 : 0;
    const auto end = static_cast<uint32_t>((size + bs - 1) / bs);
    if (first >= end) return;
    uint32_t at[kReach / 1024];
    const uint32_t k = end - first < most ? end - first : most;
    map_blocks(first, k, at);
    (void)want_blocks(at, k, /*ahead=*/true);
}

// Copy the current g_inode's metadata out (`ino` is its number).
void stat_fill(uint32_t ino, LateranEntry *out) {
    out->is_dir = inode_is_dir();
    out->size = inode_size();
    out->blocks512 = rd32(&g_inode[28]);
    { const uint16_t u = rd16(&g_inode[2]), g = rd16(&g_inode[24]);
      out->uid = (u == g_sb.host_uid) ? 0 : u;   // host-builder uid -> root
      out->gid = (g == g_sb.host_gid) ? 0 : g; }
    out->mode = inode_mode();
    out->atime = {rd32(&g_inode[8])};
    out->ctime = {rd32(&g_inode[12])};
    out->mtime = {rd32(&g_inode[16])};
    out->nlink = rd16(&g_inode[26]);
    out->first_cluster = 0;
    out->name[0] = 0;
    out->ino = ino;
    out->dev = kDiskDev;
    out->handle = {kLateranHandleExt2, ino};
}

} // namespace

// Does the superblock's count of free blocks agree with the bitmaps? It says so on the console. (After
// that the volume can be believed; a full check is the host's e2fsck.)
static void check_counts() {
    namespace d = imaginary_number_district;
    const uint8_t *const sb = super_look();
    if (sb == nullptr) return;
    const uint32_t sb_free = rd32(&sb[12]); // s_free_blocks_count
    uint64_t counted = 0;
    for (uint32_t g = 0; g < g_sb.group_count; ++g) {
        const uint32_t first = g_sb.first_data_block + g * g_sb.blocks_per_group;
        const uint8_t *const gd = group_look(g), *const map = gd != nullptr ? look(rd32(&gd[0])) : nullptr;
        if (map == nullptr) return; // can't be told: no false alarm
        const uint32_t n = g_sb.block_count - first < g_sb.blocks_per_group ? g_sb.block_count - first : g_sb.blocks_per_group;
        for (uint32_t i = 0; i < n; ++i) counted += (map[i >> 3] >> (i & 7) & 1) == 0;
    }
    if (counted == sb_free) {
        d::write("[ext2] fsck-lite: block accounting consistent (free=");
        d::hex(sb_free);
        d::write(")\n");
    } else {
        d::write("[ext2] fsck-lite WARNING: free-block mismatch sb=");
        d::hex(sb_free);
        d::write(" bitmaps=");
        d::hex(counted);
        d::write(" -- filesystem may be inconsistent (host fsck advised)\n");
    }
}

bool ext2_mount() {
    g_sb.mounted = false;
    if (!disk().present) return false;
    // The superblock lives at byte offset 1024 (sectors 2..3).
    alignas(16) static uint8_t sb[1024];
    if (!drivers::underline_read(disk(), 2, sb, sizeof(sb)) || rd16(&sb[56]) != 0xEF53) return false; // not ext2
    Super s;
    s.inode_count = rd32(&sb[0]);
    s.block_count = rd32(&sb[4]);
    s.first_data_block = rd32(&sb[20]);
    if (rd32(&sb[24]) > 2) return false; // blocks of more than 4 KiB
    s.block_size = 1024u << rd32(&sb[24]);
    s.blocks_per_group = rd32(&sb[32]);
    s.inodes_per_group = rd32(&sb[40]);
    s.inode_size = rd32(&sb[76]) >= 1 ? rd16(&sb[88]) : 128; // (revision 0 has only the one size)
    // (One bitmap of one block for each: Linux ext2_fill_super() wants the same.)
    const uint32_t bits = 8 * s.block_size;
    if (s.inode_size < 128 || (s.inode_size & (s.inode_size - 1)) != 0 || s.inode_size > s.block_size || s.blocks_per_group == 0 ||
        s.blocks_per_group > bits || s.inodes_per_group == 0 || s.inodes_per_group > bits || s.block_count <= s.first_data_block)
        return false;
    // A revision-zero volume has no feature words. Don't silently upgrade it.
    s.max_file_size = rd32(&sb[76]) >= 1 ? max_regular_bytes(s.block_size) : INT32_MAX;
    s.has_filetype = rd32(&sb[76]) >= 1 /*dynamic rev: feature words exist*/ && (rd32(&sb[96]) & 0x2u) != 0;
    s.group_count = (s.block_count - s.first_data_block + s.blocks_per_group - 1) / s.blocks_per_group;
    s.gd_block = s.first_data_block + 1; // GD table follows the superblock block
    if (s.inode_count > static_cast<uint64_t>(s.group_count) * s.inodes_per_group || !folios_open(s.block_size, s.block_count)) return false;
    pen_opens(s.block_size, s.block_count);
    s.mounted = true;
    s.is_clean = s.was_clean = (rd16(&sb[58]) & 0x1u) != 0;
    g_sb = s;
    dark_matter_free(g_tables);
    g_tables = static_cast<uint32_t *>(dark_matter_alloc(s.group_count * sizeof(uint32_t)));
    for (uint32_t g = 0; g < s.group_count; ++g) {
        if (g_tables == nullptr) return g_sb.mounted = false;
        const uint8_t *const gd = group_look(g);
        g_tables[g] = gd != nullptr ? rd32(&gd[8]) : 0; // (0: that cannot be read)
    }
    // Cache the host-builder uid/gid -> mapped to root. NOTE: genext2fs stamps the
    // ROOT inode (2) as 0:0 but the COPIED files (e.g. /bin) as the builder's
    // account (501:20), so read /bin, not /. On a -U-squashed image /bin is already
    // 0 -> host_uid 0 -> the clamp is a harmless no-op.
    if (resolve("/bin") != 0) { g_sb.host_uid = rd16(&g_inode[2]); g_sb.host_gid = rd16(&g_inode[24]); }
    return true;
}

bool ext2_mounted() { return g_sb.mounted; }
uint64_t ext2_max_file_size() { return g_sb.max_file_size; }
bool ext2_was_clean() { return g_sb.was_clean; }
// Reads `len` bytes from byte `offset` on of the file whose inode is in g_inode. Returns how many there
// were (0 at or behind its end), -1 on error. All the blocks that are missing are fetched at once, and if the
// file is read from one end to the other (`o` knows) some of what follows is, too.
static int64_t ext2_pread_resident(OpenIno *o, uint64_t offset, char *buf, uint32_t len, bool touched) {
    if (inode_is_dir()) return -1; // not a regular file
    const uint64_t size = inode_size();
    if (size > g_sb.max_file_size) return -1; // never narrow an invalid logical block
    if (offset >= size) return 0; // at or past EOF
    const uint32_t want = len < size - offset ? len : static_cast<uint32_t>(size - offset), bs = g_sb.block_size, per = kFolioBytes / bs;
    for (uint32_t done = 0;;) {
        const auto lbn = static_cast<uint32_t>((offset + done) / bs);
        const auto from = static_cast<uint32_t>((offset + done) % bs);
        uint32_t at[kReach / 1024];
        const uint32_t some = want - done < kReach - from ? want - done : kReach - from, n = (from + some + bs - 1) / bs;
        map_blocks(lbn, n, at);
        if (touched && o != nullptr && offset != o->read_to) read_around(*o, lbn, at[0], size);
        const uint64_t begin = offset + done;
        bool sent = false; // what is missing has been sent for
        for (uint32_t i = 0, k; i < n; i += k) {
            // As many as lie side by side in one folio, or as many holes.
            const uint32_t room = at[i] != 0 ? per - at[i] % per : n;
            for (k = 1; k < room && i + k < n && at[i + k] == (at[i] != 0 ? at[i] + k : 0);) ++k;
            const uint8_t *b = at[i] != 0 ? folio_here(at[i], k) : nullptr;
            if (at[i] != 0 && b == nullptr) {
                if (!sent) {
                    sent = true;
                    const bool missed = want_blocks(at + i, n - i, /*ahead=*/false);
                    if (o != nullptr) read_on(*o, begin, some, size, missed); // (before anybody waits: the disk has something to do meanwhile)
                    folios_here();
                }
                k = 1;
                b = look(at[i]);
                if (b == nullptr) {
                    // (Somebody patient does not come back before the last of these is here.)
                    for (uint32_t last = n; folios_missed() && --last > i;)
                        if (at[last] != 0 && folio_here(at[last], 1) == nullptr && look(at[last]) == nullptr) break;
                    return done != 0 ? static_cast<int64_t>(done) : -1;
                }
            }
            const uint32_t skip = i == 0 ? from : 0, bytes = k * bs - skip < want - done ? k * bs - skip : want - done;
            if (b != nullptr) __builtin_memcpy(buf + done, b + skip, bytes);
            else __builtin_memset(buf + done, 0, bytes); // sparse hole
            done += bytes;
        }
        if (!sent && o != nullptr) read_on(*o, begin, some, size, /*missed=*/false);
        if (done == want) return static_cast<int64_t>(done);
    }
}

void ext2_ahead_ino(uint32_t ino, uint64_t offset, uint64_t len) {
    constexpr uint64_t kMost = 1280 * 1024; // (what a disk takes at once on Linux, bdi->io_pages: force_page_cache_ra() goes no further)
    if (!g_sb.mounted || ino == 0 || !read_inode(ino) || inode_is_dir()) return;
    const uint64_t size = inode_size(), bs = g_sb.block_size;
    if (offset >= size || size > g_sb.max_file_size) return;
    const FoliosNoMatter whether;
    if (len > size - offset) len = size - offset;
    if (len > kMost) len = kMost;
    const auto end = static_cast<uint32_t>((offset + len + bs - 1) / bs);
    for (auto lbn = static_cast<uint32_t>(offset / bs); lbn < end;) {
        uint32_t at[kReach / 1024];
        const uint32_t most = static_cast<uint32_t>(kReach / bs), n = end - lbn < most ? end - lbn : most;
        map_blocks(lbn, n, at);
        (void)want_blocks(at, n, /*ahead=*/true);
        lbn += n;
    }
}

bool ext2_here_ino(uint32_t ino, uint64_t offset, uint32_t len) {
    if (!g_sb.mounted || ino == 0 || !read_inode(ino) || inode_is_dir()) return false;
    const uint64_t size = inode_size();
    const uint32_t bs = g_sb.block_size, per = kFolioBytes / bs;
    if (offset >= size || size > g_sb.max_file_size) return false;
    if (len > size - offset) len = static_cast<uint32_t>(size - offset);
    if (len > kReach) len = kReach;
    if (len == 0) return true;
    const auto lbn = static_cast<uint32_t>(offset / bs), n = static_cast<uint32_t>((offset + len - 1) / bs) - lbn + 1;
    uint32_t at[kReach / 1024 + 1];
    map_blocks(lbn, n, at);
    bool all = true, sent = false;
    for (uint32_t i = 0, k; i < n; i += k) {
        const uint32_t room = at[i] != 0 ? per - at[i] % per : n;
        for (k = 1; k < room && i + k < n && at[i + k] == (at[i] != 0 ? at[i] + k : 0);) ++k;
        if (at[i] == 0 || folio_here(at[i], k) != nullptr) continue;
        if (!sent) {
            sent = true;
            const bool missed = want_blocks(at + i, n - i, /*ahead=*/false);
            if (OpenIno *const o = open_ino_find(ino)) read_on(*o, offset, len, size, missed);
            folios_here();
        }
        for (uint32_t j = 0; j < k; ++j) all &= look(at[i + j]) != nullptr;
    }
    return all;
}

// Files are read by inode: what has a file open or mapped holds on to the inode,
// not to a name, which may be another file's by now, or nobody's.
int64_t ext2_pread_ino(uint32_t ino, uint64_t offset, char *buf, uint32_t len, bool touched) {
    if (!g_sb.mounted || ino == 0) return -1;
    if (!read_inode(ino)) return -1;
    return ext2_pread_resident(open_ino_find(ino), offset, buf, len, touched);
}

bool ext2_is_dir(const char *path) {
    return g_sb.mounted && resolve(path != nullptr ? path : "/") != 0 && inode_is_dir();
}

int32_t ext2_readlink(const char *path, char *out, uint32_t cap) {
    if (!g_sb.mounted || path == nullptr || out == nullptr || cap == 0) return -1;
    if (resolve_name(path) == 0 || !inode_is_symlink()) return -1;
    return inode_read_symlink(out, cap);
}

int32_t ext2_readlink_ino(uint32_t ino, char *out, uint32_t cap) {
    if (!g_sb.mounted || ino == 0 || out == nullptr || cap == 0 || !read_inode(ino)) return -1;
    return inode_read_symlink(out, cap);
}

// A position is where an entry begins, in bytes from the beginning of the directory, as on
// Linux. An entry that is removed becomes part of the one before it and the others stay
// where they are; so there may be none any more that begins just there, and its block is
// gone through from the first one on.
uint32_t ext2_names(const char *path, uint64_t *at, LateranEntry *out, uint32_t max) {
    if (!g_sb.mounted) return 0;
    // After this g_inode is the directory's, as long as no other inode is read.
    if (resolve(path != nullptr ? path : "/") == 0 || !inode_is_dir()) return 0;
    const uint64_t began = *at;
    const uint32_t size = static_cast<uint32_t>(inode_size()), bs = g_sb.block_size;
    uint32_t count = 0;
    while (count < max && *at < size) {
        const uint32_t begin = static_cast<uint32_t>(*at) / bs * bs;
        walk_on(begin / bs);
        const uint32_t block = map_block(begin / bs);
        const bool there = block != 0 && read_block(block, g_blk);
        if (!there && folios_missed()) break; // (it is still to come: up to here, and the next time from there on)
        for (uint32_t off = 0; there && off + 8 <= bs && count < max;) {
            const uint32_t length = rd16(&g_blk[off + 4]), name = g_blk[off + 6];
            if (length < 8 || off + length > bs) break; // nothing that could be believed
            if (begin + off >= *at && rd32(&g_blk[off]) != 0 && name != 0 && 8 + name <= length) {
                LateranEntry &e = out[count++];
                e = LateranEntry{};
                __builtin_memcpy(e.name, &g_blk[off + 8], name);
                e.ino = rd32(&g_blk[off]);
                e.after = begin + off + length;
            }
            off += length;
        }
        *at = count == max ? out[count - 1].after : begin + bs;
    }
    // What the inodes say.
    for (uint32_t i = 0; i < count; ++i) {
        LateranEntry &e = out[i];
        e.mode = 0100644;
        if (!read_inode(e.ino)) {
            if (!folios_missed()) continue;
            count = i;
            *at = i != 0 ? out[i - 1].after : began;
            break;
        }
        e.is_dir = inode_is_dir();
        e.size = inode_size();
        e.blocks512 = rd32(&g_inode[28]);
        e.uid = rd16(&g_inode[2]);
        e.gid = rd16(&g_inode[24]);
        e.mode = inode_mode();
        e.atime = {rd32(&g_inode[8])};
        e.ctime = {rd32(&g_inode[12])};
        e.mtime = {rd32(&g_inode[16])};
    }
    return count;
}

bool ext2_fs_stats(Ext2FsStats *out) {
    if (!g_sb.mounted || out == nullptr) return false;
    const uint8_t *const sb = super_look(); // (the free ones at 12 and 16)
    if (sb == nullptr) return false;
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
    const uint32_t ino = resolve_name(path);
    if (ino == 0) return false;
    stat_fill(ino, out);
    return true;
}

bool ext2_stat(const char *path, LateranEntry *out) {
    if (!g_sb.mounted || path == nullptr || out == nullptr) return false;
    const uint32_t ino = resolve(path);
    if (ino == 0) return false;
    stat_fill(ino, out);
    return true;
}

// --- write side -----------------------------------------------------------

namespace {

uint32_t roundup4(uint32_t x) { return (x + 3u) & ~3u; }

// The superblock's counts of free blocks and inodes.
bool sb_adjust(int32_t dblocks, int32_t dinodes) {
    uint8_t *const sb = super_change();
    if (sb == nullptr) return false;
    wr32(&sb[12], rd32(&sb[12]) + static_cast<uint32_t>(dblocks));
    wr32(&sb[16], rd32(&sb[16]) + static_cast<uint32_t>(dinodes));
    return true;
}

// Write g_inode back to inode `ino`'s on-disk slot.
bool write_inode(uint32_t ino) {
    uint32_t block = 0, at = 0;
    uint8_t *const b = inode_place(ino, &block, &at) ? pen_change(block, PenBlock::edit) : nullptr;
    if (b == nullptr) return false;
    __builtin_memcpy(b + at, g_inode, inode_bytes());
    has_changed(ino);
    return true;
}

// ---- free blocks ---------------------------------------------------------------------
//
// A bitmap for each group. A block that has been given up can be given out again when the transaction
// that says so is closed (johanns_pen.hpp): until then what the disk has may still need what is in it. So
// one is free if it is free now, and was before this operation (which may be undone) and before the open
// transaction.
struct GroupMap {
    uint32_t block = 0, first = 0, n = 0; // the bitmap; the first block of the group, and how many it has
    const uint8_t *now = nullptr;
    PenBefore before = {};

    // The bits from 64 * i on: 1 is taken.
    uint64_t taken(uint32_t i) const {
        const auto word = [&](const uint8_t *map) { return map != nullptr ? reinterpret_cast<const uint64_t *>(map)[i] : 0; };
        return word(now) | word(before.now) | word(before.open);
    }
    bool is_free(uint32_t i) const { return i < n && (taken(i / 64) >> (i % 64) & 1) == 0; }
    uint32_t next_free(uint32_t from) const { // n: none
        for (uint32_t i = from / 64; i * 64 < n; ++i) {
            uint64_t open = ~taken(i);
            if (i == from / 64) open &= ~0ull << (from % 64);
            if (open == 0) continue;
            const uint32_t at = i * 64 + static_cast<uint32_t>(__builtin_ctzll(open));
            return at < n ? at : n;
        }
        return n;
    }
};
bool group_map(uint32_t g, GroupMap *m) {
    const uint8_t *const gd = group_look(g);
    if (gd == nullptr) return false;
    m->block = rd32(&gd[0]);
    m->first = g_sb.first_data_block + g * g_sb.blocks_per_group;
    m->n = g_sb.block_count - m->first < g_sb.blocks_per_group ? g_sb.block_count - m->first : g_sb.blocks_per_group;
    m->now = look(m->block);
    m->before = pen_before(m->block);
    return m->now != nullptr;
}

// Up to `want` blocks next to one another: from `goal` on if that is free, else from the first free one behind
// those that were given out last. Returns how many, 0 when there is none. What is in them is what somebody else
// has left there.
uint32_t alloc_blocks(uint32_t want, uint32_t *start, uint32_t goal = 0) {
    static uint32_t last_group = 0, last_bit = 0;
    if (last_group >= g_sb.group_count) last_group = last_bit = 0;
    GroupMap m;
    uint32_t g = last_group, i = 0;
    bool found = false;
    if (goal > g_sb.first_data_block && goal < g_sb.block_count) {
        g = (goal - g_sb.first_data_block) / g_sb.blocks_per_group;
        i = (goal - g_sb.first_data_block) % g_sb.blocks_per_group;
        found = group_map(g, &m) && m.is_free(i);
    }
    for (uint32_t s = 0; !found && s <= g_sb.group_count; ++s) { // (that group once more at the end, from its beginning)
        g = (last_group + s) % g_sb.group_count;
        const uint8_t *const gd = group_look(g);
        if (gd == nullptr) return 0;
        if (rd16(&gd[12]) == 0) continue;
        if (!group_map(g, &m)) return 0;
        i = m.next_free(s == 0 ? last_bit : 0);
        found = i < m.n;
    }
    if (!found) {
        pen_no_block();
        return 0;
    }
    uint32_t run = 1;
    while (run < want && m.is_free(i + run)) ++run;
    uint8_t *const map = pen_change(m.block, PenBlock::bitmap), *const about = group_change(g);
    if (map == nullptr || about == nullptr || !sb_adjust(-static_cast<int32_t>(run), 0)) return 0;
    for (uint32_t k = i; k < i + run; ++k) map[k / 8] |= static_cast<uint8_t>(1u << (k % 8));
    add16(&about[12], -static_cast<int32_t>(run));
    last_group = g;
    last_bit = i + run;
    *start = m.first + i;
    return run;
}
// One for the volume's own (tables, directories, the target of a link). Its bytes: zeros. nullptr: there is none.
uint8_t *alloc_table(uint32_t *block) {
    uint8_t *const b = alloc_blocks(1, block) != 0 ? pen_change(*block, PenBlock::fresh) : nullptr;
    if (b != nullptr) __builtin_memset(b, 0, g_sb.block_size);
    return b;
}

// Giving blocks back, from fb_begin() to fb_end(): the counts are brought up to date once for each group and
// once for all.
// Each group has its own bitmap, so it depends on where they are how much of the journal they need: when it
// has become as much as an operation may count on, the rest is for the next one (pen_enough()).
struct FreeBatch {
    uint8_t *map = nullptr; // of the group `group`
    uint32_t group = 0;
    uint32_t here = 0, total = 0; // given back: in this group, and in all of them
};
FreeBatch g_fb;

void fb_flush_group() {
    if (g_fb.map != nullptr && g_fb.here != 0)
        if (uint8_t *const gd = group_change(g_fb.group)) add16(&gd[12], static_cast<int32_t>(g_fb.here));
    g_fb.total += g_fb.here;
    g_fb.map = nullptr;
    g_fb.here = 0;
}
void fb_begin() { g_fb = FreeBatch{}; }
void fb_add(uint32_t bno) {
    if (bno < g_sb.first_data_block || bno >= g_sb.block_count) return;
    const uint32_t g = (bno - g_sb.first_data_block) / g_sb.blocks_per_group, i = (bno - g_sb.first_data_block) % g_sb.blocks_per_group;
    if (g_fb.map == nullptr || g != g_fb.group) {
        fb_flush_group();
        const uint8_t *const gd = group_look(g);
        g_fb.map = gd != nullptr ? pen_change(rd32(&gd[0]), PenBlock::bitmap) : nullptr;
        g_fb.group = g;
        if (g_fb.map == nullptr) return; // (and the operation will be undone)
    }
    const auto bit = static_cast<uint8_t>(1u << (i % 8));
    if ((g_fb.map[i / 8] & bit) == 0) return;
    g_fb.map[i / 8] &= static_cast<uint8_t>(~bit);
    ++g_fb.here;
    pen_give_up(bno);
}
uint32_t fb_end() { // how many there were
    fb_flush_group();
    if (g_fb.total != 0) sb_adjust(static_cast<int32_t>(g_fb.total), 0);
    return g_fb.total;
}

// Allocate a free inode. `is_dir` updates the group's used-dirs count. Returns
// the inode number or 0.
uint32_t alloc_inode(bool is_dir) {
    for (uint32_t g = 0; g < g_sb.group_count; ++g) {
        const uint8_t *const gd = group_look(g);
        if (gd == nullptr) return 0;
        if (rd16(&gd[14]) == 0) continue; // no free inodes
        const uint32_t block = rd32(&gd[4]);
        const uint8_t *const now = look(block);
        if (now == nullptr) return 0;
        for (uint32_t i = 0; i < g_sb.inodes_per_group; ++i) {
            if (now[i / 8] == 0xff) {
                i |= 7;
                continue;
            }
            if ((now[i / 8] & (1u << (i % 8))) != 0) continue;
            uint8_t *const map = pen_change(block, PenBlock::edit), *const about = group_change(g);
            if (map == nullptr || about == nullptr || !sb_adjust(0, -1)) return 0;
            map[i / 8] |= static_cast<uint8_t>(1u << (i % 8));
            add16(&about[14], -1);
            if (is_dir) add16(&about[16], 1);
            return g * g_sb.inodes_per_group + i + 1;
        }
    }
    return 0;
}

// What has to be done once the operation has succeeded:
struct After {
    uint32_t went = 0;           // this inode is free, and the next file may have its number: who has watched it must not take that for it
    uint32_t dir = 0, above = 0; // somebody is in this directory, which has been removed, and the one it was in: that stays as long
    uint32_t unfinished = 0;     // this one has still blocks that it should not have: finish()
};
After g_after;

void free_inode(uint32_t ino, bool was_dir) {
    g_after.went = ino;
    const uint32_t g = (ino - 1) / g_sb.inodes_per_group, i = (ino - 1) % g_sb.inodes_per_group;
    const uint8_t *const gd = group_look(g);
    uint8_t *const map = gd != nullptr ? pen_change(rd32(&gd[4]), PenBlock::edit) : nullptr;
    if (map == nullptr || (map[i / 8] & (1u << (i % 8))) == 0) return;
    uint8_t *const about = group_change(g);
    if (about == nullptr || !sb_adjust(0, 1)) return;
    map[i / 8] &= static_cast<uint8_t>(~(1u << (i % 8)));
    add16(&about[14], 1);
    if (was_dir && rd16(&about[16]) != 0) add16(&about[16], -1);
}

// ---- the blocks of a file: more of them, fewer of them ---------------------------------
//
// The inode is in g_inode, and whoever calls writes it back. i_blocks counts what the file has, in sectors:
// its contents and the tables, but no holes.
void count_blocks(int64_t n) {
    const int64_t now = rd32(&g_inode[28]) + n * (g_sb.block_size / kSector);
    wr32(&g_inode[28], now > 0 ? static_cast<uint32_t>(now) : 0);
}

// Where the file notes its block `lbn`, to be changed now, and behind it those that follow, `*room` in all. Tables
// that are missing on the way there are made. nullptr: there is no block for one.
uint8_t *entry_of(uint32_t lbn, uint32_t *room) {
    const Way w = way_to(lbn);
    *room = w.room;
    if (w.room == 0) return nullptr;
    uint8_t *at = inode_entry(w.at[0]);
    uint32_t above = 0; // the table that `at` is in
    for (uint32_t i = 1; i <= w.tables; ++i) {
        uint32_t table = rd32(at);
        uint8_t *bytes = nullptr;
        if (table != 0) {
            // (Only the last one is changed in any case.)
            bytes = i == w.tables ? pen_change(table, PenBlock::edit) : const_cast<uint8_t *>(look(table));
        } else if ((bytes = alloc_table(&table)) != nullptr) {
            if (above != 0) {
                uint8_t *const mine = pen_change(above, PenBlock::edit);
                if (mine == nullptr) return nullptr;
                at = mine + 4 * w.at[i - 1];
            }
            wr32(at, table);
            count_blocks(1);
        }
        if (bytes == nullptr) return nullptr;
        above = table;
        at = bytes + 4 * w.at[i];
    }
    return at;
}

// Gives back what the table `block` tells of, from the end on down to the file's block `from` (counted from the first
// one it tells of), and the tables below it that have nothing left; `below`: how many tables there are between its
// entries and the file's blocks. True: nor has this one. (It goes on until pen_enough().)
bool cut_table(uint32_t block, uint32_t below, uint32_t from) {
    const uint32_t per = g_sb.block_size / 4;
    uint32_t span = 1; // blocks of the file for each entry
    for (uint32_t i = 0; i < below; ++i) span *= per;
    const uint8_t *table = look(block);
    if (table == nullptr) return true; // (what it told of nobody can say: e2fsck finds it)
    uint32_t end = per; // from this entry on it tells of nothing any more
    bool any = false;   // and has done so
    while (end != 0 && static_cast<uint64_t>(end) * span > from && !pen_enough()) {
        const uint32_t i = end - 1, b = rd32(table + 4 * i);
        if (b != 0) {
            if (below != 0) {
                const bool gone = cut_table(b, below - 1, from > i * span ? from - i * span : 0);
                table = look(block); // (much has been looked at)
                if (table == nullptr) return false;
                if (!gone) break;
            }
            fb_add(b);
            any = true;
        }
        end = i;
    }
    bool stays = false;
    for (uint32_t i = 0; i < end && !stays; ++i) stays = rd32(table + 4 * i) != 0;
    if (stays && any) // (if it goes, too, nobody will read it again)
        if (uint8_t *const mine = pen_change(block, PenBlock::edit)) __builtin_memset(mine + 4 * end, 0, 4 * (per - end));
    return !stays;
}

// Only these have blocks. (A short link has its target where the numbers would be, and a device, on a volume that
// comes from elsewhere, its number.)
bool has_blocks() {
    return inode_is_regular() || inode_is_dir() || (inode_is_symlink() && !link_in_inode());
}

// Gives back the file's blocks from `from` on, the last one first. False: there are more of them than one operation
// can give back.
bool cut_blocks(uint32_t from) {
    if (!has_blocks()) return true;
    const uint32_t per = g_sb.block_size / 4;
    // Where begins what each of the three tables tells of? (The last one: 12 + per + per * per.)
    const uint32_t first[3] = {12, 12 + per, 12 + per + per * per};
    bool all = true;
    fb_begin();
    const auto drop = [](uint32_t entry) {
        fb_add(rd32(inode_entry(entry)));
        wr32(inode_entry(entry), 0);
    };
    for (uint32_t t = 3; t-- != 0 && all;) {
        const uint32_t b = rd32(inode_entry(12 + t));
        if (b == 0) continue;
        // (Has it something from `from` on? The last block it can tell of is the one before the next one's first.)
        if (t != 2 && from >= first[t + 1]) break;
        if (cut_table(b, t, from > first[t] ? from - first[t] : 0)) drop(12 + t);
        all = !pen_enough();
    }
    for (uint32_t i = 12; i-- > from && all;)
        if (rd32(inode_entry(i)) != 0) drop(i);
    count_blocks(-static_cast<int64_t>(fb_end()));
    return all;
}

// The file is about to grow, and not from its end on: what lies behind that in its last block has never been part
// of it. (There may be anything: what somebody had written there when the power went.)
bool clear_end(uint64_t size) {
    const uint32_t from = static_cast<uint32_t>(size % g_sb.block_size);
    const uint32_t block = from != 0 ? map_block(static_cast<uint32_t>(size / g_sb.block_size)) : 0;
    if (block == 0) return true;
    uint8_t *const b = pen_data(block, /*whole=*/false);
    if (b != nullptr) __builtin_memset(b + from, 0, g_sb.block_size - from);
    return b != nullptr;
}

// ---- names in directories --------------------------------------------------------------

// The directory the last name of `path` is in, or is to be in, and that name. Leaves g_inode
// holding the directory. False: there is none, or it has been removed (somebody is still in
// it, and nothing new is).
bool resolve_parent(const char *path, uint32_t *parent_ino, char *leaf, uint32_t cap) {
    uint32_t end = 0;
    while (path[end] != 0) ++end;
    while (end != 0 && path[end - 1] == '/') --end;
    uint32_t at = end;
    while (at != 0 && path[at - 1] != '/') --at;
    LateranHandle anchor;
    char dir[kLateranPath];
    if (end == at || end - at >= cap || at >= sizeof(dir) || (at == 2 && lateran_anchored(path, &anchor) != nullptr)) return false;
    for (uint32_t i = at; i < end; ++i) leaf[i - at] = path[i];
    leaf[end - at] = 0;
    for (uint32_t i = 0; i < at; ++i) dir[i] = path[i];
    dir[at] = 0;
    *parent_ino = resolve(dir);
    return *parent_ino != 0 && inode_is_dir() && rd16(&g_inode[26]) != 0;
}

uint32_t length_of(const char *name) {
    uint32_t n = 0;
    while (name[n] != 0) ++n;
    return n;
}

// The names in the directory in g_inode are others now. (If it has a hash tree, that no longer agrees with them: it
// is a plain directory again, as on Linux when the volume does not have the feature. EXT2_INDEX_FL.)
void names_changed() {
    stamp_changed(now_epoch_u32());
    wr32(&g_inode[32], rd32(&g_inode[32]) & ~0x1000u);
}

// `name` in the directory `dir` is the inode `ino` from now on. It goes where an entry has more room than it
// needs, or into a new block at the end. False: there is none for that.
bool add_dirent(uint32_t dir, const char *name, uint32_t ino, uint8_t type) {
    dentry_drop(dir, name);
    const uint32_t len = length_of(name), need = roundup4(8 + len), bs = g_sb.block_size;
    if (!read_inode(dir)) return false;
    const auto size = static_cast<uint32_t>(inode_size());
    uint8_t *entry = nullptr;
    uint32_t room = 0;
    for (uint32_t lbn = 0; entry == nullptr && lbn < size / bs; ++lbn) {
        const uint32_t block = map_block(lbn);
        const uint8_t *const at = block != 0 ? look(block) : nullptr;
        for (uint32_t off = 0; at != nullptr && off + 8 <= bs;) {
            const uint32_t rec = rd16(at + off + 4), used = rd32(at + off) != 0 ? roundup4(8u + at[off + 6]) : 0;
            if (rec < 8 || off + rec > bs || used > rec) break; // nothing that could be believed
            if (rec - used >= need) {
                uint8_t *const mine = pen_change(block, PenBlock::edit);
                if (mine == nullptr) return false;
                if (used != 0) wr16(mine + off + 4, static_cast<uint16_t>(used));
                entry = mine + off + used;
                room = rec - used;
                break;
            }
            off += rec;
        }
    }
    if (entry == nullptr) {
        uint32_t next = 0, block = 0;
        uint8_t *const at = entry_of(size / bs, &next);
        entry = at != nullptr ? alloc_table(&block) : nullptr;
        if (entry == nullptr) return false;
        wr32(at, block);
        count_blocks(1);
        wr32(&g_inode[4], size + bs);
        room = bs;
    }
    wr32(entry, ino);
    wr16(entry + 4, static_cast<uint16_t>(room));
    entry[6] = static_cast<uint8_t>(len);
    entry[7] = g_sb.has_filetype ? type : 0;
    __builtin_memcpy(entry + 8, name, len);
    names_changed();
    return write_inode(dir);
}

// It is nothing any more. Its room goes to the entry before it. False: there is no such name.
bool remove_dirent(uint32_t dir, const char *name) {
    dentry_drop(dir, name);
    const uint32_t len = length_of(name), bs = g_sb.block_size;
    if (!read_inode(dir)) return false;
    const auto size = static_cast<uint32_t>(inode_size());
    for (uint32_t lbn = 0; lbn < size / bs; ++lbn) {
        const uint32_t block = map_block(lbn);
        const uint8_t *const at = block != 0 ? look(block) : nullptr;
        for (uint32_t off = 0, before = bs; at != nullptr && off + 8 <= bs;) {
            const uint32_t rec = rd16(at + off + 4), n = at[off + 6];
            if (rec < 8 || off + rec > bs || off + 8 + n > bs) break; // nothing that could be believed
            if (rd32(at + off) != 0 && n == len && __builtin_memcmp(at + off + 8, name, len) == 0) {
                uint8_t *const mine = pen_change(block, PenBlock::edit);
                if (mine == nullptr) return false;
                if (before != bs) wr16(mine + before + 4, static_cast<uint16_t>(rd16(mine + before + 4) + rec));
                else wr32(mine + off, 0); // (the first one of the block)
                names_changed();
                return write_inode(dir);
            }
            before = off;
            off += rec;
        }
    }
    return false;
}

// The type a name gets in its directory (EXT2_FT_*), by the kind of the inode at hand.
uint8_t dirent_type() {
    constexpr uint8_t types[16] = {0, 5, 3, 0, 2, 0, 4, 0, 1, 0, 7, 0, 6, 0, 0, 0};
    return types[inode_mode() >> 12];
}

// A directory in `dir` has come or gone, and with it a link: its "..".
constexpr uint32_t kLinkMax = 32000; // (EXT2_LINK_MAX)
bool count_link(uint32_t dir, int32_t n) {
    if (!read_inode(dir)) return false;
    if (n < 0 && rd16(&g_inode[26]) <= 2) return true; // (it says too few already)
    add16(&g_inode[26], n);
    return write_inode(dir);
}

// The features that a file of `size` needs are noted with it: a kernel that does not know files of more than
// 2 GiB must not write such a volume (RO_COMPAT_LARGE_FILE).
bool set_size(uint64_t size) {
    if (size > (inode_is_regular() ? g_sb.max_file_size : UINT32_MAX)) return false;
    wr32(&g_inode[4], static_cast<uint32_t>(size));
    if (!inode_is_regular()) return true;
    wr32(&g_inode[108], static_cast<uint32_t>(size >> 32));
    if (size <= INT32_MAX) return true;
    constexpr uint32_t kLargeFile = 2;
    const uint8_t *const now = super_look();
    if (now == nullptr || (rd32(&now[100]) & kLargeFile) != 0) return now != nullptr;
    uint8_t *const sb = super_change();
    if (sb != nullptr) wr32(&sb[100], rd32(&sb[100]) | kLargeFile);
    return sb != nullptr;
}

// ---- who is not done with -------------------------------------------------------------
//
// The list of orphans: the superblock has the number of the first one, each of them that of the next, in i_dtime.
// A file whose last name is gone is on it as long as somebody has it open. And one that is cut off, or goes, and has
// so many blocks that it takes more than one operation, until that is finished. What the power's going has left on it
// is seen to when the volume is mounted (orphan_sweep()).
constexpr uint32_t kSbLastOrphan = 232; // s_last_orphan
uint32_t last_orphan() {
    const uint8_t *const sb = super_look();
    return sb != nullptr ? rd32(&sb[kSbLastOrphan]) : 0;
}
bool set_last_orphan(uint32_t ino) {
    uint8_t *const sb = super_change();
    if (sb != nullptr) wr32(&sb[kSbLastOrphan], ino);
    return sb != nullptr;
}
bool ino_plausible(uint32_t ino) { return ino >= 11 && ino <= g_sb.inode_count; }
uint32_t next_orphan() { // behind the one in g_inode
    const uint32_t says = rd32(&g_inode[20]);
    return ino_plausible(says) ? says : 0;
}
bool g_unfinished = false; // a file that has a name may be on it: something has failed

// Is `ino` on it, and behind which one (0: it is the first)? g_inode is anything after this.
bool on_list(uint32_t ino, uint32_t *before) {
    *before = 0;
    uint32_t at = last_orphan();
    for (uint32_t n = 0; ino_plausible(at) && n < g_sb.inode_count; ++n) {
        if (at == ino) return true;
        if (!read_inode(at)) break;
        *before = at;
        at = next_orphan();
    }
    return false;
}
// These write the inode in g_inode, `ino`, and leave it there.
bool put_on_list(uint32_t ino) {
    if (g_unfinished) {
        uint32_t before;
        if (!write_inode(ino)) return false;
        const bool there = on_list(ino, &before);
        if (!read_inode(ino) || there) return there;
    }
    wr32(&g_inode[20], last_orphan());
    return write_inode(ino) && set_last_orphan(ino);
}
bool take_off_list(uint32_t ino) {
    uint32_t before;
    if (!write_inode(ino)) return false;
    const bool there = on_list(ino, &before);
    if (!read_inode(ino) || !there) return !there;
    const uint32_t next = next_orphan();
    if (before == 0) {
        if (!set_last_orphan(next)) return false;
    } else {
        if (!read_inode(before)) return false;
        wr32(&g_inode[20], next);
        if (!write_inode(before) || !read_inode(ino)) return false;
    }
    wr32(&g_inode[20], 0);
    return write_inode(ino);
}

uint32_t blocks_for(uint64_t size) { return static_cast<uint32_t>((size + g_sb.block_size - 1) / g_sb.block_size); }

// The inode in g_inode, `ino`, is free: it has no name and no blocks, and nobody has it open.
bool set_free(uint32_t ino) {
    const bool dir = inode_is_dir();
    wr32(&g_inode[20], now_epoch_u32()); // i_dtime: deleted now
    if (!write_inode(ino)) return false;
    free_inode(ino, dir);
    if (dir) dentry_forget(ino);
    return true;
}

// g_inode holds `ino`, whose last name (in the directory `was_in`) is gone: the link count is 0, in memory. It goes,
// with all it has, unless somebody has it open.
bool let_go(uint32_t ino, uint32_t was_in) {
    OpenIno *const open = open_ino_find(ino);
    wr32(&g_inode[12], now_epoch_u32()); // ctime
    if (open == nullptr && cut_blocks(0) && !g_unfinished) return set_free(ino);
    if (!put_on_list(ino)) return false;
    if (open == nullptr) {
        g_after.unfinished = ino;
        return true;
    }
    open->orphan = true;
    if (inode_is_dir()) g_after.dir = ino, g_after.above = was_in;
    return true;
}

// `ino` is on the list. Gives back what it has and should not have, as much of it as one operation can; if that was
// all (`*more`: is there more?) it is off the list, or free if nobody has it.
bool finish_some(uint32_t ino, bool *more) {
    *more = false;
    if (!read_inode(ino)) return false;
    if (inode_mode() == 0) return true;
    const bool named = rd16(&g_inode[26]) != 0, goes = !named && open_ino_find(ino) == nullptr;
    *more = !cut_blocks(goes ? 0 : blocks_for(inode_size()));
    if (*more || (!named && !goes)) return write_inode(ino);
    return take_off_list(ino) && (!goes || set_free(ino));
}

} // namespace

// ---- operations -------------------------------------------------------------------------
//
// Each of these is done as a whole or not at all: whatever has been changed when one says no is undone. And one may
// be done twice: it must not keep anything from the first time (operate()). What is too much for one -- a large file
// goes, on a volume of many groups -- is finished by others that follow it (finish()).

// Owner and permission bits of newly created inodes: Lateran's creation
// attributes (lateran_set_create), which the syscall layer sets to the caller's
// fsuid / fsgid and to the mode it asked for (umask applied) right before a
// create. Defaults: owner 0/0, files 0644, directories 0755. A rewrite of an
// EXISTING file preserves that file's owner and mode instead.
void ext2_set_create_owner(uint32_t uid, uint32_t gid) { // kept for callers that only know the owner
    lateran_set_create(uid, gid, lateran_create().mode);
}

namespace {

// A new inode, in g_inode: of whoever makes it, and from now. `mode`: with its type.
void blank_inode(uint32_t mode, uint16_t links) {
    __builtin_memset(g_inode, 0, sizeof(g_inode));
    wr16(&g_inode[0], static_cast<uint16_t>(mode));
    wr16(&g_inode[2], static_cast<uint16_t>(lateran_create().uid));
    wr16(&g_inode[24], static_cast<uint16_t>(lateran_create().gid));
    wr16(&g_inode[26], links);
    stamp_inode_all(now_epoch_u32());
}

// Writes `len` bytes from `buf` into the regular file `ino`, whose inode is in g_inode, from byte `off` on. Returns
// how many: fewer if the volume or the file can take no more; -28 (ENOSPC), -27 (EFBIG) if none.
int64_t pwrite_body(uint32_t ino, uint64_t off, const char *buf, uint32_t len) {
    if (len == 0) return 0;
    const uint32_t bs = g_sb.block_size;
    const uint64_t size = inode_size();
    if (off >= g_sb.max_file_size) return -27;
    if (len > g_sb.max_file_size - off) len = static_cast<uint32_t>(g_sb.max_file_size - off);
    if (off > size && !clear_end(size)) return -5;
    uint32_t done = 0;
    while (done < len) {
        const auto lbn = static_cast<uint32_t>((off + done) / bs), from = static_cast<uint32_t>((off + done) % bs);
        uint32_t block = map_block(lbn), n = 1;
        const bool fresh = block == 0;
        if (fresh) {
            // As many as are missing here, next to one another.
            const uint32_t before = lbn != 0 ? map_block(lbn - 1) : 0;
            uint32_t room = 0;
            uint8_t *const at = entry_of(lbn, &room);
            if (at == nullptr) break;
            const uint32_t most = blocks_for(from + static_cast<uint64_t>(len - done));
            while (n < room && n < most && rd32(at + 4 * n) == 0) ++n;
            n = alloc_blocks(n, &block, before != 0 ? before + 1 : 0);
            if (n == 0) break;
            for (uint32_t i = 0; i < n; ++i) wr32(at + 4 * i, block + i);
            count_blocks(n);
        }
        for (uint32_t i = 0; i < n; ++i) {
            const uint32_t skip = i == 0 ? from : 0, bytes = bs - skip < len - done ? bs - skip : len - done;
            uint8_t *const to = pen_data(block + i, fresh || bytes == bs);
            if (to == nullptr) return -5;
            if (fresh) { // (what is in it has been somebody else's)
                __builtin_memset(to, 0, skip);
                __builtin_memset(to + skip + bytes, 0, bs - skip - bytes);
            }
            __builtin_memcpy(to + skip, buf + done, bytes);
            done += bytes;
        }
    }
    // Nothing at all is an error, and not "0 bytes": whoever goes on until everything is written would do so for ever.
    if (done == 0) return -28;
    if (off + done > size && !set_size(off + done)) return -5;
    stamp_changed(now_epoch_u32());
    return write_inode(ino) ? static_cast<int64_t>(done) : -5;
}

bool truncate_body(uint32_t ino, uint64_t new_size) {
    if (ino == g_journal_ino || !inode_is_regular()) return false;
    const uint64_t size = inode_size();
    if (size > g_sb.max_file_size || !set_size(new_size)) return false;
    if (new_size > size && !clear_end(size)) return false;
    bool all = true;
    if (new_size < size) {
        all = cut_blocks(blocks_for(new_size));
        // What is cut off within a block must not be there again when the file grows. The journal takes it along: until
        // that counts the file has its old length, and what it says there.
        const auto tail = static_cast<uint32_t>(new_size % g_sb.block_size);
        const uint32_t block = tail != 0 ? map_block(static_cast<uint32_t>(new_size / g_sb.block_size)) : 0;
        if (block != 0) {
            uint8_t *const b = pen_change(block, PenBlock::data);
            if (b == nullptr) return false;
            __builtin_memset(b + tail, 0, g_sb.block_size - tail);
        }
    }
    stamp_changed(now_epoch_u32());
    if (!all) g_after.unfinished = ino;
    // (One without a name is on the list already.)
    return all || rd16(&g_inode[26]) == 0 ? write_inode(ino) : put_on_list(ino);
}

// The regular file at `path`, in g_inode; if there is nothing of that name, it is made. 0: it cannot be, or it is
// something else. (Nothing is ever written through a link: the numbers of its blocks may be the text of its target.)
uint32_t file_at(const char *path) {
    uint32_t dir = 0;
    char name[256];
    if (!resolve_parent(path, &dir, name, sizeof(name))) return 0;
    uint32_t ino = entry_in(dir, name);
    if (ino != 0) return ino != g_journal_ino && read_inode(ino) && inode_is_regular() ? ino : 0;
    ino = alloc_inode(false);
    if (ino == 0) return 0;
    blank_inode(0x8000 | lateran_create_mode(0644), 1);
    return write_inode(ino) && add_dirent(dir, name, ino, 1 /*EXT2_FT_REG_FILE*/) && read_inode(ino) ? ino : 0;
}

int64_t write_file_impl(const char *path, const char *buf, uint32_t len) {
    const uint32_t ino = file_at(path);
    if (ino == 0) return -1;
    if (!truncate_body(ino, 0) || !read_inode(ino)) return -5;
    return pwrite_body(ino, 0, buf, len);
}
int64_t pwrite_impl(const char *path, uint64_t off, const char *buf, uint32_t len) {
    const uint32_t ino = file_at(path);
    return ino != 0 ? pwrite_body(ino, off, buf, len) : -1;
}
// By inode: the file a descriptor has open, whatever its name is now (or if it
// has none any more). Never creates anything.
int64_t pwrite_ino_impl(uint32_t ino, uint64_t off, const char *buf, uint32_t len) {
    if (ino == 0 || ino == g_journal_ino || !read_inode(ino) || !inode_is_regular()) return -1;
    return pwrite_body(ino, off, buf, len);
}

// (What there is no room for, if it is not the disk that has failed or memory that is missing: operate() knows.)
constexpr int64_t kNoRoom = -28;
int64_t symlink_impl(const char *target, const char *path) {
    const uint32_t len = length_of(target);
    if (len == 0 || len >= g_sb.block_size) return -36; // -ENAMETOOLONG: it has to fit in a block
    uint32_t dir = 0;
    char name[256];
    if (!resolve_parent(path, &dir, name, sizeof(name))) return -2;
    if (entry_in(dir, name) != 0) return -17;
    const uint32_t ino = alloc_inode(false);
    if (ino == 0) return kNoRoom;
    blank_inode(0xA000 | 0777, 1); // (nobody looks at the permissions of a link)
    wr32(&g_inode[4], len);
    uint8_t *text = inode_entry(0);
    if (len >= kLinkInInode) {
        uint32_t block = 0;
        text = alloc_table(&block);
        if (text == nullptr) return kNoRoom;
        wr32(inode_entry(0), block);
        count_blocks(1);
    }
    __builtin_memcpy(text, target, len);
    return write_inode(ino) && add_dirent(dir, name, ino, 7 /*EXT2_FT_SYMLINK*/) ? 0 : kNoRoom;
}

// [Windowless] A FIFO is a name and an inode, nothing else: its bytes live in
// a pipe while it is open (windowless.cpp).
int64_t mknod_impl(const char *path, uint32_t type) {
    uint32_t dir = 0;
    char name[256];
    if (!resolve_parent(path, &dir, name, sizeof(name))) return -2;
    if (entry_in(dir, name) != 0) return -17;
    const uint32_t ino = alloc_inode(false);
    if (ino == 0) return kNoRoom;
    blank_inode(type | lateran_create_mode(0644), 1);
    const uint8_t kind = dirent_type();
    return write_inode(ino) && add_dirent(dir, name, ino, kind) ? 0 : kNoRoom;
}

int64_t mkdir_impl(const char *path) {
    uint32_t dir = 0;
    char name[256];
    if (!resolve_parent(path, &dir, name, sizeof(name))) return -2;
    if (rd16(&g_inode[26]) >= kLinkMax) return -31; // -EMLINK
    if (entry_in(dir, name) != 0) return -17;
    const uint32_t ino = alloc_inode(true), bs = g_sb.block_size;
    uint32_t block = 0;
    uint8_t *const b = ino != 0 ? alloc_table(&block) : nullptr;
    if (b == nullptr) return kNoRoom;
    // "." and "..", which has the rest of the block.
    const uint8_t type = g_sb.has_filetype ? 2 : 0; // EXT2_FT_DIR
    wr32(b, ino);
    wr16(b + 4, 12);
    b[6] = 1;
    b[7] = type;
    b[8] = '.';
    wr32(b + 12, dir);
    wr16(b + 16, static_cast<uint16_t>(bs - 12));
    b[18] = 2;
    b[19] = type;
    b[20] = b[21] = '.';
    blank_inode(0x4000 | lateran_create_mode(0755), 2); // (its name, and its ".")
    wr32(&g_inode[4], bs);
    wr32(inode_entry(0), block);
    count_blocks(1);
    return write_inode(ino) && add_dirent(dir, name, ino, 2 /*EXT2_FT_DIR*/) && count_link(dir, 1) ? 0 : kNoRoom;
}

// A name of `ino` (g_inode) has been taken from the directory `dir`, or is about to be.
bool loses_name(uint32_t ino, uint32_t dir) {
    // An empty directory loses both its links at once: its name, and its ".". And the one it was in the one from its "..".
    const bool is_dir = inode_is_dir();
    const uint32_t links = is_dir || rd16(&g_inode[26]) == 0 ? 0 : rd16(&g_inode[26]) - 1u;
    wr16(&g_inode[26], static_cast<uint16_t>(links));
    if (links == 0) return let_go(ino, dir) && (!is_dir || count_link(dir, -1));
    wr32(&g_inode[12], now_epoch_u32()); // ctime
    return write_inode(ino);
}

// Files, and directories: these if there is nothing in them.
int64_t unlink_impl(const char *path) {
    uint32_t dir = 0;
    char name[256];
    if (!resolve_parent(path, &dir, name, sizeof(name))) return -2;
    const uint32_t ino = entry_in(dir, name);
    if (ino == 0) return -2;
    if (ino == g_journal_ino) return -1;
    if (!read_inode(ino)) return -5;
    if (inode_is_dir() && !dir_is_empty()) return -39; // -ENOTEMPTY
    return remove_dirent(dir, name) && read_inode(ino) && loses_name(ino, dir) ? 0 : -5;
}

int64_t rename_impl(LateranRename &move) {
    uint32_t old_parent = 0, new_parent = 0;
    char old_leaf[256], new_leaf[256];
    if (!resolve_parent(move.old_path, &old_parent, old_leaf, sizeof(old_leaf))) return -2;
    const uint32_t ino = entry_in(old_parent, old_leaf);
    if (ino == 0) return -2;
    if (ino == g_journal_ino) return -1; // the journal belongs to the kernel
    if (!read_inode(ino)) return -5;
    const bool is_dir = inode_is_dir();
    const uint8_t type = dirent_type();
    if (!resolve_parent(move.new_path, &new_parent, new_leaf, sizeof(new_leaf))) return -2;
    const uint32_t parent_links = rd16(&g_inode[26]), existing = entry_in(new_parent, new_leaf);
    if (existing != 0 && existing == g_journal_ino) return -1;

    // Walk ".." from a directory to the root: is it `top`, or below it? An unreadable or
    // cyclic chain (-1) cannot establish that it is safe to move anything.
    const auto inside = [](uint32_t a, uint32_t top) {
        for (uint32_t hops = 0; a != top; ++hops) {
            if (a == 2) return 0;
            if (hops >= 256 || !read_inode(a) || !inode_is_dir()) return -1;
            const uint32_t up = entry_in(a, "..");
            if (up == 0 || up == a) return -1;
            a = up;
        }
        return 1;
    };
    if (existing != 0 && !read_inode(existing)) return -5;
    const bool ex_dir = existing != 0 && inode_is_dir();
    const int into = is_dir ? inside(new_parent, ino) : 0, over = ex_dir ? inside(old_parent, existing) : 0;
    if (into < 0 || over < 0) return -5;
    const int64_t no = move.check(is_dir, existing != 0, ex_dir, into != 0, over != 0, existing == ino);
    if (no != 0) return no < 0 ? no : 0; // (the same inode: no events)
    if (move.flags == kRenameExchange) return -22; // not supported by ext2
    if (is_dir && !ex_dir && old_parent != new_parent && parent_links >= kLinkMax) return -31; // -EMLINK

    // (g_inode may be anything after check(), which asks for permissions.)
    if (existing != 0) {
        if (!read_inode(existing)) return -5;
        if (ex_dir && !dir_is_empty()) return -39; // -ENOTEMPTY
        if (!remove_dirent(new_parent, new_leaf) || !read_inode(existing) || !loses_name(existing, new_parent)) return -5;
    }
    if (!add_dirent(new_parent, new_leaf, ino, type)) return -28;
    if (!remove_dirent(old_parent, old_leaf) || !read_inode(ino)) return -5;
    wr32(&g_inode[12], now_epoch_u32()); // ctime
    if (!write_inode(ino)) return -5;
    if (is_dir && old_parent != new_parent) {
        // Its ".." is another one now. (mkdir, and genext2fs, put it behind the ".", which has 12 bytes.)
        const uint32_t block = map_block(0);
        uint8_t *const b = block != 0 ? pen_change(block, PenBlock::edit) : nullptr;
        if (b == nullptr || rd16(b + 4) != 12 || b[18] != 2 || b[20] != '.' || b[21] != '.' || rd32(b + 12) != old_parent) return -5;
        wr32(b + 12, new_parent);
        if (!count_link(old_parent, -1) || !count_link(new_parent, 1)) return -5;
    }
    if (OpenIno *o = open_ino_find(ino)) o->moved = new_parent; // (only a hint: ext2_called() looks)
    move.moved = true;
    return 0;
}

// g_inode holds `ino` in the ones that follow.
bool chmod_body(uint32_t ino, uint32_t new_mode) {
    wr16(&g_inode[0], static_cast<uint16_t>((inode_mode() & 0xF000) | (new_mode & 0x0FFF)));
    wr32(&g_inode[12], now_epoch_u32());
    return write_inode(ino);
}
bool chown_body(uint32_t ino, uint32_t uid, uint32_t gid) {
    if (uid != 0xffffffffu) wr16(&g_inode[2], static_cast<uint16_t>(uid));
    if (gid != 0xffffffffu) wr16(&g_inode[24], static_cast<uint16_t>(gid));
    wr32(&g_inode[12], now_epoch_u32());
    return write_inode(ino);
}
bool utime_body(uint32_t ino, int64_t atime, int64_t mtime) {
    if (atime >= 0) wr32(&g_inode[8], static_cast<uint32_t>(atime));
    if (mtime >= 0) wr32(&g_inode[16], static_cast<uint32_t>(mtime));
    wr32(&g_inode[12], now_epoch_u32());
    return write_inode(ino);
}

// Another name for `target` itself. (It used to be followed once more, if it was a link by
// the time it came here: a user's own link to a file behind a closed directory gave them a
// name for that file, and every name of a program or a FIFO said "regular file".)
int64_t link_impl(const char *target, const char *link_path) {
    const uint32_t ino = resolve_name(target);
    if (ino == 0) return -2;
    if (ino == g_journal_ino || inode_is_dir()) return -1; // -EPERM (nor a second name for the journal)
    const uint8_t type = dirent_type();
    if (rd16(&g_inode[26]) >= kLinkMax) return -31; // -EMLINK
    uint32_t dir = 0;
    char name[256];
    if (!resolve_parent(link_path, &dir, name, sizeof(name))) return -2;
    if (entry_in(dir, name) != 0) return -17;
    if (!read_inode(ino)) return -5;
    add16(&g_inode[26], 1);
    wr32(&g_inode[12], now_epoch_u32());
    if (!write_inode(ino)) return -5;
    return add_dirent(dir, name, ino, type) ? 0 : -28; // -ENOSPC
}

void finish(uint32_t ino);

// Does `op`, all of it or nothing: >= 0, or -errno. If the journal has no room for so much, or the blocks that have
// lately been given up are needed, it is done once more after what has been done before is on the disk.
template <typename F> int64_t operate(F op) {
    for (;;) {
        if (!g_sb.mounted) return -5;
        if (!pen_begin()) return -30; // -EROFS: the disk has failed
        g_after = After{};
        // The first one of all: the volume is in use now.
        if (g_sb.is_clean && super_change() != nullptr) g_sb.is_clean = false;
        const int64_t n = op();
        const PenEnd end = pen_end(n >= 0);
        if (end == PenEnd::done) {
            const After after = g_after;
            if (after.went != 0) kazakiri_gone(kazakiri_key(LateranHandle{kLateranHandleExt2, after.went}));
            if (OpenIno *const o = open_ino_find(after.dir); o != nullptr && o->above == 0 && ext2_pin(after.above)) o->above = after.above;
            if (after.unfinished != 0) finish(after.unfinished);
            return n;
        }
        dentry_clear();
        {
            const FoliosOnTheSpot here;
            const uint8_t *const sb = super_look();
            g_sb.is_clean = sb != nullptr && (rd16(&sb[58]) & 1) != 0;
        }
        if (end != PenEnd::again) return end == PenEnd::short_of_memory ? -12 : n < 0 && end == PenEnd::undone ? n : -5;
    }
}
template <typename F> bool operate_well(F op) {
    return operate([&]() -> int64_t { return op() ? 0 : -5; }) >= 0;
}

// `ino`, on the list of orphans, gets what is left to be done for it.
void finish(uint32_t ino) {
    for (bool more = true; more;)
        if (!operate_well([&] { return finish_some(ino, &more); })) {
            g_unfinished = true; // (it stays on the list)
            return;
        }
}

// A long write is several operations. `write(at, n)` does one: `n` bytes, from the `at`th on. Returns how many are
// written; an error only if there are none.
template <typename F> int64_t in_pieces(uint32_t len, F write) {
    constexpr uint32_t kPiece = 256 * 1024;
    uint32_t done = 0;
    do {
        const uint32_t n = len - done < kPiece ? len - done : kPiece;
        const int64_t w = operate([&] { return write(done, n); });
        if (w < 0) return done != 0 ? static_cast<int64_t>(done) : w;
        done += static_cast<uint32_t>(w);
        if (w != n) break;
    } while (done < len);
    return done;
}

} // namespace

int64_t ext2_write_file(const char *path, const char *buf, uint32_t len) {
    return in_pieces(len, [&](uint32_t at, uint32_t n) { return at == 0 ? write_file_impl(path, buf, n) : pwrite_impl(path, at, buf + at, n); });
}
int64_t ext2_pwrite(const char *path, uint64_t off, const char *buf, uint32_t len) {
    return in_pieces(len, [&](uint32_t at, uint32_t n) { return pwrite_impl(path, off + at, buf + at, n); });
}
Outcome ext2_symlink(const char *target, const char *path) { return {operate([&] { return symlink_impl(target, path); })}; }
Outcome ext2_mkdir(const char *path) { return {operate([&] { return mkdir_impl(path); })}; }
Outcome ext2_mknod(const char *path, uint32_t type) { return {operate([&] { return mknod_impl(path, type); })}; }
Outcome ext2_unlink(const char *path) { return {operate([&] { return unlink_impl(path); })}; }
int64_t ext2_rename(LateranRename &move) { return operate([&] { return rename_impl(move); }); }
Outcome ext2_chmod(const char *path, uint32_t new_mode) { return ext2_chmod_ino(resolve(path), new_mode); }
Outcome ext2_chown(const char *path, uint32_t uid, uint32_t gid) { return ext2_chown_ino(resolve(path), uid, gid); }
int64_t ext2_link(const char *target, const char *link_path) {
    return operate([&] { return link_impl(target, link_path); });
}
Outcome ext2_utime(const char *path, int64_t atime, int64_t mtime) { return ext2_utime_ino(resolve(path), atime, mtime); }

// ---- by inode: what an open file uses ---------------------------------------
namespace {
constexpr uint32_t kPinsKept = 8; // more than any one system call needs
OpenIno *g_pins_kept = nullptr;
uint32_t g_pins = 0;
} // namespace
bool ext2_pins_ready() {
    for (; g_pins < kPinsKept; ++g_pins) {
        auto *const o = static_cast<OpenIno *>(dark_matter_alloc(sizeof(OpenIno)));
        if (o == nullptr) return false;
        *o = OpenIno{};
        o->next = g_pins_kept;
        g_pins_kept = o;
    }
    return true;
}
bool ext2_pin(uint32_t ino) {
    if (!g_sb.mounted || ino == 0) return false;
    if (ino == g_journal_ino) return false; // the journal file is the kernel's: by path, read-only, as before
    OpenIno **const at = open_ino_place(ino);
    if (*at == nullptr) {
        auto *o = static_cast<OpenIno *>(dark_matter_alloc(sizeof(OpenIno)));
        if (o == nullptr && g_pins != 0) {
            o = g_pins_kept;
            g_pins_kept = o->next;
            --g_pins;
        }
        if (o == nullptr) return false;
        *o = OpenIno{};
        o->ino = ino;
        o->changed = pen_now(); // (nobody has noted when it was: at the latest now)
        *at = o;
    }
    ++(*at)->count;
    return true;
}

void ext2_unpin(uint32_t ino) {
    const FoliosOnTheSpot here;
    for (OpenIno **at; *(at = open_ino_place(ino)) != nullptr;) {
        OpenIno *const o = *at;
        if (--o->count != 0) return;
        const bool was_orphan = o->orphan;
        const uint32_t above = o->above;
        *at = o->next;
        dark_matter_free(o);
        // The last user of a file that has no name left: now it goes. (The flag is only a
        // hint, it may be that the unlink() was undone: the inode says whether it has a name.)
        if (was_orphan) finish(ino);
        ino = above; // (nor does the one it was in have to stay for it any more)
    }
}

// ---- directories (lateran.hpp) ------------------------------------------------
bool ext2_lookup(uint32_t dir, const char *name, LateranEntry *out) {
    if (!g_sb.mounted) return false;
    const uint32_t ino = entry_in(dir, name);
    return ino != 0 && ext2_stat_ino(ino, out);
}

uint32_t ext2_above(uint32_t dir) {
    if (!g_sb.mounted || dir == 2 || !read_inode(dir) || !inode_is_dir()) return 0;
    if (rd16(&g_inode[26]) != 0) return entry_in(dir, "..");
    const OpenIno *o = open_ino_find(dir);
    return o != nullptr ? o->above : 0;
}

bool ext2_called(uint32_t dir, uint32_t what, char *name) {
    if (!g_sb.mounted || dir == 0 || what == 0) return false;
    for (const DentryLine &line : g_dentry)
        if (line.dir == dir && line.ino == what) {
            uint32_t i = 0;
            do name[i] = line.name[i]; while (line.name[i++] != 0);
            return true;
        }
    if (!read_inode(dir) || !inode_is_dir()) return false;
    const uint32_t size = inode_size(), bs = g_sb.block_size;
    for (uint32_t lbn = 0; lbn * bs < size; ++lbn) {
        const uint32_t pb = map_block(lbn);
        const uint8_t *const at = pb != 0 ? look(pb) : nullptr;
        for (uint32_t off = 0; at != nullptr && off + 8 <= bs;) {
            const uint8_t *const e = at + off;
            const uint32_t rec = rd16(e + 4), len = e[6];
            if (rec < 8 + len || off + 8 + len > bs) break;
            if (rd32(e) == what && !(e[8] == '.' && (len == 1 || (len == 2 && e[9] == '.')))) {
                for (uint32_t i = 0; i < len; ++i) name[i] = static_cast<char>(e[8 + i]);
                name[len] = 0;
                return true;
            }
            off += rec;
        }
    }
    return false;
}

uint32_t ext2_moved_to(uint32_t what) {
    const OpenIno *o = open_ino_find(what);
    return o != nullptr ? o->moved : 0;
}

int64_t ext2_pwrite_ino(uint32_t ino, uint64_t off, const char *buf, uint32_t len) {
    return in_pieces(len, [&](uint32_t at, uint32_t n) { return pwrite_ino_impl(ino, off + at, buf + at, n); });
}
bool ext2_truncate_ino(uint32_t ino, uint64_t new_size) {
    return operate_well([&] { return read_inode(ino) && truncate_body(ino, new_size); });
}
PenTicket ext2_changed(uint32_t ino) {
    const OpenIno *const o = open_ino_find(ino);
    return o != nullptr ? o->changed : pen_now();
}
bool ext2_size_ino(uint32_t ino, uint64_t *size) {
    if (!g_sb.mounted || !read_inode(ino)) return false;
    *size = inode_size();
    return true;
}
uint32_t *ext2_writers(uint32_t ino) {
    OpenIno *o = open_ino_find(ino);
    return o != nullptr ? &o->writers : nullptr;
}
// Does `ino` go with the next ext2_unpin? (No name left, one reference.)
bool ext2_last_user(uint32_t ino) {
    const FoliosOnTheSpot here;
    const OpenIno *o = open_ino_find(ino);
    return o != nullptr && o->count == 1 && o->orphan && read_inode(ino) && rd16(&g_inode[26]) == 0;
}
bool ext2_stat_ino(uint32_t ino, LateranEntry *out) {
    if (!g_sb.mounted || ino == 0 || out == nullptr || !read_inode(ino)) return false;
    stat_fill(ino, out);
    return true;
}
Outcome ext2_chmod_ino(uint32_t ino, uint32_t new_mode) {
    return {ino == 0 ? -2 : operate([&]() -> int64_t { return read_inode(ino) && chmod_body(ino, new_mode) ? 0 : -5; })};
}
Outcome ext2_chown_ino(uint32_t ino, uint32_t uid, uint32_t gid) {
    return {ino == 0 ? -2 : operate([&]() -> int64_t { return read_inode(ino) && chown_body(ino, uid, gid) ? 0 : -5; })};
}
Outcome ext2_utime_ino(uint32_t ino, int64_t atime, int64_t mtime) {
    return {ino == 0 ? -2 : operate([&]() -> int64_t { return read_inode(ino) && utime_body(ino, atime, mtime) ? 0 : -5; })};
}

// ---- the journal, and what the last time has left ------------------------------------------
namespace {

constexpr char kJournalPath[] = "/.journal";
constexpr char kJournalOffPath[] = "/.nojournal";
constexpr uint32_t kJournalBlocks = 1024;

// A file for it. All of it is on the disk when this returns.
bool make_journal() {
    const uint8_t *const sb = super_look();
    // Leave the volume usable: only take the space if twice as much is free.
    if (sb == nullptr || rd32(&sb[12]) < 2 * kJournalBlocks) return false;
    static const char zeros[16 * 1024] = {};
    const LateranCreate mine = lateran_create();
    lateran_set_create(0, 0, 0600);
    const uint32_t all = kJournalBlocks * g_sb.block_size;
    bool good = true;
    for (uint32_t off = 0; good && off < all; off += sizeof(zeros)) good = ext2_pwrite(kJournalPath, off, zeros, sizeof(zeros)) == sizeof(zeros);
    lateran_set_create(mine.uid, mine.gid, mine.mode);
    if (!good) (void)ext2_unlink(kJournalPath); // (somebody has filled the disk meanwhile)
    pen_wait(pen_now(), /*in_place=*/true);
    return good && !pen_failed();
}

void attach_journal() {
    namespace d = imaginary_number_district;
    if (resolve(kJournalOffPath) != 0) {
        d::writeln("[JohannsPen] journal disabled by /.nojournal (direct ordered writes)");
        return;
    }
    uint32_t ino = resolve(kJournalPath);
    const bool made = ino == 0;
    if (made) {
        if (!make_journal()) {
            d::writeln("[JohannsPen] no room for /.journal -- running without a journal");
            return;
        }
        ino = resolve(kJournalPath);
    }
    static uint32_t map[kJournalBlocks];
    bool good = ino != 0 && inode_is_regular() && inode_size() == static_cast<uint64_t>(kJournalBlocks) * g_sb.block_size;
    for (uint32_t i = 0; good && i < kJournalBlocks; ++i) {
        map[i] = map_block(i);
        good = map[i] != 0 && map[i] < g_sb.block_count;
    }
    uint64_t seq = 0;
    if (!good || !pen_attach(map, kJournalBlocks, &seq)) {
        d::writeln("[JohannsPen] WARNING: /.journal is not a usable journal file -- running without a journal");
        return;
    }
    g_journal_ino = ino;
    // What has been looked at until now may no longer be so.
    folios_forget();
    dentry_clear();
    const uint8_t *const sb = super_look();
    g_sb.is_clean = sb != nullptr && (rd16(&sb[58]) & 1) != 0;
    d::write("[JohannsPen] journal ready: ");
    d::dec(kJournalBlocks);
    d::write(" blocks, seq=");
    d::dec(seq);
    d::writeln(made ? " (created /.journal)" : "");
}

// Files that were deleted while open when the machine last went down: nothing
// has them open now. And those that were being cut off.
void orphan_sweep() {
    uint32_t released = 0;
    for (uint32_t n = 0; n <= g_sb.inode_count; ++n) {
        const uint32_t head = last_orphan();
        if (head == 0) break;
        if (!ino_plausible(head) || !read_inode(head) || inode_mode() == 0) {
            // Not a list that could be followed: drop the head.
            (void)operate_well([] { return set_last_orphan(0); });
            break;
        }
        const bool named = rd16(&g_inode[26]) != 0;
        finish(head);
        if (last_orphan() == head) break; // no progress
        released += !named;
    }
    if (released == 0) return;
    namespace d = imaginary_number_district;
    d::write("[ext2] released ");
    d::dec(released);
    d::writeln(" file(s) that were deleted while still open at the last shutdown");
}

} // namespace

// Attach (and if needed create or replay) the journal. Call once the block
// WRITE path is live -- ext2_mount runs too early in boot for that.
void ext2_journal_init() {
    if (!g_sb.mounted) return;
    attach_journal();
    orphan_sweep();
    check_counts();
}

// Everything is where it belongs, and the volume says that it has been put away properly.
void ext2_mark_clean() {
    const auto clean = [] {
        uint8_t *const sb = super_change();
        if (sb != nullptr) wr16(&sb[58], rd16(&sb[58]) | 1);
        return sb != nullptr;
    };
    if (!operate_well(clean)) return;
    g_sb.is_clean = true;
    pen_wait(pen_now(), /*in_place=*/true);
}

// Introspection + the power-loss test hook (see linux_abi prctl 'IDJP').
//   0: is a journal attached        1: ARM -- halt before the device is given block #arg
//   2: blocks given to it since     3: disarm
//   4: transactions that count   5: operations done twice   6: undone   (since boot)
//   7: one-shot -- the next operation has to be done twice
//   8: one-shot -- the next operation fails after it has changed everything
int64_t ext2_journal_ctl(uint64_t op, uint64_t arg) { return pen_ctl(op, arg); }

} // namespace index
