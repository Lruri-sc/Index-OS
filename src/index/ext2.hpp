#pragma once

#include <stdint.h>

#include "index/johanns_pen.hpp" // PenTicket
#include "index/lateran.hpp"     // LateranEntry (shared dir-entry shape)

namespace index {

// ext2: a real Unix filesystem on the Underline disk. Unlike the FAT16 backend
// (8.3 names, no ownership), ext2 stores long filenames, a directory tree, and
// real inode metadata (mode/uid/gid) -- so genuine paths like
// /lib/ld-musl-aarch64.so.1 work and the future multi-user module's
// permissions persist. Lateran detects the on-disk format and routes to this
// backend or the FAT one; these functions mirror the public lateran_* API.
//
// This file is the read side (mount + resolve + read + list); the write side
// (alloc + write + mkdir + unlink) lives alongside in ext2.cpp.

bool ext2_mount();                  // true if the disk holds an ext2 volume
bool ext2_mounted();
uint64_t ext2_max_file_size(); // byte limit from the mounted volume
bool ext2_was_clean();              // false if the FS was not cleanly unmounted (crash)
void ext2_mark_clean();             // mark cleanly unmounted (call on clean shutdown)
void ext2_set_create_owner(uint32_t uid, uint32_t gid); // owner stamped on new inodes

// (`touched`: a program has come to this page of it in its memory; the next may be before or behind it.)
int64_t ext2_pread_ino(uint32_t ino, uint64_t offset, char *buf, uint32_t len, bool touched = false);
// Are these bytes of it in memory (as many as there are, and at most 128 KiB)? If not they are read, or sent for if that is somebody
// patient (perfect_memory.hpp).
bool ext2_here_ino(uint32_t ino, uint64_t offset, uint32_t len);
// Somebody will soon want these bytes: they are sent for, as many as go at once, and nobody waits for them.
void ext2_ahead_ino(uint32_t ino, uint64_t offset, uint64_t len);
bool ext2_size_ino(uint32_t ino, uint64_t *size);
bool ext2_last_user(uint32_t ino); // it goes with the next ext2_unpin
uint32_t ext2_names(const char *path, uint64_t *at, LateranEntry *out, uint32_t max); // see lateran_names()
bool ext2_is_dir(const char *path);

// Stat a path. Fills out's mode/size/uid/gid/atime/mtime/ctime. Returns false if the path
// doesn't exist. (A last link on a path from "/" on is followed, or not; on an anchored one,
// "//1:<inode>...", nothing ever is: lateran.hpp.)
bool ext2_stat(const char *path, LateranEntry *out);
bool ext2_stat_nofollow(const char *path, LateranEntry *out); // lstat semantics

int64_t ext2_rename(LateranRename &move);
Outcome ext2_chmod(const char *path, uint32_t new_mode);
Outcome ext2_chown(const char *path, uint32_t uid, uint32_t gid);
int64_t ext2_link(const char *target, const char *link_path); // 0 or -errno; `target` itself, also if it is a link
Outcome ext2_utime(const char *path, int64_t atime, int64_t mtime);

// Whole-filesystem statistics for statfs(). All counts are in `block_size`
// units except inodes. Returns false if not mounted.
struct Ext2FsStats {
    uint32_t block_size = 0;
    uint64_t total_blocks = 0;
    uint64_t free_blocks = 0;
    uint64_t total_inodes = 0;
    uint64_t free_inodes = 0;
    uint32_t namelen_max = 255;
};
bool ext2_fs_stats(Ext2FsStats *out);

// Write side.
int64_t ext2_write_file(const char *path, const char *buf, uint32_t len);
// Incremental write at offset: touches only affected blocks (no whole-file
// rewrite), allocates via direct/single/double/triple indirect. For large
// guest writes (apt/dpkg). Returns bytes written or -1.
int64_t ext2_pwrite(const char *path, uint64_t off, const char *buf, uint32_t len);
Outcome ext2_unlink(const char *path);
Outcome ext2_mkdir(const char *path);

// Read a symbolic link's target (does NOT follow the link itself). Returns
// the length of the target written into `out`, NUL-terminated, or -1 if
// `path` is not a symlink, missing, or the target overflows `cap`.
int32_t ext2_readlink(const char *path, char *out, uint32_t cap);
int32_t ext2_readlink_ino(uint32_t ino, char *out, uint32_t cap);

// Create a symbolic link at `path` whose target string is `target`. Returns
// false on failure (parent not present, link exists, target too long, no
// free inode/block, ...).
Outcome ext2_symlink(const char *target, const char *path);
// [Windowless] Make a FIFO: an inode of type S_IFIFO with the creation
// attributes' owner and mode, no blocks. false: the name exists, the parent
// does not, or there is no inode / no room in the directory.
Outcome ext2_mknod(const char *path, uint32_t type);


// ---- by inode: what an open file uses ---------------------------------------
// An open file is the inode, not the path it was opened by, and so is a directory
// somebody is in. ext2_pin / ext2_unpin count an inode's users; while the count is not
// zero, unlink(), rmdir() and rename()-over take the name away but leave the inode and its
// data (on the on-disk orphan list), and the last unpin frees them. All of these need the
// filesystem lock (Lateran's entry points hold it).
bool ext2_pin(uint32_t ino);   // false: no memory
bool ext2_pins_ready();        // lateran_pins_ready()
void ext2_unpin(uint32_t ino);
uint32_t *ext2_writers(uint32_t ino); // of one that is pinned: how many may write it
int64_t ext2_pwrite_ino(uint32_t ino, uint64_t off, const char *buf, uint32_t len);
bool ext2_truncate_ino(uint32_t ino, uint64_t new_size);
PenTicket ext2_changed(uint32_t ino); // it is on the disk when this transaction is
bool ext2_stat_ino(uint32_t ino, LateranEntry *out);
Outcome ext2_chmod_ino(uint32_t ino, uint32_t new_mode);
Outcome ext2_chown_ino(uint32_t ino, uint32_t uid, uint32_t gid);
Outcome ext2_utime_ino(uint32_t ino, int64_t atime, int64_t mtime);
// ---- directories: see lateran_lookup() and the ones behind it. 0: none.
bool ext2_lookup(uint32_t dir, const char *name, LateranEntry *out);
uint32_t ext2_above(uint32_t dir);
bool ext2_called(uint32_t dir, uint32_t what, char *name);
uint32_t ext2_moved_to(uint32_t what);

// [JohannsPen] the write-ahead journal (an ordinary file, /.journal; the volume
// stays plain ext2). ext2_journal_init attaches it -- creating it on first use
// and replaying a committed transaction after an unclean shutdown -- and must be
// called once the block write path is live. See ext2.cpp for the design.
void ext2_journal_init();
int64_t ext2_journal_ctl(uint64_t op, uint64_t arg);

} // namespace index
