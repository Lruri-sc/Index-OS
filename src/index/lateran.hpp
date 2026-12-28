#pragma once

#include <stdint.h>

#include "index/johanns_pen.hpp" // PenTicket

namespace index {

// Every file system has a device number of its own (LateranEntry::dev): that of the disk's is
// the first partition of the first virtio disk (/dev/vda1, 254:1), those of the tmpfs mounts
// begin at 16, and the others are where nothing else is.
constexpr uint32_t kDiskDev = 254u << 8 | 1u, kNsDev = 3, kProcDev = 4, kHostDev = 6;

// A file or a directory itself, whatever it is called and wherever it is: the inode of the
// disk, the node of a tmpfs. (More on these below, "handles".)
struct LateranHandle {
    uint8_t fs = 0;  // 0 = none, kLateranHandleExt2, kLateranHandleTmpfs
    uint32_t id = 0; // ext2 inode number / tmpfs node handle
    bool operator==(const LateranHandle &) const = default;
};
constexpr uint8_t kLateranHandleExt2 = 1;
constexpr uint8_t kLateranHandleTmpfs = 2;

// [Endymion] エンデュミオン, the elevator that begins at a place on the ground and goes up from
// there. A path for the file systems begins with the thing it starts at, "//<fs>:<id>", and
// goes on from there: "//1:12/passwd" is the name "passwd" in the directory that is inode 12
// of the disk, wherever that directory is by now and whatever it is called. Nothing on it is
// followed: no link, no "..", nothing that is mounted. Going along the path of a user, with
// all that, is what church_walk() does, and one of these is what comes of it.
//
// A path from "/" on is for what has no such numbers -- /proc, /sys, /host -- and for the
// kernel itself, which means its own disk by it.
constexpr uint32_t kLateranPath = 288; // room for one: an anchor, a name of 255 bytes, a mark
const char *lateran_anchored(const char *path, LateranHandle *at); // what is behind the anchor; nullptr: there is none
uint32_t lateran_anchor(char *to, const LateranHandle &at);        // its length, without the NUL

// When something has happened to a file. A tmpfs keeps all of it, the disk whole seconds.
struct LateranTime {
    static constexpr uint32_t kAsItIs = ~0u;
    int64_t seconds = 0; // since 1970
    uint32_t nanos = 0;  // kAsItIs, of a time that is to be set: it is not to be changed
    bool omitted() const { return nanos == kAsItIs; }
};
LateranTime lateran_now(); // by the clock that `date -s` sets

// The two parts of a device number, as Linux puts them together (new_encode_dev()).
constexpr uint32_t dev_major(uint32_t dev) { return dev >> 8 & 0xfffu; }
constexpr uint32_t dev_minor(uint32_t dev) { return (dev & 0xffu) | (dev >> 12 & 0xfff00u); }

// Lateran: the Roman Catholic Church's grand archive in the series. Here it is a
// read-only FAT16 filesystem living on the Underline (virtio-blk) disk -- real
// files in a real on-disk format, in contrast to GrimoireFS (baked into the
// image) and Bookshelf (in the heap).
struct LateranEntry {
    // 256 (NAME_MAX+1, was 64): a 64-byte cap rejected the long URL-encoded
    // filenames apt writes into its chroot, e.g.
    //   HOST_dists_SUITE_main_binary-arm64_Packages.lz4.XXXXXX (~70+ chars),
    // so create/mkstemp on those failed ENOENT and `apt update` couldn't store
    // its index (fell back to the 4x-larger uncompressed Packages, or failed).
    // kNameCap (testament) + the ext2 leaf buffers match this; ext2 on-disk
    // name_len is a byte (255 max) so the format already supports it.
    char name[256]; // file name, NUL-terminated (ext2 long name, up to 255)
    uint64_t size; // a regular ext2 inode has two size words
    uint64_t blocks512 = 0; // allocated sectors, including indirect tables
    uint16_t first_cluster;
    bool is_dir = false;
    // Unix metadata. FAT's on-disk format can't store these, so they are
    // synthesised with sane defaults (owner uid 0, 0755 dirs / 0644 files)
    // -- the in-kernel representation carries them so stat()/the future
    // multi-user (Phase H) module slot in without changing the interface.
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t mode = 0;  // as st_mode; 0 in a listing: what kind of thing it is is not known
    LateranTime atime, mtime, ctime;
    LateranTime btime = {0, LateranTime::kAsItIs}; // when it was made: only a tmpfs knows that
    uint32_t nlink = 1; // hard-link count
    // From lateran_names(): the position behind this name in its directory.
    uint64_t after = 0;
    // ext2 inode number (0 if FAT16 or not yet filled). Needed for fstat's
    // st_ino field — musl ld's dlopen dedup keys on (st_dev, st_ino), and
    // collapsing every distinct file to ino=0 makes it skip mmap on second
    // and later opens (libstdc++ etc.).
    uint32_t ino = 0;
    // Whose number that is (st_dev; 0: the disk's). Every file system counts from 1: with
    // one device for all of them `cp` took two files for the same one.
    uint32_t dev = 0;
    LateranHandle handle; // the thing itself, if there is a way to hold on to it
};

// Mount the disk archive, detecting its format (ext2 preferred, else FAT16).
bool lateran_mount();
bool lateran_mounted();

// "ext2", "FAT16", or "none" -- for the boot banner / ls labels.
const char *lateran_format();

// Fill `out` with up to `max` root-directory file entries; returns the count.
uint32_t lateran_list(LateranEntry *out, uint32_t max);

// Bytes [off, off + len) of file `name`: how many there were, or -1: there is no such file, or it cannot be read.
int64_t lateran_pread(const char *name, uint64_t off, char *buf, uint32_t len);

// --- write support (#7) ---------------------------------------------------

// Makes file `name`, or empties it, and writes `len` bytes to it. Returns how many, or what
// lateran_handle_pwrite() returns when that does not go.
int64_t lateran_write_file(const char *name, const char *buf, uint32_t len);
// Writes `len` bytes at `off`; the rest of the file stays as it is. Returns what
// lateran_handle_pwrite() does, and -27 (-EFBIG).
int64_t lateran_pwrite(const char *name, uint64_t off, const char *buf, uint32_t len);
// O_APPEND write: at the end of the file as it is now. *landed = the offset it
// went to. Same return values as lateran_pwrite.
int64_t lateran_pwrite_append(const char *name, const char *buf, uint32_t len, uint64_t *landed);

// ---- creation attributes ------------------------------------------------------
// What the next file, directory or symbolic link created on THIS CPU gets: its
// owner and (files, directories) its permission bits. The system-call layer
// sets them right before a create -- the caller's fsuid / fsgid, and the mode
// it asked for with its umask already applied -- and resets them right after.
// One record per CPU: a system call runs on one CPU from start to finish, and
// two CPUs creating files at the same moment must not see each other's values.
// (This used to be one global in the ext2 driver: a file could come out owned
// by whoever was creating one on another core; tmpfs ignored it altogether.)
// mode == kLateranDefaultMode: the backend's default (0644 files, 0755 dirs).
constexpr uint32_t kLateranDefaultMode = 0xFFFFFFFFu;
struct LateranCreate {
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint32_t mode = kLateranDefaultMode;
};
void lateran_set_create(uint32_t uid, uint32_t gid, uint32_t mode);
void lateran_reset_create();
const LateranCreate &lateran_create();
// The permission bits to give a new object whose default is `fallback`.
uint32_t lateran_create_mode(uint32_t fallback);

// ---- handles: an open file is the file, not its name -------------------------
// A descriptor names an open file description, and that holds the FILE -- the
// ext2 inode or the tmpfs node -- not the path it was opened by. unlink() and
// rename() change names; what is open stays what it was:
//   - an unlinked file lives on (and can be read, written, truncated, stat'ed)
//     until its last handle is closed, then its space is given back;
//   - a file another was renamed over is still what its readers read;
//   - a renamed file is still what its writers write.
// lateran_handle_open takes a reference on what is at `path`, if it is of that type: a
// regular file, or a directory (a working directory, a mount), a FIFO (its pipe), a
// symbolic link (a descriptor that is only a name for it, O_PATH). false: it is not, or
// there is nothing to hold (what is in /proc or on /host) and the caller works by path.
// Every successful open needs one lateran_handle_close. A directory that is removed while
// somebody has it stays, too, empty, and nothing can be made in it any more.
constexpr uint32_t kTypeMask = 0170000u, kTypeFile = 0100000u, kTypeDir = 0040000u, kTypeLink = 0120000u, kTypeFifo = 0010000u, kTypeSock = 0140000u;
bool lateran_handle_open(const char *path, LateranHandle *out, uint32_t type = kTypeFile);
// What a link says, without a NUL counted, or -1: that is no link.
int32_t lateran_handle_readlink(const LateranHandle &h, char *out, uint32_t cap);
void lateran_handle_close(const LateranHandle &h);
// One more reference on a file somebody already holds (a mapping, next to the
// descriptor it was made from). Needs its own lateran_handle_close.
bool lateran_handle_dup(const LateranHandle &h);
// Can a few files be held from here on, whatever happens to the memory? Asked in a section, before something is made
// or moved in it that could not be undone if it could not be held in the end.
bool lateran_pins_ready();
// The number of open file descriptions that may write the file: exec() does not run
// a program that somebody is writing. One more (`on`) or one fewer, if `writes`.
void lateran_handle_writer(const LateranHandle &h, bool writes, bool on);
bool lateran_handle_writers(const LateranHandle &h); // are there any?
int64_t lateran_handle_pread(const LateranHandle &h, uint64_t off, char *buf, uint32_t len);
// Bytes written; -28 (-ENOSPC) when not one byte fits, -12 (-ENOMEM) when there is no memory
// for it (a tmpfs); -1 for any other failure.
int64_t lateran_handle_pwrite(const LateranHandle &h, uint64_t off, const char *buf, uint32_t len);
// O_APPEND: at the end of the file as it is now (found and written under one
// hold of the filesystem lock). *landed = where it went.
int64_t lateran_handle_append(const LateranHandle &h, const char *buf, uint32_t len, uint64_t *landed);
bool lateran_handle_size(const LateranHandle &h, uint64_t *size);
bool lateran_handle_stat(const LateranHandle &h, LateranEntry *out);
// Both truncate entries return 0 or a negative errno, including -EFBIG.
int64_t lateran_handle_truncate(const LateranHandle &h, uint64_t new_size);
// fallocate(): there is room for [off, off + len), whatever else is written; unless `keep` the
// file is at least that long. Returns how many bytes of it are done, as many as one call does,
// or -28, -12, -27, and -95 (-EOPNOTSUPP): the disk cannot keep room for later.
int64_t lateran_handle_reserve(const LateranHandle &h, uint64_t off, uint64_t len, bool keep);
// [off, off + len) is zeros, and takes no room. 0, or -95.
int64_t lateran_handle_hole(const LateranHandle &h, uint64_t off, uint64_t len);
// F_GET_SEALS, F_ADD_SEALS and memfd_create(): testament.hpp. (-22: a file on the disk has none.)
int64_t lateran_handle_seals(const LateranHandle &h);
int64_t lateran_handle_seal(const LateranHandle &h, uint32_t seals);
int64_t lateran_handle_sealed(const LateranHandle &h, uint32_t seals);
// The first byte from `off` on that is data, or that is in a hole (there is one behind every
// file). -6 (-ENXIO): `off` is behind the end, or there is no more data.
int64_t lateran_handle_seek(const LateranHandle &h, uint64_t off, bool data);
void lateran_handle_ahead(const LateranHandle &h, uint64_t off, uint64_t len); // ext2_ahead_ino()
bool lateran_handle_here(const LateranHandle &h, uint64_t off, uint32_t len);  // ext2_here_ino()
// How something went: 0, or -errno. (Not a number to be asked for its truth, nor a bool that says less.)
struct Outcome {
    int64_t no = 0;
    bool good() const { return no == 0; }
};
Outcome lateran_handle_chmod(const LateranHandle &h, uint32_t mode);
Outcome lateran_handle_chown(const LateranHandle &h, uint32_t uid, uint32_t gid);
Outcome lateran_handle_utime(const LateranHandle &h, const LateranTime &atime, const LateranTime &mtime);
// The file itself. Of one on the disk: whatever a mapping has made of it since (shahon.cpp is
// what keeps that; it holds the lock). The other calls see what the address spaces see.
int64_t lateran_raw_pread(const LateranHandle &h, uint64_t off, char *buf, uint32_t len, bool touched = false); // (ext2_pread_ino())
int64_t lateran_raw_pwrite(const LateranHandle &h, uint64_t off, const char *buf, uint32_t len);
bool lateran_raw_size(const LateranHandle &h, uint64_t *size);
// True when the file goes with the next lateran_handle_close: it has no name left,
// and one reference.
bool lateran_raw_last(const LateranHandle &h);
// ---- directories, by themselves (under the lock: LateranSection) --------------------
// What is called `name` in there? False: nothing.
bool lateran_lookup(const LateranHandle &dir, const char *name, LateranEntry *out);
// The directory `dir` is in (or was in, when it was removed). False: it is a root.
bool lateran_above(const LateranHandle &dir, LateranHandle *up);
// What is `what` called in `dir`? `name`: 256 bytes. False: it is not in there.
bool lateran_called(const LateranHandle &dir, const LateranHandle &what, char *name);
// Where a rename() has put `what` while somebody had it open. False: there was none.
bool lateran_moved_to(const LateranHandle &what, LateranHandle *dir);
// Nothing outside of Lateran may call ext2_* or tmpfs_* for something that reads or writes
// the disk or a file: they rely on the lock that these take. There is one request for the
// device, and with two CPUs in it the data of one lands in the memory of the other.
struct Ext2FsStats;
bool lateran_disk_stats(Ext2FsStats *out); // statfs on the disk
void lateran_mark_clean();                 // at a clean shutdown
// [JohannsPen] The file is on the disk as it is now when this transaction is. False: it is not one of the disk's.
bool lateran_changed(const LateranHandle &h, PenTicket *in);
PenTicket lateran_last_change();           // and everything there, when this one is

// Delete file `name` (path with optional subdirectories): free its cluster
// chain and mark the directory entry deleted. Returns true if removed.
Outcome lateran_unlink(const char *name);

// Create directory `path` (its parent must exist). Allocates a cluster, writes
// "." and ".." entries, and adds a directory entry in the parent. Returns
// false if the parent is missing, the name already exists, or the disk is full.
Outcome lateran_mkdir(const char *path);

// True if `path` (empty/"/" = root) names an existing directory.
bool lateran_is_dir(const char *path);

// The next names in the directory `path`, "." and ".." among them, from the position `*at`
// on (0: the beginning), at most `max`. `*at` moves behind them; each has its own position
// in `after`. 0: there are no more.
//
// A position belongs to the file system and stays good while names come and go: whoever
// removes what he is shown (`rm -r`) is shown everything, what is there all the time comes
// once, and what gets a new name in the meantime does not come again and again. (It used to
// be how many names had been shown, of a list made anew each time: the names that moved up
// into the place of removed ones were left out. And the list ended with number 2048.)
uint32_t lateran_names(const char *path, uint64_t *at, LateranEntry *out, uint32_t max);

// Stat a path: fill `out` with mode/size/uid/gid/atime/mtime/ctime. Returns
// false if the path doesn't exist. Follows symlinks. Synthesises sensible
// defaults for the FAT backend.
bool lateran_stat(const char *path, LateranEntry *out);
bool lateran_stat_nofollow(const char *path, LateranEntry *out); // lstat

// Read the target of a symbolic link at `path`. Returns the length of the
// NUL-terminated target written to `out`, or -1 if the path isn't a symlink,
// doesn't exist, or doesn't fit in `cap`. Only ext2 supports symlinks; the
// FAT backend always returns -1.
int32_t lateran_readlink(const char *path, char *out, uint32_t cap);

// Create a symbolic link at `path` whose target string is `target`. Returns
// false on failure (parent not present, link exists, FS doesn't support
// symlinks). FAT backend always returns false.
Outcome lateran_symlink(const char *target, const char *path);
uint32_t lateran_link_max(const char *path); // a link there says less than this many bytes

// [Windowless] Make a FIFO at `path` (ext2 and tmpfs), owned and moded by the
// creation attributes. false: the name exists, the parent does not, there is
// no room, or the filesystem has no FIFOs.
Outcome lateran_mknod(const char *path, uint32_t type); // kTypeFifo, or kTypeSock: the name of a socket

// The backend checks the actual directory entries, including a dangling
// final link, under the same FsGuard as the mutation. The caller reports
// events only after a successful commit, and only if a name really moved.
constexpr uint32_t kRenameNoReplace = 1;
constexpr uint32_t kRenameExchange = 2;
struct Esper;
struct LateranRename {
    const char *old_path, *new_path;
    uint32_t flags;
    bool old_slash, new_slash;
    Esper *actor;
    int64_t (*dir_denied)(Esper *, const char *, bool);
    bool busy = false; // something is mounted on one of them
    bool moved = false;
    bool is_dir = false;
    bool other_dir = false;
    // What speaks against it, in the order in which Linux says so (do_renameat2(),
    // vfs_rename()). Both names have been looked up, nothing has been changed. `into`: the new
    // name is in the old one, or below it; `over`: the old one is in what the new name leads
    // to. 1: they are the same file, and there is nothing to do.
    int64_t check(bool source_dir, bool exists, bool target_dir, bool into, bool over, bool same);
};
int64_t lateran_rename(LateranRename &move); // 0 or -errno

// Several calls under one hold of the file system's lock: nothing changes in between,
// what was found out about a path is still so when it is acted on. (The lock is
// re-entrant on the CPU that has it.) Inside, none of what comes before it: not the
// scheduler's lock (descriptors, wake-ups, /proc), no user memory, no sleeping. The VM
// lock (Pr2Section) comes after it.
bool lateran_held(); // does this CPU have it?
bool lateran_enter();
void lateran_leave(bool entered);
struct LateranSection {
    bool entered = lateran_enter();
    LateranSection() = default;
    ~LateranSection() { leave(); }
    LateranSection(const LateranSection &) = delete;
    LateranSection &operator=(const LateranSection &) = delete;
    void leave() {
        if (!entered) return;
        entered = false;
        lateran_leave(true);
    }
    void enter() { if (!entered) entered = lateran_enter(); }
};

// Is this one of procfs's files? They are made up from what other locks guard, the
// scheduler's among them: leave a LateranSection before asking for one.
bool procfs_path(const char *path);

// Truncate `path` to exactly `new_size` bytes (free trailing blocks if
// shorter; extend with implicit zero fill if longer). Returns 0 or -errno.
int64_t lateran_truncate(const char *path, uint64_t new_size);
void lateran_journal_init();                          // [JohannsPen] attach / create / replay
int64_t lateran_journal_ctl(uint64_t op, uint64_t arg); // [JohannsPen] prctl 'IDJP'

// Change permission/owner of `path`. uid/gid == ~0 leaves that field intact
// (matches Linux semantics for chown's "no change" sentinel).
Outcome lateran_chmod(const char *path, uint32_t new_mode);
Outcome lateran_chown(const char *path, uint32_t uid, uint32_t gid);

// Another name for `target` itself, also if that is a link. `dir_denied`: may a name be
// added there?
struct LateranLink {
    const char *target;
    const char *link_path;
    bool new_slash; // there was one behind the new name
    Esper *actor;
    int64_t (*dir_denied)(Esper *, const char *, bool);
};
int64_t lateran_link(const LateranLink &link); // 0 or -errno

Outcome lateran_utime(const char *path, const LateranTime &atime, const LateranTime &mtime);

} // namespace index
