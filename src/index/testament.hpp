#pragma once

#include <stdint.h>

#include "index/lateran.hpp" // LateranEntry, LateranHandle

namespace index {

// Testament 学習装置, the machine that writes what somebody is to know straight into the
// brain. Here: files that are nowhere but in memory, behind every tmpfs -- /tmp, /dev/shm,
// `mount -t tmpfs`, memfd_create() -- and gone after a restart. Lateran sends the anchored
// paths of a tmpfs ("//2:<node>...", lateran.hpp) here.
//
// Every tmpfs is a tree of its own; which mounts show it, or a part of it, is for
// [Pilgrimage] to know. What is in a file are the pages of an object of Shahon's, the same
// that everybody has who maps the file: there is no second copy of them. All of this is
// under the file system's lock.

// How much a tmpfs may have, in pages and in inodes (each further name of a file counts as
// one, as on Linux). 0: as much as there is memory.
struct TestamentMost {
    uint64_t pages = 0, inodes = 0;
};
TestamentMost testament_usual(); // what one gets that nobody says anything about: half of the memory
struct TestamentUse {
    TestamentMost most;
    uint64_t pages = 0, inodes = 0;
    uint32_t mode = 0, uid = 0, gid = 0; // of its root, when it was made
};

// A new, empty one with one mount: the handle of its root directory. 0: no memory.
// `groups`: it is the tree of the control groups.
uint32_t testament_new(uint32_t mode, uint32_t uid, uint32_t gid, const TestamentMost &most, bool groups = false);
// The one that `node` is in. False: there is no such node.
bool testament_use(uint32_t node, TestamentUse *out);
// It may have that much from now on. False: more is in use, or there has been no limit up to now.
bool testament_limit(uint32_t node, const TestamentMost &most);
// One mount more (`on`) or fewer shows what is in the tree of `node`. With the last one it
// all goes, but for the files that are open: those stay until they are closed.
void testament_mounted(uint32_t node, bool on);
bool testament_last(uint32_t node); // one mount shows it, and a file in it is open or mapped
// "/sys/fs/cgroup" and the way from there to `path`, if that is in the tree of the control
// groups. False: it is not.
bool testament_group(const char *path, char *name, uint32_t cap);
// What is in the file `node`, without a reference for the caller. nullptr: there is no such
// file, or it has no page yet and `made` does not ask for it to have some, or no memory.
struct Shahon;
Shahon *testament_bytes(uint32_t node, bool made);

bool tmpfs_owns_path(const char *path);

// What Lateran routes. The return values are those of the same functions there.
bool     tmpfs_stat(const char *path, LateranEntry *out);
bool     tmpfs_lookup(uint32_t dir, const char *name, LateranEntry *out); // a name in a directory
bool     tmpfs_above(uint32_t dir, uint32_t *up);  // the directory it is in, or was in when it was removed
bool     tmpfs_called(uint32_t dir, uint32_t what, char *name); // the name (256 bytes) of that in there
uint32_t tmpfs_moved_to(uint32_t what);            // the directory that a rename() has put it into since it was opened. 0: none
int64_t  tmpfs_link(const char *old_path, const char *new_path);
int64_t  tmpfs_write_file(const char *path, const char *buf, uint32_t len); // create/overwrite
int64_t  tmpfs_pwrite(const char *path, uint64_t off, const char *buf, uint32_t len);
Outcome  tmpfs_unlink(const char *path);
Outcome  tmpfs_mkdir(const char *path);
int64_t  tmpfs_rename(LateranRename &move);
Outcome  tmpfs_symlink(const char *target, const char *path);
Outcome  tmpfs_mknod(const char *path, uint32_t type); // a FIFO, or the name of a socket
int32_t  tmpfs_readlink(const char *path, char *out, uint32_t cap);
Outcome  tmpfs_chmod(const char *path, uint32_t mode);
Outcome  tmpfs_chown(const char *path, uint32_t uid, uint32_t gid);
Outcome  tmpfs_utime(const char *path, const LateranTime &atime, const LateranTime &mtime);
uint32_t tmpfs_names(const char *path, uint64_t *at, LateranEntry *out, uint32_t max); // see lateran_names()

// By handle: an open file or directory is the NODE, whatever its name is now (or if
// it has none any more). tmpfs_pin / tmpfs_unpin count a node's users -- while there are
// any, unlink(), rmdir() and rename()-over remove the name but keep the node, and the last
// unpin frees it. A handle whose node is gone fails every call.
int32_t  tmpfs_readlink_h(uint32_t id, char *out, uint32_t cap);
bool     tmpfs_pin(uint32_t id);
void     tmpfs_unpin(uint32_t id);
uint32_t *tmpfs_writers(uint32_t id);              // of one that is pinned: how many may write it
int64_t  tmpfs_pread_h(uint32_t id, uint64_t off, char *buf, uint32_t len);
// How much was written, or why nothing: -28 it may have no more, -12 no memory, -27 too long, -1 it is sealed.
int64_t  tmpfs_pwrite_h(uint32_t id, uint64_t off, const char *buf, uint32_t len);
bool     tmpfs_size_h(uint32_t id, uint64_t *size);
int64_t  tmpfs_truncate_h(uint32_t id, uint64_t new_size);
// fallocate(): see lateran_handle_reserve() and lateran_handle_hole().
int64_t  tmpfs_reserve_h(uint32_t id, uint64_t off, uint64_t len, bool keep);
int64_t  tmpfs_hole_h(uint32_t id, uint64_t off, uint64_t len);
// memfd_create() has made it: these seals it has from the beginning (0, or -12). (Any other has kSealSeal.)
int64_t  tmpfs_sealed_h(uint32_t id, uint32_t seals);
// F_GET_SEALS and F_ADD_SEALS. -22: that is no file; -1 (EPERM): nothing more can be sealed;
// -16 (EBUSY): somebody who has it mapped may write it.
int64_t  tmpfs_seals_h(uint32_t id);
int64_t  tmpfs_seal_h(uint32_t id, uint32_t seals);
// lseek(): the first byte from `off` on that has a page (`data`), or that has none. -1: there
// is no data up to the end.
int64_t  tmpfs_seek_h(uint32_t id, uint64_t off, bool data);
bool     tmpfs_stat_h(uint32_t id, LateranEntry *out);
Outcome  tmpfs_chmod_h(uint32_t id, uint32_t mode);
Outcome  tmpfs_chown_h(uint32_t id, uint32_t uid, uint32_t gid);
Outcome  tmpfs_utime_h(uint32_t id, const LateranTime &atime, const LateranTime &mtime);

} // namespace index
