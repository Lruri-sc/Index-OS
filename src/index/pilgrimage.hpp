#pragma once

#include <stdint.h>

#include "index/lateran.hpp"

namespace index {

struct Esper;
class Report;

// [Pilgrimage] 縮図巡礼, the way Amakusa's people travel: go in at one place on the map
// and come out at another. Everything that is mounted, for every mount namespace.
//
// A mount shows a file system, or a part of one (`root`), at a place in another mount
// (`at`); only the one a namespace begins with is nowhere. What is mounted at the same
// place later goes on top, at the root of the one that is there: so there is at most one at
// a place, and church_walk() asks for it at every step. What was there before is out of
// sight until that one is gone.
//
// A place is a mount and the thing itself in it, not its name: the directory a program
// works in stays that one when somebody calls it something else, removes it, or mounts
// something over it, and no other takes its place because it has got the old name. It used
// to be a text for everything -- working directories, roots, open directories, what is
// mounted where -- and whoever renamed a directory took it away from all who were in it.
//
// All of this belongs to the file system's lock: call it inside a LateranSection.

constexpr uint32_t kPlaceText = 256; // a name of 255 bytes; a path in /proc, on /host, in an overlay

struct Place {
    uint16_t mount = 0;   // 0: nowhere (or, with a text, one's own descriptors in /proc without a /proc)
    bool layered = false; // in an overlay: `text` is the path in there, "" for its root
    LateranHandle at;     // the directory or the file itself, on the disk or a tmpfs
    // Of a file: the directory it was found in, and `text` is what it is called there. (One file
    // can have many names, and something may be mounted on one of them.) `at` nothing, `up`
    // something: a name that is not there.
    LateranHandle up;
    // What has no numbers -- in /proc, /sys, /dev/pts, on /host -- is where Lateran has it,
    // from "/" on. Of a directory with a number: what it was called when it was found.
    char text[kPlaceText];

    constexpr Place() : text{} {}
    Place(const Place &other) { *this = other; }
    Place &operator=(const Place &other) {
        mount = other.mount;
        layered = other.layered;
        at = other.at;
        up = other.up;
        uint32_t i = 0;
        do text[i] = other.text[i]; while (text[i++] != 0);
        return *this;
    }
    bool operator==(const Place &other) const;
    bool numbered() const { return at.fs != 0 || up.fs != 0; }
};

// mount(2)'s flags that a mount keeps; kMountSuper: it is the file system that is read-only
// (remount without MS_BIND), in every mount of it.
constexpr uint32_t kMountReadOnly = 1, kMountNoSuid = 2, kMountNoDev = 4, kMountNoExec = 8, kMountNoLinks = 256,
                   kMountNoAtime = 1024, kMountNoDirAtime = 2048, kMountSuper = 1u << 31;
constexpr uint32_t kMountKeeps = 1 | 2 | 4 | 8 | 256 | 1024 | 2048;

enum class MountType : uint8_t { disk, proc, sys, pts, host, tmpfs, groups, overlay };
struct Mount {
    MountType type = MountType::disk;
    bool used = false;
    bool detached = false; // in no namespace any more (umount -l): it goes with the last who is in it
    bool expiring = false; // MNT_EXPIRE has asked once, and nobody has been in it since
    uint8_t layers = 0;    // of an overlay: which, from 1 on
    uint16_t parent = 0;   // the mount that it is on. 0: a namespace begins with it
    uint16_t children = 0; // that are on it
    int ns = 0;
    uint32_t id = 0;       // its number in mountinfo; they count up
    uint32_t flags = 0;
    uint32_t users = 0;    // working directories, roots and open files in it
    uint32_t writers = 0;  // of the open files, those that may be written
    Place at;              // where, in the parent
    Place root;            // what shows there
    char source[64] = {};
};
constexpr uint32_t kMaxMounts = 128;

// The directories an overlay lies over, the first one on top, and the one that takes what
// is changed: as Lateran has them ("//1:12"), and as whoever mounted it called them.
constexpr uint32_t kMountPath = 128;
struct OverlayLayers {
    char lower[3][kMountPath] = {}, lower_name[3][kMountPath] = {};
    char upper[kMountPath] = {}, upper_name[kMountPath] = {}, work_name[kMountPath] = {};
    int n_lower = 0;
    bool has_upper = false;
    uint32_t mounts = 0; // that show it
};

// At boot, once the disk can be written: /, /proc, /sys, /dev/pts, /host, /tmp, /dev/shm and
// the control groups are mounted, and the directories they need made.
void mounts_begin();
const Mount &mount_of(uint16_t m);
Place mounts_root(int ns); // where that namespace begins
LateranHandle mounts_nameless(); // the directory of files that never have a name (memfd_create())

// ---- places --------------------------------------------------------------------
// What is mounted right there? 0: nothing.
uint16_t mount_over(const Place &p);
// Into what is mounted there, and what is on top of that.
void place_enter(Place *p);
// The directory above, for somebody whose root is `root` (follow_dotdot()): it is where it was
// at the root, and from the root of a mount the way goes on where that is mounted. 0, or
// -ENOENT: the directory was moved out of the part of its file system that the mount shows.
int64_t place_up(Place *p, const Place &root);
// What is called `name` (255 bytes at most) in the directory `dir`: the place, before
// anything that is mounted on it, its entry, and `abs`, where Lateran has it (kLateranPath).
// `*overlay`: which one it is in, or -1. 0, -ENAMETOOLONG or -ENOENT: then these are where
// it would be made.
int64_t place_child(const Place &dir, const char *name, Place *to, LateranEntry *st, char *abs, int *overlay);
// The same of the place itself. False: it is no more.
bool place_look(const Place &p, LateranEntry *st, char *abs, int *overlay);
// What it is called by somebody whose root is `root`: its length, or -ENAMETOOLONG. `*below`: it is
// below that root (else the name begins at the top of whatever tree it is in). `*gone`: it
// has been removed, and this is what it was called.
int64_t place_name(const Place &p, const Place &root, char *out, uint32_t cap, bool *below, bool *gone);
// The /dev of somebody with this root (what is mounted there, if anything is).
bool place_dev(const Place &root, Place *dev);
// Somebody has it from now on -- to work in, as the root, open: the directory stays, and the
// mount is in use. False: there are too many already. place_drop(): not any more.
bool place_hold(const Place &p);
void place_drop(Place *p);
void mount_use(uint16_t m, bool writes, bool on); // an open file is in it; may it be written?

// ---- mount(2) and umount(2) ----------------------------------------------------
// `at`: the way led there, with everything that is mounted. 0 or -errno: -ENOTDIR (a directory
// on a file, or a file on a directory), -ENOSPC (no room for one more).
struct TestamentMost;
int64_t mount_tmpfs(int ns, const Place &at, uint32_t mode, uint32_t uid, uint32_t gid, const TestamentMost &most, uint32_t flags,
                    const char *source);
int64_t mount_overlay(int ns, const Place &at, const OverlayLayers &layers, uint32_t flags, const char *source);
// One more of what there is only one of: /proc, /sys, /dev/pts, /host, the control groups.
// (With `what`: that part of the disk under a name of its own.)
int64_t mount_again(int ns, const Place &at, MountType type, uint32_t flags, const char *source, const Place *what = nullptr);
int64_t mount_bind(int ns, const Place &at, const Place &what, bool all); // `all`: with what is mounted in there
int64_t mount_move(const Place &at, const Place &what);
int64_t mount_change(const Place &at, uint32_t flags, bool only_here); // remount; `only_here`: with MS_BIND
int64_t mount_leave(Esper *e, const Place &at, uint32_t how);          // umount2()
int64_t mount_pivot(Esper *e, const Place &root, const Place &old);    // pivot_root()
// Is something mounted there in this namespace, in whatever mount shows it? (Nobody takes its name
// away then.) In other namespaces that does not hold it: what was mounted on it is gone with it, or
// goes along to its new name.
bool mount_on(int ns, const Place &p);
void mounts_lift(const Place &gone);
void mounts_renamed(const Place &from, const LateranHandle &dir, const char *name);

// The rest take their locks themselves: not inside a LateranSection.
//
// A mount namespace of its own for `e`, with copies of the mounts of the one it is in; its root
// and its working directory go along. (Nobody may share those with it.) 0 or -ENOSPC.
int64_t mounts_copy(Esper *e);
// Mount namespace `ns` may have lost its last task: what is mounted there goes then. No lock is held.
void mounts_left(int ns);
// /proc/<pid>/mounts, and mountinfo (`in_full`): for somebody in mount namespace `ns` with this
// root.
void mounts_text(Report &r, int ns, const Place &root, bool in_full);

// ---- overlays ------------------------------------------------------------------
// What is changed through an overlay is changed in its upper layer; the lower ones stay
// as they are. `slot` and `abs` as the walk gave them; with -1 there is nothing to do.
//
// What is at `abs` (`itself`), or only the directory it is in, is brought into the upper
// layer: the same owner, mode, times and contents. `abs` is there from now on. 0,
// -EROFS (no upper layer), -ENOSPC, -EIO, -ENAMETOOLONG.
int64_t overlay_raise(int slot, char *abs, bool itself);
LateranHandle overlay_top(int slot);                   // its topmost layer
int64_t overlay_remove(int slot, char *abs, bool dir); // unlink() and rmdir()
bool overlay_lower(int slot, const char *abs);         // does a lower layer show that name?
int64_t overlay_moved(int slot, const char *abs);      // rename() has taken the upper one away
void overlay_new_dir(int slot, const char *abs);       // it is not the one a lower layer has
// lateran_names() for a directory of an overlay, `abs` being it in the first of its layers.
uint32_t overlay_names(int slot, const char *abs, uint64_t *at, LateranEntry *out, uint32_t max);

} // namespace index
