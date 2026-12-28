#pragma once

#include <stdint.h>

#include "index/esper.hpp"
#include "index/genten.hpp"
#include "index/lateran.hpp"
#include "index/pilgrimage.hpp"

namespace index {

// [WalkingChurch] 歩く教会, the habit Index wears: nothing gets through it that is
// not let through. Who may reach, read, change, run and look into what is decided
// here, by the rules of Linux 6.12, and nowhere else.
//
// The question and the deed are one step. A moment after an answer the same path can
// lead somewhere else: another CPU renames a directory and puts a symbolic link in
// its place. So a path call holds the file system (LateranSection) from the first
// question until it has acted. They used to be separate look-ups, and two threads of
// an ordinary user could slip in between: rename a file of theirs over /etc/passwd,
// open one they may not read.

constexpr uint32_t kMayExec = 1, kMayWrite = 2, kMayRead = 4; // the three bits of a mode

constexpr uint32_t kCapChown = 0, kCapDacOverride = 1, kCapDacReadSearch = 2, kCapFowner = 3, kCapFsetid = 4,
                   kCapSetgid = 6, kCapSetuid = 7, kCapSetpcap = 8, kCapNetRaw = 13, kCapSysChroot = 18,
                   kCapSysPtrace = 19, kCapSysAdmin = 21,
                   kCapSysNice = 23, kCapSysResource = 24, kCapSysTime = 25, kCapSyslog = 34,
                   kCapLast = 37; // (as many as Linux 5.0 has, which uname() says this is)
constexpr uint64_t kCapsKnown = (1ull << (kCapLast + 1)) - 1;

// Who is asking: with the ids that count for files, or (access()) with the real ones.
// No task at all is the kernel itself, which may do everything.
struct Visitor {
    const Esper *who;
    uint32_t uid, gid;
    uint64_t caps;
    bool can(uint32_t cap) const { return ((caps >> cap) & 1u) != 0; }
};
Visitor visitor(const Esper *e);
Visitor visitor_real(const Esper *e);

bool church_group(const Visitor &v, uint32_t gid);                        // a member of that group?
bool church_may(const Visitor &v, const LateranEntry &st, uint32_t want); // generic_permission()
bool church_owns(const Visitor &v, const LateranEntry &st);               // inode_owner_or_capable()
// chown(): give a file away with CAP_CHOWN only; its owner may pass it to a group they
// are in. ~0u: that id stays.
bool church_may_chown(const Visitor &v, const LateranEntry &st, uint32_t uid, uint32_t gid);
// chmod(): the mode the file really gets. The set-group-ID bit is not for those who are
// not in that group (setattr_copy()).
uint32_t church_mode(const Visitor &v, const LateranEntry &st, uint32_t mode);
// The mode of a file after it was written, cut or given to somebody else: no program
// keeps its set-user-ID bit when its contents or its owner change (should_remove_suid()).
uint32_t church_mode_touched(const LateranEntry &st);

// [KillPoint] What one of /proc's links leads to (ProcLink), held as long as this is there. It is
// an open file of somebody's, or the program they run, the directory they work in: that has never
// been opened, and `made` says of it what an open file would. (Declare it before the
// LateranSection it is used in: letting go of a file has locks of its own.)
struct ProcLink;
struct Behind {
    Genten *file = nullptr;
    Genten made;
    Behind() = default;
    Behind(const Behind &) = delete;
    Behind &operator=(const Behind &) = delete;
    ~Behind() { drop(); }
    const Genten &f() const { return file != nullptr ? *file : made; }
    bool any() const { return f().kind != FdKind::closed; }
    int64_t find(Esper *me, const ProcLink &link); // 0, -ENOENT, or -EACCES: that process is not theirs to look into
    void take(Behind &other);                      // what that one has is this one's
    // (A namespace is an FdKind::nsfd: the kind in pipe_idx, its number in sock_idx.)
    void drop();
};

// A path as somebody names it, and where it begins: at their root, in the directory they
// work in, or in one that is open (*at()). Make it before the LateranSection it is gone in,
// and let go of it (drop()) before anything that may put the task to sleep. A call with
// two paths has the second one in slot 1.
struct Route {
    Esper *const me;     // nullptr: the kernel itself, from the first root on
    int64_t no = 0;      // there is no way, for this reason: -EFAULT, -ENOENT (nothing was
    bool empty = false;  //   said at all), -ENAMETOOLONG, -EBADF, -ENOTDIR
    char *rest = nullptr; // what is still to go, in a buffer of this CPU
    char *room = nullptr; // where that buffer begins: links are put in front of the rest
    uint32_t links = 0;   // that were followed
    bool placed = false;  // it begins (or goes on) at `from`
    Place from;
    Route(Esper *e, const char *text, uint32_t slot = 0);                 // a text of the kernel's own
    Route(Esper *e, int64_t dirfd, uint64_t text_va, uint32_t slot = 0);  // the caller's (kAtFdCwd)
    Route(const Route &) = delete;
    Route &operator=(const Route &) = delete;
    ~Route() { drop(); }
    void drop();
    // It has come to one of /proc's links, and goes on at what is behind it. That is the way's from
    // now on.
    void go_on(Behind &what);
private:
    void take(const char *text, uint32_t slot);
    Behind behind; // what the way has begun at, held as long as it is gone
};
constexpr int64_t kAtFdCwd = -100;

// Go along it. Every directory on the way asks for search permission, the one it begins in,
// too. Links are replaced by what they lead to, ".." is the directory above the one the way
// has come to (never above the caller's root), and where something is mounted the way goes on
// in there. What it finds is so for as long as the file system is held. 0, or -ENOENT,
// -ENOTDIR, -EACCES, -ELOOP, -ENAMETOOLONG; a last name that is not there is no error
// (`there`). (What is in /proc and /sys is not looked at: they answer for themselves, with
// locks that come before this one.)
enum class Last : uint8_t { // The last name of the path, if it is a link:
    stay,                   // is meant itself (lstat), without a slash behind it
    follow,                 // is not: what it leads to is (stat)
    name,                   // whatever it is, the NAME is meant, to be made or taken away
};
enum class Leaf : uint8_t { name, root, dot, dotdot }; // what the last one was
struct Found {
    Place place;             // the directory or the file; of a name that is not there, where it would be
    bool there = false;
    bool covered = false;    // (Last::name) something is mounted on it
    bool slash = false;      // there was one behind the last name: a directory is meant
    Leaf leaf = Leaf::root;
    int overlay = -1;        // the overlay it is in (overlay_raise())
    const char *made = nullptr; // it is one of the links every /dev has, and this is what it says
    LateranEntry st = {};    // what is there
    LateranEntry dir = {};   // the directory the last name is in, or would be
    char abs[kLateranPath] = {}; // where Lateran has it
};
//
// 1: `found->abs` is one of the links below, and `way.rest` is still to go. Where that
// leads is not the file system's to say (walk_to()).
int64_t church_walk(const Visitor &v, Route &way, Last how, Found *found);

// [KillPoint] 死角移動: these are not gone along, they are jumped through. /proc/<pid>/fd/<N>,
// exe, cwd, root and ns/<name> read like links, but it is no path that they lead to: it is the file, the
// directory or the pipe itself that this process has there, whatever its name is by now, if it
// has one (Linux nd_jump_link()).
struct ProcLink {
    enum What : uint8_t { none, exe, cwd, root, fd, ns } what = none;
    uint32_t pid = 0; // 0: whoever asks
    uint32_t of = 0;  // (task/<tid>) the process that one has to belong to
    uint32_t n = 0;   // which descriptor, which kind of namespace (NsKind)
};
ProcLink proc_link(const char *abs);
// The kinds of namespace, in the order of kNsNames: Genten::pipe_idx of a descriptor of one, whose
// sock_idx is the number of the namespace.
enum NsKind : uint8_t { kNsUts, kNsNet, kNsUser, kNsMnt, kNsPid, kNsIpc, kNsTime, kNsCgroup, kNsPidForChildren, kNsTimeForChildren, kNsKinds };
extern const char *const kNsNames[kNsKinds];
// Names that are in every /dev, whatever is in that directory: fd, stdin, stdout and stderr,
// which are links to those, and the directories pts and input. (The devices themselves:
// device_at(), linux_abi.cpp.) Is `dir` the /dev of somebody with this root?
bool church_dev(const Place &root, const Place &dir);

// Adding a name to a directory, or taking one away (`removing`: the entry at `abs` is
// removed or replaced), changes the DIRECTORY: write and search permission there, and
// in a sticky one the entry has to be the caller's own. 0, -EACCES or -EPERM.
int64_t church_names(const Visitor &v, const LateranEntry &dir, const char *abs, bool removing);
// The same of the directory `abs` is in. One that is not there is not judged: the
// operation itself reports it.
int64_t church_names(const Visitor &v, const char *abs, bool removing);

// May `by` look into `whom` (ptrace_may_access())? To `attach` -- trace it, read and
// change its memory -- the real ids count, to read its files in /proc the ones that
// count for files. The caller holds g_esper_lock.
bool church_may_look(const Esper *by, const Esper *whom, bool attach);

} // namespace index
