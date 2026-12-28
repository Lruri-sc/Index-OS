#pragma once

#include <stdint.h>

#include "index/kinuhata.hpp" // PollStamp
#include "index/lateran.hpp"  // LateranHandle

namespace index {

// [Kazakiri] 風斬氷華, who is made of what everybody around her gives off without noticing it:
// inotify. Whoever wants to know what happens to a file or in a directory puts a watch on it, and
// everything that is done there by anybody becomes an event in the queue of their descriptor.
//
// A watch is on the thing itself, known by its key, and not on a name. It ends when the thing is
// gone: its last name, and the last who had it open. The file systems say so where a number
// becomes free (kazakiri_gone()), before anything new can have it.
//
// Where something happens the file system's lock is held as often as not, and whoever is woken is
// woken under g_esper_lock, which comes before that one. So an event only goes into its queue
// there. The bell rings when the system call is over: kazakiri_ring().

// What can happen, and what a watch asks for (Linux uapi/linux/inotify.h).
constexpr uint32_t IN_ACCESS = 1, IN_MODIFY = 2, IN_ATTRIB = 4, IN_CLOSE_WRITE = 8, IN_CLOSE_NOWRITE = 0x10, IN_OPEN = 0x20,
                   IN_MOVED_FROM = 0x40, IN_MOVED_TO = 0x80, IN_CREATE = 0x100, IN_DELETE = 0x200, IN_DELETE_SELF = 0x400,
                   IN_MOVE_SELF = 0x800, IN_ALL = 0xfff, IN_UNMOUNT = 0x2000, IN_Q_OVERFLOW = 0x4000, IN_IGNORED = 0x8000,
                   IN_ONLYDIR = 0x01000000, IN_DONT_FOLLOW = 0x02000000, IN_EXCL_UNLINK = 0x04000000, IN_MASK_CREATE = 0x10000000,
                   IN_MASK_ADD = 0x20000000, IN_ISDIR = 0x40000000, IN_ONESHOT = 0x80000000;

// As on Linux (/proc/sys/fs/inotify): so many descriptors for each user, so many events in the
// queue of each, and one percent of the memory for the watches of a user.
constexpr uint32_t kMostKazakiri = 16384, kKazakiriOfAUser = 128, kKazakiriEvents = 16384;
uint64_t kazakiri_most_watches();

// ---- the descriptors ----------------------------------------------------------
int kazakiri_new(uint32_t uid); // its number; -24: this user has too many; -23: everybody has; -12
void kazakiri_hold(int n);
void kazakiri_drop(int n);
// inotify_add_watch(): the number of the watch. If there is one on that already it is that one,
// and its mask is replaced (IN_MASK_ADD: added to; IN_MASK_CREATE: -EEXIST). -ENOSPC, -ENOMEM.
int64_t kazakiri_watch(int n, uint64_t key, uint32_t mask);
int64_t kazakiri_unwatch(int n, int32_t wd); // 0 or -EINVAL; it says so: IN_IGNORED
// The next event as read() gives it, and off the queue: its size, -11 (-EAGAIN) when there is
// none, -22 when it is larger than `room` (then it stays).
constexpr uint32_t kKazakiriRecord = 16 + 256;
int64_t kazakiri_take(int n, uint8_t out[kKazakiriRecord], uint64_t room);
int64_t kazakiri_queued(int n); // the bytes of all of them (FIONREAD)
bool kazakiri_has(int n, PollStamp *stamp = nullptr);
struct KazakiriSeen {
    int32_t wd = 0; // 0: from the first one on
    uint32_t mask = 0;
    uint64_t key = 0;
};
bool kazakiri_next(int n, KazakiriSeen *watch); // the one after that (/proc/<pid>/fdinfo)

// ---- what happens -------------------------------------------------------------
// Is there any watch at all? One look at one number: what happens is told only if somebody cares.
extern uint32_t g_kazakiri_watches;
inline bool kazakiri_any() { return __atomic_load_n(&g_kazakiri_watches, __ATOMIC_RELAXED) != 0; }
bool kazakiri_cares(uint64_t key); // somebody has one on this
// Something has happened to `itself` (0: that does not count), which is called `name` in `dir`
// (0: nowhere). Who watches the directory hears the name, who watches the thing itself does not.
// `nameless`: it is not called that any more (IN_EXCL_UNLINK).
void kazakiri_tell(uint64_t itself, uint64_t dir, const char *name, uint32_t mask, uint32_t cookie = 0, bool nameless = false);
// (By somebody who may have to begin again (orsola.hpp) it is told when it is certain: kazakiri_settle(true). false: it has not
// happened.)
void kazakiri_settle(bool counts);
// It is no more: every watch on it hears `last` (IN_DELETE_SELF, or IN_UNMOUNT), and ends.
void kazakiri_gone(uint64_t key, uint32_t last = IN_DELETE_SELF);
void kazakiri_moved(uint64_t from, uint64_t to); // it goes by another key from now on
uint32_t kazakiri_cookie(); // for the two events of one rename()
// Those that have something new are told, with no lock held. Costs one look when there is nothing.
extern int g_kazakiri_news; // the first of them
void kazakiri_ring_all();
inline void kazakiri_ring() {
    if (__atomic_load_n(&g_kazakiri_news, __ATOMIC_RELAXED) >= 0) kazakiri_ring_all();
}

// ---- in the words of the file systems (kazakiri_news.cpp) -----------------------
struct Place;
struct Found;
struct Genten;
// What goes by a number is known by that, whatever it is called by now. What has none (in /proc,
// on /host, in an overlay) is known by its path in the mount it is in.
uint64_t kazakiri_key(const LateranHandle &h);
uint64_t kazakiri_key(const Place &p);
// Something was done to `what` by its name there. (IN_CREATE, IN_DELETE and the two of a rename()
// are the directory's: who watches the thing itself hears nothing of them.)
void kazakiri_notify(const Found &what, uint32_t mask, uint32_t cookie = 0);
void kazakiri_itself(const Found &what, uint32_t mask); // only who watches `what` itself hears of it
// Something was done to what was found there, or through a descriptor: it may be called something
// else by now, or nothing any more.
void kazakiri_at(const Place &where, uint32_t mask);
void kazakiri_through(const Genten &f, uint32_t mask);
// What `was` a name of is about to have one name less, perhaps its last: if somebody watches it, it
// stays until let_go(), so that they hear of everything in the right order. (What has no number
// goes with its name, and let_go() says so.)
class KazakiriLast {
    LateranHandle kept_;
    uint64_t gone_ = 0;

public:
    explicit KazakiriLast(const Found &was);
    KazakiriLast(const KazakiriLast &) = delete;
    ~KazakiriLast() {
        gone_ = 0; // (it came to nothing)
        let_go();
    }
    void let_go();
};

} // namespace index
