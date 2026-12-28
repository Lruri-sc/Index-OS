#pragma once

#include <stdint.h>

#include "index/anti_skill.hpp"
#include "index/lateran.hpp"
#include "index/pilgrimage.hpp"
#include "index/procfs.hpp"       // ProcReading
#include "index/sister_relay.hpp" // kConsoleRelay

namespace index {

enum class FdKind : uint8_t {
    closed, file, pipe_read, pipe_write, socket,
    devnull, devzero, devrandom, devtty,
    devfull,    // /dev/full: reads zeros, every write is -ENOSPC
    unix_sock,  // AF_UNIX (ImaginaryNumberChannel)
    eventfd, epoll, timerfd, signalfd,
    inotify,    // Kazakiri
    pty_master, // of a SisterRelay
    pty_slave,  // its other end, or the console: a terminal
    nsfd,       // /proc/<pid>/ns/<kind>: pipe_idx says which kind (NsKind), sock_idx is the number of the namespace
    devfb,      // /dev/fb0: the screen
    netlink,    // a Keeper (Goalkeeper)
    evdev,      // /dev/input/event0: the keys of the console
};

// open(2)'s flags that an open file goes by itself.
constexpr uint32_t kOpenTrunc = 0x200, kOpenAppend = 0x400, kOpenNonblock = 0x800, kOpenLarge = 0x20000, kOpenAsync = 0x2000, kOpenDirect = 0x10000, kOpenNoAtime = 0x40000,
                   kOpenPath = 0x200000, kOpenCloexec = 0x80000;

// [Genten] 原典: an open file. (An original grimoire, of which the descriptors are the copies.)
//
// A descriptor is a NAME. What it names is the object that open() has made: POSIX's open file
// description, Linux's struct file. dup(), fork() and SCM_RIGHTS make more names for the same
// one, a second open() of the same path makes another one. So the position, the access mode and
// the status flags are here, and nothing but FD_CLOEXEC belongs to the descriptor (mokuroku.hpp).
//
// There are as many as are needed (/proc/sys/fs/file-max), and whoever uses one has a reference
// on it: a number in somebody's table, a call that works with it (linux_file()), a message that
// carries it. With the last one goes what it has: the file or the directory itself, the mount
// it was found in, its one reference on what is behind it (a pipe's end, a socket). That can be
// a lot of work, and it rings bells: nobody lets go of one with a lock held.
struct Genten {
    // As it was born: these do not change.
    uint64_t identity = 0;   // no other one ever had this number, or will
    FdKind kind = FdKind::closed;
    bool is_dir = false;     // a directory (`kind` is file)
    bool writable = false;   // a file that is open for writing, a pipe's end for that
    bool unwritable = false; // a device or a terminal that is not, an inotify
    bool unreadable = false; // O_WRONLY, or access mode 3 (then it is not writable either), O_PATH
    bool is_v6 = false;      // an AF_INET6 socket: its names are sockaddr_in6
    // [Windowless] Of a FIFO. Opened O_RDWR: a pipe_read that writes, too, and has both ends.
    bool pipe_both = false;
    // How often somebody had opened the other end when this one was opened: poll() has no hang-up
    // to tell of before that has changed. (0 for all others: a pipe() is born with a count of 1.)
    uint32_t pipe_seen = 0;
    int pipe_idx = -1;       // of the pipe
    int sock_idx = -1;       // what is behind it goes by this number, whatever the kind
    // A terminal opened by one of its names: SisterRelay::era then. 0: a pty, or the kernel's own
    // (what init begins with).
    uint32_t era = 0;
    // The FILE itself, if it is one on ext2 or tmpfs: it is what is read and written, whatever has
    // become of its name since. fs 0: a directory, a device, a file of /proc or on /host: then
    // `place` is all there is.
    LateranHandle file;
    // [Endymion] Of a file or a directory: where it was found, and of a directory the thing itself.
    // In /proc and on /host that is a path (place.text), of what has no place at all its name: a
    // device, a pipe, memory.
    Place place;

    // Everybody who has a name for it sees the same of these.
    uint32_t refs = 1;       // (atomic)
    uint32_t flags = 0;      // the access mode and the status flags as F_GETFL tells them (atomic)
    // Where it is read and written next, in a directory how far the listing is. Reading it, going by
    // it and moving it on is ONE step (Linux f_pos_lock): two processes that write through what
    // they have in common must not begin at the same place. FilePosGuard.
    uint64_t off = 0;
    AntiSkill position;
    ProcReading reading;     // the text of a file of /proc that is being read; likewise
    int64_t rcvtimeo_us = 0, sndtimeo_us = 0; // SO_RCVTIMEO, SO_SNDTIMEO: 0 without end, -1 not at all
    bool watched = false;    // by an epoll: frenda_forget() at the end
    struct Voice *voice = nullptr; // F_SETOWN, F_SETSIG, O_ASYNC: whom it tells by a signal (atomic)
    Genten *after = nullptr; // when it has come to its end: the next one that this CPU has to end

    bool nonblock() const { return (__atomic_load_n(&flags, __ATOMIC_RELAXED) & kOpenNonblock) != 0; }
    bool append() const { return (__atomic_load_n(&flags, __ATOMIC_RELAXED) & kOpenAppend) != 0; }
    bool name_only() const { return (__atomic_load_n(&flags, __ATOMIC_RELAXED) & kOpenPath) != 0; }
    uint64_t tell() const { return __atomic_load_n(&off, __ATOMIC_RELAXED); } // (for who does not go by it)
    void seek(uint64_t to) { __atomic_store_n(&off, to, __ATOMIC_RELAXED); }
    void seek_from(uint64_t was, uint64_t to) { __atomic_compare_exchange_n(&off, &was, to, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED); } // (if nobody has moved it)
    // Is it counted among those who may change the file, or the mount (lateran_handle_writer(), mount_use())?
    bool counts() const { return writable && (kind == FdKind::file || place.mount != 0); }
};

// The serial line, which is what a program of the kernel's own has for 0 to 2.
inline bool esper_at_console(const Genten &f) { return f.kind == FdKind::pty_slave && f.sock_idx == kConsoleRelay; }

// `what`, made up by the caller, becomes an open file with one reference. All that it has goes
// along. If there cannot be one more, that has been let go of, and *no is -23 (-ENFILE) or -12.
// (`flags`: the status flags. What the access mode is follows from the kind, unless open() has
// made it: genten_opened().)
// `blank`: room for it, which is used up.
Genten *genten_open(const Genten &what, int64_t *no, Genten *blank = nullptr);
// Room for one more, for whoever has to be certain of it before he does what cannot be undone: a file that is made, a
// connection that is taken from its queue. nullptr: *no, as above.
Genten *genten_blank(int64_t *no);
void genten_spare(Genten *blank); // it is not needed (nullptr is nothing)
// open(2) with these flags has led to `what`.
void genten_opened(Genten &what, uint32_t how);
inline Genten *genten_hold(Genten *f) {
    __atomic_fetch_add(&f->refs, 1, __ATOMIC_RELAXED);
    return f;
}
void genten_drop(Genten *f); // (nullptr is nothing)
// What a made-up one has, if it never became an open file.
void genten_let_go(const Genten &what);
void genten_set_flags(Genten &f, uint32_t value, uint32_t mask); // F_SETFL: the bits in `mask`

uint32_t genten_most();  // /proc/sys/fs/file-max: Linux's, a tenth of the memory if each takes a KiB
void genten_counts(uint32_t *live, uint32_t *odd); // how many there are, and mistakes that were noticed

// The position of a file or a directory is this CPU's until it is released; for anything else
// this does nothing. Nothing that sleeps, takes a signal or otherwise leaves the system call may
// be done meanwhile: the kernel stack is gone then, and this with it.
void genten_position_reap(); // at the beginning of a call: what the one before has left behind
class FilePosGuard {
    Genten *f_;

public:
    explicit FilePosGuard(Genten &f);
    void release();
    ~FilePosGuard() { release(); }
    FilePosGuard(const FilePosGuard &) = delete;
    FilePosGuard &operator=(const FilePosGuard &) = delete;
};

} // namespace index
