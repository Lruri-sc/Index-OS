#pragma once

#include <stdint.h>

#include "index/walking_church.hpp"

namespace index {

struct Esper;
struct Group;
struct SigOrigin; // signals_waiting.hpp: what a signal says about its sender

// The system call `frame`[8] of the running task with the arguments in `frame`, as an arm64 Linux has them:
// all but those that linux_call() in usermode.cpp makes itself. The answer is in frame[0]; or it sleeps, and
// `frame` is another task's (esper_shifts()); or it goes on from its svc (Esper::svc). -ENOSYS: there is no
// such call here, and most programs have another way then.
void linux_syscall_dispatch(uint64_t *frame);

// A piece of a program's memory (struct iovec).
struct IoVec {
    uint64_t base;
    uint64_t len;
};

// Which call it is. preadv2() and pwritev2() are at place -1 readv() and writev(), and elsewhere preadv() and pwritev(), with
// flags for that one call; what they have been noted down as, if they sleep, is their own number.
inline uint64_t linux_call_meant(const uint64_t *frame) {
    const uint64_t nr = frame[8];
    return nr != 286 && nr != 287 ? nr : (frame[3] == ~uint64_t{0} ? 65 : 69) + (nr - 286);
}

// Calls that can wait on a socket. Keep the sleep, signal and completion
// paths in agreement, including calls that also operate on other file types.
enum class SocketWaitDirection { None, Receive, Send };
inline SocketWaitDirection linux_socket_wait_direction(uint64_t nr) {
    switch (nr) {
    case 63: case 65: case 286:   // read, readv, preadv2
    case 202: case 242:           // accept, accept4
    case 207: case 212: case 243: // recvfrom, recvmsg, recvmmsg
        return SocketWaitDirection::Receive;
    case 64: case 66: case 287:   // write, writev, pwritev2
    case 203: case 206:           // connect, sendto
    case 211: case 269:           // sendmsg, sendmmsg
    case 71:                      // sendfile
        return SocketWaitDirection::Send;
    default: return SocketWaitDirection::None;
    }
}

// Monotonic counter deadline with saturating arithmetic and upward rounding.
uint64_t linux_relative_counter_deadline(uint64_t now, uint64_t sec, uint64_t nsec);
// Counter deadline of an ABSOLUTE time on CLOCK_REALTIME (0) or CLOCK_MONOTONIC
// (1) as task `e` reads that clock. A time already reached gives "now".
uint64_t linux_absolute_counter_deadline(Esper *e, int clockid, int64_t sec, uint64_t nsec);

// Writes what a program finds on its stack when it begins: `given`, and the auxiliary
// vector, which tells it where the kernel has put it and as whom it runs (e->elf_*, the
// ids). The stack ends at e->stack_top. The stack pointer; 0: there was no memory.
class Shorthand;
constexpr uint32_t kStartupPairs = 16;
uint64_t linux_startup_stack(Esper *e, Shorthand &given);

bool userns_root_over(const Esper *e, uint32_t as, uint32_t owner); // is `as` root of the user namespace `owner` is in?
bool linux_ids_known(const Esper *e, uint32_t uid, uint32_t gid);   // are both somebody in e's user namespace?

// The network namespace somebody names: a process's, by the number the caller knows it by, or
// the one a descriptor leads to (/proc/N/ns/net, `fd`). -errno: there is none.
int linux_net_ns_of(bool fd, uint32_t value);

// The text at `va` in `e`'s memory, with its end: how long it is, -EFAULT, or -ENAMETOOLONG
// (there is no end in `cap` bytes).
int64_t linux_copy_text(Esper *e, uint64_t va, char *to, uint32_t cap);
// Go along `way` (church_walk()), through /proc's links, too. Hold `section` from here until
// the deed: what this finds is so until then. (What is in /proc and /sys is not the file
// system's, nor is a device: the section is left.) One of /proc's links may lead to something
// that is in no directory: `behind` has it then, and the section is left. Who has no use for
// that (nullptr) hears that there is no such thing.
struct Behind;
struct LateranSection;
int64_t walk_to(Esper *me, LateranSection &section, Route &way, Last how, Found *found,
                const Visitor *as = nullptr, Behind *behind = nullptr);
// The terminal `e` sits at (major << 8 | minor; 0: none) and its foreground group (-1) with the
// number that it has in `there`, as /proc/<pid>/stat has them. The caller holds g_esper_lock.
struct NumberSpace;
void linux_terminal_locked(const Esper *e, const NumberSpace &there, uint32_t *rdev, int32_t *group);
// The process that began a session is over: whoever is in the foreground at its terminal is
// told (SIGHUP), and nobody sits there any more. g_esper_lock is held.
void linux_session_over_locked(Group &leader);
// The other side of the terminal has gone where these sat: the leader of the session is told, and
// the group in the foreground when that one ends in its turn. No lock is held.
struct RelaySeat;
void linux_terminal_hung_up(const RelaySeat &seat);
// clone() and unshare(): namespaces of its own for `e`, by the CLONE_NEW* flags. 0, or an
// errno and everything is as it was.
int64_t linux_new_namespaces(Esper *e, uint64_t flags);
// The core file of `e`, which is about to die: "core" in its working directory.
bool linux_core_file(Esper *e, const char *data, uint32_t len);

// ---- what the files of /proc ask (Bank, procfs.hpp) -----------------------------------
// An id as somebody in a user namespace sees it (65534: nobody there has it).
uint32_t linux_id_seen(const Esper *reader, uint32_t id, bool group);
// And whom somebody in there means by one. false: nobody.
bool linux_id_meant(const Esper *by, uint32_t id, bool group, uint32_t *out);
// /proc/<pid>/uid_map, gid_map (`group`) and setgroups, of user namespace `user_ns`: the i-th
// line as `reader` sees it, false when there are no more. Writing: 0 or an errno.
bool linux_id_map(const Esper *reader, int user_ns, bool group, uint32_t i, uint32_t *first, uint32_t *host, uint32_t *count);
int64_t linux_set_id_map(const Esper *by, int user_ns, bool group, const char *text, uint32_t n);
bool linux_setgroups_allowed(int user_ns); // what the file says,
bool linux_may_setgroups(int user_ns);     // and whether the call works in there
int64_t linux_set_may_setgroups(const Esper *by, int user_ns, bool allow);
// How far ahead CLOCK_MONOTONIC and CLOCK_BOOTTIME are in there, in seconds.
int64_t linux_set_time_offset(const Esper *by, int time_ns, const char *text, uint32_t n);
const char *linux_uts_name(int uts_ns, bool domain);
void linux_uts_rename(int uts_ns, bool domain, const char *text, uint32_t len); // at most 64
uint64_t linux_hwcap();
// A number for what is open and no file (st_ino): the same through every descriptor of it.
// `index`: which one of its kind.
uint32_t linux_nameless(FdKind kind, int index);

} // namespace index
