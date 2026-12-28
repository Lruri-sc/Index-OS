#include "index/genten.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/aiwass.hpp"
#include "index/antenna.hpp"
#include "index/artificial_heaven.hpp"
#include "index/collar.hpp"
#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/event_queue.hpp"
#include "index/frenda.hpp"
#include "index/goalkeeper.hpp"
#include "index/imaginary_number_channel.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/kazakiri.hpp"
#include "index/tree_diagram.hpp"
#include "index/usermode.hpp" // linux_lock_on
#include "index/voice.hpp"
#include "index/windowless.hpp"

namespace index {

namespace {

uint32_t g_files = 0; // open files there are
uint32_t g_odd = 0;
uint64_t g_identity = 0;
Genten *g_position_held[kMaxCpus]; // whose position this CPU has (FilePosGuard)
struct { Genten *first; bool busy; } g_ends[kMaxCpus]; // those that this CPU has to end, and whether it is at it

// What cannot be. The tests' harness takes this line for a failure.
void report(const char *what, const Genten *f) {
    if (__atomic_fetch_add(&g_odd, 1, __ATOMIC_RELAXED) >= 8) return;
    namespace d = imaginary_number_district;
    const d::Turn turn;
    d::write("[GENTEN] ");
    d::write(what);
    d::write(": id ");
    d::dec(f->identity);
    d::write(" kind ");
    d::dec(static_cast<uint64_t>(f->kind));
    d::write("\n");
}

uint32_t access_of(const Genten &f) {
    switch (f.kind) {
    case FdKind::pipe_read: return f.pipe_both ? 2 : 0;
    case FdKind::pipe_write: return 1;
    case FdKind::inotify: return 0;
    case FdKind::file: return f.unreadable ? (f.writable ? 1 : 3) : f.writable ? 2 : 0;
    default: return 2; // sockets, terminals, an eventfd
    }
}

void close_pipe_end(int idx, bool write_end) {
    if (!aiwass_close(idx, write_end)) return;
    (void)item_ring(Thing::pipe, idx, kHearEnd);
    aiwass_closed(idx);
}

} // namespace

void genten_let_go(const Genten &f) {
    if (f.file.fs != 0 || f.place.mount != 0) {
        LateranSection section;
        if (f.file.fs != 0) {
            lateran_handle_writer(f.file, f.counts(), false);
            lateran_handle_close(f.file);
        }
        if (f.is_dir && f.place.at.fs != 0) lateran_handle_close(f.place.at);
        mount_use(f.place.mount, f.counts(), false);
    }
    switch (f.kind) {
    case FdKind::pipe_read:
    case FdKind::pipe_write: {
        const bool fifo = aiwass_is_named(f.pipe_idx); // (asked while it is certain which pipe that is)
        if (f.kind == FdKind::pipe_read) close_pipe_end(f.pipe_idx, false);
        if (f.kind == FdKind::pipe_write || f.pipe_both) close_pipe_end(f.pipe_idx, true);
        if (fifo) windowless_pipe_closed(f.pipe_idx); // nobody has it open any more? Then its pipe goes
        break;
    }
    case FdKind::socket: antenna_drop(f.sock_idx); break;
    case FdKind::unix_sock: inc_close(f.sock_idx); break;
    case FdKind::eventfd: eventfd_close(f.sock_idx); break;
    case FdKind::epoll: frenda_drop(f.sock_idx); break;
    case FdKind::timerfd: timerfd_close(f.sock_idx); break;
    case FdKind::signalfd: signalfd_close(f.sock_idx); break;
    case FdKind::inotify: kazakiri_drop(f.sock_idx); break;
    case FdKind::pty_master: sr_close_master(f.sock_idx); break;
    case FdKind::pty_slave: sr_close_slave(f.sock_idx); break;
    case FdKind::netlink: keeper_drop(f.sock_idx); break;
    default: break;
    }
}

uint32_t genten_most() {
    const uint64_t n = tree_diagram_total_pages() * (kTreeDiagramPageSize / 1024) / 10;
    return n > 8192 ? static_cast<uint32_t>(n) : 8192;
}

Genten *genten_blank(int64_t *no) {
    const Esper *const me = esper_running();
    const bool more = __atomic_add_fetch(&g_files, 1, __ATOMIC_RELAXED) <= genten_most() || me == nullptr || (me->cap_eff >> 21 /*CAP_SYS_ADMIN*/ & 1u) != 0;
    auto *const f = more ? static_cast<Genten *>(dark_matter_alloc(sizeof(Genten))) : nullptr;
    if (f != nullptr) return f;
    __atomic_sub_fetch(&g_files, 1, __ATOMIC_RELAXED);
    *no = more ? -12 : -23;
    return nullptr;
}
void genten_spare(Genten *blank) {
    if (blank == nullptr) return;
    __atomic_sub_fetch(&g_files, 1, __ATOMIC_RELAXED);
    dark_matter_free(blank);
}
Genten *genten_open(const Genten &what, int64_t *no, Genten *blank) {
    Genten *const f = blank != nullptr ? blank : genten_blank(no);
    if (f == nullptr) {
        genten_let_go(what);
        return nullptr;
    }
    *f = what;
    f->refs = 1;
    f->identity = __atomic_add_fetch(&g_identity, 1, __ATOMIC_RELAXED);
    if ((f->flags & kOpenLarge) == 0) f->flags = (f->flags & ~3u) | access_of(*f);
    return f;
}

void genten_opened(Genten &f, uint32_t how) {
    // The access mode, O_APPEND, O_NONBLOCK, O_DSYNC, O_ASYNC, O_DIRECTORY, O_NOFOLLOW, O_DIRECT, O_NOATIME,
    // __O_SYNC and O_PATH stay. O_CREAT, O_EXCL, O_NOCTTY and O_TRUNC are of the moment, O_CLOEXEC is the
    // descriptor's, and O_LARGEFILE goes without saying where addresses have 64 bits.
    f.flags = (how & (0x3u | kOpenAppend | kOpenNonblock | 0x1000u | 0x2000u | 0x4000u | 0x8000u | 0x10000u | 0x40000u | 0x100000u | kOpenPath)) | kOpenLarge;
    if (f.kind == FdKind::pipe_read || f.kind == FdKind::pipe_write) return;
    const uint32_t access = how & 3u;
    const bool name = (how & kOpenPath) != 0;
    f.unreadable = (access & 1u) != 0 || name;
    f.unwritable = f.kind != FdKind::file && (access == 0 || access == 3 || name);
}

static void end_of(Genten *f) {
    // Whoever watches the file hears of it while everything is still there (Linux __fput()).
    if (!f->name_only()) kazakiri_through(*f, f->counts() ? IN_CLOSE_WRITE : IN_CLOSE_NOWRITE);
    if (f->reading.pages != 0) procfs_let_go(f->reading);
    // [Collar] flock()'s locks and the F_OFD_ ones belong to the open file.
    collar_drop_description(linux_lock_on(*f), f->identity);
    // What an epoll has laid ends with it, before anybody lets go of what it leads to.
    if (f->watched) frenda_forget(f->identity);
    if (f->voice != nullptr) voice_ends(*f);
    genten_let_go(*f);
    f->kind = FdKind::closed;
    f->refs = 0x80000000u; // (whoever still lets go of it: see above)
    dark_matter_free(f);
    __atomic_sub_fetch(&g_files, 1, __ATOMIC_RELAXED);
}
void genten_drop(Genten *f) {
    if (f == nullptr) return;
    const int channel = f->kind == FdKind::unix_sock ? f->sock_idx : -1; // (asked while it is certainly there)
    const uint32_t left = __atomic_sub_fetch(&f->refs, 1, __ATOMIC_ACQ_REL);
    if (left != 0) {
        if (left > 0x7fffffffu) report("let go of once too often", f);
        else if (channel >= 0) inc_one_less(channel, left);
        return;
    }
    if (anti_skill_mine(g_esper_lock)) report("ends under the lock of the tasks", f);
    // In the queue of a socket may be the last reference to another one, and in the queue of that ... So one is
    // ended after the other, by whoever has begun with it, and not one inside the other: the kernel's stack has a bottom.
    const uint64_t flags = arch::read_daif();
    arch::disable_irq();
    auto &ends = g_ends[arch::this_cpu_id()];
    f->after = ends.first;
    ends.first = f;
    if (!ends.busy) {
        ends.busy = true;
        while ((f = ends.first) != nullptr) {
            ends.first = f->after;
            end_of(f);
        }
        ends.busy = false;
    }
    arch::write_daif(flags);
}

void genten_set_flags(Genten &f, uint32_t value, uint32_t mask) {
    uint32_t was = __atomic_load_n(&f.flags, __ATOMIC_RELAXED);
    while (!__atomic_compare_exchange_n(&f.flags, &was, (was & ~mask) | (value & mask), true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {}
}

void genten_counts(uint32_t *live, uint32_t *odd) {
    *live = __atomic_load_n(&g_files, __ATOMIC_RELAXED);
    *odd = __atomic_load_n(&g_odd, __ATOMIC_RELAXED);
}

FilePosGuard::FilePosGuard(Genten &f) : f_(nullptr) {
    Genten *&held = g_position_held[arch::this_cpu_id()];
    if (f.kind != FdKind::file || held != nullptr) return; // (one inside another: that one's is enough)
    anti_skill_lock(f.position); // (interrupts are masked in system calls)
    held = f_ = &f;
}

void FilePosGuard::release() {
    if (f_ == nullptr) return;
    g_position_held[arch::this_cpu_id()] = nullptr;
    anti_skill_unlock(f_->position);
    f_ = nullptr;
}

void genten_position_reap() {
    Genten *&held = g_position_held[arch::this_cpu_id()];
    if (held == nullptr) return;
    report("its position was kept by a call that is over", held);
    anti_skill_unlock(held->position);
    held = nullptr;
}

} // namespace index
