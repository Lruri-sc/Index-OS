#include "index/exterior.hpp"
#include "index/goalkeeper.hpp"
#include "index/linux_abi.hpp"
#include "index/railgun.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/artificial_heaven.hpp"
#include "drivers/ramfb.hpp"
#include "index/aiwass.hpp"
#include "index/event_queue.hpp"
#include "index/antenna.hpp"
#include "index/book_of_the_law.hpp"
#include "index/capacity_down.hpp"
#include "index/cgroup.hpp"
#include "index/collar.hpp"
#include "index/hound_dog.hpp"
#include "index/imaginary_number_channel.hpp"
#include "index/esper.hpp"
#include "index/ext2.hpp"
#include "index/fortis931.hpp"
#include "index/idol_theory.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/item.hpp"
#include "index/kazakiri.hpp"
#include "index/kinuhata.hpp"
#include "index/last_order.hpp"
#include "index/metamorphose.hpp"
#include "index/misaka_network.hpp" // misaka_network_online_cpus (sched_getaffinity)
#include "drivers/misaka_mail.hpp"
#include "index/lateran.hpp"
#include "index/shahon.hpp"    // shahon_pages
#include "index/testament.hpp" // the limits of a tmpfs
#include "index/dark_matter.hpp"
#include "index/orsola.hpp"
#include "index/perfect_memory.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/bank.hpp"
#include "index/procfs.hpp"
#include "index/sister_relay.hpp"
#include "index/teleport.hpp" // the kernel's alias of a page
#include "index/tree_diagram.hpp"
#include "index/usermode.hpp"
#include "index/voice.hpp"
#include "index/pilgrimage.hpp"
#include "index/shorthand.hpp"
#include "index/walking_church.hpp"
#include "index/jikanwari.hpp"
#include "index/windowless.hpp"


namespace index {

namespace {

// Linux conventionally returns a negative errno on failure; we use -38
// (-ENOSYS) for any syscall number we don't recognise yet. Specific syscall
// numbers are written inline as `case N /*name*/` in the dispatch switch
// below (the table is large enough that a name-per-constant block adds noise
// without adding clarity).
constexpr int64_t kEnosys = -38;

} // namespace

// AArch64 ELF auxv types we populate (from elf.h). Only the ones musl reads
// during early startup matter; the rest can be omitted and musl copes.
constexpr uint64_t kAtPhdr = 3;
constexpr uint64_t kAtPhent = 4;
constexpr uint64_t kAtPhnum = 5;
constexpr uint64_t kAtPagesz = 6;
constexpr uint64_t kAtBase = 7;
constexpr uint64_t kAtFlags = 8;
constexpr uint64_t kAtEntry = 9;
constexpr uint64_t kAtUid = 11;
constexpr uint64_t kAtEuid = 12;
constexpr uint64_t kAtGid = 13;
constexpr uint64_t kAtEgid = 14;
constexpr uint64_t kAtHwcap = 16;
constexpr uint64_t kAtClktck = 17;
constexpr uint64_t kAtSecure = 23;
constexpr uint64_t kAtHwcap2 = 26;
constexpr uint64_t kAtMinsigstksz = 51;

uint64_t read_cntpct() {
    return arch::counter();
}

// Derive AT_HWCAP from the CPU's own ID registers (readable at EL1). This is
// what the Linux kernel does: advertise exactly the features the running core
// implements, so musl/glibc/OpenSSL/zlib take their NEON+crypto fast paths
// instead of scalar fallbacks. Reading from ID_AA64* (not a hardcoded Apple
// mask) keeps it correct under both HVF (-cpu host) and TCG -- we never claim a
// feature the core lacks, so there is no SIGILL risk. (Was hardcoded 0.)
static uint64_t compute_hwcap() {
    uint64_t pfr0 = 0, isar0 = 0;
    asm volatile("mrs %0, id_aa64pfr0_el1" : "=r"(pfr0));
    asm volatile("mrs %0, id_aa64isar0_el1" : "=r"(isar0));
    uint64_t hwcap = 0;
    const uint64_t fp   = (pfr0 >> 16) & 0xF; // FP field
    const uint64_t simd = (pfr0 >> 20) & 0xF; // AdvSIMD field
    if (fp != 0xF)   hwcap |= (1u << 0);  // HWCAP_FP    (0xF = not implemented)
    if (fp == 0x1)   hwcap |= (1u << 9);  // HWCAP_FPHP  (FP + half precision)
    if (simd != 0xF) hwcap |= (1u << 1);  // HWCAP_ASIMD
    if (simd == 0x1) hwcap |= (1u << 10); // HWCAP_ASIMDHP
    const uint64_t aes = (isar0 >> 4) & 0xF;
    if (aes >= 1)                     hwcap |= (1u << 3); // HWCAP_AES
    if (aes >= 2)                     hwcap |= (1u << 4); // HWCAP_PMULL
    if (((isar0 >> 8)  & 0xF) >= 1)   hwcap |= (1u << 5); // HWCAP_SHA1
    if (((isar0 >> 12) & 0xF) >= 1)   hwcap |= (1u << 6); // HWCAP_SHA2
    if (((isar0 >> 16) & 0xF) >= 1)   hwcap |= (1u << 7); // HWCAP_CRC32
    if (((isar0 >> 20) & 0xF) >= 2)   hwcap |= (1u << 8); // HWCAP_ATOMICS (LSE)
    return hwcap;
}

// ---- UTS namespaces (hostname/domainname isolation -- container primitive) ----
// Slot 0 is the initial namespace. unshare/clone(CLONE_NEWUTS) allocates a fresh
// slot copying the caller's current names; fork/clone otherwise share the parent's
// slot (Esper::uts_ns is an index). Slots aren't reclaimed -- a small fixed pool,
// and unshare is rare; on exhaustion the caller keeps its current namespace.
namespace {
struct UtsNs { char nodename[65]; char domainname[65]; bool used; };
constexpr uint32_t kMaxUtsNs = 32;
UtsNs g_uts_ns[kMaxUtsNs] = {};
bool g_uts_init = false;
void uts_set(char *dst, const char *src) { uint32_t i = 0; for (; src[i] && i < 64; ++i) dst[i] = src[i]; dst[i] = 0; }
void uts_ensure_init() {
    if (g_uts_init) return;
    uts_set(g_uts_ns[0].nodename, "index");
    uts_set(g_uts_ns[0].domainname, "(none)");
    g_uts_ns[0].used = true;
    g_uts_init = true;
}
UtsNs *uts_at(int n) {
    uts_ensure_init();
    return &g_uts_ns[n > 0 && static_cast<uint32_t>(n) < kMaxUtsNs && g_uts_ns[n].used ? n : 0];
}
UtsNs *uts_of(const Esper *e) { return uts_at(e != nullptr ? e->uts_ns : 0); }
// Give `e` a fresh UTS namespace cloned from its current one. Returns true on success.
bool uts_unshare(Esper *e) {
    if (e == nullptr) return false;
    uts_ensure_init();
    const UtsNs *cur = uts_of(e);
    for (uint32_t i = 1; i < kMaxUtsNs; ++i) {
        if (!g_uts_ns[i].used) {
            uts_set(g_uts_ns[i].nodename, cur->nodename);
            uts_set(g_uts_ns[i].domainname, cur->domainname);
            g_uts_ns[i].used = true;
            e->uts_ns = static_cast<int>(i);
            return true;
        }
    }
    return false; // pool exhausted: stay in the current namespace
}

// What `dmesg -C` has cleared away: that many bytes of all there ever were.
uint64_t g_kmsg_cleared = 0;

// settimeofday/clock_settime(CLOCK_REALTIME): a global wall-clock offset (seconds)
// added on top of the RTC-derived epoch. 0 by default so nothing time-dependent
// (cert validation, apt) shifts unless a process with CAP_SYS_TIME sets the clock.
int64_t g_wall_offset_sec = 0;

int64_t wall_offset_seconds() {
    return __atomic_load_n(&g_wall_offset_sec, __ATOMIC_ACQUIRE);
}

// Linux timerfd stores times in signed nanoseconds. Clamp large positive
// values before multiplication, retaining the full subsecond precision.
uint64_t timerfd_ns(uint64_t sec, uint64_t nsec) {
    if (sec > (static_cast<uint64_t>(INT64_MAX) - nsec) / 1000000000ULL)
        return INT64_MAX;
    return sec * 1000000000ULL + nsec;
}

uint64_t sleep_frequency() {
    uint64_t frequency;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    return frequency != 0 ? frequency : 62500000;
}

// Saturate long requests and round fractional counter ticks UP, so a
// positive sub-tick sleep cannot complete before its requested duration.
uint64_t sleep_counter_deadline(uint64_t now, uint64_t sec, uint64_t nsec) {
    const uint64_t frequency = sleep_frequency();
    const uint64_t available = UINT64_MAX - now;
    if (sec > available / frequency) return UINT64_MAX;
    const uint64_t whole = sec * frequency;
    const uint64_t fraction = nsec * (frequency / 1000000000ULL) +
        (nsec * (frequency % 1000000000ULL) + 999999999ULL) / 1000000000ULL;
    if (fraction > available - whole) return UINT64_MAX;
    return now + whole + fraction;
}

void sleep_clock_now(Esper *e, int clockid, uint64_t counter,
                     int64_t *sec, uint64_t *nsec) {
    if (clockid == 0 /*CLOCK_REALTIME*/) {
        uint64_t epoch_sec = 0;
        idol_theory_epoch_nanos(&epoch_sec, nsec);
        *sec = static_cast<int64_t>(epoch_sec) + wall_offset_seconds();
        return;
    }
    const uint64_t frequency = sleep_frequency();
    *sec = static_cast<int64_t>(counter / frequency);
    *nsec = (counter % frequency) * 1000000000ULL / frequency;
    if (e != nullptr) *sec += e->time_shift;
}

} // namespace

uint64_t linux_timerfd_now_ns(bool wall) {
    int64_t sec = 0;
    uint64_t nsec = 0;
    sleep_clock_now(nullptr, wall ? 0 : 1, read_cntpct(), &sec, &nsec);
    return sec < 0 ? 0 : timerfd_ns(static_cast<uint64_t>(sec), nsec);
}

uint64_t linux_relative_counter_deadline(uint64_t now, uint64_t sec, uint64_t nsec) {
    return sleep_counter_deadline(now, sec, nsec);
}

uint64_t linux_absolute_counter_deadline(Esper *e, int clockid, int64_t target_sec,
                                         uint64_t target_nsec) {
    const uint64_t now = read_cntpct();
    int64_t sec = 0;
    uint64_t nsec = 0;
    sleep_clock_now(e, clockid, now, &sec, &nsec);
    // MONOTONIC was derived from `now` itself. REALTIME reads its own later
    // counter sample, so pair that with one taken afterwards -- late, never early.
    const uint64_t counter_base = clockid == 0 ? read_cntpct() : now;
    if (target_sec < sec || (target_sec == sec && target_nsec <= nsec)) return counter_base;
    uint64_t delta_sec = static_cast<uint64_t>(target_sec) - static_cast<uint64_t>(sec);
    uint64_t delta_nsec;
    if (target_nsec < nsec) {
        --delta_sec;
        delta_nsec = 1000000000ULL + target_nsec - nsec;
    } else {
        delta_nsec = target_nsec - nsec;
    }
    return sleep_counter_deadline(counter_base, delta_sec, delta_nsec);
}

uint64_t linux_startup_stack(Esper *e, Shorthand &given) {
    const uint64_t aux[kStartupPairs][2] = {
        {kAtPhdr, e->elf_phdr_va},
        {kAtPhent, e->elf_phentsize},
        {kAtPhnum, e->elf_phnum},
        {kAtPagesz, 4096},
        {kAtBase, e->elf_base},
        {kAtFlags, 0},
        {kAtEntry, e->elf_entry},
        {kAtUid, linux_id_seen(e, e->uid, false)},
        {kAtEuid, linux_id_seen(e, e->euid, false)},
        {kAtGid, linux_id_seen(e, e->gid, true)},
        {kAtEgid, linux_id_seen(e, e->egid, true)},
        {kAtHwcap, compute_hwcap()},
        {kAtHwcap2, 0},
        {kAtClktck, 100},
        // It runs with rights its caller did not have: the C library then takes no
        // LD_PRELOAD, LD_LIBRARY_PATH and the like from the environment.
        {kAtSecure, e->uid != e->euid || e->gid != e->egid ? 1u : 0u},
        {kAtMinsigstksz, 4720}, // what a signal takes of a stack, as Linux has it without SVE
    };
    return given.write(e->stack_top, aux, kStartupPairs);
}

// --- helpers shared by the Phase D syscall handlers ---------------------

Esper *cur_esper() {
    const int idx = esper_running_index();
    return idx >= 0 ? esper_at(static_cast<uint32_t>(idx)) : nullptr;
}

// Ensure [va, va+len) is mapped so the kernel can read/write it at EL1. For a
// VMA-backed (Phase B) Linux Esper this faults the pages in; otherwise it's a
// no-op (legacy pool Espers are already fully mapped).
bool ensure_user(Esper *e, uint64_t va, uint64_t len) {
    if (e == nullptr || va == 0 || len == 0) {
        return va == 0 ? false : true;
    }
    // Reject ranges that overflow or escape the 39-bit user VA window (mirrors
    // Linux access_ok). Without this, pr2_prefault_range's `va + len - 1` wraps:
    // first > last, the fault loop never runs, the range is "validated" with
    // nothing faulted in, and the caller's kernel-side access then takes an
    // unhandled EL1 abort. va<ceiling && len<=ceiling => va+len can't wrap u64.
    constexpr uint64_t kUserCeiling = 0x8000000000ULL; // 1<<39
    if (va >= kUserCeiling || len > kUserCeiling || va + len > kUserCeiling) {
        return false;
    }
    if (e->mm == nullptr) {
        return true; // Index legacy pool: no VMA list, already fully mapped
    }
    // Readable by the caller itself (not PROT_NONE), then faulted in.
    return pr2_prepare_user_range(e, va, len, /*write=*/false);
}

// How much of [va, va + len) can be used, from its beginning on: a read or a write that meets
// a bad page after a good one has done what it could (Linux copy_page_to_iter() and its like).
// (A page that is still to come from the disk is not a bad one. Nothing of it, then: the call is void, orsola.hpp.)
static uint64_t usable(Esper *e, uint64_t va, uint64_t len, bool write) {
    const uint64_t n = pr2_prepare_user_prefix(e, va, len, write);
    return n < len && folios_missed() ? 0 : n;
}
// Not a user's addresses at all (Linux access_ok())? Then nothing is even tried.
static bool out_of_bounds(uint64_t va, uint64_t len) {
    constexpr uint64_t kUserCeiling = 0x8000000000ULL; // 1<<39, as in ensure_user
    return len > kUserCeiling || va > kUserCeiling - len;
}
constexpr uint64_t kMostPerCall = 0x7ffff000; // (Linux MAX_RW_COUNT)

// The same for a buffer the kernel is about to STORE into: every byte must also
// lie in a mapping the caller itself may write. ensure_user alone only proves
// that something is mapped there, and system calls store through plain
// pointers -- so read(fd, <read-only memory>, n) reached the hardware's own
// permission check in kernel mode. (That is survivable now, see el1_sync_fixup,
// but the right answer is EFAULT before anything is consumed or stored.)
// pr2_user_range_writable is the test pr2_copy_to_user applies.
bool ensure_user_write(Esper *e, uint64_t va, uint64_t len) {
    if (e == nullptr || va == 0) return false;
    if (len == 0) return true;
    constexpr uint64_t kUserCeiling = 0x8000000000ULL; // 1<<39, as in ensure_user
    if (va >= kUserCeiling || len > kUserCeiling || va + len > kUserCeiling) return false;
    if (e->mm == nullptr) return true; // Index legacy pool
    // Writable by the caller itself, then faulted in with copy-on-write broken.
    return pr2_prepare_user_range(e, va, len, /*write=*/true);
}

int64_t linux_copy_text(Esper *e, uint64_t va, char *to, uint32_t cap) {
    if (e == nullptr || va == 0) return -14;
    uint32_t done = 0;
    for (uint32_t piece = 64; done < cap; piece = 512) { // (most are short; none goes on into the next page unasked)
        const uint64_t at = va + done;
        uint32_t n = 0x1000u - static_cast<uint32_t>(at & 0xFFFu);
        if (n > piece) n = piece;
        if (n > cap - done) n = cap - done;
        if (at >= 0x8000000000ull || !pr2_copy_from_user(e, at, to + done, n)) return -14;
        for (; n != 0; --n, ++done) if (to[done] == 0) return done;
    }
    return -36;
}

constexpr uint32_t kICANON = 0x0002, kTOSTOP = 0x0100; // c_lflag

// [JohannsPen] Not just now: the disk has more to write than it can keep up with. Nothing has been changed yet, and the
// call sleeps, and is made from the beginning, when there is room: linux_syscall_dispatch().
constexpr int64_t kDiskLater = -1001;
static int64_t disk_has_room(const LateranHandle &file) { return file.fs == kLateranHandleExt2 && pen_crowded() ? kDiskLater : 0; }

bool str_eq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { ++a; ++b; }
    return *a == 0 && *b == 0;
}
bool str_prefix(const char *s, const char *pfx) {
    while (*pfx) { if (*s != *pfx) return false; ++s; ++pfx; }
    return true;
}

// A number for what is open without being a file, the same through every descriptor of it.
uint32_t linux_nameless(FdKind kind, int index) {
    return static_cast<uint32_t>(kind) << 16 | static_cast<uint32_t>(index + 1);
}
// (A namespace's: those that were there first have the ones Linux gives to its first.)
static uint32_t namespace_number(int kind, int n) {
    if (kind == kNsPidForChildren) kind = kNsPid;
    if (kind == kNsTimeForChildren) kind = kNsTime;
    static constexpr uint32_t kFirst[] = {838, 841, 837, 840, 836, 839, 834, 835};
    return n <= 0 ? 4026531000u + kFirst[kind] : 4026532000u + static_cast<uint32_t>(kind) * 0x1000000u + static_cast<uint32_t>(n);
}
static uint32_t nameless_number(const Genten &f) {
    if (f.kind == FdKind::nsfd) return namespace_number(f.pipe_idx, f.sock_idx);
    const bool pipe = f.kind == FdKind::pipe_read || f.kind == FdKind::pipe_write;
    return linux_nameless(pipe ? FdKind::pipe_read : f.kind, pipe ? f.pipe_idx : f.sock_idx);
}
// What /proc/<pid>/fd/<N> says when it is read, to somebody whose root is `root`, and what
// /proc/<pid>/maps calls it when it is mapped. Its length in `out`; 0: it has none; -ENAMETOOLONG.
constexpr char kDeleted[] = " (deleted)";
static int64_t open_name(const Genten &f, const Place &root, char *out, uint32_t cap) {
    uint32_t length = 0;
    auto put = [&](const char *s) {
        uint32_t i = 0;
        while (s[i] != 0 && i + 1 < cap) { out[i] = s[i]; ++i; }
        out[i] = 0;
        length = i;
    };
    // "<prefix>[<n>]" -- the Linux form for anonymous-inode fds (pipe:[12345],
    // socket:[12345]). `prefix` already ends with '['.
    auto put_anon = [&](const char *prefix) {
        char buf[40];
        uint32_t i = 0;
        while (prefix[i] != 0 && i + 1 < sizeof(buf)) { buf[i] = prefix[i]; ++i; }
        char d[12]; int k = 0;
        for (uint32_t n = nameless_number(f); n != 0; n /= 10) d[k++] = static_cast<char>('0' + n % 10);
        while (k > 0 && i + 1 < sizeof(buf)) buf[i++] = d[--k];
        if (i + 1 < sizeof(buf)) buf[i++] = ']';
        buf[i] = 0;
        put(buf);
    };
    switch (f.kind) {
    case FdKind::pty_slave: {
        // "/dev/pts/<sock_idx>" (sock_idx == SisterRelay id == pts number).
        char buf[24];
        const char *pfx = "/dev/pts/";
        uint32_t i = 0;
        while (pfx[i] != 0) { buf[i] = pfx[i]; ++i; }
        int n = f.sock_idx < 0 ? 0 : f.sock_idx;
        if (n == kConsoleRelay) { put("/dev/console"); return length; }
        char d[12]; int k = 0;
        if (n == 0) d[k++] = '0';
        while (n > 0) { d[k++] = static_cast<char>('0' + n % 10); n /= 10; }
        while (k > 0 && i + 1 < sizeof(buf)) buf[i++] = d[--k];
        buf[i] = 0;
        put(buf);
        return length;
    }
    case FdKind::pty_master: put("/dev/ptmx");    return length;
    case FdKind::devnull:    put("/dev/null");    return length;
    case FdKind::devzero:    put("/dev/zero");    return length;
    case FdKind::devfull:    put("/dev/full");    return length;
    case FdKind::devrandom:  put("/dev/urandom"); return length;
    // Anonymous-inode fds: match Linux's /proc/<pid>/fd/<N> link text so lsof,
    // ttyname, and `ls -l /proc/self/fd` see a stable name instead of ENOENT.
    case FdKind::pipe_read:
    case FdKind::pipe_write:
        if (f.place.mount == 0) { // (else it is a FIFO)
            put_anon("pipe:[");
            return length;
        }
        [[fallthrough]];
    case FdKind::file: {
        if (f.place.mount == 0) { // memory without a name (memfd_create())
            put(f.place.text);
            for (uint32_t i = 0; f.file.fs != 0 && length + 1 < cap && kDeleted[i] != 0; ++i) {
                out[length++] = kDeleted[i];
                out[length] = 0;
            }
            return length;
        }
        LateranSection section;
        LateranEntry st;
        bool below = false, gone = false;
        const int64_t n = place_name(f.place, root, out, cap - (sizeof(kDeleted) - 1), &below, &gone);
        if (n < 0) return n;
        length = static_cast<uint32_t>(n);
        if (f.file.fs != 0 && lateran_handle_stat(f.file, &st) && st.nlink == 0) gone = true;
        for (uint32_t i = 0; gone && i < sizeof(kDeleted); ++i) out[length + i] = kDeleted[i];
        return length + (gone ? sizeof(kDeleted) - 1 : 0);
    }
    case FdKind::socket:
    case FdKind::unix_sock:
    case FdKind::netlink:    put_anon("socket:[");             return length;
    case FdKind::nsfd: {
        const char *name = kNsNames[f.pipe_idx == kNsPidForChildren ? kNsPid : f.pipe_idx == kNsTimeForChildren ? kNsTime : f.pipe_idx];
        char prefix[16];
        uint32_t i = 0;
        for (; name[i] != 0; ++i) prefix[i] = name[i];
        prefix[i] = ':';
        prefix[i + 1] = '[';
        prefix[i + 2] = 0;
        put_anon(prefix);
        return length;
    }
    case FdKind::devfb:      put("/dev/fb0");                  return length;
    case FdKind::evdev:      put("/dev/input/event0");         return length;
    case FdKind::eventfd:    put("anon_inode:[eventfd]");      return length;
    case FdKind::epoll:      put("anon_inode:[eventpoll]");    return length;
    case FdKind::timerfd:    put("anon_inode:[timerfd]");      return length;
    case FdKind::signalfd:   put("anon_inode:[signalfd]");     return length;
    case FdKind::inotify:    put("anon_inode:inotify");        return length;
    default:                 return 0;
    }
}
// cgroup v2 control-file writes: a write to /sys/fs/cgroup/<g>/pids.max sets that
// cgroup's process cap; a write to .../cgroup.procs moves a pid into it. The bytes
// also land in the tmpfs file (so reads echo them back); this just updates the
// kernel cgroup table that gates fork().
static void cgroup_intercept_write(const Genten &f, const char *buf, uint64_t len) {
    if (mount_of(f.place.mount).type != MountType::groups || f.place.up.fs == 0) return;
    const char *leaf = f.place.text;
    char at[kLateranPath], dir[128];
    {
        LateranSection section;
        (void)lateran_anchor(at, f.place.up);
        if (!testament_group(at, dir, sizeof(dir))) return;
    }
    // parse the first base-10 integer (or the "max" keyword) in the written bytes
    bool is_max_kw = len >= 3 && buf[0] == 'm' && buf[1] == 'a' && buf[2] == 'x';
    long val = 0; bool has = false;
    for (uint64_t i = 0; i < len; ++i) {
        const char c = buf[i];
        if (c >= '0' && c <= '9') { val = val * 10 + (c - '0'); has = true; }
        else if (has) break;
    }
    if (str_eq(leaf, "pids.max")) {
        cgroup_set_pids_max(cgroup_find_or_create(dir), is_max_kw ? -1 : (has ? static_cast<int>(val) : -1));
    } else if (str_eq(leaf, "memory.max")) {
        cgroup_set_memory_max(cgroup_find_or_create(dir), is_max_kw ? -1 : (has ? static_cast<int64_t>(val) : -1));
    } else if (str_eq(leaf, "cpu.max")) {
        // "cpu.max" = "$QUOTA $PERIOD" microseconds, or "max [$PERIOD]". Collect the
        // (up to two) integers from buf independently of the single-int parse above.
        long nums[2] = {0, 0}; int nn = 0; long acc = 0; bool innum = false;
        for (uint64_t i = 0; i < len && nn < 2; ++i) {
            const char c = buf[i];
            if (c >= '0' && c <= '9') { acc = acc * 10 + (c - '0'); innum = true; }
            else if (innum) { nums[nn++] = acc; acc = 0; innum = false; }
        }
        if (innum && nn < 2) nums[nn++] = acc; // trailing integer at end-of-buffer
        long quota_us, period_us;
        if (is_max_kw) { quota_us = -1; period_us = (nn >= 1) ? nums[0] : 100000; }
        else { quota_us = (nn >= 1) ? nums[0] : -1; period_us = (nn >= 2) ? nums[1] : 100000; }
        cgroup_set_cpu_max(cgroup_find_or_create(dir), quota_us, period_us);
    } else if (str_eq(leaf, "io.max")) {
        // "io.max" = "MAJ:MIN rbps=N wbps=N ..." -- device ignored (Index has no real
        // block-device numbers); read the rbps=/wbps= byte-rate keys (or "max").
        auto rate_key = [&](const char *k) -> int64_t {
            for (uint64_t i = 0; i + 5 <= len; ++i) {
                if (buf[i] == k[0] && buf[i+1] == k[1] && buf[i+2] == k[2] &&
                    buf[i+3] == k[3] && buf[i+4] == '=') {
                    uint64_t j = i + 5;
                    if (j + 3 <= len && buf[j] == 'm' && buf[j+1] == 'a' && buf[j+2] == 'x')
                        return -1; // "max" -> unlimited
                    long v = 0; bool h = false;
                    while (j < len && buf[j] >= '0' && buf[j] <= '9') { v = v * 10 + (buf[j] - '0'); h = true; ++j; }
                    return h ? static_cast<int64_t>(v) : -1;
                }
            }
            return -1; // key absent -> that direction stays unlimited
        };
        cgroup_set_io_max(cgroup_find_or_create(dir), rate_key("rbps"), rate_key("wbps"));
    } else if (str_eq(leaf, "cgroup.procs") && has) {
        const Esper *const me = cur_esper();
        const int to = cgroup_find_or_create(dir);
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        // (0 is whoever writes. The number of any of its threads stands for the process.)
        if (const Esper *const t = val == 0 ? me : esper_meant_locked(me, val); t != nullptr) cgroup_moves_locked(*t->group, to);
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
}

// Linux struct iovec { void *iov_base; size_t iov_len; } -- 16 bytes each.
// PTY and timerfd readv and eventfd readv/writev may park mid-vector.
// The entry points have already bounded the count by UIO_MAXIOV.
// SkillOut owns the final release if this task is killed while parked.
static int snapshot_io_vector(Esper *me, const uint64_t *frame) {
    if (!frame[2] || me->io_iov) return 0;
    const uint64_t size = frame[2] * sizeof(IoVec);
    me->io_iov = dark_matter_alloc(size);
    if (!me->io_iov) return -12;
    return pr2_copy_from_user(me, frame[1], me->io_iov, size) ? 0 : -14;
}

// The writer checks under the scheduler lock. POLLOUT promises room
// for one, but the transaction needs the entire increment.
static bool eventfd_writer_ready(int slot) {
    Esper *me = cur_esper();
    return !me || eventfd_has_room(slot, me->io_wait.event_increment);
}

static int64_t eventfd_write_record(Esper *me, int idx, const Genten &f, uint64_t *frame, uint64_t base, uint64_t len, uint64_t done) {
    if (len != sizeof(uint64_t)) return -22;
    auto &w = me->io_wait;
    uint64_t v = w.event_increment;
    if (w.identity && w.identity != f.identity) return -9;
    // Once copied, an increment belongs to this request even if another
    // thread changes the source or replaces the descriptor during a wait.
    if (!v && !pr2_copy_from_user(me, base, &v, sizeof v)) return -14;
    for (;;) {
        const int r = eventfd_try_add(f.sock_idx, v);
        if (r == 8) {
            w.event_increment = 0; // the next record supplies a new value
            (void)item_ring(Thing::eventfd, f.sock_idx, kHearIn);
            return r;
        }
        if (r != -11 || f.nonblock()) return r;
        if (!w.identity) linux_begin_io_wait(me, f);
        w.event_increment = v;
        linux_xfer_note(me, done);
        if (ipc_park_unless_ready(idx, rest_for(Thing::eventfd, f.sock_idx, kHearOut), frame, eventfd_writer_ready))
            return kFdParked;
    }
}

// Only complete records before the one that parked are skipped. Invalid sizes end the request.
static int64_t eventfd_write_vector(Esper *me, int idx, const Genten &f, uint64_t *frame) {
    auto &w = me->io_wait;
    if (!w.identity) linux_begin_io_wait(me, f);
    if (w.identity != f.identity) return -9;
    const int error = snapshot_io_vector(me, frame);
    if (error) return error;
    const auto *iov = static_cast<const IoVec *>(me->io_iov);
    uint64_t done = linux_xfer_resume(me);
    uint64_t skip = done;
    for (uint64_t i = 0; i < frame[2]; ++i) {
        const IoVec &v = iov[i];
        if (!v.len) continue;
        // Linux calls the scalar writer on the first segment if there
        // is any data. Only advancing past a record skips empty segments.
        if (!iov[0].len) return -22;
        if (skip >= v.len) { skip -= v.len; continue; }
        const int64_t r = eventfd_write_record(me, idx, f, frame, v.base, v.len, done);
        if (r == kFdParked) return r;
        if (r < 0) return done ? static_cast<int64_t>(done) : r;
        done += static_cast<uint64_t>(r);
    }
    return static_cast<int64_t>(done);
}

// [Telepath] What a socket carries: a stream of bytes, or whole messages.
enum class Wire : uint8_t { None, UnixStream, UnixPacket, UnixDgram, Tcp, Dgram /* UDP, ping, raw */, Netlink };
static Wire wire_of(const Genten &f) {
    switch (f.kind) {
    case FdKind::unix_sock: return inc_type(f.sock_idx) == 1 ? Wire::UnixStream : inc_type(f.sock_idx) == 5 ? Wire::UnixPacket : Wire::UnixDgram;
    case FdKind::socket:    return antenna_kind(f.sock_idx) == AntennaKind::tcp ? Wire::Tcp : Wire::Dgram;
    case FdKind::netlink:   return Wire::Netlink;
    default:                return Wire::None;
    }
}
static bool is_stream(Wire w) { return w == Wire::UnixStream || w == Wire::Tcp; }
static bool is_unix(Wire w) { return w == Wire::UnixStream || w == Wire::UnixPacket || w == Wire::UnixDgram; }
// Is read() of it recvmsg() without the rest, and write() sendmsg()? That is so of all sockets.
static bool is_message_fd(const Genten &f) { return wire_of(f) != Wire::None; }
// read / write / readv / writev on such a socket, and
// sendto / recvfrom / sendmsg / recvmsg on any socket. The result, or
// kFdParked. (Defined with the rest of [Telepath], before the dispatcher.)
static int64_t linux_message_call(Esper *me, uint64_t *frame);

// [SisterRelay] (Defined with the rest of it.) Has everybody been sent away from this
// terminal since it was opened? Then it leads nowhere.
static bool terminal_gone(const Genten &f);
// May `me` read this terminal, or change it? If it sits there, only from the foreground group.
// 0: yes. An errno. kRestart: its group has been sent `sig`; it asks again once that has been seen to.
static int64_t terminal_turn(Esper *me, int tty, int sig);

// A syscall stays on its CPU between PR2 copy and the relay operation.
// Nothing in this scratch area lives across a park.
static uint8_t g_tty_input[kMaxCpus][kRelayRingBytes];

// The most that one try moves on this descriptor: nothing in there holds more.
static uint64_t most_at_once(const Genten &f) {
    switch (f.kind) {
    case FdKind::pipe_read: case FdKind::pipe_write: {
        const uint32_t room = aiwass_room(f.pipe_idx);
        return room != 0 ? room : kPipeRoom; // (0: it is being closed, and the call itself will see that)
    }
    case FdKind::pty_master: case FdKind::pty_slave: return kRelayRingBytes;
    case FdKind::eventfd: case FdKind::timerfd: return 8; // the count
    default: return UINT64_MAX;
    }
}
// How much of its destination a read can reach: only that is looked at, and only there pages are made, as on Linux.
// (Whoever reads no more than this from a file that is growing has read it a moment ago.)
static uint64_t within_reach(const Genten &f, uint64_t len, uint64_t at) {
    uint64_t most = most_at_once(f), size;
    if (f.kind == FdKind::file && f.file.fs != 0 && lateran_handle_size(f.file, &size))
        most = size > at ? size - at : 0;
    return len < most ? len : most;
}

// A file on the disk or in a tmpfs: it is the thing itself that is open, not a name (/proc, /host, a directory).
static bool is_kept_file(const Genten &f) { return f.kind == FdKind::file && f.file.fs != 0; }

// Is it open for this at all? That is asked before anybody looks at the buffer.
static bool open_for(const Genten &f, bool write) {
    switch (f.kind) {
    case FdKind::pipe_read:  return !write || f.pipe_both; // (a FIFO opened for both)
    case FdKind::pipe_write: return write;
    case FdKind::file:       return write ? f.writable : f.is_dir || !f.unreadable;
    default:                 return write ? !f.unwritable : !f.unreadable;
    }
}

// [JohannsPen] Something has been written to `f`. With O_DSYNC (O_SYNC has that in it) the call comes back only when the
// disk has it.
static void keep_written(Esper *me, const Genten &f, bool this_one = false) {
    constexpr uint32_t kDsync = 0x1000;
    this_one |= (__atomic_load_n(&f.flags, __ATOMIC_RELAXED) & kDsync) != 0;
    if (PenTicket in; this_one && lateran_changed(f.file, &in)) me->keeps.until(in);
}

// (`staged`: `buf` is this CPU's g_message_stage, and what is in there is all right. `first`: nothing
// has been written by this call before.)
int64_t fd_write_dispatch(Esper *me, int idx, Genten &f, const char *buf, uint64_t len, uint64_t *frame,
                          bool *hit_limit = nullptr, bool staged = false, bool first = true) {
    if (!open_for(f, true)) return -9;
    if (!staged && out_of_bounds(reinterpret_cast<uint64_t>(buf), len)) return -14;
    if (len > kMostPerCall) len = kMostPerCall;
    if (is_message_fd(f)) return linux_message_call(me, frame); // [Telepath]
    // What this try can take has to be there, and nothing else: a pipe takes a large buffer in pieces.
    // Of a source that ends too early a file takes what there is, a pipe whole pages, all others nothing.
    if (f.kind == FdKind::eventfd && len != 8) return -22; // -EINVAL: one count, neither more nor less
    if (const uint64_t most = most_at_once(f); len > most) len = most;
    if (!staged) {
        const uint64_t good = usable(me, reinterpret_cast<uint64_t>(buf), len, false);
        if (good < len) {
            const bool pipe = f.kind == FdKind::pipe_write || f.kind == FdKind::pipe_read;
            len = f.kind == FdKind::file ? good : pipe ? good & ~uint64_t(4095) : 0;
            if (len == 0) return -14;
        }
    }
    const int s = f.sock_idx;
    switch (f.kind) {
    case FdKind::pipe_write:
    case FdKind::pipe_read: { // [Windowless] (a FIFO opened O_RDWR)
        const int64_t w = linux_pipe_write(idx, f, buf, len, frame);
        if (w > 0 && first) kazakiri_through(f, IN_MODIFY); // (what has no name has no place, either)
        return w;
    }
    case FdKind::file: {
        // [Genten] The position is read, the bytes are written there and it is moved on as one
        // step: the other names of this open file (a dup, a forked child) wait.
        if (const int64_t no = first ? disk_has_room(f.file) : 0; no != 0) return no;
        FilePosGuard position(f);
        const int64_t w = linux_file_write(me, f, buf, len, hit_limit);
        position.release();
        if (w > 0) {
            keep_written(me, f);
            if (first) kazakiri_through(f, IN_MODIFY);
            cgroup_intercept_write(f, buf, len); // cgroup v2 control files
        }
        return w;
    }
    case FdKind::eventfd:
        return eventfd_write_record(me, idx, f, frame, reinterpret_cast<uint64_t>(buf), len, 0);
    case FdKind::pty_master:
    case FdKind::pty_slave: {
        // A pty takes what fits; when nothing fits a blocking write waits for
        // the other side to read (it used to return 0 -- "wrote nothing" --
        // and the writer came straight back: every program printing faster
        // than its terminal was read spun on write()), a non-blocking one is
        // told EAGAIN. The second look before sleeping asks what the write
        // asks (sr_*_write_ready); the reader tells this side when it makes
        // room in a full ring, and so does the other side closing.
        const bool master = f.kind == FdKind::pty_master;
        // `stty tostop`: a job in the background does not print, either.
        if (!master && (sr_modes(s) & kTOSTOP) != 0 && !terminal_gone(f)) {
            if (const int64_t turn = terminal_turn(me, s, 22 /*SIGTTOU*/); turn != 0) return turn;
        }
        for (;;) {
            if (!master && terminal_gone(f)) return -5; // -EIO
            uint8_t *own = g_tty_input[arch::this_cpu_id()];
            const uint8_t *bytes = staged ? reinterpret_cast<const uint8_t *>(buf) : own;
            const uint32_t size = len < kRelayRingBytes ? static_cast<uint32_t>(len) : kRelayRingBytes;
            if (!staged && size && !pr2_copy_from_user(me, reinterpret_cast<uint64_t>(buf), own, size))
                return -14;
            const int64_t sent = master ? sr_master_write(s, bytes, size) : sr_slave_write(s, bytes, size);
            if (sent != -11 || f.nonblock()) return sent;
            if (ipc_park_unless_ready(idx, rest_for(master ? Thing::master : Thing::slave, s, kHearOut | kHearEnd), frame,
                                      master ? sr_master_write_ready : sr_slave_write_ready))
                return kFdParked;
        }
    }
    default:                return -22;                       // -EINVAL: nothing can be written to one of these
    }
}

// ---- [Windowless] open() of a FIFO (Linux fifo_open) ------------------------
// A FIFO is opened by taking an end of its pipe (windowless_open) and then,
// unless O_NONBLOCK says otherwise, waiting for the other side:
//   O_RDONLY            waits until a writer has it open -- or has had it open
//                       since the wait began (it may have written and left);
//   O_WRONLY            waits for a reader the same way;
//   O_RDONLY|O_NONBLOCK opens at once; poll() then reports no hang-up until a
//                       writer has come and gone (Genten::pipe_seen);
//   O_WRONLY|O_NONBLOCK without a reader is ENXIO;
//   O_RDWR              opens at once: the descriptor is its own partner.
// The opener waits WITH its end in hand: the other side's open() sees a
// partner and goes through, which is what lets the two meet. The end is an open
// file without a number that the call keeps while it sleeps (linux_file_keep()),
// so a signal that ends the open(), or the task dying, gives it back, and the
// replayed svc picks it up again (linux_file_kept(), at the top of openat)
// instead of opening the FIFO a second time.
struct FifoWait {
    bool reader = false;
    uint32_t seen = 0;
};
// What the sleeper on this CPU waits for; set just before the probe runs
// (system calls do not migrate, and the probe runs inside the same call).
static FifoWait g_fifo_wait[kMaxCpus];

static bool fifo_partner_came(int pipe, bool reader, uint32_t seen) {
    return aiwass_refs(pipe, /*write_end=*/reader) != 0 ||
           aiwass_opens(pipe, /*write_end=*/reader) != seen;
}
// The second look of an open() about to sleep (under g_esper_lock).
static bool fifo_wait_over(int pipe) {
    const FifoWait &w = g_fifo_wait[arch::this_cpu_id() % kMaxCpus];
    return fifo_partner_came(pipe, w.reader, w.seen);
}

// The call keeps `f`, an end already taken (f.pipe_seen: the partner's open count when it
// was). Waits for the partner as the flags say, then gives it the number that has been set
// aside for it. Returns that, -errno, or kFdParked.
static int64_t linux_fifo_wait(Esper *me, uint64_t *frame, Genten &f, uint32_t flags) {
    const int idx = esper_running_index();
    const int pipe = f.pipe_idx;
    const bool reader = f.kind == FdKind::pipe_read;
    bool before_any_writer = false;
    while (!f.pipe_both && !fifo_partner_came(pipe, reader, f.pipe_seen)) {
        if (f.nonblock()) {
            if (!reader) return -6; // -ENXIO: nobody is reading
            before_any_writer = true;
            break;
        }
        FifoWait &w = g_fifo_wait[arch::this_cpu_id() % kMaxCpus];
        w.reader = reader;
        w.seen = f.pipe_seen;
        if (ipc_park_unless_ready(idx, rest_for(Thing::pipe, pipe, kHearOpen), frame, fifo_wait_over))
            return kFdParked;
    }
    f.pipe_seen = before_any_writer ? aiwass_opens(pipe, /*write_end=*/true) : 0;
    const int fd = linux_lead(me, genten_hold(&f), (flags & kOpenCloexec) != 0); // (its number has been set aside since the call began)
    kazakiri_through(f, IN_OPEN);
    return fd;
}

// (`file`: the FIFO's, with a pin that this takes over.)
static int64_t linux_fifo_begin(Esper *me, uint64_t *frame, const LateranHandle &file, const Place &at, uint32_t flags) {
    const uint32_t acc = flags & 0x3u;
    const bool rd = acc != 1, wr = acc != 0;
    const int pipe = windowless_open(file, rd, wr, linux_pipe_maker(me)); // (it owns the pin now)
    if (pipe < 0) return pipe;
    Genten end;
    end.kind = rd ? FdKind::pipe_read : FdKind::pipe_write;
    end.pipe_both = rd && wr;
    end.pipe_idx = pipe;
    end.writable = wr;
    end.place = at;
    genten_opened(end, flags);
    {
        LateranSection section;
        mount_use(at.mount, end.counts(), true);
    }
    end.pipe_seen = aiwass_opens(pipe, /*write_end=*/rd); // what this open() waits to see move
    int64_t no = 0;
    Genten *const f = linux_opened(me, end, &no);
    if (f == nullptr) return no;
    linux_file_keep(me, f);
    // Whoever waits for this end -- an open() on the other side, a poll() --
    // looks again.
    (void)item_ring(Thing::pipe, pipe, kHearOpen | kHearIn | kHearOut);
    return linux_fifo_wait(me, frame, *f, flags);
}
static int64_t linux_fifo_open(Esper *me, uint64_t *frame, Route &way, const Found &found, uint32_t flags, LateranSection &section) {
    if ((flags & 0x3u) == 3) return -22; // -EINVAL
    if (!lateran_handle_dup(found.st.handle)) return -12;
    section.leave();
    way.drop();
    return linux_fifo_begin(me, frame, found.st.handle, found.place, flags);
}

// [Accelerator] Does a write on this descriptor go on until everything is
// written? A blocking pipe, and a blocking pty (and a blocking stream socket: linux_send_message()).
// Everything else takes what it takes: a regular
// file's short write means the disk is full, a datagram is one message.
static bool linux_fd_writes_all(const Genten &f) {
    if (f.nonblock()) return false;
    switch (f.kind) {
    case FdKind::pipe_write: return true;
    case FdKind::pipe_read:  return f.pipe_both; // [Windowless] a FIFO opened O_RDWR
    case FdKind::pty_master:
    case FdKind::pty_slave:  return true; // Linux n_tty_write
    default:                 return false;
    }
}

// [Accelerator] write() of one buffer: fd_write_dispatch -- one
// attempt, which sleeps only when nothing at all fits -- repeated until the
// whole buffer is written, for the descriptors where a blocking write means
// that (linux_fd_writes_all). The count so far is noted before every attempt:
// when the attempt sleeps the svc is replayed, and the replay starts here
// again with that count (linux_xfer_resume).
// Once part is written an error ends the call with the count (the error is
// the next call's); a PIPE that lost its reader raises SIGPIPE all the same
// (Linux pipe_write), a socket does not (unix_stream_sendmsg, tcp_sendmsg).
// Returns the call's result, or kFdParked.
static int64_t linux_write_buffer(Esper *me, int idx, Genten &f, const char *buf, uint64_t len, uint64_t *frame, bool *hit_limit) {
    if (is_message_fd(f)) return linux_message_call(me, frame); // [Telepath] (it counts by itself)
    const bool all = linux_fd_writes_all(f);
    uint64_t done = linux_xfer_resume(me);
    if (done > len) done = len;
    int64_t result;
    for (;;) {
        linux_xfer_note(me, done); // a sleep in there replays the call from this count
        const int64_t r = fd_write_dispatch(me, idx, f, buf + done, len - done, frame, hit_limit, /*staged=*/false, /*first=*/done == 0);
        if (r == kFdParked) return kFdParked;
        if (r < 0) {
            if (done == 0) {
                result = r;
            } else {
                if (r == -32 && f.kind == FdKind::pipe_write) me->xfer_sigpipe = true;
                result = static_cast<int64_t>(done);
            }
            break;
        }
        done += static_cast<uint64_t>(r);
        if (!all || r == 0 || done >= len) {
            result = static_cast<int64_t>(done);
            break;
        }
    }
    linux_xfer_end(me);
    return result;
}

// ---- [MovePoint] 座標移動: the memory calls ------------------------------------
// What the caller may ask for is judged here, in the order Linux judges it: a
// program that probes (musl for the size of its main stack, BoringSSL for
// MADV_WIPEONFORK, the JVM for a good place for its heap) draws its conclusions
// from WHICH error comes back. What becomes of the address space is decided in
// personal_reality_v2.cpp, under one hold of the VM lock per operation.

constexpr uint64_t kUserEnd = 0x8000000000ULL; // 1 << 39, the end of a user's addresses

// `len` in whole pages, in bytes. 0 for a length so large that rounding it wraps.
constexpr uint64_t whole_pages(uint64_t len) { return (len + 0xFFF) & ~uint64_t(0xFFF); }

// PROT_* as a mapping keeps it. 0 = nobody may touch it. What can be written or
// executed can be read as well: the CPU has no other kind of page.
static uint8_t vm_prot(uint64_t prot) {
    uint8_t p = (prot & 7) != 0 ? kVmaProtR : 0;
    if ((prot & 2) != 0) p |= kVmaProtW;
    if ((prot & 4) != 0) p |= kVmaProtX;
    return p;
}

static bool may_lock_at_all(const Esper *me) {
    return me->group->rlimits[8 /*RLIMIT_MEMLOCK*/].cur != 0 || (me->cap_eff & (1ULL << 14 /*CAP_IPC_LOCK*/)) != 0;
}

// mmap(addr, len, prot, flags, fd, offset)
static int64_t linux_mmap(Esper *me, const uint64_t *frame) {
    constexpr uint64_t kFixed = 0x10, kAnonymous = 0x20, kGrowsDown = 0x100, kLocked = 0x2000, kNoReserve = 0x4000,
                       kPopulate = 0x8000, kNonBlock = 0x10000, kHugePages = 0x40000, kKeep = 0x100000; // MAP_FIXED_NOREPLACE
    constexpr uint64_t kOldFlags = 0x7F933; // what MAP_SHARED_VALIDATE lets pass
    const uint64_t addr = frame[0], len = frame[1], prot = frame[2], flags = frame[3], offset = frame[5];
    const uint32_t fd = static_cast<uint32_t>(frame[4]);
    const bool anonymous = (flags & kAnonymous) != 0;
    if ((offset & 0xFFF) != 0) return -22;
    ScopedFdLease lease;
    if (!anonymous && !lease.acquire(me, fd)) return -9; // -EBADF
    if ((flags & kHugePages) != 0) return anonymous ? -12 : -22; // there are none; everybody has a second plan
    if (len == 0) return -22;
    const uint64_t size = whole_pages(len);
    if (size == 0) return -12;
    if (offset + size < offset) return -75; // -EOVERFLOW
    const uint64_t type = flags & 0xF; // MAP_SHARED, MAP_PRIVATE, MAP_SHARED_VALIDATE
    const bool shared = type == 1 || type == 3;
    if ((!shared && type != 2) || (anonymous && type == 3)) return -22;
    if ((flags & kLocked) != 0 && !may_lock_at_all(me)) return -1;

    // Private memory that grows downwards is a stack. (No other can: -EINVAL.)
    const bool grows = (flags & kGrowsDown) != 0;
    if (grows && anonymous && shared) return -22;
    Vma what;
    what.kind = grows ? VmaKind::Stack : VmaKind::Anon;
    what.prot = vm_prot(prot);
    if ((flags & kLocked) != 0) what.flags |= kVmaLocked;
    if ((flags & kNoReserve) != 0) what.flags |= kVmaNoReserve;
    if (!anonymous) {
        const Genten &f = *lease.file;
        // How it was opened: asked of the file that is held, not of the number, which
        // another thread may have given to another file by now.
        const uint32_t mode = f.flags & 3; // 0 = read, 1 = write, 2 = both, 3 = neither
        const bool writes = shared && (prot & 2) != 0;
        if (f.name_only()) return -9;                           // O_PATH: a name, no file
        if (type == 3 && (flags & ~kOldFlags) != 0) return -95; // -EOPNOTSUPP
        // A shared mapping writes the FILE, so the descriptor has to be open for it;
        // and there is no mapping that is not read.
        if ((writes && mode != 2) || mode == 1 || mode == 3) return -13; // -EACCES
        if (shared && mode == 0) what.flags |= kVmaNoWrite; // nor will mprotect() make it so
        what.file = lease.file; // the mapping holds on to it: the descriptor may be closed
        if (f.kind == FdKind::devzero) {
            // Memory full of zeros, by its old name. (Shared, it is what MAP_ANONYMOUS gives: no file at all.)
            what.file_off = offset;
            if (shared) what.file = nullptr;
        } else if (f.kind == FdKind::devfb) {
            uint64_t pa = 0;
            uint32_t height = 0, stride = 0;
            if (!drivers::ramfb_info(&pa, nullptr, &height, &stride)) return -19;
            const uint64_t bytes = whole_pages(static_cast<uint64_t>(height) * stride);
            if (offset > bytes || size > bytes - offset) return -22;
            what.kind = VmaKind::Device;
            what.file_off = pa + offset;
            // There is no private copy of the screen here: a store would show on it.
            if (!shared && (prot & 2) != 0) return -22;
            if (!shared) what.flags |= kVmaNoWrite;
        } else if (f.kind == FdKind::file && !f.is_dir && !linux_file_in_proc(f)) {
            if (offset + size > static_cast<uint64_t>(INT64_MAX)) return -75;
            // Of the file there is one copy in memory, which all who map it have in
            // common (shahon.hpp). It is the file the DESCRIPTOR has open, which may
            // have been renamed or have no name left.
            what.kind = shared ? VmaKind::FileShared : VmaKind::File;
            what.file_off = offset;
            if ((mount_of(f.place.mount).flags & kMountNoExec) != 0) {
                if ((prot & 4) != 0) return -1; // -EPERM
                what.flags |= kVmaNoExec;
            }
            if (f.file.fs != 0) {
                what.object = shahon_of(f.file);
                if (what.object == nullptr) return -12;
            } else {
                if (shared && mode != 0) return -22; // no way back into the file (what Linux says of 9p)
                int64_t error = -12;
                char room[kLateranPath];
                {
                    LateranSection section;
                    if (!linux_file_place(f, room)) return -2;
                }
                what.object = file_snapshot(me, room, &error);
                if (what.object == nullptr) return error;
            }
        } else {
            return -19; // -ENODEV: a directory, a pipe, a socket, a terminal...
        }
        if (grows) {
            shahon_drop(what.object);
            pr2_settle();
            return -22;
        }
    }
    if ((prot & 1) != 0 && (me->persona & kReadImpliesExec) != 0 && (what.flags & kVmaNoExec) == 0) what.prot |= kVmaProtX;
    const MapHow how = (flags & kKeep) != 0    ? MapHow::keep
                       : (flags & kFixed) != 0 ? MapHow::fixed
                       : addr != 0             ? MapHow::hint
                                               : MapHow::anywhere;
    if (shared && what.kind == VmaKind::Anon) { // memory that stays shared across fork()
        what.kind = VmaKind::Shared;
        what.object = shahon_memory(size >> 12);
        if (what.object == nullptr) return -12;
    }
    const int64_t at = pr2_map(me, addr, size, how, what);
    shahon_drop(what.object); // the mapping has a reference of its own
    pr2_settle();
    // MAP_POPULATE and locked memory: the first pages are there at once, without a
    // fault for each. The rest comes like any other.
    if (at >= 0 && ((flags & (kPopulate | kNonBlock)) == kPopulate || (flags & kLocked) != 0 || me->mm->lock_future == 1))
        pr2_populate(me, static_cast<uint64_t>(at), static_cast<uint64_t>(at) + size, 512);
    return at;
}

// munmap(addr, len): holes are fine, and what is mapped partly goes partly.
static int64_t linux_munmap(Esper *me, uint64_t at, uint64_t len) {
    if ((at & 0xFFF) != 0 || len == 0 || at > kUserEnd || len > kUserEnd - at) return -22;
    return pr2_unmap(me, at, whole_pages(len));
}

// mremap(addr, old_len, new_len, flags, new_addr)
static int64_t linux_mremap(Esper *me, const uint64_t *frame) {
    constexpr uint64_t kMayMove = 1, kFixed = 2, kDontUnmap = 4;
    const uint64_t flags = frame[3], new_len = whole_pages(frame[2]);
    if ((flags & ~(kMayMove | kFixed | kDontUnmap)) != 0) return -22;
    if ((flags & (kFixed | kDontUnmap)) != 0 && (flags & kMayMove) == 0) return -22;
    if ((flags & kDontUnmap) != 0 && frame[1] != frame[2]) return -22;
    if ((frame[0] & 0xFFF) != 0 || new_len == 0) return -22;
    return pr2_remap(me, frame[0], whole_pages(frame[1]), new_len, static_cast<uint32_t>(flags), frame[4]);
}

static int64_t linux_mprotect(Esper *me, uint64_t at, uint64_t len, uint64_t prot) {
    constexpr uint64_t kGrowsDown = 0x01000000, kGrowsUp = 0x02000000, kKnown = 0xF; // read, write, execute, PROT_SEM
    const bool down = (prot & kGrowsDown) != 0, up = (prot & kGrowsUp) != 0;
    if ((down && up) || (at & 0xFFF) != 0) return -22;
    if (len == 0) return 0;
    const uint64_t end = at + whole_pages(len);
    if (end <= at) return -12;
    if ((prot & ~(kGrowsDown | kGrowsUp | kKnown)) != 0) return -22;
    if (up) { // no mapping here grows upwards
        Vma there;
        return pr2_mapping_at(me, at, &there) ? -22 : -12;
    }
    const bool also = (prot & 1) != 0 && (me->persona & kReadImpliesExec) != 0;
    return pr2_protect(me, at, end, also ? vm_prot(prot) | kVmaProtMayX : vm_prot(prot), down);
}

// Which advice there is depends on how a kernel was built; this one has neither
// huge pages nor page merging. An unknown one must not be answered with "done":
// BoringSSL asks for -1 to find out whether the answers mean anything, and then
// relies on MADV_WIPEONFORK.
static int64_t linux_madvise(Esper *me, uint64_t at, uint64_t len, uint32_t advice) {
    constexpr uint32_t kKnown = 0x1Fu | 0xF00u | 0x3F0000u | 1u << 24; // 0-4, 8-11, 16-21, 24
    if (advice > 31 || (kKnown >> advice & 1u) == 0 || (at & 0xFFF) != 0) return -22;
    const uint64_t end = at + whole_pages(len);
    if ((len != 0 && whole_pages(len) == 0) || end < at) return -22;
    return end == at ? 0 : pr2_advise(me, at, end, static_cast<int>(advice));
}

// Two calls may have to look at, or bring in, more than can be done while
// interrupts and the other CPUs wait. They do a part of it, note how far they came
// ([Accelerator], usermode.cpp) and are made again from their svc.

// mincore(addr, len, vec)
static void linux_mincore(Esper *me, uint64_t *frame) {
    const uint64_t at = frame[0], len = frame[1], vec = frame[2];
    const uint64_t pages = (len >> 12) + ((len & 0xFFF) != 0 ? 1 : 0);
    int64_t r = 0;
    if ((at & 0xFFF) != 0) r = -22;
    else if (at > kUserEnd || len > kUserEnd - at) r = -12;
    else if (vec > kUserEnd || pages > kUserEnd - vec) r = -14;
    uint64_t done = linux_xfer_resume(me);
    for (uint32_t round = 0; r == 0 && done < pages; ++round) {
        if (round == 32) {
            linux_xfer_note(me, done);
            call_goes_on(*me);
            return;
        }
        uint8_t there[512];
        const uint64_t n = pages - done < sizeof(there) ? pages - done : sizeof(there);
        const uint64_t from = at + (done << 12);
        r = pr2_resident(me, from, from + (n << 12), there);
        if (!pr2_copy_to_user(me, vec + done, there, n)) r = -14;
        done += n;
    }
    linux_xfer_end(me);
    frame[0] = static_cast<uint64_t>(r);
}

// mlock(addr, len), mlock2(addr, len, flags), mlockall(flags)
static void linux_mlock(Esper *me, uint64_t *frame) {
    const bool all = frame[8] == 230;
    const uint32_t flags = static_cast<uint32_t>(all ? frame[0] : frame[8] == 284 ? frame[2] : 0);
    constexpr uint32_t kCurrent = 1, kFuture = 2, kOnTouch = 4; // mlockall's; mlock2 has MLOCK_ONFAULT = 1
    const bool on_touch = (flags & (all ? kOnTouch : 1u)) != 0; // locked, but not brought in
    const uint64_t lo = all ? 0 : frame[0] & ~uint64_t(0xFFF);
    const uint64_t hi = all ? kUserEnd : lo + whole_pages(frame[1] + (frame[0] & 0xFFF));
    uint64_t at = linux_xfer_resume(me);
    if (at == 0) { // the call itself, not a repetition
        int64_t r;
        if (all ? flags == 0 || flags == kOnTouch || flags > (kCurrent | kFuture | kOnTouch) : flags > 1) r = -22;
        else if (!may_lock_at_all(me)) r = -1;
        else if (all) r = pr2_lock_all(me, (flags & kCurrent) != 0, (flags & kFuture) == 0 ? 0 : on_touch ? 2 : 1);
        else r = hi < lo ? -22 : pr2_lock(me, lo, hi, true);
        if (r != 0 || on_touch || (all && (flags & kCurrent) == 0)) {
            frame[0] = static_cast<uint64_t>(r);
            return;
        }
        at = lo;
    }
    const int64_t reached = pr2_populate(me, at, hi, 512);
    if (reached >= 0 && static_cast<uint64_t>(reached) < hi) {
        linux_xfer_note(me, static_cast<uint64_t>(reached));
        call_goes_on(*me);
        return;
    }
    linux_xfer_end(me);
    frame[0] = reached < 0 && !all ? static_cast<uint64_t>(-11) : 0; // -EAGAIN: it is locked, but not all there
}

// ---- [Group] who somebody is, and what belongs to a process ----

// The PROCESS that is its father's, the same in every thread. 0: there is none, or it is not to be seen from there.
static uint32_t linux_getppid(const Esper *me) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *const father = me->group->father;
    const uint32_t n = father != nullptr ? number_seen(father->group->number, me) : 0;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return n;
}
// getpgid(), getsid()
static int64_t linux_group_of(const Esper *me, int32_t pid, bool session) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *const t = pid == 0 ? me : esper_meant_locked(me, pid);
    const int64_t n = t == nullptr ? -3 : int64_t{number_seen(session ? t->group->session : t->group->pgrp, me)}; // -ESRCH
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return n;
}
// The caller, or a child of it that has not started a program yet, moves to the group `pgid` of its
// session, or becomes the leader of one. (Linux sys_setpgid())
static int64_t linux_setpgid(Esper *me, int32_t pid, int32_t pgid) {
    if (pgid < 0) return -22;
    int64_t r = 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Group &mine = *me->group;
    Esper *const t = pid == 0 ? mine.leader : esper_meant_locked(me, pid);
    Group *const g = t != nullptr ? t->group : nullptr;
    if (g == nullptr) r = -3;                        // -ESRCH
    else if (!esper_is_group_leader(*t)) r = -22;    // a thread's number
    else if (g->father != nullptr && g->father->group == &mine) {
        if (g->session != mine.session) r = -1;      // -EPERM
        else if (g->has_run) r = -13;                // -EACCES
    } else if (g != &mine) {
        r = -3;
    }
    if (r == 0 && g->session == g->number) r = -1; // the leader of a session stays where it is
    if (r == 0) {
        Number *const to = pgid == 0 ? g->number : number_meant_locked(me, pgid);
        if (to == nullptr || (to != g->number && (to->group.first == nullptr || to->group.first->session != mine.session))) r = -1;
        else group_moves_locked(*g, *to, *g->session);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return r;
}
// The caller begins a new session, with a group of its own in it and without a terminal. Not while
// there is a group with its number (its own, or one it has left): that would be in two sessions
// then. (Linux ksys_setsid())
static int64_t linux_setsid(Esper *me) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Group &g = *me->group;
    const bool taken = g.session == g.number || g.number->group.first != nullptr;
    if (!taken) {
        group_moves_locked(g, *g.number, *g.number);
        g.no_terminal = false;
    }
    const int64_t n = taken ? -1 : int64_t{number_seen(g.number, me)}; // -EPERM
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return n;
}

// setpriority() with a new `nice`, getpriority() without: 0 or 20 - nice, or an errno
// (Linux set_one_prio()).
static int64_t linux_priority(Esper *me, uint32_t which, uint32_t who, const int32_t *nice) {
    if (me == nullptr || which > 2) return -22; // PRIO_PROCESS, PRIO_PGRP, PRIO_USER
    const bool powerful = ((me->cap_eff >> kCapSysNice) & 1u) != 0;
    int64_t r = -3; // -ESRCH: nobody is meant
    const auto one = [&](Esper &e) {
        if (nice == nullptr) {
            if (r < 20 - e.turn.nice) r = 20 - e.turn.nice;
        } else if (!powerful && me->euid != e.uid && me->euid != e.euid) {
            r = -1; // -EPERM
        } else if (!powerful && *nice < e.turn.nice && 20 - *nice > static_cast<int64_t>(e.group->rlimits[13 /*RLIMIT_NICE*/].cur)) {
            r = -13; // -EACCES
        } else {
            TurnWish wish(e.turn);
            wish.nice = static_cast<int8_t>(*nice);
            esper_wishes_locked(e, wish);
            if (r == -3) r = 0;
        }
    };
    uint32_t uid = me->uid;
    if (which == 2 && who != 0 && !linux_id_meant(me, who, false, &uid)) return r;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (which == 0) {
        if (Esper *const e = who == 0 ? me : esper_meant_locked(me, who); e != nullptr) one(*e);
    } else if (which == 1) {
        const Number *const n = who == 0 ? me->group->pgrp : number_meant_locked(me, who);
        for (const Group *g = n != nullptr ? n->group.first : nullptr; g != nullptr; g = g->in_pgrp.after)
            for (Esper *e = g->tasks.first; e != nullptr; e = e->in_group.after) one(*e);
    } else {
        for (Esper *e = esper_next_locked(0); e != nullptr; e = esper_next_locked(e->slot + 1))
            if (e->state != EsperState::making && e->uid == uid && number_seen(e->number, me) != 0) one(*e);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return r;
}

// `pid` 0 is the caller. `set`: `wish` is to be the new one; *had is what it was. (Linux do_prlimit())
static int64_t linux_rlimit(Esper *me, uint64_t pid, uint64_t resource, bool set, const Rlim &wish, Rlim *had) {
    const bool powerful = (me->cap_eff & (1ULL << 24 /*CAP_SYS_RESOURCE*/)) != 0;
    int64_t r = 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *const t = pid == 0 ? me : esper_meant_locked(me, static_cast<int64_t>(pid));
    if (t == nullptr) {
        r = -3; // -ESRCH
    } else if (t != me && !powerful &&
               !(me->uid == t->uid && me->uid == t->euid && me->uid == t->suid &&
                 me->gid == t->gid && me->gid == t->egid && me->gid == t->sgid)) {
        r = -1;
    } else if (resource >= kRlimits) {
        r = -22;
    } else {
        Rlim &limit = t->group->rlimits[resource];
        *had = limit;
        if (set && wish.cur > wish.max) r = -22;
        else if (set && resource == 7 /*RLIMIT_NOFILE*/ && wish.max > kFilesMost) r = -1; // (more than a table can have)
        else if (set && wish.max > had->max && !powerful) r = -1; // the upper limit only goes down
        if (set && r == 0) {
            limit = wish;
            if (resource == 0 /*RLIMIT_CPU*/) group_measured_locked(*t->group);
        }
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return r;
}

// What the caller's process has used, its children that it has waited for, or its thread.
enum class Whose { process, children, thread };
static Usage linux_usage(const Esper *me, Whose whose) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Usage u = whose == Whose::children ? me->group->waited : scan_process_locked(*me->group);
    if (whose == Whose::thread) {
        const uint64_t most = u.max_rss; // (the memory is the process's)
        u = scan_thread_locked(*me);
        u.max_rss = most;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return u;
}

// The clocks that show CPU time (Linux kernel/time/posix-cpu-timers.c): 2 and 3 are the
// caller's process and thread. A negative number names somebody's: ~pid from bit 3 on, bit 2
// for a thread (of the own process only), and what counts in the lowest two (1: without the
// kernel's time). `reading`: a thread may find its process under its own number.
static bool cpu_clock(const Esper *me, int32_t id, bool reading, CpuClock *out) {
    if (id == 2 || id == 3) {
        *out = {NumberRef(id == 2 ? me->group->number : me->number), id == 3, false};
        return true;
    }
    if (id >= 0 || (id & 3) == 3) return false;
    const bool thread = (id & 4) != 0;
    const uint32_t pid = static_cast<uint32_t>(~(id >> 3));
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *t = pid == 0 ? me : esper_meant_locked(me, pid);
    const bool good = t != nullptr && (thread ? t->group == me->group : pid == 0 || esper_is_group_leader(*t) || (reading && t == me));
    if (good) *out = {NumberRef(thread ? t->number : t->group->number), thread, (id & 3) == 1};
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return good;
}
static bool is_cpu_clock(int32_t id) { return id < 0 || id == 2 || id == 3; }

// (Goalkeeper asks, without its lock)
int linux_net_ns_of(bool fd, uint32_t value) {
    Esper *me = cur_esper();
    if (me == nullptr) return -3; // -ESRCH
    if (fd) {
        ScopedFdLease lease;
        if (!lease.acquire(me, value)) return -9;
        return lease.file->kind == FdKind::nsfd && lease.file->pipe_idx == kNsNet ? lease.file->sock_idx : -22;
    }
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *t = esper_meant_locked(me, value);
    const int ns = t != nullptr ? t->net_ns : -3;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return ns;
}

static bool timerfd_readable(int tid) { return timerfd_is_expired(tid); }
static bool signalfd_readable(int sid) {
    Esper *e = esper_at(static_cast<uint32_t>(esper_running_index()));
    uint64_t mask = 0;
    return e != nullptr && signalfd_get_mask(sid, &mask) && (signals_waiting(e) & mask) != 0;
}
static bool eventfd_readable(int eid) {
    return eventfd_is_readable(eid);
}
// eventfd and timerfd readv transfer exactly one 64-bit value.
static bool is_counter_fd(FdKind kind) {
    return kind == FdKind::eventfd || kind == FdKind::timerfd;
}
// Counter and canonical TTY reads consume a single record across iovecs.
// Return the checked prefix even when an inaccessible segment follows.
static bool writable_record(Esper *me, const IoVec *iov, uint64_t count,
                            uint64_t size, uint64_t &checked, uint64_t first_offset = 0) {
    checked = 0;
    for (uint64_t i = 0; i < count && checked < size; ++i) {
        const uint64_t start = i ? 0 : first_offset;
        const uint64_t len = iov[i].len - start;
        const uint64_t part = len < size - checked ? len : size - checked;
        if (!part) continue;
        if (iov[i].base > UINT64_MAX - start ||
            !ensure_user_write(me, iov[i].base + start, part)) return false;
        checked += part;
    }
    return true;
}

static int64_t copy_record(Esper *me, const IoVec *iov, uint64_t count,
                           const uint8_t *bytes, uint64_t size, uint64_t first_offset = 0) {
    uint64_t off = 0;
    for (uint64_t i = 0; i < count && off < size; ++i) {
        const uint64_t start = i ? 0 : first_offset;
        const uint64_t len = iov[i].len - start;
        const uint64_t part = len < size - off ? len : size - off;
        if (!part) continue;
        if (!pr2_copy_to_user(me, iov[i].base + start, bytes + off, part))
            return off ? static_cast<int64_t>(off) : -14;
        off += part;
    }
    return static_cast<int64_t>(off);
}

// Validate the entire eight-byte destination before changing the counter.
// On replay the descriptors are stable but permissions may have changed.
static int64_t read_counter_record(Esper *me, int idx, const Genten &f,
                                   uint64_t *frame, const IoVec *iov,
                                   uint64_t count, bool may_wait) {
    uint64_t value = 0;
    uint64_t checked;
    if (!writable_record(me, iov, count, sizeof value, checked)) return -14;
    if (!checked && linux_call_meant(frame) == 65) return 0;
    if (checked != sizeof value) return -22;
    const int slot = f.sock_idx;
    const bool timer = f.kind == FdKind::timerfd;
    for (;;) {
        if (timer) {
            const int result = timerfd_read_value(slot, &value);
            if (result == 8) break;
            if (result != -11) return result;
        } else {
            if (!eventfd_read_value(slot, &value)) return -9;
            if (value) break;
        }
        if (f.nonblock() || !may_wait) return -11;
        if (timer && !me->io_wait.identity) linux_begin_io_wait(me, f);
        if (ipc_park_unless_ready(idx, rest_for(timer ? Thing::timerfd : Thing::eventfd, slot, kHearIn), frame,
                                  timer ? timerfd_readable : eventfd_readable))
            return kFdParked;
    }
    if (!timer) (void)item_ring(Thing::eventfd, slot, kHearOut);
    const auto *bytes = reinterpret_cast<const uint8_t *>(&value);
    return copy_record(me, iov, count, bytes, sizeof value) == 8 ? 8 : -14;
}
static bool inotify_readable(int iid) {
    return kazakiri_has(iid);
}
static bool pty_master_readable(int s) { return (sr_poll_master(s) & 0x1u) != 0; }
static bool key_has_come(int) { return imaginary_number_district::evdev_poll(); }
static uint64_t pty_deadline(uint8_t tenths) {
    return linux_relative_counter_deadline(read_cntpct(), tenths / 10,
                                           (tenths % 10) * 100000000ULL);
}

// A sleeping reader of a terminal: something has come, or everybody has been sent away.
static bool terminal_has_news(int tty) {
    const int idx = esper_running_index();
    const Esper *me = idx >= 0 ? esper_at(static_cast<uint32_t>(idx)) : nullptr;
    return sr_slave_has_input(tty) || (me != nullptr && me->io_wait.era != 0 && me->io_wait.era != sr_era(tty));
}

static int64_t pty_slave_read(Esper *me, int idx, const Genten &f, uint64_t *frame) {
    const bool vector = linux_call_meant(frame) == 65;
    uint64_t count = vector ? frame[2] : 1;
    uint64_t done = linux_xfer_resume(me);
    uint64_t skip = done;
    const int relay = f.sock_idx;
    auto &w = me->io_wait;
    if (terminal_gone(f)) return static_cast<int64_t>(done); // nothing more will come
    // What is typed is for the job in the foreground. Another that reads is stopped until
    // it is its turn (SIGTTIN). Asked once for a call, as in Linux, and after every stop.
    if (!w.my_turn) {
        // (It has been stopped, and goes on: what it has been sent meanwhile comes first. That can be a SIGTERM,
        // and this would stop it again.)
        if (me->svc.begun && called_away(*me)) return call_cut_short(*me, frame);
        const int64_t turn = terminal_turn(me, relay, 21 /*SIGTTIN*/);
        if (turn != 0) return done ? static_cast<int64_t>(done) : turn;
    }
    if (!w.identity) {
        uint8_t settings[kRelayTermiosBytes];
        if (!sr_get_termios(relay, settings, sizeof settings)) return -9;
        linux_begin_io_wait(me, f);
        w.terminal = true;
        w.era = f.era;
        const bool canonical = (settings[12] & kICANON) != 0;
        w.minimum = canonical ? 1 : settings[17 + 6];
        w.tenths = canonical ? 0 : settings[17 + 5];
        // VMIN == 0 starts one timer on entry. With VMIN > 0 the first
        // byte can take arbitrarily long; only later gaps have a limit.
        if (!w.minimum && w.tenths) w.deadline = pty_deadline(w.tenths);
    }
    if (!w.terminal || w.identity != f.identity)
        return done ? static_cast<int64_t>(done) : -9;
    w.my_turn = true;
    // Snapshot the bounded iovec array once, before consuming any input.
    // A concurrent edit or unmap cannot redirect later bytes on replay.
    // Destination permissions, in contrast, must be checked every time.
    if (vector) {
        const int error = snapshot_io_vector(me, frame);
        if (error) return error;
    }
    const IoVec scalar{frame[1], frame[2]};
    const IoVec *iov = vector ? static_cast<const IoVec *>(me->io_iov) : &scalar;
    while (true) {
        while (count && skip >= iov->len) {
            skip -= iov->len;
            ++iov;
            --count;
        }
        if (!count) return done;

        // Peek, check the exact prefix outside the ring lock, then take
        // one record atomically into the existing per-CPU scratch space.
        // Another reader may have taken it in the meantime. Retry only
        // when the new record needs a strictly larger checked prefix.
        uint8_t *bytes = g_tty_input[arch::this_cpu_id()];
        uint32_t cap = 0;
        bool expand = true, finished = false;
        int64_t n;
        for (;;) {
            uint32_t need = 0;
            n = sr_slave_try_read(relay, bytes, cap, &finished, expand ? &need : nullptr);
            if (!need) break;
            uint64_t checked;
            writable_record(me, iov, count, need, checked, skip);
            if (!checked) return done ? static_cast<int64_t>(done) : -14;
            cap = static_cast<uint32_t>(checked);
            expand = cap == need;
        }
        if (n < 0) return done ? static_cast<int64_t>(done) : n;
        if (n > 0) {
            const int64_t copied = copy_record(me, iov, count, bytes, n, skip);
            if (copied < 0) return done ? static_cast<int64_t>(done) : copied;
            done += copied;
            skip += copied;
            if (finished || copied != n || !expand || done >= w.minimum || f.nonblock()) return done;
            if (w.tenths) w.deadline = pty_deadline(w.tenths);
            continue;
        }
        if (finished || (!w.minimum && !w.tenths)) return done;
        if (f.nonblock()) return done ? static_cast<int64_t>(done) : -11;
        if (w.deadline && read_cntpct() >= w.deadline) return done;
        linux_xfer_note(me, done);
        // Recheck for a committed line, one raw byte, or hangup.
        if (ipc_park_unless_ready(idx, rest_for(Thing::slave, relay, kHearIn | kHearEnd), frame, terminal_has_news))
            return kFdParked;
    }
}

int64_t fd_read_dispatch(Esper *me, int idx, Genten &f, char *buf, uint64_t len, uint64_t *frame, bool may_wait = true) {
    if (!open_for(f, false)) return -9;
    if (out_of_bounds(reinterpret_cast<uint64_t>(buf), len)) return -14;
    if (len > kMostPerCall) len = kMostPerCall;
    // [Telepath] Nothing asked of a socket is nothing, connected or not (Linux
    // sock_read_iter). Only what a message reaches of the buffer has to be there.
    if (len == 0 && wire_of(f) != Wire::None) return 0;
    if (is_message_fd(f)) return linux_message_call(me, frame);
    // A slave checks only the part of this destination reached by the next
    // line or raw batch, a file what it has left, a pipe what is in it; a signalfd copies
    // out itself. Of a destination that ends too early the rest use what there is, but for
    // the counters, whose eight bytes stay together.
    if (f.kind != FdKind::pty_slave && f.kind != FdKind::file && f.kind != FdKind::signalfd && f.kind != FdKind::pipe_read) {
        len = within_reach(f, len, 0);
        const uint64_t good = usable(me, reinterpret_cast<uint64_t>(buf), len, true);
        if (good < len && (good == 0 || is_counter_fd(f.kind))) return static_cast<int64_t>(linux_xfer_cut_short(me, -14));
        len = good;
    }
    const int s = f.sock_idx;
    switch (f.kind) {
    case FdKind::file: {
        if (f.is_dir) return -21; // -EISDIR: a directory is listed (getdents64), not read
        FilePosGuard position(f); // [Genten] see fd_write_dispatch
        len = within_reach(f, len, f.tell());
        const uint64_t good = usable(me, reinterpret_cast<uint64_t>(buf), len, true);
        if (good == 0 && len != 0) return -14;
        const int64_t n = linux_file_read(f, buf, good);
        position.release();
        if (n > 0 && may_wait) kazakiri_through(f, IN_ACCESS); // (the first piece of a vector may wait)
        return n;
    }
    case FdKind::pipe_read: {
        const int64_t n = linux_pipe_read(idx, f, buf, len, frame);
        if (n > 0 && may_wait) kazakiri_through(f, IN_ACCESS);
        return n;
    }
    case FdKind::signalfd: {
        if (len < 128) return -22; // struct signalfd_siginfo is 128 bytes
        uint64_t total = 0;
        for (;;) {
            alignas(8) uint8_t record[128] = {};
            const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
            uint64_t signal_mask = 0;
            const bool valid = signalfd_get_mask(s, &signal_mask);
            const int sig = valid ? signal_next(me, ~signal_mask) : 0;
            if (SigOrigin from; sig != 0 && signal_take_locked(me, sig, &from)) {
                // signalfd_siginfo: ssi_signo @0, ssi_code @8, ssi_pid @12, ssi_uid @16;
                // a child's status in ssi_status @40, a queued value in ssi_int @44.
                *reinterpret_cast<uint32_t *>(record) = static_cast<uint32_t>(sig);
                *reinterpret_cast<int32_t *>(record + 8) = from.code;
                if (from.code == -2 /*SI_TIMER*/) {
                    // [Jikanwari] a timer: ssi_tid @24 (its id), ssi_overrun @32
                    *reinterpret_cast<int32_t *>(record + 24) = from.pid;
                    *reinterpret_cast<uint32_t *>(record + 32) = from.uid;
                } else if (is_of_a_file(sig, from)) { // ssi_fd @20, ssi_band @28
                    *reinterpret_cast<int32_t *>(record + 20) = static_cast<int32_t>(from.value);
                    *reinterpret_cast<int32_t *>(record + 28) = from.pid;
                    from.value = 0;
                } else {
                    *reinterpret_cast<int32_t *>(record + 12) = from.pid;
                    *reinterpret_cast<uint32_t *>(record + 16) = from.uid;
                }
                if (sig == 17 /*SIGCHLD*/ && from.code > 0) {
                    *reinterpret_cast<int32_t *>(record + 40) = static_cast<int32_t>(from.value);
                } else { // ssi_int @44 and ssi_ptr @48: the two readings of one sigval
                    *reinterpret_cast<int32_t *>(record + 44) = static_cast<int32_t>(from.value);
                    *reinterpret_cast<int64_t *>(record + 48) = from.value;
                }
            }
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            if (!valid) return total != 0 ? static_cast<int64_t>(total) : -9;
            if (sig != 0) {
                if (!pr2_copy_to_user(me, reinterpret_cast<uint64_t>(buf) + total, record, sizeof(record)))
                    return total != 0 ? static_cast<int64_t>(total) : -14;
                total += sizeof(record);
                if (len - total < sizeof(record)) return static_cast<int64_t>(total);
                continue;
            }
            // Once a record was copied, never wait just to fill the buffer.
            if (total != 0) return static_cast<int64_t>(total);
            if (f.nonblock() || !may_wait) return -11;
            if (ipc_park_unless_ready(idx, Rest{bell_of(Thing::signals, me->group->identity), kHearIn, s}, frame, signalfd_readable))
                return kFdParked;
        }
    }
    case FdKind::inotify:
        for (;;) {
            // As many events as there is room for (Linux inotify_read).
            uint8_t event[kKazakiriRecord];
            uint64_t done = 0;
            int64_t r;
            while ((r = kazakiri_take(s, event, len - done)) > 0) {
                if (!pr2_copy_to_user(me, reinterpret_cast<uint64_t>(buf) + done, event, static_cast<uint64_t>(r)))
                    return -14;
                done += static_cast<uint64_t>(r);
            }
            if (done != 0) return static_cast<int64_t>(done);
            if (r != -11) return r; // -EINVAL: no room for even one
            if (f.nonblock() || !may_wait) return -11; // -EAGAIN: there is none
            if (ipc_park_unless_ready(idx, rest_for(Thing::inotify, s, kHearIn), frame, inotify_readable))
                return kFdParked;
        }
    case FdKind::eventfd:
    case FdKind::timerfd: {
        if (len < 8) return -22;
        const IoVec target{reinterpret_cast<uint64_t>(buf), len};
        return read_counter_record(me, idx, f, frame, &target, 1, may_wait);
    }
    case FdKind::pty_master:
        for (;;) {
            bool peer_gone = false;
            const int64_t r = sr_master_try_read(s, reinterpret_cast<uint8_t *>(buf), static_cast<uint32_t>(len), &peer_gone);
            if (r != 0 || len == 0) return r;
            if (peer_gone) return -5; // -EIO, not an end of file: somebody may sit down there again
            if (f.nonblock()) return -11; // -EAGAIN: empty, non-blocking
            if (ipc_park_unless_ready(idx, rest_for(Thing::master, s, kHearIn | kHearEnd), frame, pty_master_readable))
                return kFdParked;
        }
    case FdKind::pty_slave:
        return pty_slave_read(me, idx, f, frame);
    case FdKind::devfb: return 0; // the end, at once
    case FdKind::evdev:
        // What has been typed at the console, as input_event records; it waits for the next one.
        for (;;) {
            if (len < 24) return len == 0 ? 0 : -22; // -EINVAL: no room for even one
            const int n = imaginary_number_district::evdev_read(buf, static_cast<int>(len));
            if (n > 0) return n;
            if (f.nonblock() || !may_wait) return -11;
            if (ipc_park_unless_ready(idx, rest_for(Thing::keys, 0, kHearIn), frame, key_has_come))
                return kFdParked;
        }
    default:
        return -22; // -EINVAL: there is nothing to read in one of these (an epoll, a screen, a namespace)
    }
}

// ---- [SystemScan] RLIMIT_FSIZE -> SIGXFSZ ----------------------------------
// (named for 身体検査 / System Scan: Academy City periodically measures every
// esper against the level they are registered at. RLIMIT_FSIZE is the file-size
// level a process registered through setrlimit; growing a file past it is
// reported with SIGXFSZ.)
//
// It is raised as soon as the call has its answer, -EFBIG, and taken on the way out of it, so
// that the handler runs before the program sees that. The same holds for SIGPIPE (a write to a
// pipe or stream socket that nobody can read any more). It names its own process as the sender
// (Linux send_sig(sig, current, 0)).
static void linux_raise_self(Esper *me, int sig) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const SigOrigin self = signal_from(me, me, 0 /*SI_USER*/);
    (void)fortis931_send_thread_locked(*me, sig, &self);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}
static void linux_raise_sigxfsz(Esper *me) { linux_raise_self(me, 25 /*SIGXFSZ*/); }

// [SystemScan] Linux inode_newsize_ok: GROWING a regular file (truncate /
// ftruncate / fallocate without KEEP_SIZE) beyond RLIMIT_FSIZE fails with
// -EFBIG and raises SIGXFSZ. Unlike the write check this one is strict
// (`new_size > limit`), and shrinking or keeping the size is always allowed.
// cur_size < 0 (file missing / size unknown) skips the check so the caller's
// existing error path still reports what Linux reports first (e.g. ENOENT).
static bool linux_fsize_grow_denied(const Esper *me, int64_t cur_size,
                                    uint64_t new_size) {
    if (me == nullptr || cur_size < 0) return false;
    const uint64_t limit = me->group->rlimits[1 /*RLIMIT_FSIZE*/].cur;
    if (limit == ~uint64_t(0)) return false;
    if (new_size <= static_cast<uint64_t>(cur_size)) return false; // shrink/same: always allowed
    return new_size > limit;
}

// The open file that a call works with, by its first argument. (What was opened with O_PATH is a
// name, and no file: it will not do.) nullptr: -EBADF.
static Genten *file_of(Esper *me, const uint64_t *frame) {
    Genten *const f = linux_file(me, static_cast<uint32_t>(frame[0]));
    return f != nullptr && !f->name_only() ? f : nullptr;
}

// ---- [WalkingChurch] on the way to a file -----------------------------------
// Adding a name to a directory or taking one away (church_names); rename and link ask
// it from inside the file system.
static int64_t dir_change_denied(Esper *me, const char *abs, bool removing) {
    return church_names(visitor(me), abs, removing);
}

// /proc/<pid>/..., /proc/<pid>/task/<tid>/...: what a process has open and in its memory is
// not for everybody (Linux ptrace_may_access()). Is that kept from `me`?
static bool proc_shut(Esper *me, const char *abs) {
    if (me == nullptr || !str_prefix(abs, "/proc/") || ((me->cap_eff >> kCapSysPtrace) & 1u) != 0) return false;
    const char *q = abs + 6;
    uint32_t pid = 0;
    const auto number = [&] {
        const char *from = q;
        for (pid = 0; *q >= '0' && *q <= '9'; ++q) pid = pid * 10 + static_cast<uint32_t>(*q - '0');
        return q != from && *q == '/';
    };
    if (!number()) return false;
    if (str_prefix(q, "/task/")) {
        q += 6;
        if (!number()) return false;
    }
    ++q;
    static const char *const kOwn[] = {"maps", "mem", "smaps", "smaps_rollup", "environ", "auxv", "io", "personality",
                                       "fd", "fdinfo", "exe", "cwd", "root", "ns"};
    bool own = false;
    for (const char *name : kOwn) {
        uint32_t n = 0;
        while (name[n] != 0 && q[n] == name[n]) ++n;
        // (The names in ns/ are the same for all; it is the links that say something.)
        if (name[n] == 0 && (q[n] == '/' || (q[n] == 0 && name[0] != 'n'))) own = true;
    }
    if (!own) return false;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *e = procfs_task_locked(pid);
    const bool shut = e != nullptr && e->group != me->group && !church_may_look(me, e, /*attach=*/false);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return shut;
}

// [KillPoint] What a link of /proc can lead to that is a device, with a node in /dev.
static bool device_kind(FdKind k) {
    return k == FdKind::pty_slave || k == FdKind::pty_master || k == FdKind::devnull || k == FdKind::devzero ||
           k == FdKind::devfull || k == FdKind::devrandom || k == FdKind::devtty || k == FdKind::devfb || k == FdKind::evdev;
}

// church_walk(), and on through /proc's links, which the file system knows nothing of: the way
// goes on at the directory or the file that the link stands for. What has no file at all -- a
// pipe, a socket, a namespace, a device -- comes back in `behind`; without one it is no more
// than something that is no directory. What is in /proc is asked for here, without the file
// system: `section` is left then, and whenever the way came by one of those links it was left
// in between.
static int64_t walks_to(Esper *me, LateranSection &section, Route &way, Last how, Found *found, const Visitor *as, Behind *behind) {
    const Visitor v = as != nullptr ? *as : visitor(me);
    Place opened;         // the way has come to an open file: where that was found
    bool at_file = false;
    for (;;) {
        const int64_t no = church_walk(v, way, how, found);
        if (no < 0) return no;
        if (no == 0) {
            if (at_file) {
                // (In an overlay, and still called that there: it can be brought up by its name.)
                LateranEntry now;
                char abs[kLateranPath];
                int overlay = -1;
                if (opened.layered && place_look(opened, &now, abs, &overlay) && now.handle == found->st.handle) {
                    for (uint32_t i = 0; (found->abs[i] = abs[i]) != 0;) ++i;
                    found->overlay = overlay;
                }
                found->place = opened;
            }
            if (found->made != nullptr || !procfs_path(found->abs)) return 0;
            section.leave();
            if (me != nullptr && proc_shut(me, found->abs)) return -13; // -EACCES
            found->there = lateran_stat_nofollow(found->abs, &found->st);
            return 0;
        }
        section.leave();
        if (++way.links > 40) return -40; // -ELOOP
        Behind next;
        if (const int64_t on = next.find(me, proc_link(found->abs)); on != 0) return on;
        const Genten &what = next.f();
        if (!what.is_dir && *way.rest != 0) return -20; // -ENOTDIR
        if (what.kind != FdKind::file) {
            if (behind == nullptr) return -20;
            behind->take(next);
            return 0;
        }
        at_file = !what.is_dir;
        opened = what.place;
        way.go_on(next);
        section.enter();
    }
}
// (If something on the way is still to be read nobody knows where it leads, whatever it looks like: a name that the upper
// layer of an overlay does not seem to have, say. That attempt is void: orsola.hpp.)
int64_t walk_to(Esper *me, LateranSection &section, Route &way, Last how, Found *found, const Visitor *as, Behind *behind) {
    const int64_t no = walks_to(me, section, way, how, found, as, behind);
    return folios_missed() ? -5 : no;
}

// ---- [SisterRelay] terminals and the other devices of /dev --------------------
// A session sits at one terminal at most, and at a terminal sits one session at most
// (Linux tty_jobctrl.c). /dev/tty leads there; what is typed there sends signals to one
// of its groups; nobody else says to which. The serial line is a terminal like the ptys,
// with the UART at the other end (kConsoleRelay): it has an owner, a mode, a session and a
// line discipline as they have. (It used to have a poorer one of its own, without Ctrl-D,
// Ctrl-U or Ctrl-\.) Who sits where is under g_esper_lock, each question together with what
// follows from it.
constexpr int kNoTerminal = -2, kConsole = kConsoleRelay; // else the number of a pty

// Its number as a device: 5,1, or 136 and which one it is (more than 256 of them: the rest of the
// number is further up).
static uint32_t terminal_rdev(int tty) {
    const uint32_t n = static_cast<uint32_t>(tty);
    return tty == kConsole ? 0x501u : (n & ~0xFFu) << 12 | 0x8800u | (n & 0xFFu);
}

// As a file: what stat() says of it, and what church_may() asks. False: there is none.
static bool terminal_entry(int tty, LateranEntry *st) {
    RelayOwner owner;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const bool there = tty != kNoTerminal && sr_owner(tty, &owner);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    *st = LateranEntry{};
    st->uid = owner.uid;
    st->gid = owner.gid;
    st->mode = 0020000u | owner.mode;
    return there;
}
// chmod(), or without `mode` chown(). getty takes a terminal for root, login and sshd
// give it to the user who has come in.
static int64_t terminal_change(Esper *me, int tty, const uint32_t *mode, uint32_t uid, uint32_t gid) {
    RelayOwner owner;
    int64_t no = 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    LateranEntry st = {};
    if (!sr_owner(tty, &owner)) no = -2; // -ENOENT
    st.uid = owner.uid;
    st.gid = owner.gid;
    st.mode = 0020000u | owner.mode;
    if (no == 0 && !(mode != nullptr ? church_owns(visitor(me), st) : church_may_chown(visitor(me), st, uid, gid))) no = -1;
    if (no == 0) {
        if (mode != nullptr) owner.mode = *mode & 07777u;
        else {
            if (uid != ~0u) owner.uid = uid;
            if (gid != ~0u) owner.gid = gid;
        }
        (void)sr_owner(tty, nullptr, &owner);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return no;
}

// Who sits at `tty`. A session has its terminal for as long as the process lives that began it
// (Linux disassociate_ctty()). false: nobody.
static bool terminal_seat_locked(int tty, RelaySeat *seat) {
    return sr_seat(tty, seat) && group_session_lives_locked(seat->session.get());
}
// Is that where `me` sits? (Asked for every read(): not by looking through all the terminals.)
static bool sits_at_locked(const Esper *me, int tty) {
    const Group &g = *me->group;
    return !g.no_terminal && sr_sits(tty, g.session) && group_session_lives_locked(g.session);
}
// The terminal `me` sits at. (`open`: with a reference to its slave side.)
static int terminal_of_locked(const Esper *me, bool open = false) {
    const Group &g = *me->group;
    const int tty = !g.no_terminal && group_session_lives_locked(g.session) ? sr_of_session(g.session, open) : -1;
    return tty >= 0 ? tty : kNoTerminal;
}

static bool terminal_gone(const Genten &f) { return f.era != 0 && f.kind == FdKind::pty_slave && f.era != sr_era(f.sock_idx); }

// (Linux __tty_check_change().) A group nobody does job control for is not stopped: it would
// stay so for good. Who does not want to hear of it may go on writing and changing, but not
// read.
static int64_t terminal_turn(Esper *me, int tty, int sig) {
    int64_t r = 0;
    RelaySeat seat; // (whose foreground group is the one that reads what is typed, and gets Ctrl-C)
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Number *const own = me->group->pgrp;
    if (sits_at_locked(me, tty) && sr_seat(tty, &seat) && seat.front && seat.front.get() != own) {
        const bool deaf = ((me->sig_mask >> (sig - 1)) & 1u) != 0 || esper_sigh(me)->sig_handler[sig] == 1 /*SIG_IGN*/;
        if (deaf) r = sig == 21 ? -5 : 0; // -EIO
        else if (group_orphaned_locked(*own)) r = -5;
        else {
            (void)fortis931_kill_pgrp_locked(*own, sig);
            r = kRestart;
        }
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (r == kRestart) esper_kick_secondaries();
    return r;
}

// `me` sits down at `tty` with its session (TIOCSCTTY; or by opening it). `force`: also
// where another session does already, which only CAP_SYS_ADMIN may do.
static int64_t terminal_take(Esper *me, int tty, bool force, bool may_read) {
    int64_t no = 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Group &g = *me->group;
    const bool leader = g.session == g.number, powerful = ((me->cap_eff >> kCapSysAdmin) & 1u) != 0;
    // (A session whose leader is just ending has it still: that one tells the foreground group.)
    RelaySeat seat;
    const bool taken = sr_seat(tty, &seat) && seat.session;
    if (!leader || !taken || seat.session.get() != g.session) {
        const RelaySeat now = {NumberRef(g.session), NumberRef(g.pgrp)};
        if (!leader || terminal_of_locked(me) != kNoTerminal || (taken && !(force && powerful)) ||
            (!may_read && !powerful)) no = -1; // -EPERM
        else if (!sr_seat(tty, nullptr, &now)) no = -5; // -EIO: it is gone
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return no;
}
// ... and gets up again (TIOCNOTTY): the leader with the whole session, whose foreground
// group is told; anybody else alone.
static int64_t terminal_leave(Esper *me, int tty) {
    Group &g = *me->group;
    const bool leader = g.session == g.number;
    RelaySeat was;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const bool own = sits_at_locked(me, tty);
    if (own && leader) {
        const RelaySeat nobody;
        (void)sr_seat(tty, &was, &nobody);
    } else if (own) {
        g.no_terminal = true;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    (void)fortis931_kill_pgrp(was.front.get(), 1 /*SIGHUP*/);
    (void)fortis931_kill_pgrp(was.front.get(), 18 /*SIGCONT*/);
    return own ? 0 : -25; // -ENOTTY
}
// The leader's end does the same for good (Linux disassociate_ctty(1)); it is the reason why
// a job in the foreground does not outlive the shell. Background jobs do. But the serial
// line is hung up (a pty is when its master side closes): what they have open there leads
// nowhere from now on, and nobody reads what the next one types at the login prompt.
void linux_session_over_locked(Group &leader) {
    RelaySeat was;
    const int tty = sr_of_session(leader.number, false, &was, /*leave=*/true);
    if (tty < 0) { // hung up before: its foreground group still has to hear of it
        if (leader.hung_group == nullptr) return;
        (void)fortis931_kill_pgrp_locked(*leader.hung_group, 1 /*SIGHUP*/);
        (void)fortis931_kill_pgrp_locked(*leader.hung_group, 18 /*SIGCONT*/);
        return;
    }
    if (was.front) (void)fortis931_kill_pgrp_locked(*was.front.get(), 1);
    if (tty != kConsole) return;
    sr_hang_up(tty);
    (void)item_ring_locked(bell_of(Thing::slave, static_cast<uint32_t>(tty)), kHearIn | kHearOut | kHearEnd);
}
// What a shell gets when the connection breaks (Linux tty_vhangup() at the last close of the
// master side). Nobody used to be told: the shell found out when it read the next time, and
// what ran in it stayed for good.
void linux_terminal_hung_up(const RelaySeat &seat) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Group *const leader = seat.session ? seat.session->process : nullptr;
    const bool there = leader != nullptr && leader->session == leader->number && !leader->over;
    if (there) {
        number_drop(leader->hung_group);
        leader->hung_group = number_hold(seat.front.get());
        (void)fortis931_kill_process_locked(*leader, 1 /*SIGHUP*/);
        (void)fortis931_kill_process_locked(*leader, 18 /*SIGCONT*/);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (there) esper_kick_secondaries();
}
// TIOCGPGRP, or with `session` TIOCGSID. Only who sits at the terminal is told; the master
// side of a pty always is.
static int64_t terminal_ask(const Esper *me, int tty, bool master, bool session, uint32_t *answer) {
    RelaySeat seat;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const bool stranger = !master && !sits_at_locked(me, tty), taken = terminal_seat_locked(tty, &seat);
    *answer = (session ? seat.session : seat.front).seen(me);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return stranger || (session && !taken) ? -25 : 0; // -ENOTTY
}
// TIOCSPGRP. The group has to be one of the caller's session: what is typed at a terminal
// sends signals to it, and nobody asks whose processes those are. Anybody could stop or
// end root's like that. (Linux tiocspgrp())
static int64_t terminal_set_group(const Esper *me, int tty, int32_t group) {
    int64_t no = 0;
    RelaySeat seat;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Number *const n = number_meant_locked(me, group);
    // (No group has that number, but a process does: then its session counts. session_of_pgrp())
    const Group *const member = n == nullptr ? nullptr : n->group.first != nullptr ? n->group.first : n->task != nullptr ? n->task->group : nullptr;
    if (!sits_at_locked(me, tty) || !sr_seat(tty, &seat)) no = -25; // -ENOTTY
    else if (n == nullptr) no = -3; // -ESRCH
    else if (member == nullptr || member->session != me->group->session) no = -1; // -EPERM
    else {
        seat.front = NumberRef(n);
        (void)sr_seat(tty, nullptr, &seat);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return no;
}
void linux_terminal_locked(const Esper *e, const NumberSpace &there, uint32_t *rdev, int32_t *group) {
    const int tty = terminal_of_locked(e);
    RelaySeat seat;
    *rdev = tty == kNoTerminal ? 0 : terminal_rdev(tty);
    *group = tty == kNoTerminal || !sr_seat(tty, &seat) ? -1 : static_cast<int32_t>(number_in(seat.front.get(), there));
}

// The devices of /dev that are no terminal of anybody's in particular (and the console).
// The file system knows nothing of them; what the rootfs has there are empty files.
struct DevNode {
    const char *name;
    FdKind kind;
    uint32_t mode, rdev; // (major << 8 | minor)
};
constexpr DevNode kDevNodes[] = {
    {"/dev/null", FdKind::devnull, 0666u, 0x103u},        {"/dev/zero", FdKind::devzero, 0666u, 0x105u},
    {"/dev/full", FdKind::devfull, 0666u, 0x107u},        {"/dev/urandom", FdKind::devrandom, 0666u, 0x109u},
    {"/dev/random", FdKind::devrandom, 0666u, 0x108u},    {"/dev/tty", FdKind::devtty, 0666u, 0x500u},
    {"/dev/console", FdKind::pty_slave, 0600u, 0x501u},   {"/dev/ptmx", FdKind::pty_master, 0666u, 0x502u},
    {"/dev/fb0", FdKind::devfb, 0600u, 0x1d00u},          {"/dev/input/event0", FdKind::evdev, 0600u, 0xd40u},
    {"/dev/pts/ptmx", FdKind::pty_master, 0000u, 0x502u}, // (as a devpts has it that is mounted without ptmxmode=)
};
struct Device {
    const DevNode *node = nullptr;
    int tty = kNoTerminal; // the serial line (which has a node, too) or a pty
    const char *leads = nullptr; // /dev/fd, /dev/stdin and so on, itself: what the link says
    bool any() const { return node != nullptr || tty != kNoTerminal || leads != nullptr; }
};
// Which one is called that in /dev ("null", "pts/3").
static bool device_named(const char *name, Device *out) {
    *out = Device{};
    if (str_prefix(name, "pts/") && name[4] >= '0' && name[4] <= '9') {
        int pts = 0;
        const char *p = name + 4;
        for (; *p >= '0' && *p <= '9' && pts < 100000; ++p) pts = pts * 10 + (*p - '0');
        if (*p != 0 || (name[4] == '0' && p != name + 5) || pts >= static_cast<int>(kMostRelays)) return false;
        out->tty = pts;
        return true;
    }
    for (const DevNode &node : kDevNodes) {
        if (!str_eq(name, node.name + 5)) continue;
        if (node.kind == FdKind::devfb && !drivers::ramfb_info(nullptr, nullptr, nullptr, nullptr)) return false;
        out->node = &node;
        if (node.kind == FdKind::pty_slave) out->tty = kConsole;
        return true;
    }
    return false;
}
// Which one the way has come to, if any. They are in everybody's /dev, also where that
// directory is empty: dpkg in the chroot below /apt-debian wires the input of its
// decompressor to /dev/null.
static bool device_at(const Esper *me, const Found &at, Device *out) {
    *out = Device{};
    if (at.made != nullptr) {
        out->leads = at.made;
        return true;
    }
    const Place &p = at.place;
    if (!p.layered && !p.numbered()) // /dev/pts and /dev/input, which are there without the disk
        return str_prefix(p.text, "/dev/") && device_named(p.text + 5, out);
    Place dir;
    dir.mount = p.mount;
    dir.layered = p.layered;
    dir.at = p.up;
    const char *name = p.text;
    if (p.layered) {
        for (const char *c = p.text; *c != 0; ++c) if (*c == '/') name = c + 1;
        uint32_t n = 0;
        for (const char *c = p.text; c + 1 < name; ++c) dir.text[n++] = *c;
        dir.text[n] = 0;
    } else if (p.up.fs == 0) {
        return false; // a directory
    }
    if (device_named(name, out) && church_dev(esper_fs(me).root, dir)) return true;
    *out = Device{};
    return false;
}
static bool device_of(const Genten &f, Device *out) {
    *out = Device{};
    if (f.kind == FdKind::pty_slave) out->tty = f.sock_idx;
    for (const DevNode &node : kDevNodes)
        if (node.kind == f.kind && out->node == nullptr && (f.kind != FdKind::pty_slave || f.sock_idx == kConsole)) out->node = &node;
    return out->node != nullptr || out->tty != kNoTerminal;
}
// As a file. False: there is no such pty.
static bool device_entry(const Device &d, LateranEntry *st, uint32_t *rdev) {
    if (d.leads != nullptr) {
        *rdev = 0;
        *st = LateranEntry{};
        st->mode = 0120777u;
        while (d.leads[st->size] != 0) ++st->size;
        st->ino = 0x80010000u | static_cast<uint8_t>(d.leads[st->size - 1]);
        return true;
    }
    *rdev = d.node != nullptr ? d.node->rdev : terminal_rdev(d.tty);
    bool there = true;
    if (d.tty != kNoTerminal) {
        there = terminal_entry(d.tty, st);
    } else {
        *st = LateranEntry{};
        st->mode = 0020000u | d.node->mode;
    }
    st->ino = 0x80000000u | *rdev;
    return there;
}
// open(): a descriptor, or an errno.
static int64_t device_open(Esper *me, const Device &d, uint32_t flags, uint32_t want) {
    if ((flags & 0xC0u) == 0xC0u) return -17;                 // -EEXIST: O_CREAT | O_EXCL
    if (d.leads != nullptr) return -40;                       // -ELOOP: O_NOFOLLOW
    if ((flags & 0x4000u /*O_DIRECTORY*/) != 0) return -20;   // -ENOTDIR
    LateranEntry st = {};
    uint32_t rdev = 0;
    if (!device_entry(d, &st, &rdev)) return -2;              // -ENOENT
    if (!church_may(visitor(me), st, want)) return -13;       // -EACCES: what is typed there is somebody else's
    if ((flags & kOpenNoAtime) != 0 && !church_owns(visitor(me), st)) return -1; // -EPERM
    if ((flags & kOpenDirect) != 0) return -22;
    Genten opened;
    if (d.node == nullptr) {
        if (sr_open_slave(d.tty) < 0) return -5;              // -EIO: not unlocked yet
        opened.kind = FdKind::pty_slave;
        opened.sock_idx = d.tty;
    } else if (d.node->kind == FdKind::pty_master) {
        opened.kind = FdKind::pty_master;
        opened.sock_idx = sr_alloc();
        if (opened.sock_idx < 0) return opened.sock_idx;      // -ENOSPC, -ENOMEM
        const RelayOwner owner{me->fsuid_eff(), me->fsgid_eff(), 0600u};
        (void)sr_owner(opened.sock_idx, nullptr, &owner);     // (locked until its owner unlocks it)
    } else if (d.node->kind == FdKind::devtty) {
        const uint64_t lf = anti_skill_lock_irqsave(g_esper_lock);
        const int own = terminal_of_locked(me, /*open=*/true);
        anti_skill_unlock_irqrestore(g_esper_lock, lf);
        if (own == kNoTerminal) return -6;                    // -ENXIO: it sits at none
        opened.kind = FdKind::pty_slave;
        opened.sock_idx = own;
    } else if (d.tty == kConsole) {
        opened.kind = FdKind::pty_slave;
        opened.sock_idx = kConsole;
    } else {
        opened.kind = d.node->kind;
    }
    if (opened.sock_idx == kConsole && opened.kind == FdKind::pty_slave) opened.era = sr_era(kConsole);
    genten_opened(opened, flags);
    const int fd = linux_install_fd(me, opened, (flags & kOpenCloexec) != 0);
    if (fd < 0) return fd;
    // The leader of a session without a terminal sits down at the first one it opens
    // where nobody does, unless it says O_NOCTTY (never at the console).
    if (d.node == nullptr && (flags & 0x100u) == 0 && (want & kMayRead) != 0) (void)terminal_take(me, d.tty, false, true);
    return fd;
}

// struct termios2 is struct termios with two speeds after it. The serial line of a virtual
// machine has none, but who asks is told what it was set to: by a code in c_cflag or, with
// BOTHER there, as a number.
static uint32_t terminal_speed(uint32_t code, uint32_t other) {
    static constexpr uint32_t kBaud[] = {0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400,
                                         57600, 115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000,
                                         2000000, 2500000, 3000000, 3500000, 4000000};
    code &= 0x100fu; // CBAUD
    if (code == 0x1000u) return other; // BOTHER
    if (code & 0x1000u) code = (code & 0xfu) + 15;
    return code < sizeof kBaud / sizeof kBaud[0] ? kBaud[code] : 0;
}
static void terminal_speeds(uint8_t *settings) {
    const uint32_t control = *reinterpret_cast<const uint32_t *>(settings + 8);
    auto *speed = reinterpret_cast<uint32_t *>(settings + 36); // in, out
    speed[1] = terminal_speed(control, speed[1]);
    const uint32_t in = control >> 16; // CIBAUD: 0 says "as out"
    speed[0] = (in & 0x100fu) != 0 ? terminal_speed(in, speed[0]) : speed[1];
}

// ioctl() on either end of a terminal, apart from what every descriptor takes. The master
// stands for the slave: there is one line discipline.
static int64_t terminal_ioctl(Esper *me, const Genten &f, uint32_t req, uint64_t arg) {
    const bool master = f.kind == FdKind::pty_master;
    const int tty = f.sock_idx;
    const auto give = [&](const void *from, uint64_t n) -> int64_t { return pr2_copy_to_user(me, arg, from, n) ? 0 : -14; };
    const auto take = [&](void *to, uint64_t n) { return pr2_copy_from_user(me, arg, to, n); };
    constexpr uint32_t kTiocspgrp = 0x5410;
    if (!master && terminal_gone(f)) return req == kTiocspgrp ? -25 : -5; // -ENOTTY, -EIO
    int32_t number = 0;
    uint8_t settings[kRelayTermiosBytes];
    switch (req) {
    // From the background nothing is changed.
    case 0x5409: case 0x5425: case 0x5427: case 0x5428: // TCSBRK, TCSBRKP, TIOCSBRK, TIOCCBRK
    case 0x540A: case 0x540B:                           // TCXONC, TCFLSH
        if (master) break; // they are about this side of it; the others about both
        [[fallthrough]];
    case kTiocspgrp:
    case 0x5402: case 0x5403: case 0x5404:              // TCSETS, TCSETSW, TCSETSF
    case 0x402C542B: case 0x402C542C: case 0x402C542D:  // ... with a termios2
        if (const int64_t turn = terminal_turn(me, tty, 22 /*SIGTTOU*/); turn != 0)
            return turn == -5 && req == kTiocspgrp ? -25 : turn;
        break;
    default: break;
    }
    switch (req) {
    case 0x5401: case 0x802C542A: // TCGETS, TCGETS2
        if (!sr_get_termios(tty, settings, sizeof settings)) return -5;
        terminal_speeds(settings);
        // (struct termios is exactly 36 bytes here; eight more broke dpkg's stack.)
        return give(settings, req == 0x5401 ? 36 : 44);
    case 0x5402: case 0x5403: case 0x5404: case 0x402C542B: case 0x402C542C: case 0x402C542D: {
        const bool two = req > 0x5404;
        if (!sr_get_termios(tty, settings, sizeof settings)) return -5;
        if (!take(settings, two ? 44 : 36)) return -14;
        terminal_speeds(settings);
        return sr_set_termios(tty, settings, sizeof settings, req == 0x5404 || req == 0x402C542D) ? 0 : -5;
    }
    case 0x5409: case 0x5425: case 0x5427: case 0x5428: return 0; // all is sent already; a break nobody hears
    case 0x540A: return sr_flow(tty, master, arg);
    case 0x540B: // Output already in the peer's input ring has been sent: only the input is left.
        if (arg > 2) return -22;
        return arg == 1 || sr_flush_input(tty, master) ? 0 : -9;
    case 0x540E: { // TIOCSCTTY
        const uint32_t how = f.flags & 3u;
        return terminal_take(me, tty, arg == 1, how == 0 || how == 2);
    }
    case 0x5422: return master ? -25 : terminal_leave(me, tty); // TIOCNOTTY
    case kTiocspgrp:
        if (!take(&number, sizeof number)) return -14;
        return number < 0 ? -22 : terminal_set_group(me, tty, number);
    case 0x540F: case 0x5429: { // TIOCGPGRP, TIOCGSID
        uint32_t answer = 0;
        const int64_t no = terminal_ask(me, tty, master, req == 0x5429, &answer);
        return no != 0 ? no : give(&answer, sizeof answer);
    }
    case 0x5413: case 0x5414: { // TIOCGWINSZ, TIOCSWINSZ
        RelaySize size;
        static_assert(sizeof size == 8);
        if (req == 0x5413) return sr_size(tty, &size) ? give(&size, sizeof size) : -5;
        if (!take(&size, sizeof size)) return -14;
        return sr_size(tty, nullptr, &size) ? 0 : -5;
    }
    case 0x541B: // FIONREAD
        number = sr_queued(tty, master);
        return number < 0 ? number : give(&number, sizeof number);
    case 0x5411: // TIOCOUTQ: a pty hands on at once what is written to it
    case 0x5424: // TIOCGETD: N_TTY
        return give(&number, sizeof number);
    case 0x5412: { // TIOCSTI: as if it had been typed; the way out of a su or a sandbox
        uint8_t c = 0;
        if (((me->cap_eff >> kCapSysAdmin) & 1u) == 0) return -5;
        return take(&c, 1) ? (sr_master_write(tty, &c, 1), 0) : -14;
    }
    default: break;
    }
    if (!master) return req == 0x5441 ? -5 : -25; // -EIO, -ENOTTY
    switch (req) {
    case 0x80045430: return give(&tty, sizeof tty); // TIOCGPTN: which /dev/pts/N
    case 0x40045431: return take(&number, sizeof number) ? (sr_set_slave_locked(tty, number != 0), 0) : -14; // TIOCSPTLCK
    case 0x80045439: // TIOCGPTLCK
        number = sr_slave_locked(tty) ? 1 : 0;
        return give(&number, sizeof number);
    case 0x5441: { // TIOCGPTPEER: the other side without a name (glibc's openpty())
        if (sr_open_slave(tty) < 0) return -5;
        Genten peer;
        peer.kind = FdKind::pty_slave;
        peer.sock_idx = tty;
        genten_opened(peer, static_cast<uint32_t>(arg));
        const int fd = linux_install_fd(me, peer, (arg & kOpenCloexec) != 0);
        if (fd >= 0 && (arg & 0x100u) == 0) (void)terminal_take(me, tty, false, true);
        return fd;
    }
    default: return -25;
    }
}

// chmod(), or without `mode` chown(). (Only terminals keep what they are given.)
static bool new_owners(const Esper *me, uint32_t *uid, uint32_t *gid);
static int64_t device_change(Esper *me, const Device &d, const uint32_t *mode, uint32_t uid, uint32_t gid) {
    if (mode == nullptr && !new_owners(me, &uid, &gid)) return -22;
    if (d.tty != kNoTerminal) return terminal_change(me, d.tty, mode, uid, gid);
    if (d.leads != nullptr && mode != nullptr) return -95; // -EOPNOTSUPP: a link has none of its own
    LateranEntry st = {};
    uint32_t rdev = 0;
    (void)device_entry(d, &st, &rdev);
    const Visitor v = visitor(me);
    return (mode != nullptr ? church_owns(v, st) : church_may_chown(v, st, uid, gid)) ? 0 : -1; // -EPERM
}

// walk_to(), and to a device: `d` says which. A device is not the file system's either:
// `section` is left.
static int64_t walk_to_device(Esper *me, LateranSection &section, Route &way, Last how, Found *found, Device *d,
                              const Visitor *as = nullptr, Behind *behind = nullptr) {
    Behind own;
    Behind &what = behind != nullptr ? *behind : own;
    *d = Device{};
    const int64_t no = walk_to(me, section, way, how, found, as, &what);
    if (no != 0) return no;
    if (what.any()) {
        if (!device_kind(what.f().kind)) return behind != nullptr ? 0 : -20;
        (void)device_of(what.f(), d);
        what.drop();
        found->place = Place(); // (it was not found in /proc, where the link is)
        return 0;
    }
    if (device_at(me, *found, d)) section.leave();
    return 0;
}

// AT_EMPTY_PATH and no name: what the descriptor has open is meant, or, with AT_FDCWD,
// the working directory.
static bool names_itself(Esper *me, uint64_t path_va, uint64_t flags) {
    char first = 1;
    return (flags & 0x1000u) != 0 && pr2_copy_from_user(me, path_va, &first, 1) && first == 0;
}

// Mounted read-only, or the whole file system is? (So is the disk once it has not taken something: [JohannsPen]. What is
// in an overlay is taken to be there.)
static bool on_disk(const Place &p) { return p.layered || p.at.fs == kLateranHandleExt2 || p.up.fs == kLateranHandleExt2; }
static bool read_only(const Place &p) {
    return (mount_of(p.mount).flags & (kMountReadOnly | kMountSuper)) != 0 || (pen_failed() && on_disk(p));
}
// May anything be changed there now? 0, -EROFS, or kDiskLater.
static int64_t can_change(const Place &p) { return read_only(p) ? -30 : on_disk(p) && pen_crowded() ? kDiskLater : 0; }

// fchmod() and fchown(), and what fchmodat2() and fchownat() do to a descriptor itself:
// one that is only a name (O_PATH) will do for them.
static int64_t chmod_file(Esper *me, const Genten &f, uint32_t mode) {
    LateranSection section;
    LateranEntry st = {};
    if (!linux_file_stat(f, &st, &section)) return -2;
    if ((st.mode & 0170000u) == 0120000u) return -95; // -EOPNOTSUPP: nobody sets a link's
    if (const int64_t no = can_change(f.place); no != 0) return no;
    // Only the owner (or CAP_FOWNER) sets a file's mode.
    if (!church_owns(visitor(me), st)) return -1; // -EPERM
    return linux_file_chmod(f, church_mode(visitor(me), st, mode));
}
// Who is meant by the numbers of a chown(); -1: it stays as it is. False: that is nobody in
// the caller's user namespace.
static bool new_owners(const Esper *me, uint32_t *uid, uint32_t *gid) {
    return (*uid == ~0u || linux_id_meant(me, *uid, false, uid)) && (*gid == ~0u || linux_id_meant(me, *gid, true, gid));
}
static int64_t chown_file(Esper *me, const Genten &f, uint32_t uid, uint32_t gid) {
    LateranSection section;
    LateranEntry st = {};
    if (!linux_file_stat(f, &st, &section)) return -2;
    if (const int64_t no = can_change(f.place); no != 0) return no;
    if (!new_owners(me, &uid, &gid)) return -22;
    if (!church_may_chown(visitor(me), st, uid, gid)) return -1; // -EPERM
    const int64_t no = linux_file_chown(f, uid, gid);
    const uint32_t left = church_mode_touched(st);
    return no == 0 && left != (st.mode & 07777u) && (st.mode & 0170000u) == 0100000u ? linux_file_chmod(f, left) : no;
}
static int64_t chmod_open(Esper *me, uint64_t fd, uint32_t mode, bool path_only) {
    ScopedFdLease lease;
    if (!lease.acquire(me, static_cast<uint32_t>(fd))) return -9; // -EBADF
    const Genten &f = *lease.file;
    if (Device d; device_of(f, &d)) return device_change(me, d, &mode, 0, 0);
    if (f.kind == FdKind::unix_sock) { // (and the file bind() makes for it gets this mode)
        inc_set_mode(f.sock_idx, mode);
        return 0;
    }
    if (f.kind != FdKind::file || (!path_only && f.name_only())) return -9;
    const int64_t no = chmod_file(me, f, mode);
    if (no == 0) kazakiri_through(f, IN_ATTRIB);
    return no;
}
static int64_t chown_open(Esper *me, uint64_t fd, uint32_t uid, uint32_t gid, bool path_only) {
    ScopedFdLease lease;
    if (!lease.acquire(me, static_cast<uint32_t>(fd))) return -9; // -EBADF
    const Genten &f = *lease.file;
    if (Device d; device_of(f, &d)) return device_change(me, d, nullptr, uid, gid);
    if (f.kind != FdKind::file || (!path_only && f.name_only())) return -9;
    const int64_t no = chown_file(me, f, uid, gid);
    if (no == 0 && (uid != ~0u || gid != ~0u)) kazakiri_through(f, IN_ATTRIB);
    return no;
}

// [KillPoint] open() of what one of /proc's links leads to: a new open file of the same thing,
// with a position and flags of its own (Linux do_open(), after the jump). A socket cannot be
// opened again, nor what else has no file at all.
static int64_t open_behind(Esper *me, uint64_t *frame, Behind &behind, uint32_t flags, uint32_t want) {
    const Genten &f = behind.f();
    const uint32_t acc = flags & 3u;
    const bool shut = (flags & kOpenCloexec) != 0;
    const Visitor v = visitor(me);
    LateranEntry st = {};
    if ((flags & 0x4000u /*O_DIRECTORY*/) != 0) return -20;
    if (f.kind == FdKind::nsfd) { // what setns() takes; everybody may have it who has come this far
        st.mode = 0100444u;
        if (!church_may(v, st, want)) return -13;
        Genten opened;
        opened.kind = FdKind::nsfd;
        opened.pipe_idx = f.pipe_idx;
        opened.sock_idx = f.sock_idx;
        genten_opened(opened, flags);
        return linux_install_fd(me, opened, shut);
    }
    if ((f.kind != FdKind::pipe_read && f.kind != FdKind::pipe_write) || (flags & kOpenPath) != 0) return -6; // -ENXIO
    if (acc == 3) return -22;
    LateranHandle file;
    if (windowless_file(f.pipe_idx, &file)) { // a FIFO: as by its name
        if (!lateran_handle_stat(file, &st) || !church_may(v, st, want)) {
            lateran_handle_close(file);
            return -13;
        }
        // Until the other side comes this call may sleep, and then nobody comes back to let go
        // of what is held here.
        const Place at = f.place;
        behind.drop();
        return linux_fifo_begin(me, frame, file, at, flags);
    }
    // A pipe without a name belongs to whoever made it, and an end of it is there at once:
    // `cmd <(other)` opens /dev/fd/63.
    st.uid = aiwass_at(f.pipe_idx)->uid;
    st.gid = aiwass_at(f.pipe_idx)->gid;
    st.mode = 0010600u;
    if (!church_may(v, st, want)) return -13;
    Genten end;
    end.kind = acc != 1 ? FdKind::pipe_read : FdKind::pipe_write;
    end.pipe_both = acc == 2;
    end.pipe_idx = f.pipe_idx;
    end.writable = acc != 0;
    genten_opened(end, flags);
    aiwass_open(f.pipe_idx, acc != 1, acc != 0);
    (void)item_ring(Thing::pipe, f.pipe_idx, kHearOpen | kHearIn | kHearOut);
    return linux_install_fd(me, end, shut);
}

// The contents or the owner of `abs` have changed: a program loses its set-id bits, unless
// `me` may keep them (CAP_FSETID; a change of owner takes them from everybody: nullptr).
static void drop_set_ids(Esper *me, const char *abs, const LateranEntry &st) {
    const uint32_t left = church_mode_touched(st);
    if (left == (st.mode & 07777u) || (me != nullptr && visitor(me).can(kCapFsetid)) ||
        (st.mode & 0170000u) != 0100000u) return;
    (void)lateran_chmod(abs, left);
}

// Make `dir` the working directory of the caller, or the root. What it is called by then is
// of no importance, and what is mounted over it or removed later does not lead anybody out of it.
static int64_t go_to(Esper *me, Route &way, bool root) {
    Found found;
    LateranSection section;
    int64_t no = walk_to(me, section, way, Last::follow, &found);
    if (no != 0) return no;
    if (!found.there) return -2;
    if (!found.st.is_dir) return -20;
    const Visitor v = visitor(me);
    if (!church_may(v, found.st, kMayExec)) return -13; // -EACCES
    if (root && !v.can(kCapSysChroot)) return -1;       // -EPERM
    section.enter();
    if (!place_hold(found.place)) return -12;
    Place &mine = root ? esper_fs(me).root : esper_fs(me).cwd;
    Place was = mine;
    mine = found.place;
    place_drop(&was);
    return 0;
}

// getcwd(): what the working directory is called from the caller's root on.
static int64_t linux_getcwd(Esper *me, uint64_t buf_va, uint64_t size) {
    constexpr char kNotBelow[] = "(unreachable)";
    constexpr uint32_t kBefore = sizeof(kNotBelow) - 1;
    char text[kBefore + 4096];
    bool below = false, gone = false;
    int64_t n = 0;
    {
        LateranSection section;
        const FsState &fs = esper_fs(me);
        n = place_name(fs.cwd, fs.root, text + kBefore, 4096, &below, &gone);
    }
    if (gone) return -2; // -ENOENT: it was removed
    if (n < 0) return n;
    const char *from = text + kBefore;
    ++n; // (with the NUL)
    if (!below) { // (fchdir() out of the jail; umount -l)
        for (uint32_t i = 0; i < kBefore; ++i) text[i] = kNotBelow[i];
        from = text;
        n += kBefore;
    }
    if (size < static_cast<uint64_t>(n)) return -34; // -ERANGE
    return pr2_copy_to_user(me, buf_va, from, static_cast<uint64_t>(n)) ? n : -14;
}

// ---- new names -------------------------------------------------------------------
// Nothing is there yet that `at` says. May the caller make it (Linux filename_create(),
// may_create())? The upper layer of an overlay has its directory then. 0 or the errno.
static int64_t may_be_made(Esper *me, Found &at) {
    // (Root's mkdir in /proc used to make a directory on the disk that nobody saw again.)
    if (procfs_path(at.abs)) return at.abs[1] == 's' ? -1 : -2;     // -EPERM, -ENOENT
    int64_t no = can_change(at.place);
    if (no != 0) return no;
    if (at.place.numbered() && at.dir.nlink == 0) return -2;        // in a directory that was removed
    no = church_names(visitor(me), at.dir, at.abs, /*removing=*/false);
    return no != 0 ? no : overlay_raise(at.overlay, at.abs, /*itself=*/false);
}
static int64_t walk_to_new(Esper *me, LateranSection &section, Route &way, Found *to, bool dir = false) {
    const int64_t no = walk_to(me, section, way, Last::name, to);
    if (no != 0) return no;
    if (to->leaf != Leaf::name || to->there) return -17; // -EEXIST
    if (to->slash && !dir) return -2; // a directory was meant, and there is none
    return may_be_made(me, *to);
}

// What is made from now on, up to lateran_reset_create(), is the caller's and gets `mode`, less
// the bits of their umask. In a set-group-ID directory it is of the directory's group, and
// a new directory in there is one, too (inode_init_owner()).
static void begin_making(Esper *me, const LateranEntry &dir, uint32_t mode, bool makes_dir = false) {
    const Visitor v = visitor(me);
    const bool passes = (dir.mode & 02000u) != 0;
    mode &= (makes_dir ? 01777u : 07777u) & ~esper_fs(me).umask;
    if (passes && makes_dir) mode |= 02000u;
    if (passes && !makes_dir && (mode & 02010u) == 02010u && !church_group(v, dir.gid) && !v.can(kCapFsetid)) mode &= ~02000u;
    lateran_set_create(v.uid, passes ? dir.gid : v.gid, mode);
}

// An empty file, a FIFO, or the file that is the name of a socket, where may_be_made() has said yes.
static int64_t make_file(Esper *me, Found *at, uint32_t mode) {
    const uint32_t type = mode & kTypeMask;
    const bool node = type == kTypeFifo || type == kTypeSock;
    begin_making(me, at->dir, mode);
    int64_t no = node ? lateran_mknod(at->abs, type).no : lateran_write_file(at->abs, "", 0);
    lateran_reset_create();
    if (no >= 0) no = lateran_stat_nofollow(at->abs, &at->st) ? 0 : -5;
    if (no != 0) return no;
    at->there = true;
    if (at->place.up.fs != 0) at->place.at = at->st.handle;
    return 0;
}

static int64_t linux_mknod(Esper *me, int64_t dirfd, uint64_t path_va, uint32_t mode) {
    // A FIFO (mkfifo() is this), an empty regular file, or a socket's file that no socket has.
    // Device nodes are not something this kernel has: EPERM, as for a caller without the privilege.
    const uint32_t type = mode & kTypeMask;
    if (type != 0 && type != kTypeFile && type != kTypeFifo && type != kTypeSock)
        return type == 0020000u || type == 0040000u || type == 0060000u ? -1 : -22;
    Route way(me, dirfd, path_va);
    Found at;
    LateranSection section;
    int64_t no = walk_to_new(me, section, way, &at);
    if (no == 0) no = make_file(me, &at, mode);
    if (no == 0) kazakiri_notify(at, IN_CREATE);
    return no;
}

static int64_t linux_mkdir(Esper *me, int64_t dirfd, uint64_t path_va, uint32_t mode) {
    Route way(me, dirfd, path_va);
    Found at;
    LateranSection section;
    int64_t no = walk_to_new(me, section, way, &at, /*dir=*/true);
    if (no != 0) return no;
    begin_making(me, at.dir, mode, /*makes_dir=*/true);
    no = lateran_mkdir(at.abs).no;
    lateran_reset_create();
    if (no != 0) return no;
    overlay_new_dir(at.overlay, at.abs);
    kazakiri_notify(at, IN_CREATE | IN_ISDIR);
    return 0;
}

static int64_t linux_symlink(Esper *me, uint64_t target_va, int64_t dirfd, uint64_t path_va) {
    // (What it says is kept as it is: nobody looks now whether it leads anywhere.)
    char target[4096];
    const int64_t n = linux_copy_text(me, target_va, target, sizeof(target));
    if (n <= 0) return n == 0 ? -2 : n; // -ENOENT: a link to nothing
    Route way(me, dirfd, path_va);
    Found at;
    LateranSection section;
    int64_t no = walk_to_new(me, section, way, &at);
    if (no != 0) return no;
    begin_making(me, at.dir, 0777u);
    no = static_cast<uint64_t>(n) >= lateran_link_max(at.abs) ? -36 : lateran_symlink(target, at.abs).no;
    lateran_reset_create();
    if (no == 0) kazakiri_notify(at, IN_CREATE);
    return no;
}

// ---- unlink(), rename(), link() ----------------------------------------------------
static int64_t linux_unlink(Esper *me, int64_t dirfd, uint64_t path_va, uint64_t flags) {
    if ((flags & ~0x200ull) != 0) return -22;
    const bool want_dir = flags != 0; // AT_REMOVEDIR: rmdir()
    Route way(me, dirfd, path_va);
    Found at;
    LateranSection section;
    int64_t no = walk_to(me, section, way, Last::name, &at);
    if (no != 0) return no;
    if (at.leaf != Leaf::name) // "/", "x/." and "x/.." are no names
        return !want_dir ? -21 : at.leaf == Leaf::dot ? -22 : at.leaf == Leaf::dotdot ? -39 : -16;
    if (no = can_change(at.place); no != 0) return no;
    if (!at.there) return -2;
    const bool is_dir = at.st.is_dir;
    if (!want_dir && at.slash) return is_dir ? -21 : -20;
    // Removing a name changes its directory: write + search permission there, and in a
    // sticky directory the entry must be the caller's own.
    if (no = church_names(visitor(me), at.dir, at.abs, /*removing=*/true); no != 0) return no;
    // rmdir() on something else MUST fail with ENOTDIR and unlink() on a directory with
    // EISDIR: dpkg asks rmdir(tmp.ci/control) in order to learn that this is a file. Once it
    // was simply removed.
    if (want_dir != is_dir) return want_dir ? -20 : -21;
    if (at.covered) return -16;            // -EBUSY: something is mounted there
    if (procfs_path(at.abs)) return -1;    // -EPERM
    KazakiriLast last(at);
    if (at.overlay >= 0) no = overlay_remove(at.overlay, at.abs, is_dir);
    // (dpkg goes on with what is in a directory only if that is what it is told: ENOTEMPTY.)
    else no = lateran_unlink(at.abs).no;
    if (no != 0) return no;
    mounts_lift(at.place); // (in other mount namespaces)
    // In the order of Linux: who watches the thing itself hears of it first.
    if (!is_dir) kazakiri_itself(at, IN_ATTRIB);
    last.let_go();
    kazakiri_notify(at, IN_DELETE | (is_dir ? IN_ISDIR : 0u));
    return 0;
}

// The two ends of a rename(), before the file system is asked (Linux do_renameat2()).
static int64_t rename_refused(const Found &from, const Found &to, uint32_t flags) {
    if (from.place.mount != to.place.mount) return -18;                               // -EXDEV
    if (from.leaf != Leaf::name) return -16;                                          // -EBUSY
    if (to.leaf != Leaf::name) return flags == kRenameNoReplace ? -17 : -16;
    if (const int64_t no = can_change(from.place); no != 0) return no;
    if (procfs_path(from.abs)) return from.there ? -1 : -2;
    return 0;
}

// A rename within an overlay is one within its upper layer. The files of a lower one are
// brought up first and leave a mark; a directory of a lower one is not moved (-EXDEV: mv
// copies it).
static int64_t overlay_move(Esper *me, LateranRename &move, Found &from, Found &to) {
    if (move.flags == kRenameExchange) return -22;
    if (!from.there) return -2;
    const bool dir = from.st.is_dir;
    uint32_t n = 0;
    while (from.place.text[n] != 0 && from.place.text[n] == to.place.text[n]) ++n;
    const char a = from.place.text[n], b = to.place.text[n];
    // (In the order of LateranRename::check().)
    if (to.there && move.flags == kRenameNoReplace) return -17;
    if (!dir && (move.old_slash || move.new_slash)) return -20;
    if (dir && a == 0 && b == '/') return -22; // a directory into itself
    if (to.there && a == '/' && b == 0) return -39;
    if (a == b) return 0;
    const Visitor v = visitor(me);
    int64_t no = church_names(v, from.dir, from.abs, /*removing=*/true);
    if (no == 0) no = church_names(v, to.dir, to.abs, to.there);
    if (no == 0 && to.there && to.st.is_dir != dir) no = dir ? -20 : -21;
    if (no == 0 && move.busy) no = -16;
    if (no == 0 && dir && overlay_lower(from.overlay, from.abs)) no = -18;
    if (no == 0 && folios_missed()) no = -5;
    if (no != 0) return no;
    const FoliosOnTheSpot here; // (from now on: that is several operations, one after the other)
    if (to.there && to.st.is_dir) no = overlay_remove(to.overlay, to.abs, /*dir=*/true);
    if (no == 0) no = overlay_raise(from.overlay, from.abs, /*itself=*/true);
    if (no == 0) no = overlay_raise(to.overlay, to.abs, /*itself=*/false);
    if (no == 0) no = lateran_rename(move);
    if (no != 0 || !move.moved) return no;
    if (dir) overlay_new_dir(to.overlay, to.abs);
    return overlay_moved(from.overlay, from.abs);
}

static int64_t linux_rename(Esper *me, int64_t from_dir, uint64_t from_va, int64_t to_dir, uint64_t to_va, uint32_t flags) {
    if (flags != 0 && flags != kRenameNoReplace && flags != kRenameExchange) return -22;
    Route old_way(me, from_dir, from_va), new_way(me, to_dir, to_va, 1);
    Found from, to;
    LateranRename move{from.abs, to.abs, flags, false, false, me, dir_change_denied};
    {
        // (If the second way comes by a link of /proc the file system is let go in between. As on
        // Linux, where nobody holds it on the way: what counts is what lateran_rename() finds
        // under those names in these directories.)
        LateranSection section;
        int64_t no = walk_to(me, section, old_way, Last::name, &from);
        if (no != 0) return no;
        section.enter();
        if (no = walk_to(me, section, new_way, Last::name, &to); no != 0) return no;
        section.enter();
        if (no = rename_refused(from, to, flags); no != 0) return no;
        move.old_slash = from.slash;
        move.new_slash = to.slash;
        move.busy = from.covered || to.covered; // a mount point stays, and nothing takes its place
        KazakiriLast last(to);
        no = from.overlay >= 0 ? overlay_move(me, move, from, to) : lateran_rename(move);
        if (no != 0 || !move.moved) return no;
        // What is mounted on them in other namespaces goes along, or is gone with what was replaced.
        if (flags != kRenameExchange && to.there) mounts_lift(to.place);
        mounts_renamed(from.place, to.dir.handle, to.place.text);
        if (flags == kRenameExchange) mounts_renamed(to.place, from.dir.handle, from.place.text);
        // (Linux fsnotify_move().)
        const auto tell = [](const Found &old_name, const Found &new_name, bool is_dir, bool replaced) {
            const uint32_t dir = is_dir ? IN_ISDIR : 0u, cookie = kazakiri_any() ? kazakiri_cookie() : 0;
            kazakiri_notify(old_name, IN_MOVED_FROM | dir, cookie);
            kazakiri_notify(new_name, IN_MOVED_TO | dir, cookie);
            if (replaced) kazakiri_itself(new_name, IN_ATTRIB | (new_name.st.is_dir ? IN_ISDIR : 0u));
            kazakiri_itself(old_name, IN_MOVE_SELF);
        };
        const bool replaced = flags != kRenameExchange && to.there;
        tell(from, to, move.is_dir, replaced);
        if (flags == kRenameExchange) tell(to, from, move.other_dir, false);
        if (replaced) last.let_go();
        // (What goes by its path goes by another one now.)
        if (kazakiri_any() && !from.place.numbered()) kazakiri_moved(kazakiri_key(from.place), kazakiri_key(to.place));
    }
    return 0;
}

static int64_t linux_link(Esper *me, int64_t from_dir, uint64_t from_va, int64_t to_dir, uint64_t to_va, uint32_t flags) {
    constexpr uint32_t kFollow = 0x400, kEmptyPath = 0x1000;
    if ((flags & ~(kFollow | kEmptyPath)) != 0) return -22;
    // (No name and AT_EMPTY_PATH: a file that has none yet cannot be given one here. -ENOENT.)
    Route old_way(me, from_dir, from_va), new_way(me, to_dir, to_va, 1);
    Found from, to;
    LateranSection section;
    int64_t no = walk_to(me, section, old_way, (flags & kFollow) != 0 ? Last::follow : Last::stay, &from);
    if (no != 0) return no;
    section.enter();
    if (no = walk_to(me, section, new_way, Last::name, &to); no != 0) return no;
    section.enter();
    if (from.made != nullptr || procfs_path(from.abs)) return !from.there ? -2 : from.place.mount != to.place.mount ? -18 : -1;
    LateranLink link{from.abs, to.abs, to.slash, me, dir_change_denied};
    // (Two names for one file have to be in one layer. What is wrong with the names
    // lateran_link() says.)
    if (from.there && !to.there && !to.slash && to.leaf == Leaf::name) {
        if (from.place.mount != to.place.mount) return -18; // -EXDEV
        if (no = may_be_made(me, to); no != 0) return no;
        if (from.st.nlink == 0) return -2;                  // it was removed
        if (!from.st.is_dir && (no = overlay_raise(from.overlay, from.abs, /*itself=*/true)) != 0) return no;
    }
    if (no = lateran_link(link); no != 0) return no;
    if (to.place.up.fs != 0) to.place.at = from.st.handle;
    kazakiri_itself(from, IN_ATTRIB);
    kazakiri_notify(to, IN_CREATE);
    return 0;
}

// ---- [Pilgrimage] mount(), umount2() and namespaces ---------------------------------
// Where a mount call is about. It stays that one for as long as this is there, whatever
// somebody else does to the names in between.
struct Spot : Found {
    bool held = false;
    Spot() = default;
    Spot(const Spot &) = delete;
    ~Spot() {
        if (!held) return;
        LateranSection section;
        place_drop(&place);
    }
};
// The end of the way, for a mount, a mount's source, a layer: 0, -ENOENT, -EACCES, ...
static int64_t spot_of(Esper *me, Route &way, Spot *spot) {
    LateranSection section;
    if (const int64_t no = walk_to(me, section, way, Last::follow, spot); no != 0) return no;
    if (!spot->there) return -2;
    section.enter();
    spot->held = place_hold(spot->place);
    return spot->held ? 0 : -12;
}

// The next of the options "a,b=c,...", cut out of `*rest`. `value`: nullptr if it has none.
static bool next_option(char **rest, const char **name, const char **value) {
    char *p = *rest;
    while (*p == ',') ++p;
    *name = p;
    *value = nullptr;
    if (*p == 0) return false;
    for (; *p != 0 && *p != ','; ++p)
        if (*p == '=' && *value == nullptr) {
            *p = 0;
            *value = p + 1;
        }
    if (*p != 0) *p++ = 0;
    *rest = p;
    return true;
}

// All of `s` as a number.
static bool whole_number(const char *s, uint32_t base, uint32_t *out) {
    if (s == nullptr || *s == 0) return false;
    uint32_t n = 0;
    for (; *s != 0; ++s) {
        const uint32_t digit = static_cast<uint32_t>(*s - '0');
        if (digit >= base || n > (~0u - digit) / base) return false;
        n = n * base + digit;
    }
    *out = n;
    return true;
}

// So much of something, "512", "0x200", "10m" (Linux memparse()): what follows is `*rest`.
static uint64_t some_amount(const char *s, const char **rest) {
    uint32_t base = 10;
    if (*s == '0') {
        base = 8;
        if ((s[1] | 0x20) == 'x') base = 16, s += 2;
    }
    uint64_t n = 0;
    for (;; ++s) {
        const char c = static_cast<char>(*s | 0x20);
        const uint32_t digit = *s >= '0' && *s <= '9' ? static_cast<uint32_t>(*s - '0') : c >= 'a' && c <= 'f' ? static_cast<uint32_t>(c - 'a') + 10 : 99;
        if (digit >= base) break;
        n = n * base + digit;
    }
    constexpr char kUnits[] = "kmgtpe";
    for (uint32_t i = 0; *s != 0 && kUnits[i] != 0; ++i)
        if ((*s | 0x20) == kUnits[i]) {
            n <<= 10 * (i + 1);
            ++s;
            break;
        }
    *rest = s;
    return n;
}

// What a tmpfs is to be like (Linux shmem_parse_one()). False: something else was asked for.
struct TmpfsAsked {
    uint32_t mode, uid, gid;
    TestamentMost most;
};
static bool tmpfs_options(char *options, TmpfsAsked *asked) {
    // (These have to do with things that there are none of here.)
    static const char *const kOther[] = {"huge", "mpol", "noswap", "inode32", "inode64"};
    for (const char *name, *value; next_option(&options, &name, &value);) {
        const char *rest = "";
        bool good = false;
        if (str_eq(name, "mode")) {
            good = whole_number(value, 8, &asked->mode);
        } else if (str_eq(name, "uid")) {
            good = whole_number(value, 10, &asked->uid);
        } else if (str_eq(name, "gid")) {
            good = whole_number(value, 10, &asked->gid);
        } else if (value != nullptr && str_eq(name, "size")) {
            uint64_t n = some_amount(value, &rest);
            if (*rest == '%') { // of the memory
                ++rest;
                n = n * tree_diagram_total_pages() * 4096 / 100;
            }
            asked->most.pages = n / 4096 + (n % 4096 != 0);
            good = *rest == 0;
        } else if (value != nullptr && str_eq(name, "nr_blocks")) {
            asked->most.pages = some_amount(value, &rest);
            good = *rest == 0 && asked->most.pages >> 51 == 0;
        } else if (value != nullptr && str_eq(name, "nr_inodes")) {
            asked->most.inodes = some_amount(value, &rest);
            good = *rest == 0;
        }
        for (const char *other : kOther) good = good || str_eq(name, other);
        if (!good) return false;
    }
    return true;
}

static int64_t mount_new_tmpfs(Esper *me, const Spot &at, char *options, uint32_t flags, const char *source) {
    TmpfsAsked asked = {01777u, me->fsuid_eff(), me->fsgid_eff(), testament_usual()};
    if (!tmpfs_options(options, &asked)) return -22;
    if (!at.st.is_dir) return -20;
    LateranSection section;
    return mount_tmpfs(me->mount_ns, at.place, asked.mode & 07777u, asked.uid, asked.gid, asked.most, flags, source);
}

// mount -o remount,size=...: it may have more or less from now on. (The rest of what can be said
// about a tmpfs is for a new one.)
static int64_t remount_tmpfs(uint32_t root, char *options) {
    TmpfsAsked asked = {};
    TestamentUse now;
    if (!testament_use(root, &now)) return -22;
    asked.most = now.most;
    return tmpfs_options(options, &asked) && testament_limit(root, asked.most) ? 0 : -22;
}

static int64_t mount_new_overlay(Esper *me, const Spot &at, char *options, uint32_t flags, const char *source) {
    const char *lower = nullptr, *upper = nullptr, *work = "";
    for (const char *name, *value; next_option(&options, &name, &value);) {
        if (str_eq(name, "lowerdir")) lower = value;
        if (str_eq(name, "upperdir")) upper = value;
        if (str_eq(name, "workdir") && value != nullptr) work = value; // (none is needed here)
    }
    OverlayLayers dirs;
    Spot spots[4]; // (they stay what they are until the overlay has them)
    const auto keep = [](const char *text, char *to) {
        uint32_t n = 0;
        for (; text[n] != 0 && n + 1 < kMountPath; ++n) to[n] = text[n];
        to[n] = 0;
        return text[n] == 0;
    };
    // (A layer is where the file systems have it: a directory that is this one whatever it is
    // called later.)
    const auto layer = [&](const char *text, char *to, char *name, bool changes) -> int64_t {
        Spot &p = spots[changes ? 3 : dirs.n_lower];
        Route way(me, text, 1);
        if (const int64_t no = spot_of(me, way, &p); no != 0) return no;
        if (!p.st.is_dir || p.place.layered || procfs_path(p.abs) || (changes && read_only(p.place))) return -22;
        (void)keep(text, name);
        return keep(p.abs, to) ? 0 : -36;
    };
    if (lower == nullptr) return -22;
    for (const char *p = lower;; ++p) {
        char one[kLateranPath];
        uint32_t n = 0;
        for (; *p != 0 && *p != ':' && n + 1 < sizeof(one); ++p) one[n++] = *p;
        one[n] = 0;
        if (n == 0 || dirs.n_lower == 3 || (*p != 0 && *p != ':')) return -22;
        if (const int64_t no = layer(one, dirs.lower[dirs.n_lower], dirs.lower_name[dirs.n_lower], false); no != 0) return no;
        ++dirs.n_lower;
        if (*p != ':') break;
    }
    if (upper != nullptr) {
        if (const int64_t no = layer(upper, dirs.upper, dirs.upper_name, true); no != 0) return no;
        (void)keep(work, dirs.work_name);
        dirs.has_upper = true;
    }
    if (!at.st.is_dir) return -20;
    LateranSection section;
    return mount_overlay(me->mount_ns, at.place, dirs, flags, source);
}

// mount(source, target, type, flags, options), by Linux's rules (path_mount()).
static int64_t linux_mount(Esper *me, const uint64_t *frame) {
    constexpr uint32_t kRemount = 0x20, kBind = 0x1000, kMove = 0x2000, kRec = 0x4000, kSilent = 0x8000,
                       kSharing = 0x1E0000,                      // MS_UNBINDABLE, MS_PRIVATE, MS_SLAVE, MS_SHARED
                       kTimes = 1024 | 2048 | 0x200000 | 0x1000000; // MS_NOATIME, NODIRATIME, RELATIME, STRICTATIME
    char type[32], source[kLateranPath], options[4096];
    const auto text = [&](uint64_t va, char *to, uint32_t cap) -> int64_t { // (nullptr: none)
        to[0] = 0;
        const int64_t n = va == 0 ? 0 : linux_copy_text(me, va, to, cap);
        return n == -36 ? -22 : n < 0 ? n : 0;
    };
    int64_t no = text(frame[2], type, sizeof(type));
    if (no == -22) no = 0; // (a type with a longer name than any there is)
    if (no == 0) no = text(frame[0], source, sizeof(source));
    const bool tmpfs = str_eq(type, "tmpfs"), overlay = str_eq(type, "overlay");
    if (no == 0) no = text(tmpfs || overlay || (frame[3] & kRemount) != 0 ? frame[4] : 0, options, sizeof(options));
    if (no != 0) return no;
    Spot at, from;
    {
        Route way(me, kAtFdCwd, frame[1]);
        if (no = spot_of(me, way, &at); no != 0) return no;
    }
    const auto find_source = [&] {
        Route way(me, source, 1);
        return source[0] == 0 ? -22 : spot_of(me, way, &from);
    };
    if (!visitor(me).can(kCapSysAdmin)) return -1; // -EPERM
    if (!lateran_pins_ready()) return -12;
    uint32_t flags = static_cast<uint32_t>(frame[3]);
    if ((flags & 0xFFFF0000u) == 0xC0ED0000u) flags &= 0xFFFFu; // MS_MGC_VAL, once needed
    const int ns = me->mount_ns;
    if ((flags & kRemount) != 0) {
        LateranSection section;
        const Mount &m = mount_of(at.place.mount);
        if ((flags & kTimes) == 0) flags |= m.flags & (kMountNoAtime | kMountNoDirAtime);
        if ((flags & kBind) == 0 && m.type == MountType::tmpfs && at.place == m.root)
            if (no = remount_tmpfs(m.root.at.id, options); no != 0) return no;
        return mount_change(at.place, flags, (flags & kBind) != 0);
    }
    if ((flags & (kBind | kSharing | kMove)) == 0 && type[0] == 0) return -22;
    if ((flags & kSharing) != 0 && (flags & kBind) == 0) {
        // (What is mounted in one namespace is never seen in another: they are all private.)
        const uint32_t how = flags & ~(kRec | kSilent);
        LateranSection section;
        return (how & ~kSharing) != 0 || (how & (how - 1)) != 0 || !(at.place == mount_of(at.place.mount).root) ? -22 : 0;
    }
    if ((flags & (kBind | kMove)) != 0) {
        if (no = find_source(); no != 0) return no;
        LateranSection section;
        return (flags & kBind) == 0 ? mount_move(at.place, from.place)
             : from.st.is_dir != at.st.is_dir ? -20 : mount_bind(ns, at.place, from.place, (flags & kRec) != 0);
    }
    if (overlay) return mount_new_overlay(me, at, options, flags, source);
    if (tmpfs) return mount_new_tmpfs(me, at, options, flags, source);
    // What there is one of shows up in a second place (in the /proc of a chroot).
    static constexpr struct {
        const char *name;
        MountType type;
    } kOnlyOnes[] = {{"proc", MountType::proc}, {"sysfs", MountType::sys}, {"devpts", MountType::pts},
                     {"cgroup2", MountType::groups}, {"cgroup", MountType::groups}, {"9p", MountType::host}};
    for (const auto &one : kOnlyOnes) {
        if (!str_eq(type, one.name)) continue;
        if (!at.st.is_dir) return -20;
        LateranSection section;
        return mount_again(ns, at.place, one.type, flags, source[0] != 0 ? source : type);
    }
    if (str_eq(type, "devtmpfs")) { // the /dev that everything began with
        if (!at.st.is_dir) return -20;
        LateranSection section;
        Place dev;
        if (!place_dev(mounts_root(0), &dev) || dev.at.fs == 0) return -19;
        return mount_again(ns, at.place, MountType::disk, flags, source[0] != 0 ? source : type, &dev);
    }
    // The disk is mounted, and there is no other.
    if (!str_eq(type, "ext2") && !str_eq(type, "ext3") && !str_eq(type, "ext4")) return -19; // -ENODEV
    no = find_source();
    return no != 0 ? no : -15; // -ENOTBLK
}

// umount2(): what was mounted there last. With MNT_DETACH it goes even if it is in use, and
// what is mounted in it goes, too; files that are open stay what they are.
static int64_t linux_umount(Esper *me, uint64_t path_va, uint64_t flags) {
    constexpr uint64_t kNoFollow = 8; // MNT_FORCE 1, MNT_DETACH 2, MNT_EXPIRE 4
    if ((flags & ~15ull) != 0) return -22;
    Route way(me, kAtFdCwd, path_va);
    Found at;
    LateranSection section;
    const int64_t no = walk_to(me, section, way, (flags & kNoFollow) != 0 ? Last::stay : Last::follow, &at);
    if (no != 0) return no;
    if (!at.there) return -2;
    if (!visitor(me).can(kCapSysAdmin)) return -1; // -EPERM
    section.enter();
    place_enter(&at.place); // "." may have something on top of it by now (Linux LOOKUP_MOUNTPOINT)
    return mount_leave(me, at.place, static_cast<uint32_t>(flags & 7u));
}

// pivot_root(): the caller's root moves to `old_va`, and what is mounted at `new_va` takes its
// place, for all who had it.
static int64_t linux_pivot(Esper *me, uint64_t new_va, uint64_t old_va) {
    if (!visitor(me).can(kCapSysAdmin)) return -1; // -EPERM
    Route way(me, kAtFdCwd, new_va), old_way(me, kAtFdCwd, old_va, 1);
    Found to, old;
    LateranSection section;
    int64_t no = walk_to(me, section, way, Last::follow, &to);
    if (no == 0) no = !to.there ? -2 : !to.st.is_dir ? -20 : 0;
    if (no != 0) return no;
    section.enter();
    no = walk_to(me, section, old_way, Last::follow, &old);
    if (no == 0) no = !old.there ? -2 : !old.st.is_dir ? -20 : 0;
    if (no != 0) return no;
    section.enter();
    return lateran_pins_ready() ? mount_pivot(me, to.place, old.place) : -12;
}

int64_t linux_new_namespaces(Esper *e, uint64_t flags) {
    static int g_next_ipc_ns = 0, g_next_net_ns = 0, g_next_time_ns = 0;
    const auto next = [](int *last) { return __atomic_add_fetch(last, 1, __ATOMIC_RELAXED); };
    const int mount_ns = e->mount_ns, uts_ns = e->uts_ns, user_ns = e->user_ns, time_ns = e->time_ns;
    int64_t no = 0;
    if (no == 0 && (flags & 0x04000000u /*CLONE_NEWUTS*/) != 0 && !uts_unshare(e)) no = -12; // -ENOMEM
    if (no == 0 && (flags & 0x10000000u /*CLONE_NEWUSER*/) != 0 && !metamorphose_apart(e)) no = -28; // -ENOSPC
    if (no == 0 && (flags & 0x00000080u /*CLONE_NEWTIME*/) != 0) {
        // CLOCK_MONOTONIC and _BOOTTIME there are what they were, until somebody writes to
        // /proc/<pid>/timens_offsets.
        e->time_ns = next(&g_next_time_ns);
    }
    // Process numbers: not the caller's own. Its children go there from now on, and the first one is
    // number 1. (Not a second time before it has any: Linux create_pid_namespace().)
    NumberSpace *births = nullptr;
    if (no == 0 && (flags & kCloneNewPid) != 0) {
        int why = -22;
        if (e->births == &esper_space(*e)) births = number_space_new(*e->births, &why);
        if (births == nullptr) no = why;
    }
    // Mounts: copies of those the caller has; from then on each has its own. (Last, because the
    // working directory and the root go along.)
    if (no == 0 && (flags & 0x00020000u /*CLONE_NEWNS*/) != 0) no = mounts_copy(e);
    if (no != 0) {
        e->mount_ns = mount_ns;
        e->uts_ns = uts_ns;
        e->user_ns = user_ns;
        e->time_ns = time_ns;
        number_space_drop(births);
        return no;
    }
    if (births != nullptr) {
        const uint64_t irq = anti_skill_lock_irqsave(g_esper_lock); // (/proc/<pid>/ns looks at it)
        NumberSpace *const before = e->births;
        e->births = births;
        anti_skill_unlock_irqrestore(g_esper_lock, irq);
        number_space_drop(before);
    }
    if (e->mount_ns != mount_ns) mounts_left(mount_ns);
    // System V: there is nothing yet. What is in the old one is out of reach, also for what
    // was to be undone there.
    if ((flags & 0x08040000u /*CLONE_NEWIPC, CLONE_SYSVSEM*/) != 0) exterior_gone(*e);
    if ((flags & 0x08000000u) != 0) {
        const int before = e->ipc_ns;
        e->ipc_ns = next(&g_next_ipc_ns);
        exterior_left(before);
    }
    // Network: the sockets it opens from now on are isolated (external traffic is net_ns 0
    // only) until a veth leads out.
    if ((flags & 0x40000000u /*CLONE_NEWNET*/) != 0) e->net_ns = next(&g_next_net_ns);
    return 0;
}

static bool socket_kind(FdKind k) {
    return k == FdKind::socket || k == FdKind::unix_sock || k == FdKind::netlink;
}

// ---- open() ------------------------------------------------------------------------
// openat(): a descriptor, an errno, or kFdParked (it waits at a FIFO).
static int64_t linux_open(Esper *me, uint64_t *frame) {
    constexpr uint32_t kCreate = 0x40, kExclusive = 0x80, kTruncate = kOpenTrunc, kDirectory = 0x4000, kNoFollow = 0x8000,
                       kTmpfile = 0x400000;
    uint32_t flags = static_cast<uint32_t>(frame[2]);
    const uint32_t mode = static_cast<uint32_t>(frame[3]);
    // O_PATH: a name for the file and nothing else. No other flag counts but these, and no
    // permission on the file itself is asked for.
    const bool path_only = (flags & kOpenPath) != 0;
    if (path_only) flags &= kOpenPath | kDirectory | kNoFollow | kOpenCloexec;
    // [Windowless] A replay of an open() that went to sleep waiting for the other side of a
    // FIFO: it has its end already, whatever the name leads to by now.
    if (Genten *const end = linux_file_kept(me); end != nullptr) return linux_fifo_wait(me, frame, *end, flags);
    // The access mode is a number, not two bits: 3 is for neither reading nor writing (an
    // ioctl) and asks for the right to do both. It used to pass for "write" with no question
    // asked: open(path, 3) opened every file.
    const uint32_t acc = flags & 3u;
    const bool writable = acc == 1 || acc == 2, trunc = (flags & kTruncate) != 0, tmpfile = (flags & kTmpfile) != 0;
    const bool create = (flags & kCreate) != 0 && !tmpfile, fresh = create && (flags & kExclusive) != 0;
    const uint32_t want = path_only ? 0
        : (acc == 0 ? kMayRead : acc == 1 ? kMayWrite : kMayRead | kMayWrite) | (trunc ? kMayWrite : 0);
    if (tmpfile ? !writable || (flags & kDirectory) == 0 : create && (flags & kDirectory) != 0) return -22;
    // From the first step on the way to the open file the file system is ours: what is found out
    // about it is so when the file is opened (Linux path_openat, may_open).
    Behind behind;
    Route way(me, static_cast<int32_t>(frame[0]), frame[1]);
    if (way.no != 0) return way.no;
    // The number comes first: without one no file is made or emptied (Linux do_sys_openat2()).
    if (const int no = linux_number(me); no < 0) return no; // -EMFILE
    Found found;
    Device device;
    LateranSection section;
    // (With a slash at the end only a directory can be meant, and none is made here.)
    const char *end = way.rest;
    while (*end != 0) ++end;
    const bool slash = create && end > way.rest + 1 && end[-1] == '/';
    const Last how = fresh || slash ? Last::name : (flags & kNoFollow) != 0 ? Last::stay : Last::follow;
    int64_t no = walk_to_device(me, section, way, how, &found, &device, nullptr, &behind);
    if (no != 0) return no;
    if (slash) return -21; // -EISDIR
    if (behind.any()) {
        way.drop();
        return open_behind(me, frame, behind, flags, want);
    }
    // A device comes ahead of what the disk has under its name.
    if (device.any()) {
        if (!path_only && device.leads == nullptr && (mount_of(found.place.mount).flags & kMountNoDev) != 0) return -13;
        way.drop();
        return device_open(me, device, flags, want);
    }
    const Visitor v = visitor(me);
    LateranEntry &st = found.st;
    bool made = false;
    if (tmpfile) {
        // A file without a name, in the file system of this directory. (Here it has one,
        // ".idxtmp.<number>", for as long as it takes to open it; and without O_EXCL, which says
        // that nobody will want to give it one, for good.)
        if (!found.there) return -2;
        if (!st.is_dir) return -20;              // -ENOTDIR
        if (procfs_path(found.abs)) return -95;  // -EOPNOTSUPP
        if (no = can_change(found.place); no != 0) return no;
        if (!church_may(v, st, kMayWrite | kMayExec)) return -13;
        if (no = overlay_raise(found.overlay, found.abs, /*itself=*/true); no != 0) return no;
        static uint64_t g_last = 0;
        char name[] = ".idxtmp.0123456789abcdef";
        uint64_t number = __atomic_add_fetch(&g_last, 1, __ATOMIC_RELAXED);
        for (uint32_t i = sizeof(name) - 1; i-- > 8; number >>= 4) name[i] = "0123456789abcdef"[number & 15u];
        const Place dir = found.place;
        found.dir = st;
        no = place_child(dir, name, &found.place, &st, found.abs, &found.overlay);
        if (no != -2) return no == 0 ? -17 : no;
        found.there = false;
    } else if (found.there) {
        const uint32_t type = st.mode & 0170000u;
        if (fresh) return -17; // -EEXIST (tar removes it then and begins anew)
        // With O_NOFOLLOW a link is an error, but for O_PATH: that is a descriptor of the
        // link itself.
        if (type == 0120000u && (flags & kDirectory) != 0) return -20;
        if (type == 0120000u && (!path_only || st.handle.fs == 0)) return -40; // -ELOOP
        // A directory can only be opened for reading.
        if (st.is_dir && (acc != 0 || create || trunc)) return -21; // -EISDIR
        if (!st.is_dir && (flags & kDirectory) != 0) return -20;
        const bool regular = type == 0100000u || type == 0, shut = read_only(found.place) && regular && (want & kMayWrite) != 0;
        if (shut && (trunc || (mount_of(found.place.mount).flags & kMountSuper) != 0)) return -30; // -EROFS
        // (What /proc/sys says of the kernel itself nobody can set, whatever they may do.)
        if (!church_may(v, st, want) || ((want & kMayWrite) != 0 && procfs_path(found.abs) && procfs_fixed(found.abs)))
            return -13; // -EACCES
        if (shut) return -30;
        if ((flags & kOpenNoAtime) != 0 && !church_owns(v, st)) return -1; // -EPERM
        if ((flags & kOpenDirect) != 0 && (type == 0010000u || st.handle.fs == 0)) return -22; // (as goes_direct() has it)
        if (trunc && (no = can_change(found.place)) != 0) return no;
        // [Windowless] A FIFO: its descriptor is an end of its pipe, and the open may have to
        // wait for the other side.
        if (type == 0010000u && !path_only) return linux_fifo_open(me, frame, way, found, flags, section);
        if (type == kTypeSock && !path_only) return -6; // -ENXIO: connect() is the way in
        // What is written through an overlay is its upper layer's file.
        if ((writable || trunc) && found.overlay >= 0) {
            if (no = overlay_raise(found.overlay, found.abs, /*itself=*/true); no != 0) return no;
            if (!lateran_stat_nofollow(found.abs, &st)) return -2;
        }
        if (trunc) drop_set_ids(me, found.abs, st);
    }
    if (!found.there) {
        if (!create && !tmpfile) return -2;
        if (procfs_path(found.abs)) return found.abs[1] == 's' ? -13 : -2; // -EACCES in /sys
        if (no = may_be_made(me, found); no != 0) return no;
        if (!lateran_pins_ready()) return -12;
        if (no = make_file(me, &found, mode); no != 0) return no;
        made = true;
    }
    no = linux_open_found(me, found, made ? flags & ~kTruncate : flags, &section);
    section.leave(); // (if it did not come to a file)
    if (tmpfile) {
        if (no < 0 || (flags & kExclusive) != 0) (void)lateran_unlink(found.abs);
    } else {
        if (made) kazakiri_notify(found, IN_CREATE);
        if (no >= 0 && !path_only) {
            const uint32_t dir = st.is_dir ? IN_ISDIR : 0u;
            kazakiri_notify(found, IN_OPEN | dir);
            if (trunc && !made) kazakiri_notify(found, IN_MODIFY | dir);
        }
    }
    return no;
}

// ---- what is said about a file ----------------------------------------------------------
// struct stat on AArch64.
struct LinuxStat {
    uint64_t dev, ino;
    uint32_t mode, nlink, uid, gid;
    uint64_t rdev, pad1;
    int64_t size;
    int32_t blksize, pad2;
    int64_t blocks, atime, atime_ns, mtime, mtime_ns, ctime, ctime_ns;
    uint32_t unused[2];
};
static_assert(sizeof(LinuxStat) == 128);

static void stat_of(const LateranEntry &e, LinuxStat *st) {
    st->mode = e.mode != 0 ? e.mode : e.is_dir ? 0040755u : 0100644u;
    st->size = static_cast<int64_t>(e.size);
    st->uid = e.uid;
    st->gid = e.gid;
    st->nlink = e.nlink;
    st->atime = e.atime.seconds;
    st->atime_ns = e.atime.nanos;
    st->mtime = e.mtime.seconds;
    st->mtime_ns = e.mtime.nanos;
    st->ctime = e.ctime.seconds;
    st->ctime_ns = e.ctime.nanos;
    st->ino = e.ino;
    if (e.dev != 0) st->dev = e.dev;
    st->blocks = static_cast<int64_t>(e.blocks512);
}
// A device is the same by name and by descriptor: ttyname() goes from the one to the other
// and compares.
static int64_t stat_device(const Device &d, LinuxStat *st) {
    LateranEntry entry = {};
    uint32_t rdev = 0;
    if (!device_entry(d, &entry, &rdev)) return -2; // -ENOENT: there is no such pty
    st->mode = entry.mode;
    st->uid = entry.uid;
    st->gid = entry.gid;
    st->ino = entry.ino;
    st->size = static_cast<int64_t>(entry.size); // (a link's)
    st->rdev = rdev;
    return 0;
}
// What statx() can say beyond that: in which mount it is (0: in none), whether that begins with it, and when it was made.
struct StatMore {
    uint32_t mount = 0;
    bool begins = false;
    LateranTime made = {0, LateranTime::kAsItIs};
    void in(const Place &p) {
        if (p.mount == 0) return;
        const Mount &m = mount_of(p.mount);
        mount = m.id;
        begins = p == m.root;
    }
};
// What is open, by its kind and not by its number: `cmd < file` and `cmd | cmd` once saw a
// terminal on descriptor 0. (`f`: somebody holds it.)
static int64_t stat_open(const Esper *me, const Genten &f, LinuxStat *st, StatMore *more = nullptr) {
    if (more != nullptr) more->in(f.place);
    if (Device d; device_of(f, &d)) return stat_device(d, st);
    LateranEntry entry = {};
    if (f.kind == FdKind::file) { // the file itself, also if it has no name any more (st_nlink is 0)
        if (!linux_file_stat(f, &entry)) return -2;
        stat_of(entry, st);
        if (more != nullptr) more->made = entry.btime;
        return 0;
    }
    const bool pipe = f.kind == FdKind::pipe_read || f.kind == FdKind::pipe_write, space = f.kind == FdKind::nsfd;
    if (LateranHandle fifo; pipe && windowless_file(f.pipe_idx, &fifo)) {
        const bool known = lateran_handle_stat(fifo, &entry);
        lateran_handle_close(fifo);
        if (known) {
            stat_of(entry, st);
            return 0;
        }
    }
    // No file at all: it has a number, the one its link in /proc shows, on a device of its own
    // (Linux pipefs, sockfs, anon_inodefs).
    st->mode = pipe ? 0010600u : f.kind == FdKind::unix_sock ? kTypeSock | inc_mode(f.sock_idx)
             : socket_kind(f.kind) ? kTypeSock | 0777u : space ? 0100444u : 0600u;
    st->dev = pipe ? 12 : socket_kind(f.kind) ? 8 : space ? kNsDev : 14;
    st->ino = nameless_number(f);
    if (space) return 0; // root's
    st->uid = pipe ? aiwass_at(f.pipe_idx)->uid : me->uid;
    st->gid = pipe ? aiwass_at(f.pipe_idx)->gid : me->gid;
    return 0;
}

bool linux_mapped(const Esper *reader, const Genten &f, const Place &root, uint32_t *dev, uint64_t *ino, char *name, uint32_t cap) {
    LinuxStat st = {};
    st.dev = 1; // (as for fstat())
    if (stat_open(reader, f, &st) != 0) st = {};
    *dev = static_cast<uint32_t>(st.dev);
    *ino = st.ino;
    if (open_name(f, root, name, cap) <= 0) name[0] = 0;
    return name[0] != 0;
}

// fstat(), fstatat() and statx(): `path_va` as seen from `dirfd`.
static int64_t stat_what(Esper *me, int64_t dirfd, bool by_path, uint64_t path_va, uint64_t flags, LinuxStat &st, StatMore *more) {
    st.dev = 1;
    st.nlink = 1;
    st.blksize = 4096; // read and write in such pieces
    int64_t no = 0;
    // AT_NO_AUTOMOUNT and the AT_STATX_* kinds of being up to date mean nothing here.
    if ((flags & ~0x7900ull) != 0) return -22;
    const bool itself = by_path && (path_va == 0 ? (flags & 0x1000u) != 0 : names_itself(me, path_va, flags));
    if (!by_path || (itself && dirfd != kAtFdCwd)) {
        ScopedFdLease lease;
        if (!lease.acquire(me, static_cast<uint32_t>(dirfd))) return -9;
        no = stat_open(me, *lease.file, &st, more);
    } else {
        // lstat(): the link itself, its own number and times, too. ldconfig keeps its cache by those
        // and gives up when two are the same.
        Behind behind;
        Route way = itself ? Route(me, ".") : Route(me, dirfd, path_va);
        Found found;
        Device device;
        LateranSection section;
        no = walk_to_device(me, section, way, (flags & 0x100u) != 0 ? Last::stay : Last::follow, &found, &device, nullptr, &behind);
        if (no == 0 && more != nullptr) more->in(found.place);
        section.leave();
        if (no == 0) no = behind.any() ? stat_open(me, behind.f(), &st, more) : device.any() ? stat_device(device, &st) : found.there ? 0 : -2;
        if (no == 0 && !behind.any() && !device.any()) {
            stat_of(found.st, &st);
            if (more != nullptr) more->made = found.st.btime;
        }
    }
    st.uid = linux_id_seen(me, st.uid, false); // (in a user namespace: by its numbers)
    st.gid = linux_id_seen(me, st.gid, true);
    return no;
}
static int64_t linux_stat(Esper *me, int64_t dirfd, bool by_path, uint64_t path_va, uint64_t to_va, uint64_t flags) {
    LinuxStat st = {};
    if (const int64_t no = stat_what(me, dirfd, by_path, path_va, flags, st, nullptr); no != 0) return no;
    return pr2_copy_to_user(me, to_va, &st, sizeof st) ? 0 : -14;
}

// statx(). `mask` says what somebody wants to know; all of what stat() says he is told anyway, and the mask in the answer says
// what there is. (It used to be -ENOSYS: libc asked stat() then, and nobody heard of mounts and of when a file was made.)
struct LinuxStatx {
    struct Time { int64_t seconds; uint32_t nanos, pad; };
    uint32_t mask, blksize;
    uint64_t attributes;
    uint32_t nlink, uid, gid, mode;
    uint64_t ino, size, blocks, attributes_mask;
    Time atime, btime, ctime, mtime;
    uint32_t rdev_major, rdev_minor, dev_major, dev_minor;
    uint64_t mount, spare[13];
};
static_assert(sizeof(LinuxStatx) == 256 && __builtin_offsetof(LinuxStatx, atime) == 0x40 && __builtin_offsetof(LinuxStatx, mount) == 0x90);
static int64_t linux_statx(Esper *me, int64_t dirfd, uint64_t path_va, uint32_t flags, uint32_t mask, uint64_t to_va) {
    constexpr uint32_t kBasic = 0x7ff, kBorn = 0x800, kMountId = 0x1000, kMountIdForGood = 0x4000, kMountRoot = 0x2000;
    if ((mask & 0x80000000u) != 0 || (flags & 0x6000u) == 0x6000u) return -22; // (AT_STATX_FORCE_SYNC and _DONT_SYNC at once)
    LinuxStat st = {};
    StatMore more;
    if (const int64_t no = stat_what(me, dirfd, true, path_va, flags, st, &more); no != 0) return no;
    LinuxStatx x = {};
    x.mask = kBasic;
    x.blksize = static_cast<uint32_t>(st.blksize);
    x.nlink = st.nlink;
    x.uid = st.uid;
    x.gid = st.gid;
    x.mode = st.mode;
    x.ino = st.ino;
    x.size = static_cast<uint64_t>(st.size);
    x.blocks = static_cast<uint64_t>(st.blocks);
    x.atime = {st.atime, static_cast<uint32_t>(st.atime_ns), 0};
    x.ctime = {st.ctime, static_cast<uint32_t>(st.ctime_ns), 0};
    x.mtime = {st.mtime, static_cast<uint32_t>(st.mtime_ns), 0};
    x.rdev_major = dev_major(static_cast<uint32_t>(st.rdev));
    x.rdev_minor = dev_minor(static_cast<uint32_t>(st.rdev));
    x.dev_major = dev_major(static_cast<uint32_t>(st.dev));
    x.dev_minor = dev_minor(static_cast<uint32_t>(st.dev));
    if ((mask & kBorn) != 0 && !more.made.omitted()) {
        x.mask |= kBorn;
        x.btime = {more.made.seconds, more.made.nanos, 0};
    }
    x.attributes_mask = kMountRoot;
    if (more.begins) x.attributes = kMountRoot;
    if (more.mount != 0) { // (no other mount ever gets this number)
        x.mask |= (mask & kMountIdForGood) != 0 ? kMountIdForGood : kMountId;
        x.mount = more.mount;
    }
    return pr2_copy_to_user(me, to_va, &x, sizeof x) ? 0 : -14;
}

static int64_t linux_readlink(Esper *me, int64_t dirfd, uint64_t path_va, uint64_t to_va, int32_t room) {
    // What the link says, cut to the buffer and without a NUL at the end.
    if (room <= 0) return -22;
    char says[4096 + sizeof(kDeleted)];
    int64_t n = 0;
    if (dirfd != kAtFdCwd && names_itself(me, path_va, 0x1000u)) {
        // No name: the link that the descriptor is of (O_PATH | O_NOFOLLOW).
        ScopedFdLease lease;
        if (!lease.acquire(me, static_cast<uint32_t>(dirfd))) return -9;
        const Genten &link = *lease.file;
        if (link.kind != FdKind::file || link.file.fs == 0) return -2;
        if (n = lateran_handle_readlink(link.file, says, sizeof(says)); n < 0) return -2;
    } else {
        Route way(me, dirfd, path_va);
        Found found;
        Device device;
        LateranSection section;
        if (const int64_t no = walk_to_device(me, section, way, Last::stay, &found, &device); no != 0) return no;
        if (device.any()) {
            if (device.leads == nullptr) return -22;
            while ((says[n] = device.leads[n]) != 0) ++n;
        } else if (!found.there) {
            return -2;
        } else if ((found.st.mode & 0170000u) != 0120000u) {
            return -22; // -EINVAL: it is there, but it is no link
        } else if (const ProcLink link = proc_link(found.abs); link.what != ProcLink::none && procfs_path(found.abs)) {
            // /proc/self/exe: the dynamic loader finds $ORIGIN with it. /proc/self/fd/<N>: ttyname()
            // turns a terminal's descriptor into "/dev/pts/N" with it.
            Behind what;
            if (const int64_t no = what.find(me, link); no != 0) return no;
            n = open_name(what.f(), esper_fs(me).root, says, sizeof(says));
            if (n <= 0) return n == 0 ? -2 : n;
        } else if (n = lateran_readlink(found.abs, says, sizeof(says)); n < 0) {
            return -2;
        }
    }
    if (n > room) n = room;
    return pr2_copy_to_user(me, to_va, says, static_cast<uint64_t>(n)) ? n : -14;
}

// faccessat(): could the user who STARTED this program do that (their real uid; with
// AT_EACCESS the ids that count for files)? It is how a set-user-ID program asks on behalf of
// its user, and `test -r`, `command -v`, configure ask it too.
static int64_t linux_access(Esper *me, int64_t dirfd, uint64_t path_va, uint64_t mode, uint64_t flags) {
    if ((mode & ~7ull) != 0 || (flags & ~0x1300ull) != 0) return -22;
    const uint32_t want = static_cast<uint32_t>(mode);
    const Visitor v = (flags & 0x200u) != 0 ? visitor(me) : visitor_real(me);
    const auto on = [&](const LateranEntry &st, const Place &place) -> int64_t {
        const uint32_t type = st.mode & 0170000u, mount = mount_of(place.mount).flags;
        const bool shut = (want & kMayWrite) != 0 && read_only(place) && (type == 0100000u || st.is_dir || type == 0120000u);
        if (shut && (mount & kMountSuper) != 0) return -30; // -EROFS
        if ((want & kMayExec) != 0 && type == 0100000u && (mount & kMountNoExec) != 0) return -13;
        return !church_may(v, st, want) ? -13 : shut ? -30 : 0;
    };
    const auto device_on = [&](const Device &d) -> int64_t {
        LateranEntry st = {};
        uint32_t rdev = 0;
        return !device_entry(d, &st, &rdev) ? -2 : church_may(v, st, want) ? 0 : -13;
    };
    const auto of_open = [&](const Genten &f) -> int64_t {
        if (Device d; device_of(f, &d)) return device_on(d);
        if (f.kind != FdKind::file) return 0; // (a pipe or a socket is its owner's to read and write)
        LateranEntry st = {};
        return linux_file_stat(f, &st) ? on(st, f.place) : -2;
    };
    const bool itself = names_itself(me, path_va, flags);
    if (itself && dirfd != kAtFdCwd) {
        ScopedFdLease lease;
        if (!lease.acquire(me, static_cast<uint32_t>(dirfd))) return -9;
        return of_open(*lease.file);
    }
    Behind behind;
    Route way = itself ? Route(me, ".") : Route(me, dirfd, path_va);
    Found found;
    Device device;
    LateranSection section;
    const int64_t no = walk_to_device(me, section, way, (flags & 0x100u) != 0 ? Last::stay : Last::follow, &found, &device, &v, &behind);
    if (no != 0) return no;
    if (behind.any()) return of_open(behind.f());
    if (device.any()) return device_on(device);
    return found.there ? on(found.st, found.place) : -2;
}

// ---- what is changed about it ---------------------------------------------------------------
static int64_t linux_chmod(Esper *me, int64_t dirfd, uint64_t path_va, uint32_t mode, uint64_t flags) {
    if ((flags & ~0x1100ull) != 0) return -22;
    const bool itself = names_itself(me, path_va, flags);
    if (itself && dirfd != kAtFdCwd) return chmod_open(me, static_cast<uint32_t>(dirfd), mode, true);
    Behind behind;
    Route way = itself ? Route(me, ".") : Route(me, dirfd, path_va);
    Found found;
    Device device;
    LateranSection section;
    int64_t no = walk_to_device(me, section, way, (flags & 0x100u) != 0 ? Last::stay : Last::follow, &found, &device, nullptr, &behind);
    if (no != 0) return no;
    if (behind.any()) return -22;
    if (device.any()) return device_change(me, device, &mode, 0, 0); // (sshd's pty_setowner)
    if (!found.there) return -2;
    // Nobody sets a link's mode, and only the owner (or CAP_FOWNER) a file's.
    if ((found.st.mode & 0170000u) == 0120000u) return -95; // -EOPNOTSUPP
    if (no = can_change(found.place); no != 0) return no;
    const Visitor v = visitor(me);
    if (!church_owns(v, found.st)) return -1; // -EPERM
    if (no = overlay_raise(found.overlay, found.abs, /*itself=*/true); no != 0) return no;
    if (no = lateran_chmod(found.abs, church_mode(v, found.st, mode)).no; no != 0) return no;
    kazakiri_notify(found, IN_ATTRIB | (found.st.is_dir ? IN_ISDIR : 0u));
    return 0;
}

// (With AT_SYMLINK_NOFOLLOW the link itself. It used to change what the link leads to: root's
// `chown -h` in a user's directory gave the user /etc/passwd.)
static int64_t linux_chown(Esper *me, int64_t dirfd, uint64_t path_va, uint32_t uid, uint32_t gid, uint64_t flags) {
    if ((flags & ~0x1100ull) != 0) return -22;
    const bool itself = names_itself(me, path_va, flags);
    if (itself && dirfd != kAtFdCwd) return chown_open(me, static_cast<uint32_t>(dirfd), uid, gid, true);
    Behind behind;
    Route way = itself ? Route(me, ".") : Route(me, dirfd, path_va);
    Found found;
    Device device;
    LateranSection section;
    int64_t no = walk_to_device(me, section, way, (flags & 0x100u) != 0 ? Last::stay : Last::follow, &found, &device, nullptr, &behind);
    if (no != 0) return no;
    if (behind.any()) return -22;
    if (device.any()) return device_change(me, device, nullptr, uid, gid);
    if (!found.there) return -2;
    if (no = can_change(found.place); no != 0) return no;
    if (!new_owners(me, &uid, &gid)) return -22;
    if (!church_may_chown(visitor(me), found.st, uid, gid)) return -1; // -EPERM
    if (no = overlay_raise(found.overlay, found.abs, /*itself=*/true); no != 0) return no;
    if (no = lateran_chown(found.abs, uid, gid).no; no != 0) return no;
    drop_set_ids(nullptr, found.abs, found.st);
    if (uid != ~0u || gid != ~0u) kazakiri_notify(found, IN_ATTRIB | (found.st.is_dir ? IN_ISDIR : 0u));
    return 0;
}

static int64_t linux_utimens(Esper *me, int64_t dirfd, uint64_t path_va, uint64_t times_va, uint64_t flags) {
    if ((flags & ~0x1100ull) != 0) return -22;
    // times[2] = { atime, mtime }, each timespec{tv_sec, tv_nsec}. NULL means UTIME_NOW for both.
    constexpr int64_t kNow = 0x3fffffff, kOmit = 0x3ffffffe;
    int64_t ts[4] = {0, kNow, 0, kNow};
    if (times_va != 0 && !pr2_copy_from_user(me, times_va, ts, sizeof(ts))) return -14;
    for (uint32_t k = 1; k < 4; k += 2)
        if (ts[k] != kNow && ts[k] != kOmit && (ts[k] < 0 || ts[k] > 999999999)) return -22;
    if (ts[1] == kOmit && ts[3] == kOmit) return 0; // nothing to set, nothing to look at
    const LateranTime now = lateran_now();
    const auto time = [&](uint32_t k) {
        return ts[k + 1] == kNow ? now : ts[k + 1] == kOmit ? LateranTime{0, LateranTime::kAsItIs}
                                                            : LateranTime{ts[k], static_cast<uint32_t>(ts[k + 1])};
    };
    const LateranTime atime = time(0), mtime = time(2);
    // Its owner (or CAP_FOWNER) may set anything; who may write the file may set them to
    // "now" (Linux setattr_prepare / utimes).
    const bool to_now = ts[1] == kNow && ts[3] == kNow;
    const auto denied = [&](const LateranEntry &st, const Place &place) -> int64_t {
        const Visitor v = visitor(me);
        if (const int64_t no = can_change(place); no != 0) return no;
        if (church_owns(v, st)) return 0;
        return !to_now ? -1 /*EPERM*/ : church_may(v, st, kMayWrite) ? 0 : -13 /*EACCES*/;
    };
    // (One time alone is what a read or a write would have changed: Linux fsnotify_change().)
    const uint32_t says = ts[1] == kOmit ? IN_MODIFY : ts[3] == kOmit ? IN_ACCESS : IN_ATTRIB;
    // No path at all is futimens(): the file the descriptor has open, whatever its name is now.
    // No name and AT_EMPTY_PATH is the same, or the working directory.
    if (path_va == 0 && (flags != 0 || dirfd == kAtFdCwd)) return flags != 0 ? -22 : -14;
    const bool itself = path_va != 0 && names_itself(me, path_va, flags);
    if (path_va == 0 || (itself && dirfd != kAtFdCwd)) {
        ScopedFdLease lease;
        if (!lease.acquire(me, static_cast<uint32_t>(dirfd))) return -9;
        const Genten &f = *lease.file;
        if (!itself && f.name_only()) return -9;
        if (f.kind != FdKind::file) return 0; // a pipe, a terminal: keeps no times
        LateranSection section;
        LateranEntry st = {};
        if (!linux_file_stat(f, &st, &section)) return -2;
        int64_t no = denied(st, f.place);
        if (no == 0) no = linux_file_utime(f, atime, mtime);
        if (no == 0) kazakiri_through(f, says);
        return no;
    }
    // AT_SYMLINK_NOFOLLOW: the times of the link itself (dpkg sets those of every link it
    // unpacks, before what it leads to is there).
    Behind behind;
    Route way = itself ? Route(me, ".") : Route(me, dirfd, path_va);
    Found found;
    Device device;
    LateranSection section;
    int64_t no = walk_to_device(me, section, way, (flags & 0x100u) != 0 ? Last::stay : Last::follow, &found, &device, nullptr, &behind);
    if (no != 0) return no;
    if (behind.any() || device.any()) return 0;
    if (!found.there) return -2;
    if (no = denied(found.st, found.place); no != 0) return no;
    if (no = overlay_raise(found.overlay, found.abs, /*itself=*/true); no != 0) return no;
    if (no = lateran_utime(found.abs, atime, mtime).no; no != 0) return no;
    kazakiri_notify(found, says | (found.st.is_dir ? IN_ISDIR : 0u));
    return 0;
}

// truncate(). `*too_long`: the caller's limit forbids it, and SIGXFSZ says so.
static int64_t linux_truncate(Esper *me, uint64_t path_va, uint64_t size, bool *too_long) {
    if (static_cast<int64_t>(size) < 0) return -22;
    Behind behind;
    Route way(me, kAtFdCwd, path_va);
    Found found;
    LateranSection section;
    int64_t no = walk_to(me, section, way, Last::follow, &found, nullptr, &behind);
    if (no != 0) return no;
    if (behind.any()) return -22;
    if (!found.there) return -2;
    const LateranEntry &st = found.st;
    if (st.is_dir) return -21; // -EISDIR
    if ((st.mode & 0170000u) != 0 && (st.mode & 0170000u) != 0100000u) return -22; // a FIFO
    // Changing a file's size is writing it.
    if (no = can_change(found.place); no != 0) return no;
    if (!church_may(visitor(me), st, kMayWrite)) return -13; // -EACCES
    if (st.handle.fs != 0 && shahon_running(st.handle)) return -26; // -ETXTBSY
    if (linux_fsize_grow_denied(me, static_cast<int64_t>(st.size), size)) { // [SystemScan]
        *too_long = true;
        return -27; // -EFBIG
    }
    if (no = overlay_raise(found.overlay, found.abs, /*itself=*/true); no != 0) return no;
    if (no = lateran_truncate(found.abs, size); no != 0) return no;
    drop_set_ids(me, found.abs, st);
    kazakiri_notify(found, IN_MODIFY);
    return 0;
}

// fallocate(). With mode 0 there is room for all of the range from now on, and the file is at
// least that long; FALLOC_FL_KEEP_SIZE leaves its length alone, and FALLOC_FL_PUNCH_HOLE, only
// together with that, makes zeros of it and gives the room back. A tmpfs does all of this. On the
// disk the file becomes longer, and no room is kept; the rest is refused there, as by Linux's ext2,
// so that whoever wants zeros writes them. (All of it used to be answered with "done": where a hole
// was asked for the old bytes stayed.) `*too_long`: see linux_truncate().
static void linux_fallocate(Esper *me, uint64_t *frame, bool *too_long) {
    constexpr uint32_t kKeepSize = 1, kPunchHole = 2;
    const uint32_t mode = static_cast<uint32_t>(frame[1]);
    const uint64_t off = frame[2], len = frame[3];
    const auto answer = [frame](int64_t r) { frame[0] = static_cast<uint64_t>(r); };
    const Genten *const file = file_of(me, frame);
    if (file == nullptr) return answer(-9);
    const Genten &f = *file;
    const bool keep = (mode & kKeepSize) != 0, hole = (mode & kPunchHole) != 0;
    if (static_cast<int64_t>(off) < 0 || static_cast<int64_t>(len) <= 0) return answer(-22);
    if ((mode & ~(kKeepSize | kPunchHole)) != 0 || (hole && !keep)) return answer(-95); // -EOPNOTSUPP
    if (f.kind == FdKind::pipe_read || f.kind == FdKind::pipe_write) return answer((f.kind == FdKind::pipe_write || f.pipe_both) ? -29 : -9);
    if (f.kind != FdKind::file) return answer(-19); // -ENODEV
    if (!f.writable) return answer(-9);
    if (len > INT64_MAX - off) return answer(-27);
    const LateranHandle on = f.file;
    if (on.fs != kLateranHandleTmpfs && mode != 0) return answer(-95);
    const uint64_t end = off + len;
    uint64_t done = linux_xfer_resume(me), size = 0;
    if (done == 0) { // the call itself, not a repetition
        if (on.fs != 0 && !lateran_handle_size(on, &size)) return answer(-5);
        if (on.fs == 0) size = static_cast<uint64_t>(linux_file_size(f));
        if (linux_fsize_grow_denied(me, static_cast<int64_t>(size), end)) { // [SystemScan] (also with KEEP_SIZE)
            *too_long = true;
            return answer(-27);
        }
    }
    if (on.fs != kLateranHandleTmpfs) {
        if (const int64_t no = disk_has_room(on); no != 0) return answer(no);
        const int64_t no = end > size ? linux_file_truncate(me, f, end) : 0;
        if (no != 0) return answer(no == -27 ? -27 : -28);
    } else if (hole) {
        if (const int64_t no = lateran_handle_hole(on, off, len); no != 0) return answer(no);
    } else {
        const int64_t n = lateran_handle_reserve(on, off + done, len - done, keep);
        done += n > 0 ? static_cast<uint64_t>(n) : 0;
        if (n > 0 && done < len) { // enough at one time: the rest when the call is made again
            linux_xfer_note(me, done);
            call_goes_on(*me);
            return;
        }
        linux_xfer_end(me);
        if (n < 0) return answer(n);
    }
    kazakiri_through(f, IN_MODIFY);
    answer(0);
}

// statfs() and fstatfs().
static int64_t linux_statfs(Esper *me, uint64_t from, bool by_path, uint64_t to_va) {
    struct {
        uint64_t type, bsize, blocks, bfree, bavail, files, ffree;
        int32_t fsid[2];
        uint64_t namelen, frsize, flags, spare[4];
    } out = {};
    static_assert(sizeof(out) == 120);
    out.bsize = out.frsize = 4096;
    out.namelen = 255;
    out.flags = 0x20u; // ST_VALID
    Place place;
    LateranHandle file;
    bool nameless = false;
    {
        ScopedFdLease lease;
        Behind behind;
        Route way = by_path ? Route(me, kAtFdCwd, from) : Route(me, ".");
        const Genten *open = nullptr;
        if (by_path) {
            Found found;
            Device device;
            LateranSection section;
            const int64_t no = walk_to_device(me, section, way, Last::follow, &found, &device, nullptr, &behind);
            if (no != 0) return no;
            if (!behind.any() && !device.any() && !found.there) return -2; // (it answered for any path at all)
            place = found.place;
            file = found.st.handle;
            if (behind.any()) open = &behind.f();
        } else {
            if (!lease.acquire(me, static_cast<uint32_t>(from))) return -9; // -EBADF
            open = lease.file;
        }
        if (open != nullptr) {
            const FdKind kind = open->kind;
            place = open->place;
            file = open->file;
            nameless = kind != FdKind::file && place.mount == 0 && !device_kind(kind);
            // PIPEFS_MAGIC, SOCKFS_MAGIC, NSFS_MAGIC, ANON_INODE_FS_MAGIC
            if (nameless) out.type = kind == FdKind::pipe_read || kind == FdKind::pipe_write ? 0x50495045
                                     : socket_kind(kind) ? 0x534F434B : kind == FdKind::nsfd ? 0x6e736673 : 0x09041934;
        }
    }
    if (!nameless) {
        LateranSection section;
        const Mount &m = mount_of(place.mount);
        constexpr uint64_t kMagic[] = {0xEF53, 0x9fa0, 0x62656572, 0x1cd1, 0x01021997, 0x01021994, 0x63677270, 0x794c7630};
        MountType type = place.mount != 0 ? m.type : file.fs == kLateranHandleTmpfs ? MountType::tmpfs : MountType::disk;
        out.type = kMagic[static_cast<int>(type)];
        const uint32_t f = m.flags;
        out.flags |= (f & 15u) | ((f & kMountSuper) != 0 ? 1u : 0u) | (f & (kMountNoAtime | kMountNoDirAtime)) |
                     ((f & kMountNoLinks) != 0 ? 8192u : 0u) | ((f & kMountNoAtime) == 0 ? 4096u : 0u);
        // An overlay has as much room as the layer on top of it. (/proc and the like keep nothing.)
        if (type == MountType::overlay) {
            file = overlay_top(m.layers - 1);
            type = file.fs == kLateranHandleTmpfs ? MountType::tmpfs : MountType::disk;
        }
        if (type == MountType::disk) {
            Ext2FsStats disk = {};
            if (lateran_disk_stats(&disk)) {
                out.bsize = out.frsize = disk.block_size;
                out.blocks = disk.total_blocks;
                out.bfree = out.bavail = disk.free_blocks;
                out.files = disk.total_inodes;
                out.ffree = disk.free_inodes;
                out.namelen = disk.namelen_max;
            }
            out.fsid[0] = static_cast<int32_t>(kDiskDev);
        } else if (type == MountType::tmpfs) {
            // (Of one without a limit all of this stays 0.)
            TestamentUse now;
            if (testament_use((place.mount != 0 && !place.layered ? m.root.at : file).id, &now)) {
                const auto left = [](uint64_t most, uint64_t used) { return most > used ? most - used : 0; };
                out.blocks = now.most.pages;
                out.bfree = out.bavail = left(now.most.pages, now.pages);
                out.files = now.most.inodes;
                out.ffree = left(now.most.inodes, now.inodes);
            }
        }
    }
    return pr2_copy_to_user(me, to_va, &out, sizeof(out)) ? 0 : -14;
}

// memfd_create(): a file of the kernel's own tmpfs, which is mounted nowhere, whose name is
// taken away as soon as it is open. It lives for as long as somebody has it open or mapped.
// (Without MFD_ALLOW_SEALING it is sealed against seals from the beginning: fcntl(F_ADD_SEALS).)
static int64_t linux_memfd(Esper *me, uint64_t name_va, uint64_t flags) {
    constexpr char kPrefix[] = "/memfd:";
    constexpr uint64_t kCloexec = 1, kMaySeal = 2, kNoExec = 8, kExec = 0x10; // (MFD_HUGETLB 4: there are none)
    Found at;
    char name[250]; // MFD_NAME_MAX_LEN, and the NUL
    if ((flags & ~(kCloexec | kMaySeal | kNoExec | kExec)) != 0 || (flags & (kNoExec | kExec)) == (kNoExec | kExec)) return -22;
    const int64_t n = linux_copy_text(me, name_va, name, sizeof(name));
    if (n < 0) return n == -36 ? -22 : n;
    if (const int no = linux_number(me); no < 0) return no;
    uint32_t t = 0;
    for (; kPrefix[t] != 0; ++t) at.place.text[t] = kPrefix[t];
    for (uint32_t i = 0; name[i] != 0 && t + 1 < sizeof(at.place.text); ++i) at.place.text[t++] = name[i];
    at.place.text[t] = 0;
    LateranSection section;
    static uint64_t g_last = 0;
    uint32_t end = lateran_anchor(at.abs, mounts_nameless());
    at.abs[end++] = '/';
    char digits[20];
    uint32_t k = 0;
    for (uint64_t number = ++g_last; number != 0; number /= 10) digits[k++] = static_cast<char>('0' + number % 10);
    while (k != 0) at.abs[end++] = digits[--k];
    at.abs[end] = 0;
    lateran_set_create(me->fsuid_eff(), me->fsgid_eff(), (flags & kNoExec) != 0 ? 0666u : 0777u);
    int64_t made = lateran_write_file(at.abs, "", 0);
    lateran_reset_create();
    if (made >= 0 && !lateran_stat_nofollow(at.abs, &at.st)) made = -5;
    // One that may be sealed, and one that nobody can make a program of (MFD_NOEXEC_SEAL implies that it may be).
    if (made >= 0 && (flags & (kMaySeal | kNoExec)) != 0 &&
        (made = lateran_handle_sealed(at.st.handle, (flags & kNoExec) != 0 ? kSealExec : 0)) != 0) (void)lateran_unlink(at.abs);
    if (made < 0) return made;
    at.there = true;
    const int fd = linux_open_found(me, at, 2u /*O_RDWR*/ | ((flags & kCloexec) != 0 ? kOpenCloexec : 0), &section);
    section.leave();
    (void)lateran_unlink(at.abs);
    return fd;
}

// inotify_add_watch(): what the way leads to is watched, whatever it is called later.
static int64_t linux_watch(Esper *me, uint64_t fd, uint64_t path_va, uint32_t mask) {
    constexpr uint32_t kKnown = IN_ALL | IN_UNMOUNT | IN_Q_OVERFLOW | IN_IGNORED | IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK |
                                IN_MASK_CREATE | IN_MASK_ADD | IN_ISDIR | IN_ONESHOT;
    if (mask == 0 || (mask & ~kKnown) != 0) return -22;
    ScopedFdLease lease;
    if (!lease.acquire(me, static_cast<uint32_t>(fd))) return -9;
    if (lease.file->kind != FdKind::inotify || (mask & (IN_MASK_ADD | IN_MASK_CREATE)) == (IN_MASK_ADD | IN_MASK_CREATE)) return -22;
    Behind behind;
    Route way(me, kAtFdCwd, path_va);
    Found found;
    LateranSection section;
    const int64_t no = walk_to(me, section, way, (mask & IN_DONT_FOLLOW) != 0 ? Last::stay : Last::follow, &found, nullptr, &behind);
    if (no != 0) return no;
    if (behind.any()) return -2; // (nothing ever happens to it that is told)
    if (!found.there) return -2;
    if ((mask & IN_ONLYDIR) != 0 && !found.st.is_dir) return -20;
    // Who opens what in there is not for everybody.
    if (!church_may(visitor(me), found.st, kMayRead)) return -13; // -EACCES
    return kazakiri_watch(lease.file->sock_idx, kazakiri_key(found.place), mask);
}

// (Linux do_coredump().) It is the user's own and nobody else reads it. What is there
// already is written over only if it is just such a file: no link, no other name for it,
// nobody else's.
bool linux_core_file(Esper *e, const char *data, uint32_t len) {
    Route way(e, "core");
    Found at;
    LateranSection section;
    pen_room(); // (nobody makes this call again later)
    int64_t no = walk_to_new(e, section, way, &at);
    if (no == -17 && at.leaf == Leaf::name && !procfs_path(at.abs) && (at.st.mode & 0170677u) == 0100600u &&
        at.st.nlink == 1 && at.st.uid == e->fsuid_eff())
        no = read_only(at.place) ? -30 : overlay_raise(at.overlay, at.abs, /*itself=*/true);
    if (no != 0) return false;
    lateran_set_create(e->fsuid_eff(), e->fsgid_eff(), 0600u);
    const bool there = lateran_write_file(at.abs, data, len) == static_cast<int64_t>(len); // (of half a one nothing is said)
    lateran_reset_create();
    if (there && kazakiri_any() && lateran_stat_nofollow(at.abs, &at.st)) {
        if (at.place.up.fs != 0) at.place.at = at.st.handle;
        if (!at.there) kazakiri_notify(at, IN_CREATE);
        for (uint32_t what = IN_OPEN | IN_MODIFY | IN_CLOSE_WRITE; what != 0; what &= what - 1)
            kazakiri_notify(at, (what & IN_OPEN) != 0 ? IN_OPEN : (what & IN_CLOSE_WRITE) != 0 ? IN_CLOSE_WRITE : IN_MODIFY);
    }
    return there;
}

// Both SO_*TIMEO variants carry two signed 64-bit fields on AArch64.
static bool socket_time_option(uint32_t opt) {
    return opt == 20 || opt == 21 || opt == 66 || opt == 67;
}

// Questions about who the peer is. They must not fall into the "accepted, all
// zero" default of getsockopt: a caller would take the zeros for an identity.
// SO_PEERSEC (no security module here) and SO_PEERPIDFD have no answer and are
// refused.
static bool socket_identity_option(uint32_t opt) {
    return opt == 17 /*SO_PEERCRED*/ || opt == 59 /*SO_PEERGROUPS*/ ||
           opt == 31 /*SO_PEERSEC*/ || opt == 77 /*SO_PEERPIDFD*/;
}

static bool socket_option_supported(const uint64_t *frame) {
    if (static_cast<uint32_t>(frame[1]) != 1 /*SOL_SOCKET*/) return false;
    const uint32_t opt = static_cast<uint32_t>(frame[2]);
    return socket_time_option(opt) || opt == 3 /*SO_TYPE*/ || opt == 4 /*SO_ERROR*/ ||
           opt == 30 /*SO_ACCEPTCONN*/ || opt == 38 /*SO_PROTOCOL*/ || opt == 39 /*SO_DOMAIN*/ ||
           socket_identity_option(opt);
}

// The caller holds the same open file through validation and copyout. Only
// SO_ERROR may consume a pending connect error. Read listen state directly:
// a listener may be empty and a connected stream may be readable.
static int32_t socket_option_int(const Genten &f, uint32_t opt) {
    const int s = f.sock_idx;
    const bool local = f.kind == FdKind::unix_sock, keeper = f.kind == FdKind::netlink;
    AntennaKind kind = AntennaKind::tcp;
    uint8_t protocol = 0, type = 0;
    int32_t spoken = 0;
    if (keeper) keeper_facts(s, &type, &spoken);
    else if (!local) (void)antenna_facts(s, &kind, nullptr, &protocol);
    switch (opt) {
    case 3: // SO_TYPE, without creation flags
        return keeper ? type : local ? inc_type(s) : kind == AntennaKind::tcp ? 1 : kind == AntennaKind::raw ? 3 : 2;
    case 4: // SO_ERROR
        return static_cast<int32_t>(keeper ? keeper_error(s) : local ? inc_take_error(s) : antenna_sock_error(s));
    case 30: return local ? inc_listening(s) : !keeper && antenna_listening(s); // SO_ACCEPTCONN
    case 38: return keeper ? spoken : protocol;                                 // SO_PROTOCOL
    case 39: return keeper ? 16 : local ? 1 : f.is_v6 ? 10 : 2;                 // SO_DOMAIN
    default: return -92; // ENOPROTOOPT
    }
}

// The calling process, as SO_PEERCRED will report it to the other end.
static PeerCred process_cred(const Esper *me) {
    PeerCred c;
    static_assert(sizeof(c.groups) == sizeof(me->groups));
    c.process = NumberRef(me->group->number);
    c.euid = me->euid;
    c.egid = me->egid;
    c.group_count = me->group_count;
    for (uint32_t i = 0; i < me->group_count; ++i) c.groups[i] = me->groups[i];
    return c;
}

// struct ucred
struct SocketCred { int32_t pid; uint32_t uid, gid; };

// Linux cred_to_ucred: the peer in the reader's namespaces. A process the
// reader's pid namespace cannot see is 0, an id its user namespace does not map
// is the overflow id, and a socket nobody was recorded for answers 0 / -1 / -1.
static SocketCred socket_peer_cred(Esper *me, const PeerCred &p) {
    if (!p.process) return {0, UINT32_MAX, UINT32_MAX};
    return {static_cast<int32_t>(p.process.seen(me)), linux_id_seen(me, p.euid, false), linux_id_seen(me, p.egid, true)};
}

static int64_t socket_option_io(Esper *me, const uint64_t *frame, bool set) {
    Genten *const file = file_of(me, frame);
    if (file == nullptr) return -9; // EBADF
    Genten &f = *file;
    if (!socket_kind(f.kind)) return -88; // ENOTSOCK
    const uint32_t opt = static_cast<uint32_t>(frame[2]);
    const bool time = socket_time_option(opt);
    const bool send = opt == 21 || opt == 67;
    struct { int64_t sec, usec; } tv = {};
    SocketCred cred = {};
    uint32_t groups[Esper::kMaxGroups];
    int32_t value = 0;
    int32_t size = sizeof value;
    void *data = &value;
    if (time) { size = sizeof tv; data = &tv; }
    else if (opt == 17 && !set) { size = sizeof cred; data = &cred; }
    else if (opt == 59 && !set) { size = sizeof groups; data = groups; }
    if (set) {
        if (static_cast<int32_t>(frame[4]) < size) return -22;
        if (!pr2_copy_from_user(me, frame[3], data, size)) return -14;
        if (!time) return -92; // read-only options
        if (tv.usec < 0 || tv.usec >= 1000000) return -33; // EDOM
        // Linux sock_set_timeout: negative seconds mean no wait. Extremely
        // large positive intervals saturate to unlimited, never wrap short.
        int64_t us = 0;
        if (tv.sec < 0) us = -1;
        else if (tv.sec <= (INT64_MAX - tv.usec) / 1000000)
            us = tv.sec * 1000000 + tv.usec;
        __atomic_store_n(send ? &f.sndtimeo_us : &f.rcvtimeo_us, us, __ATOMIC_RELAXED);
        return 0;
    }
    int32_t cap;
    if (!pr2_copy_from_user(me, frame[4], &cap, sizeof cap)) return -14;
    if (cap < 0) return -22;
    if (cap > size) cap = size;
    if (time) {
        const int64_t us = __atomic_load_n(send ? &f.sndtimeo_us : &f.rcvtimeo_us, __ATOMIC_RELAXED);
        if (us > 0) { tv.sec = us / 1000000; tv.usec = us % 1000000; }
    } else if (opt == 17 || opt == 59) {
        const PeerCred peer = f.kind == FdKind::unix_sock ? inc_peer_cred(f.sock_idx) : PeerCred{};
        if (opt == 59) {
            // All of the list or nothing: with too little room, how much it takes.
            if (!peer.process) return -61; // ENODATA
            size = static_cast<int32_t>(peer.group_count * sizeof(uint32_t));
            const bool fits = cap >= size;
            cap = size;
            if (!fits) return pr2_copy_to_user(me, frame[4], &cap, sizeof cap) ? -34 : -14; // ERANGE
            for (uint32_t i = 0; i < peer.group_count; ++i) groups[i] = linux_id_seen(me, peer.groups[i], true);
        }
        cred = socket_peer_cred(me, peer);
    } else {
        value = socket_option_int(f, opt);
        if (value < 0) return value;
    }
    if (cap && !pr2_copy_to_user(me, frame[3], data, cap)) return -14;
    return pr2_copy_to_user(me, frame[4], &cap, sizeof cap) ? 0 : -14;
}

// CAP_NET_ADMIN 1, CAP_NET_RAW 2: as the network asks for them.
static uint32_t net_rights(const Esper *me) { return static_cast<uint32_t>((me->cap_eff >> 12 & 1) | (me->cap_eff >> 13 & 1) << 1); }

// setsockopt(), getsockopt(): what is not about the call's own time or about who somebody is
// (socket_option_io). What an option means is told by the socket's kind (antenna_orders.cpp,
// Goalkeeper, inc_set()); one that nobody here knows is refused, and no longer taken without a word.
static int64_t linux_socket_option(Esper *me, const uint64_t *frame, bool set) {
    const Genten *const file = file_of(me, frame);
    if (file == nullptr) return -9; // -EBADF
    const Genten &f = *file;
    if (!socket_kind(f.kind)) return -88; // -ENOTSOCK
    const int level = static_cast<int>(frame[1]), name = static_cast<int>(frame[2]), s = f.sock_idx;
    int32_t len = static_cast<int32_t>(frame[4]);
    if (!set && !pr2_copy_from_user(me, frame[4], &len, sizeof len)) return -14;
    if (len < 0) return -22;
    const uint32_t n = static_cast<uint32_t>(len) < kOptionMost ? static_cast<uint32_t>(len) : kOptionMost;
    uint8_t value[kOptionMost] = {};
    if (set) {
        if (level == 1 && name != 25 /*SO_BINDTODEVICE*/ && n < 4) return -22;
        if (n != 0 && !pr2_copy_from_user(me, frame[3], value, n)) return -14;
        return f.kind == FdKind::unix_sock ? inc_set(s, level, name, value, n, net_rights(me))
             : f.kind == FdKind::netlink   ? keeper_set(s, level, name, value, n, net_rights(me))
                                           : antenna_set(s, level, name, value, n, net_rights(me));
    }
    int64_t has = f.kind == FdKind::unix_sock ? inc_get(s, level, name, value, n)
                : f.kind == FdKind::netlink   ? keeper_get(s, level, name, value, n)
                                              : antenna_get(s, level, name, value, n);
    if (has < 0) return has;
    if (has > static_cast<int64_t>(n)) has = n;
    len = static_cast<int32_t>(has);
    if (len != 0 && !pr2_copy_to_user(me, frame[3], value, static_cast<uint64_t>(len))) return -14;
    return pr2_copy_to_user(me, frame[4], &len, sizeof len) ? 0 : -14;
}

// ---- [Telepath] 念話: messages through sockets ------------------------------
// sendto, recvfrom, sendmsg and recvmsg on every kind of socket, and read,
// write, readv and writev: one datagram per call, whatever it is scattered over;
// sendmmsg and recvmmsg do what sendmsg and recvmsg do several times over. Each
// call is first turned into an OutMessage or an InMessage; from there on they
// are all the same. They used to be four separate programs that knew different
// subsets of the sockets, flags and errors.
//  - What a unix socket carries goes straight from the sender's memory into the
//    message, and from there into the receiver's (UserHand). The bytes of the others
//    go through PR2 copies and g_message_stage. A receive writes data first, then the
//    control messages, the address, msg_flags and msg_controllen (Linux ____sys_recvmsg).
//  - A datagram is sent whole or refused (EMSGSIZE). What a receiver has no
//    room for is gone, and MSG_TRUNC says so; a stream keeps it.
//  - A call that sleeps is replayed from its svc. Nothing staged here, and no
//    reference but what is in Esper::call (the socket, and a message that waits for
//    a place in front of its receiver) may be held at that point: it may never
//    come back to this kernel stack.
//  - [Accelerator] A blocking stream send goes on until everything is sent,
//    recv(MSG_WAITALL) until everything has arrived; the count so far is noted
//    before each sleep and the replay goes on from it.
constexpr uint32_t kMsgOob = 0x1, kMsgPeek = 0x2, kMsgCtrunc = 0x8, kMsgTrunc = 0x20, kMsgDontwait = 0x40,
                   kMsgWaitall = 0x100, kMsgErrqueue = 0x2000, kMsgMore = 0x8000, kMsgWaitforone = 0x10000,
                   kMsgFastopen = 0x20000000,
                   kMsgCmsgCloexec = 0x40000000, kMsgCmsgCompat = 0x80000000;
constexpr uint64_t kMaxTransfer = 0x7ffff000; // Linux MAX_RW_COUNT
constexpr uint64_t kMaxSegments = 1024;       // UIO_MAXIOV

struct UserMsgHdr {
    uint64_t name;
    uint32_t namelen, pad0;
    uint64_t iov, iovlen, control, controllen;
    uint32_t flags, pad1;
};
static_assert(sizeof(UserMsgHdr) == 56);
constexpr uint64_t kHdrNamelen = 8, kHdrControllen = 40, kHdrFlags = 48;
struct UserMmsgHdr { // of sendmmsg and recvmmsg: a header, and what came of it
    UserMsgHdr header;
    uint32_t length, pad;
};
static_assert(sizeof(UserMmsgHdr) == 64);
struct ControlHdr {
    uint64_t len;
    int32_t level, type;
};
static_assert(sizeof(ControlHdr) == 16);

// Good for one attempt on this CPU: nothing in here lives across a park.
constexpr uint32_t kStage = 8192;
static uint8_t g_message_stage[kMaxCpus][kStage];
static IoVec g_message_iov[kMaxCpus][kMaxSegments];

// Where a call's bytes are: one buffer, or a vector copied to g_message_iov;
struct Buffers {
    const IoVec *iov = nullptr;
    uint64_t count = 1, total = 0;
    IoVec one = {};
    const Genten *file = nullptr; // ... or it is a file's, from byte `from` on (sendfile())
    uint64_t from = 0;
    const IoVec &at(uint64_t i) const { return iov != nullptr ? iov[i] : one; }
};

static Buffers one_buffer(uint64_t base, uint64_t len) {
    Buffers b;
    b.total = len < kMaxTransfer ? len : kMaxTransfer;
    b.one = {base, b.total};
    return b;
}

// `too_many`: -EMSGSIZE in a msghdr, -EINVAL for readv / writev.
static int64_t load_vector(Esper *me, uint64_t va, uint64_t count, int64_t too_many, Buffers *out) {
    constexpr uint64_t kCeiling = 1ull << 39; // of EL0 addresses
    if (count > kMaxSegments) return too_many;
    IoVec *iov = g_message_iov[arch::this_cpu_id()];
    if (count != 0 && !pr2_copy_from_user(me, va, iov, count * sizeof(IoVec))) return -14;
    uint64_t total = 0;
    for (uint64_t i = 0; i < count; ++i) {
        if (static_cast<int64_t>(iov[i].len) < 0) return -22;
        if (iov[i].len != 0 && (iov[i].base >= kCeiling || iov[i].len > kCeiling - iov[i].base)) return -14;
        if (iov[i].len > kMaxTransfer - total) iov[i].len = kMaxTransfer - total;
        total += iov[i].len;
    }
    out->iov = iov;
    out->count = count;
    out->total = total;
    return 0;
}

// ---- process_vm_readv(2), process_vm_writev(2) --------------------------------------------------
// From the memory of another process to the caller's, or the other way: what that one could read or write itself (ptrace() and
// /proc/<pid>/mem do not ask that). It goes as far as it can, and that far is the answer.
static int64_t linux_process_vm(Esper *me, const uint64_t *frame, bool write) {
    const uint64_t n = frame[4];
    Buffers mine;
    if (frame[5] != 0) return -22; // no flag means anything yet
    if (const int64_t no = load_vector(me, frame[1], frame[2], -22, &mine); no != 0) return no;
    if (mine.total == 0) return 0;
    if (n > kMaxSegments) return -22;
    struct Vector {
        IoVec *const at;
        explicit Vector(uint64_t n) : at(n != 0 ? static_cast<IoVec *>(dark_matter_alloc(n * sizeof(IoVec))) : nullptr) {}
        ~Vector() { if (at != nullptr) dark_matter_free(at); }
        Vector(const Vector &) = delete;
        Vector &operator=(const Vector &) = delete;
    };
    const Vector its(n);
    if (its.at == nullptr) return n == 0 ? 0 : -12;
    if (!pr2_copy_from_user(me, frame[3], its.at, n * sizeof(IoVec))) return -14;
    uint64_t any = 0;
    for (uint64_t i = 0; i < n; any |= its.at[i++].len)
        if (static_cast<int64_t>(its.at[i].len) < 0) return -22;
    if (any == 0) return 0;

    struct Look { // that one, and its memory, stay there
        Esper *t = nullptr;
        ~Look() { if (t != nullptr) esper_look_away(); }
    } look;
    {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        Esper *const t = esper_meant_locked(me, static_cast<int32_t>(frame[0]));
        const int64_t no = t == nullptr || t->mm == nullptr || !esper_task_alive(*t) ? -3 : church_may_look(me, t, /*attach=*/true) ? 0 : -1;
        if (no == 0) esper_look_locked(*(look.t = t));
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        if (no != 0) return no;
    }
    char piece[1024];
    uint64_t done = 0, k = 0, in = 0; // (it is at byte `in` of the k-th of the caller's)
    for (uint64_t i = 0; i < n; ++i) {
        for (uint64_t at = 0; at < its.at[i].len && done < mine.total;) {
            const IoVec &here = mine.at(k);
            if (in == here.len) {
                ++k;
                in = 0;
                continue;
            }
            const uint64_t there = its.at[i].base + at, own = here.base + in;
            uint64_t some = sizeof piece;
            const uint64_t most[] = {its.at[i].len - at, here.len - in, 4096 - (there & 4095), 4096 - (own & 4095)};
            for (const uint64_t m : most) some = some < m ? some : m;
            if (!(write ? pr2_copy_from_user(me, own, piece, some) && pr2_copy_to_user(look.t, there, piece, some)
                        : pr2_copy_from_user(look.t, there, piece, some) && pr2_copy_to_user(me, own, piece, some)))
                return done != 0 ? static_cast<int64_t>(done) : -14;
            done += some;
            at += some;
            in += some;
        }
    }
    return static_cast<int64_t>(done);
}

// Walk `n` bytes of the buffers from byte `off` on: f(user address, length,
// bytes before it) returns how many it dealt with; fewer than asked ends the
// walk. Returns the sum.
template <typename F>
static uint64_t each_piece(const Buffers &b, uint64_t off, uint64_t n, F f) {
    uint64_t done = 0;
    for (uint64_t i = 0; i < b.count && done < n; ++i) {
        const IoVec v = b.at(i);
        if (off >= v.len) { off -= v.len; continue; }
        const uint64_t part = v.len - off < n - done ? v.len - off : n - done;
        const uint64_t got = f(v.base + off, part, done);
        done += got;
        if (got < part) break;
        off = 0;
    }
    return done;
}
static bool gather(Esper *me, const Buffers &b, uint64_t off, uint8_t *to, uint64_t n) {
    if (b.file != nullptr) return linux_file_pread(*b.file, reinterpret_cast<char *>(to), n, b.from + off) == static_cast<int64_t>(n);
    return each_piece(b, off, n, [&](uint64_t va, uint64_t len, uint64_t at) -> uint64_t {
               return pr2_copy_from_user(me, va, to + at, len) ? len : 0;
           }) == n;
}
static uint64_t scatter(Esper *me, const Buffers &b, uint64_t off, const uint8_t *from, uint64_t n) {
    return each_piece(b, off, n, [&](uint64_t va, uint64_t len, uint64_t at) -> uint64_t {
        return pr2_copy_to_user(me, va, from + at, len) ? len : 0;
    });
}
// How far the caller can be given bytes. A stream keeps what lies beyond.
static uint32_t writable_prefix(Esper *me, const Buffers &b, uint64_t off, uint64_t n) {
    return static_cast<uint32_t>(each_piece(b, off, n, [&](uint64_t va, uint64_t len, uint64_t) -> uint64_t {
        return usable(me, va, len, true);
    }));
}

// The caller's memory as a unix socket asks for it (ChannelHand): the bytes go straight from there
// into a message, and out of one. If another thread takes some of it away between the question and
// the deed, the access is skipped (el1_sync_fixup), and the message is not sent, or is lost.
struct UserHand {
    Esper *const me;
    const Buffers &data;
    uint64_t off;    // so much of it has been dealt with
    const bool into;

    static bool reach(void *with, uint32_t n) {
        const UserHand &u = *static_cast<const UserHand *>(with);
        return u.data.file != nullptr || each_piece(u.data, u.off, n, [&](uint64_t va, uint64_t len, uint64_t) -> uint64_t { return usable(u.me, va, len, u.into); }) == n;
    }
    static bool move(void *with, uint8_t *here, uint32_t n) {
        UserHand &u = *static_cast<UserHand *>(with);
        if (u.data.file != nullptr) {
            const bool there = gather(u.me, u.data, u.off, here, n);
            u.off += n;
            return there;
        }
        each_piece(u.data, u.off, n, [&](uint64_t va, uint64_t len, uint64_t at) -> uint64_t {
            if (u.into) __builtin_memcpy(reinterpret_cast<void *>(va), here + at, len);
            else __builtin_memcpy(here + at, reinterpret_cast<const void *>(va), len);
            return len;
        });
        u.off += n;
        return !u.me->uaccess_fault;
    }
    ChannelHand hand() { return {this, reach, move}; }
};

// ---- [MagicName] 魔法名 ------------------------------------------------------
// The names sockets go by: what bind, connect and a send with an address take,
// and what accept, getsockname, getpeername and a receive give back. A name
// comes in through take_name and leaves through give_name only (Linux
// move_addr_to_kernel, move_addr_to_user).
// Below here an internet address is always an Addr (Railgun): on an AF_INET6 socket it is what
// the program sees, on an AF_INET one the last four bytes of ::ffff:a.b.c.d are.
struct SockName {
    uint32_t len = 0;
    uint8_t b[128] = {};
    uint32_t family() const { return b[0] | b[1] << 8; }
    void start(uint32_t family, uint32_t size) {
        __builtin_memset(b, 0, sizeof b);
        b[0] = static_cast<uint8_t>(family);
        len = size;
    }
    void port(uint16_t p) { b[2] = static_cast<uint8_t>(p >> 8); b[3] = static_cast<uint8_t>(p); }
};
static int64_t take_name(Esper *me, uint64_t va, uint64_t length, SockName *n) {
    const uint32_t len = static_cast<uint32_t>(length); // (an int: a negative one is too long)
    if (len > sizeof n->b) return -22;
    n->len = len;
    return len == 0 || pr2_copy_from_user(me, va, n->b, len) ? 0 : -14;
}
// Cut to the room there is; the length reported is the whole name's.
static int64_t give_name(Esper *me, const SockName &n, uint64_t va, uint64_t len_va) {
    int32_t room;
    if (!pr2_copy_from_user(me, len_va, &room, sizeof room)) return -14;
    if (room < 0) return -22;
    const uint32_t part = static_cast<uint32_t>(room) < n.len ? static_cast<uint32_t>(room) : n.len;
    if (part != 0 && !pr2_copy_to_user(me, va, n.b, part)) return -14;
    return pr2_copy_to_user(me, len_va, &n.len, sizeof n.len) ? 0 : -14;
}

static uint32_t name_word(const uint8_t *b) { uint32_t v; __builtin_memcpy(&v, b, 4); return v; } // (as it lies there)
// Whether an address means anything only together with a link: fe80::/10, ff01::/16, ff02::/16.
static bool on_one_link(const uint8_t *a) {
    return (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) || (a[0] == 0xff && ((a[1] & 15) == 1 || (a[1] & 15) == 2));
}
// `v6`: an AF_INET6 address is wanted, else an AF_INET one.
static int64_t inet_place(const SockName &n, bool v6, End *at, uint32_t *link) {
    if (n.len < (v6 ? 24u : 16u)) return -22;
    if (n.family() != (v6 ? 10u : 2u)) return -97; // -EAFNOSUPPORT
    at->port = be16(n.b + 2);
    if (!v6) {
        at->ip = addr4(n.b + 4);
        return 0;
    }
    __builtin_memcpy(at->ip.b, n.b + 8, 16);
    if (n.len >= 28 && on_one_link(n.b + 8)) *link = name_word(n.b + 24); // sin6_scope_id
    return 0;
}
static void inet_name(SockName *n, bool v6, const End &at, uint32_t link) {
    n->start(v6 ? 10 : 2, v6 ? 28 : 16);
    n->port(at.port);
    __builtin_memcpy(n->b + (v6 ? 8 : 4), v6 ? at.ip.b : at.ip.ip4(), v6 ? 16 : 4);
    if (v6 && on_one_link(at.ip.b)) __builtin_memcpy(n->b + 24, &link, 4);
}
static void netlink_name(SockName *n, uint32_t portid, uint32_t groups) {
    n->start(16 /*AF_NETLINK*/, 12);
    __builtin_memcpy(n->b + 4, &portid, 4);
    __builtin_memcpy(n->b + 8, &groups, 4);
}
// Where a datagram goes (Linux udp_sendmsg, raw_sendmsg, ping_v4_sendmsg and their IPv6 likes: no
// two of them ask alike). 1: the name does not say, it goes where the socket is connected to.
static int64_t destination(const Genten &f, AntennaKind kind, const SockName &n, End *to, uint32_t *link) {
    const uint32_t family = n.family();
    const bool udp = kind == AntennaKind::udp, ping = kind == AntennaKind::ping;
    if (kind == AntennaKind::raw && n.len == 0) return 1;
    bool v6 = f.is_v6;
    if (v6 && udp) {
        if (n.len < 2) return -22;
        if (family == 0) return 1;
        if (family != 2 && family != 10) return -22;
        v6 = family == 10; // (it sends to IPv4 addresses, too)
    }
    if (n.len < (!v6 ? 16u : ping ? 28u : 24u)) return -22;
    if (family != (v6 ? 10u : 2u) && (family != 0 || ping)) return -97;
    SockName name = n;
    name.b[0] = v6 ? 10 : 2;
    if (const int64_t bad = inet_place(name, v6, to, link)) return bad;
    if (!udp) to->port = 0;
    return udp && to->port == 0 ? -22 : 0;
}
// (A path is reported with its NUL. No name at all: the family alone.)
static void unix_name(SockName *n, const char *path, uint32_t len) {
    n->start(1, 2 + len + (len != 0 && path[0] != 0 ? 1 : 0));
    __builtin_memcpy(n->b + 2, path, len);
}
// unix_validate_addr. A path ends at its first NUL: many callers pass
// sizeof(sockaddr_un), and what follows the path in it need not be zero. An
// abstract name is all the bytes there are, zeroes too.
static int64_t unix_path(const SockName &n, const char **path, uint32_t *len) {
    if (n.len <= 2 || n.len > 2 + kChannelPathCap || n.family() != 1) return -22;
    const char *p = reinterpret_cast<const char *>(n.b + 2);
    uint32_t l = n.len - 2;
    if (p[0] != 0)
        for (l = 1; l < n.len - 2 && p[l] != 0;) ++l;
    *path = p;
    *len = l;
    return 0;
}

// Whose name is `n`, for a socket (`asker`) that connects or sends to it? Linux unix_find_other():
// a path is walked like every other, and the file it leads to asks for write permission.
static int64_t socket_called(Esper *me, int asker, const SockName &n, ChannelHold *who) {
    const char *path;
    uint32_t len;
    if (const int64_t bad = unix_path(n, &path, &len)) return bad;
    if (path[0] == 0) return inc_find_name(asker, path, len, who);
    char text[kChannelPathCap + 1] = {};
    __builtin_memcpy(text, path, len);
    Route way(me, text);
    Found found;
    LateranSection section;
    if (const int64_t no = walk_to(me, section, way, Last::follow, &found)) return no;
    if (!found.there) return -2;
    if (!church_may(visitor(me), found.st, kMayWrite)) return -13; // -EACCES
    return inc_find_file(asker, (found.st.mode & kTypeMask) == kTypeSock ? found.st.handle : LateranHandle(), who);
}

// The name of a socket, or of the one it is connected to (-107: none).
static int64_t socket_name(const Genten &f, bool peer, SockName *n) {
    const int s = f.sock_idx;
    switch (wire_of(f)) {
    case Wire::UnixStream:
    case Wire::UnixPacket:
    case Wire::UnixDgram: {
        char path[kChannelPathCap];
        uint32_t len = 0;
        const int64_t r = inc_name(s, peer, path, &len);
        if (r == 0) unix_name(n, path, len);
        return r;
    }
    case Wire::Tcp:
    case Wire::Dgram: {
        End at;
        uint32_t link = 0;
        if (const int64_t no = antenna_name(s, peer, &at, &link)) return no;
        inet_name(n, f.is_v6, at, link);
        return 0;
    }
    case Wire::Netlink: {
        uint32_t portid = 0, groups = 0;
        keeper_name(s, peer, &portid, &groups);
        netlink_name(n, portid, groups);
        return 0;
    }
    default:
        return -88; // -ENOTSOCK
    }
}

// Where in a sendmmsg or recvmmsg a message is.
struct Batch {
    uint32_t before = 0; // messages complete
    uint64_t until = 0;  // the end of recvmmsg's timeout (CNTVCT), 0: none
    uint64_t length = 0; // its msg_len, 0: this is a call of one message
    bool cut = false;    // (out) not all of it was sent
};
struct OutMessage {
    Batch batch;
    Buffers data;
    uint32_t flags = 0;
    bool named = false; // an address was given, if only one of length 0
    SockName name;
    uint64_t control = 0, control_len = 0;
};
struct InMessage {
    Batch batch;
    Buffers data;
    uint32_t flags = 0;
    uint64_t header = 0;             // the msghdr, 0: none to fill in
    uint64_t name = 0, name_len = 0; // the address buffer, and where its length is
    uint64_t control = 0, control_len = 0;
    SockName from; // the sender's address
    uint32_t out_flags = 0;
    uint64_t out_control = 0;
};

// What a probe on this CPU needs to know besides the socket; set just before it runs (system
// calls do not migrate, and the probe runs inside the same call).
// Probes for ipc_park_unless_ready consume nothing and run under g_esper_lock.
// A probe may take its backend's leaf lock (Antenna, channel, v6 and pty do),
// but whoever changes something there must have released that lock before
// item_ring() takes g_esper_lock.
struct MessageWait {
    uint32_t len = 0; // a receive from a TCP stream waits for so many bytes, or its end
    ChannelWho at;    // and a unix socket for a place in the queue in front of this one
};
static MessageWait g_message_wait[kMaxCpus];
static bool stream_has_come(int s) { return antenna_recv_ready(s, g_message_wait[arch::this_cpu_id()].len); }
static bool datagram_has_come(int s) { return antenna_recv_ready(s); }
static bool there_is_a_place(int) { return inc_room_ready(g_message_wait[arch::this_cpu_id()].at); }

// Interrupts are off as long as a call runs. One that moves much more than this through a unix
// socket goes back to user mode in between, where all that has been waiting gets in, is made
// again, and goes on from the count noted.
constexpr uint64_t kInOneGo = 1u << 20;

// The control messages of a send, one by one: f(header, where its data is). Every header is
// checked. (Linux for_each_cmsghdr, CMSG_OK)
template <typename F>
static int64_t each_control(Esper *me, const OutMessage &m, F f) {
    if (m.control_len == 0) return 0;
    if (!ensure_user(me, m.control, m.control_len)) return -14;
    for (uint64_t at = 0; m.control_len - at >= sizeof(ControlHdr);) {
        const uint64_t left = m.control_len - at;
        ControlHdr h;
        if (!pr2_copy_from_user(me, m.control + at, &h, sizeof h)) return -14;
        if (h.len < sizeof h || h.len > left) return -22;
        if (const int64_t no = f(h, m.control + at + sizeof h)) return no;
        const uint64_t step = (h.len + 7) & ~uint64_t(7);
        if (step >= left) break;
        at += step;
    }
    return 0;
}
// May the caller say that it is `said`? All may tell who they are, by any of their ids, and those with
// the right to become somebody else that they are that one. (Linux scm_check_creds())
static int64_t credentials(Esper *me, const SocketCred &said, ChannelCred *cred) {
    uint32_t uid, gid;
    if (!linux_id_meant(me, said.uid, false, &uid) || !linux_id_meant(me, said.gid, true, &gid)) return -22;
    const auto has = [&](uint32_t cap) { return (me->cap_eff >> cap & 1) != 0; };
    const bool itself = static_cast<uint32_t>(said.pid) == number_seen(me->group->number, me);
    if (!(itself || has(21 /*CAP_SYS_ADMIN*/)) ||
        !(uid == me->uid || uid == me->euid || uid == me->suid || has(7 /*CAP_SETUID*/)) ||
        !(gid == me->gid || gid == me->egid || gid == me->sgid || has(6 /*CAP_SETGID*/))) return -1; // -EPERM
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    *cred = {NumberRef(itself ? me->group->number : number_meant_locked(me, said.pid)), uid, gid};
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return cred->process ? 0 : -3; // -ESRCH
}
// What goes along with a message to a unix socket. What is not on its way in the end is given back,
// at the latest when this goes: before any sleep.
struct Load : ChannelLoad {
    ~Load() { inc_unload(*this); }
};
// (Linux __scm_send) The descriptors of all SCM_RIGHTS go together, or the call fails and passes none.
// With the later pieces of a stream (`fds` is false) they do not go again, but who writes them does.
static int64_t load_control(Esper *me, const OutMessage &m, bool fds, ChannelLoad *load) {
    constexpr uint64_t kUnbound = 1ull << 21 /*CAP_SYS_ADMIN*/ | 1ull << 24 /*CAP_SYS_RESOURCE*/;
    load->self = {NumberRef(me->group->number), me->uid, me->gid};
    load->payer = me->uid;
    load->may = (me->cap_eff & kUnbound) != 0 ? UINT64_MAX : me->group->rlimits[7 /*RLIMIT_NOFILE*/].cur;
    return each_control(me, m, [&](const ControlHdr &h, uint64_t data) -> int64_t {
        const uint64_t bytes = h.len - sizeof h, count = bytes / sizeof(int32_t);
        if (h.level != 1 /*SOL_SOCKET*/) return 0;
        if (h.type == 2 /*SCM_CREDENTIALS*/) {
            SocketCred said;
            if (bytes != sizeof said) return -22;
            if (!pr2_copy_from_user(me, data, &said, sizeof said)) return -14;
            load->told = true;
            return credentials(me, said, &load->cred);
        }
        if (h.type != 1 /*SCM_RIGHTS*/) return -22;
        if (count == 0 || !fds) return 0;
        if (count > kChannelMostFds - load->nfds) return -22;
        int32_t number[kChannelMostFds];
        if (!pr2_copy_from_user(me, data, number, count * sizeof number[0])) return -14;
        auto **const all = static_cast<Genten **>(dark_matter_alloc((load->nfds + count) * sizeof(Genten *)));
        if (all == nullptr) return -12;
        for (uint32_t i = 0; i < load->nfds; ++i) all[i] = load->fds[i];
        dark_matter_free(load->fds);
        load->fds = all;
        for (uint64_t i = 0; i < count; ++i) {
            // (One that is only a name, O_PATH, goes like any other: Linux fget_raw().)
            Genten *const f = mokuroku_get(*me->files, static_cast<uint32_t>(number[i]));
            if (f == nullptr) return -9;
            load->fds[load->nfds++] = f;
        }
        return 0;
    });
}
// (Linux __sock_cmsg_send(), and __scm_send() again) To TCP and netlink there is nothing to say.
static int64_t check_control(Esper *me, const OutMessage &m, Wire w) {
    return each_control(me, m, [&](const ControlHdr &h, uint64_t data) -> int64_t {
        if (h.level != 1 /*SOL_SOCKET*/ || (w == Wire::Tcp && (h.type == 1 || h.type == 2))) return 0;
        SocketCred said;
        ChannelCred cred;
        if (h.type != 2 /*SCM_CREDENTIALS*/ || h.len != sizeof h + sizeof said) return -22;
        return pr2_copy_from_user(me, data, &said, sizeof said) ? credentials(me, said, &cred) : -14;
    });
}
// How this one datagram is to go. (Linux ip_cmsg_send, ip6_datagram_send_ctl)
static int64_t load_manner(Esper *me, const OutMessage &m, Manner *how) {
    return each_control(me, m, [&](const ControlHdr &h, uint64_t data) -> int64_t {
        const uint64_t n = h.len - sizeof h;
        uint8_t v[20] = {};
        if (h.level == 1 /*SOL_SOCKET*/) return h.type == 1 || h.type == 2 ? 0 : -22; // (those are for unix sockets)
        if (h.level != 0 /*IPPROTO_IP*/ && h.level != 41 /*IPPROTO_IPV6*/) return 0;
        if (n != 0 && !pr2_copy_from_user(me, data, v, n < sizeof v ? n : sizeof v)) return -14;
        int32_t word = static_cast<int32_t>(name_word(v));
        const auto small = [&](int32_t least, int16_t *to) -> int64_t {
            if (word < least || word > 255) return -22;
            *to = static_cast<int16_t>(word);
            return 0;
        };
        if (h.level == 0) {
            if (h.type == 1 /*IP_TOS*/ && n == 1) word = v[0];
            else if (n != (h.type == 8 ? 12u : 4u)) return -22;
            if (h.type == 1) return small(0, &how->tos);
            if (h.type == 2 /*IP_TTL*/) return small(1, &how->ttl);
            if (h.type != 8 /*IP_PKTINFO*/) return -22;
            if (word != 0) how->link = static_cast<uint32_t>(word);
            how->from = addr4(v + 4);
            return 0;
        }
        if (h.type == 50 || h.type == 2 /*IPV6_PKTINFO, IPV6_2292PKTINFO*/) {
            if (n < 20) return -22;
            __builtin_memcpy(how->from.b, v, 16);
            if (const uint32_t link = name_word(v + 16); link != 0) how->link = link;
            return 0;
        }
        if (n != 4) return -22;
        if (h.type == 52 || h.type == 8 /*IPV6_HOPLIMIT, IPV6_2292HOPLIMIT*/) return small(-1, &how->ttl);
        return h.type == 67 /*IPV6_TCLASS*/ ? small(-1, &how->tos) : -22;
    });
}

// Send as much as fits right now into a TCP stream, from byte *done on: 0 once all of it is
// sent, or an error (-11: no room).
[[gnu::noinline]] static int64_t send_tcp(Esper *me, const Genten &f, const OutMessage &m, uint64_t *done) {
    const int s = f.sock_idx;
    if ((m.flags & kMsgFastopen) != 0) return -95; // -EOPNOTSUPP
    // (An address is not looked at. MSG_OOB goes as ordinary data: nobody here has a use for urgent ones.)
    uint8_t *stage = g_message_stage[arch::this_cpu_id()];
    for (;;) {
        const uint64_t left = m.data.total - *done;
        const uint32_t n = left < kStage ? static_cast<uint32_t>(left) : kStage;
        if (!gather(me, m.data, *done, stage, n)) return -14;
        const int64_t r = antenna_write(s, stage, n, left > n || (m.flags & kMsgMore) != 0);
        if (r > 0) *done += static_cast<uint64_t>(r);
        if (r < static_cast<int64_t>(n) && hound_hunts()) continue; // (there was no memory for the rest)
        if (r < 0) return r;
        if (r == 0 || *done >= m.data.total) return 0;
    }
}

// One datagram into the network. (The bytes go straight to where the packet is made around them.)
[[gnu::noinline]] static int64_t send_network(Esper *me, const Genten &f, const OutMessage &m) {
    const AntennaKind kind = antenna_kind(f.sock_idx);
    if (m.data.total > 65535) return -90; // -EMSGSIZE
    if (m.flags & kMsgOob) return -95;
    const uint32_t total = static_cast<uint32_t>(m.data.total);
    Manner how;
    End to;
    if (m.named) {
        const int64_t r = destination(f, kind, m.name, &to, &how.link);
        if (r < 0) return r;
        if (r == 0) how.to = &to;
    }
    if (const int64_t bad = load_manner(me, m, &how)) return bad;
    Letter *l = letter_new(kHeadRoom + total + kLetterTail);
    if (l == nullptr) return -105; // -ENOBUFS
    l->at = kHeadRoom;
    l->len = total;
    if (!gather(me, m.data, 0, l->begin(), total)) {
        letter_free(l);
        return -14;
    }
    return antenna_send(f.sock_idx, how, l, (m.flags & kMsgMore) != 0);
}

// Netlink: what the kernel says to it is there when this returns.
[[gnu::noinline]] static int64_t send_netlink(Esper *me, const Genten &f, const OutMessage &m) {
    if (m.flags & kMsgOob) return -95;
    if (m.data.total == 0) return -61; // -ENODATA
    KeeperMail to;
    if (m.name.len != 0) {
        if (m.name.len < 12 || m.name.family() != 16 /*AF_NETLINK*/) return -22;
        to = {true, name_word(m.name.b + 4), name_word(m.name.b + 8)};
    }
    if (m.data.total > kStage) return -90;
    const uint32_t total = static_cast<uint32_t>(m.data.total);
    uint8_t *stage = g_message_stage[arch::this_cpu_id()];
    return gather(me, m.data, 0, stage, total) ? keeper_send(f.sock_idx, to, stage, total, number_seen(me->group->number, me), net_rights(me)) : -14;
}

static bool give_length(Esper *me, const Batch &b, int64_t r) {
    const uint32_t n = static_cast<uint32_t>(r);
    return b.length == 0 || pr2_copy_to_user(me, b.length, &n, sizeof n);
}

// Into a unix stream. (Linux unix_stream_sendmsg())
[[gnu::noinline]] static int64_t send_channel(Esper *me, uint64_t *frame, const Genten &f, const OutMessage &m, bool nowait) {
    const int idx = esper_running_index(), s = f.sock_idx;
    const uint64_t total = m.data.total;
    uint64_t done = linux_xfer_resume(me);
    const uint64_t stop = done + kInOneGo;
    Stretch so_far = done != 0 ? Stretch::behind : me->io_wait.identity == f.identity ? Stretch::again : Stretch::first;
    UserHand from{me, m.data, done, false};
    for (;;) {
        int64_t r;
        {
            Load load;
            r = load_control(me, m, /*fds=*/done == 0, &load);
            if (r == 0 && (m.flags & kMsgOob) != 0) r = -95;                  // -EOPNOTSUPP
            if (r == 0 && m.name.len != 0) r = inc_connected(s) ? -106 : -95; // -EISCONN
            while (r == 0) {
                r = hound_tried([&] { return inc_stream_send(s, total - done, from.hand(), load, so_far); });
                if (r <= 0) break;
                done += static_cast<uint64_t>(r);
                so_far = Stretch::behind;
                r = 0;
                if (done == total || done >= stop) break;
            }
        }
        if (r == 0 && done < total) {
            linux_xfer_note(me, done, m.batch.before, m.batch.until);
            call_goes_on(*me);
            return kFdParked;
        }
        if (r != -11 || nowait) return done != 0 ? static_cast<int64_t>(done) : r;
        // (A handler may end the call here: with this count.)
        if (done != 0) (void)give_length(me, m.batch, static_cast<int64_t>(done));
        linux_xfer_note(me, done, m.batch.before, m.batch.until);
        if (ipc_park_unless_ready(idx, rest_for(Thing::channel, s, kHearOut | kHearEnd), frame, inc_send_ready))
            return kFdParked;
        if (done == 0) so_far = Stretch::again;
    }
}

// A message to another unix socket. (Linux unix_dgram_sendmsg()) It is made first, and counts at this
// one; then it goes to whoever has the name by that time. While it waits for a place there the call
// keeps it, and begins with that when it is made again.
[[gnu::noinline]] static int64_t send_parcel(Esper *me, uint64_t *frame, const Genten &f, Wire w, const OutMessage &m, bool nowait) {
    const int idx = esper_running_index(), s = f.sock_idx;
    const bool named = m.name.len != 0 && w == Wire::UnixDgram; // (SOCK_SEQPACKET does not look at an address)
    for (;;) {
        Parcel *p = me->call.parcel;
        me->call.parcel = nullptr;
        int64_t r = 0;
        if (p == nullptr) {
            {
                Load load;
                UserHand from{me, m.data, 0, false};
                const char *path;
                uint32_t len;
                r = inc_message_begin(s);
                if (r == 0) r = load_control(me, m, /*fds=*/true, &load);
                if (r == 0 && (m.flags & kMsgOob) != 0) r = -95;
                if (r == 0 && named) r = unix_path(m.name, &path, &len);
                if (r == 0) r = inc_autobind(s, /*asked=*/true);
                if (r == 0) p = inc_message_make(s, named, m.data.total, from.hand(), load, &r);
            }
            if (p == nullptr) {
                if (r != -11 || nowait) return r;
                linux_xfer_note(me, 0, m.batch.before, m.batch.until);
                if (ipc_park_unless_ready(idx, rest_for(Thing::channel, s, kHearOut | kHearEnd), frame, inc_send_ready))
                    return kFdParked;
                continue;
            }
        }
        MessageWait &wait = g_message_wait[arch::this_cpu_id()];
        do { // (again, if it was closed since: another may have the name by now)
            ChannelHold to;
            r = named ? socket_called(me, s, m.name, &to) : 0;
            if (r == 0) r = inc_message_send(s, named ? &to : nullptr, p, !nowait, &wait.at);
        } while (r == kChannelGone);
        if (r >= 0) return r;
        if (r != -11 || nowait) {
            inc_message_drop(p);
            return r;
        }
        me->call.parcel = p;
        linux_xfer_note(me, 0, m.batch.before, m.batch.until);
        if (ipc_park_unless_ready(idx, rest_for(Thing::channel_room, wait.at.idx, kHearOut | kHearEnd), frame, there_is_a_place))
            return kFdParked;
    }
}

[[gnu::noinline]] static int64_t linux_send_message(Esper *me, uint64_t *frame, const Genten &f,
                                                    const OutMessage &m) {
    const Wire w = wire_of(f);
    const int idx = esper_running_index(), s = f.sock_idx;
    me->epipe_quiet = !is_stream(w);
    const bool nowait = f.nonblock() || (m.flags & kMsgDontwait) != 0 || idx < 0;
    uint64_t done = 0;
    int64_t r;
    if (is_unix(w)) {
        r = w == Wire::UnixStream ? send_channel(me, frame, f, m, nowait) : send_parcel(me, frame, f, w, m, nowait);
        if (r != kFdParked) linux_xfer_end(me);
        return r;
    }
    if (w == Wire::Tcp) done = linux_xfer_resume(me);
    while (done == 0 || done < m.data.total) {
        r = done != 0 || w == Wire::Dgram ? 0 : check_control(me, m, w); // (send_network() has its own)
        if (r == 0) r = w == Wire::Tcp ? send_tcp(me, f, m, &done) : w == Wire::Dgram ? send_network(me, f, m) : send_netlink(me, f, m);
        if (r != -11 || nowait || w == Wire::Netlink) break;
        // (A handler may end the call here: with this count, or this message.)
        if (done != 0) (void)give_length(me, m.batch, static_cast<int64_t>(done));
        linux_xfer_note(me, done, m.batch.before, m.batch.until);
        if (ipc_park_unless_ready(idx, rest_for(Thing::antenna, s, kHearOut | kHearEnd), frame, antenna_send_ready))
            return kFdParked;
    }
    linux_xfer_end(me);
    if (done != 0) return static_cast<int64_t>(done); // once part is sent the count is the answer; the error is the next call's
    return r == kNoPortLeft ? -11 : r;
}

// The control messages of a receive, one behind the other. (Linux put_cmsg())
struct Notes {
    Esper *const me;
    uint64_t at, left; // where the next one goes (0: nowhere), and how much room there is
    bool cut = false;

    // The head of one whose `n` bytes are there already.
    void head(int32_t type, uint32_t n) {
        const uint64_t whole = sizeof(ControlHdr) + n, space = (whole + 7) & ~uint64_t(7);
        const ControlHdr h = {whole < left ? whole : left, 1 /*SOL_SOCKET*/, type};
        if (!pr2_copy_to_user(me, at, &h, sizeof h)) return;
        const uint64_t step = space < left ? space : left; // (CMSG_SPACE, not CMSG_LEN: OpenSSH's mm_receive_fd() compares it)
        at += step;
        left -= step;
    }
    void put(int32_t type, const void *what, uint32_t n) {
        const uint64_t room = at != 0 && left >= sizeof(ControlHdr) ? left - sizeof(ControlHdr) : 0;
        cut = cut || room < n;
        if (at == 0 || left < sizeof(ControlHdr)) return;
        if (room == 0 || pr2_copy_to_user(me, at + sizeof(ControlHdr), what, room < n ? room : n)) head(type, n);
    }
};
// Descriptors that have come along get numbers, as many as there is room for. The rest is closed, and
// MSG_CTRUNC says so: kept for a later call they would turn up with bytes that they do not belong
// to. (Linux scm_detach_fds(), receive_fd())
static void give_descriptors(Esper *me, Notes &notes, ChannelTake &take, bool shut) {
    const uint64_t places = notes.at != 0 && notes.left > sizeof(ControlHdr) ? (notes.left - sizeof(ControlHdr)) / sizeof(int32_t) : 0;
    uint32_t n = 0;
    for (; n < take.nfds && n < places; ++n) {
        const int fd = hound_tried([&] { return mokuroku_reserve(*me->files, 0, linux_fd_limit(me)); });
        if (fd < 0) break;
        if (!pr2_copy_to_user(me, notes.at + sizeof(ControlHdr) + n * sizeof fd, &fd, sizeof fd)) {
            mokuroku_give_back(*me->files, static_cast<uint32_t>(fd));
            break;
        }
        // (Close-on-exec if the receiver asks for it, never because the sender's was.)
        mokuroku_lead(*me->files, static_cast<uint32_t>(fd), take.fds[n], shut);
    }
    if (n != 0) notes.head(1 /*SCM_RIGHTS*/, n * sizeof(int32_t));
    if (n < take.nfds) notes.cut = true;
    for (; n < take.nfds; ++n) genten_drop(take.fds[n]);
    dark_matter_free(take.fds);
    take.fds = nullptr;
    take.nfds = 0;
}
// When it has come, who has written it, and which descriptors have come along: as far as the caller
// has asked for that, and has room for it. (Linux __sock_recv_timestamp(), scm_recv_unix())
static void tell(Esper *me, int s, InMessage &m, ChannelTake &take) {
    Notes notes{me, m.header != 0 ? m.control : 0, m.control_len};
    if (const uint8_t as = take.when != 0 ? inc_wants_when(s) : 0; as != 0) {
        const bool fine = as == 35 || as == 64; // SO_TIMESTAMPNS
        const uint64_t when[2] = {take.when / 1000000000, take.when % 1000000000 / (fine ? 1 : 1000)};
        notes.put(as, when, sizeof when);
    }
    if (inc_wants_cred(s)) {
        const auto seen = [&](uint32_t id, bool group) { return !take.knows ? 0 : id == UINT32_MAX ? 65534 : linux_id_seen(me, id, group); };
        const ChannelCred &c = take.cred;
        const SocketCred who = {static_cast<int32_t>(c.process.seen(me)), seen(c.uid, false), seen(c.gid, true)};
        notes.put(2 /*SCM_CREDENTIALS*/, &who, sizeof who);
    }
    if (take.nfds != 0) give_descriptors(me, notes, take, (m.flags & kMsgCmsgCloexec) != 0);
    m.out_control = m.control_len - notes.left;
    if (notes.cut) m.out_flags |= kMsgCtrunc;
}

static int64_t finish_receive(Esper *me, const InMessage &m, int64_t r) {
    if (r < 0) return r;
    if (m.name != 0)
        if (const int64_t bad = give_name(me, m.from, m.name, m.name_len)) return bad;
    if (m.header != 0) {
        const uint32_t flags = m.out_flags | (m.flags & kMsgCmsgCloexec);
        if (!pr2_copy_to_user(me, m.header + kHdrFlags, &flags, sizeof flags) ||
            !pr2_copy_to_user(me, m.header + kHdrControllen, &m.out_control, sizeof m.out_control)) return -14;
    }
    return give_length(me, m.batch, r) ? r : -14;
}

// A unix stream. (Linux unix_stream_read_generic()) It waits until there is what SO_RCVLOWAT asks for,
// one byte if nobody has said anything else, and with MSG_WAITALL for all of it; who only looks gets
// what there is. Descriptors come with the first byte of their message, and end the read.
[[gnu::noinline]] static int64_t receive_channel(Esper *me, uint64_t *frame, const Genten &f, InMessage &m) {
    const int idx = esper_running_index(), s = f.sock_idx;
    const uint64_t total = m.data.total, low = inc_low_water(s);
    const bool peek = (m.flags & kMsgPeek) != 0;
    const bool nowait = f.nonblock() || (m.flags & kMsgDontwait) != 0 || idx < 0;
    const uint64_t target = (m.flags & kMsgWaitall) != 0 || total < low ? total : low;
    uint64_t done = linux_xfer_resume(me);
    const uint64_t stop = done + kInOneGo;
    ChannelTake take;
    take.peek = peek;
    if (done != 0) {
        m.name = 0; // (it has been told whom this is from, and where the length was lies what it came to)
        take.knows = me->xfer_knows;
        take.cred = me->xfer_writer;
    }
    UserHand to{me, m.data, done, true};
    for (;;) {
        take.behind = done != 0;
        const uint64_t left = total - done, most = stop - done;
        const int64_t r = inc_stream_recv(s, left < most ? left : most, to.hand(), &take);
        if (r > 0) done += static_cast<uint64_t>(r);
        const bool over = r >= 0 ? peek || take.last || take.ended || done >= total || (nowait && done < stop) : r != -11 || nowait;
        const bool more = !over && done >= stop; // (not more in one go)
        if (!more && (over || (done != 0 && done >= target))) {
            if (done == 0 && r < 0) return r;
            if (take.from_len != 0) unix_name(&m.from, take.from, take.from_len); // (no name: no address)
            tell(me, s, m, take);
            return static_cast<int64_t>(done);
        }
        // A handler may end the call here with this count (linux_xfer_cut_short),
        // and nobody fills in the header then: it has to say so already.
        if (done != 0) {
            if (take.from_len != 0) unix_name(&m.from, take.from, take.from_len);
            tell(me, s, m, take);
            (void)finish_receive(me, m, static_cast<int64_t>(done));
            m.name = 0;
        }
        linux_xfer_note(me, done, m.batch.before, m.batch.until);
        if (done != 0) { // (the header no longer says)
            me->xfer_control = m.control_len;
            me->xfer_knows = take.knows;
            me->xfer_writer = take.cred;
        }
        take.cred = {}; // (nobody lets go of it here if this goes to sleep)
        if (more) call_goes_on(*me);
        if (more || ipc_park_unless_ready(idx, rest_for(Thing::channel, s, kHearIn | kHearEnd), frame, peek ? inc_peek_ready : inc_recv_ready))
            return kFdParked;
        if (done != 0) take.cred = me->xfer_writer;
    }
}

// TCP. (Linux tcp_recvmsg) It waits until there is what SO_RCVLOWAT asks for, one byte if nobody
// has said anything else, and with MSG_WAITALL for all of it, also when it only looks. An error or
// the end met behind bytes that have been read is for the next call.
[[gnu::noinline]] static int64_t receive_tcp(Esper *me, uint64_t *frame, const Genten &f, InMessage &m) {
    const int idx = esper_running_index(), s = f.sock_idx;
    const uint64_t total = m.data.total;
    const bool peek = (m.flags & kMsgPeek) != 0;
    const bool nowait = f.nonblock() || (m.flags & kMsgDontwait) != 0 || idx < 0;
    const bool discard = (m.flags & kMsgTrunc) != 0; // take bytes, store none
    const uint64_t low = antenna_low_water(s),
                   target = nowait || total == 0 ? 1 : (m.flags & kMsgWaitall) != 0 || total < low ? total : low;
    uint8_t *stage = g_message_stage[arch::this_cpu_id()];
    uint64_t done = peek ? 0 : linux_xfer_resume(me); // (who looks begins again)
    for (;;) {
        if (done != 0 && done >= total) return static_cast<int64_t>(done);
        const uint64_t left = total - done;
        const uint32_t want = left < kStage ? static_cast<uint32_t>(left) : kStage;
        const uint32_t room = discard ? want : writable_prefix(me, m.data, done, want);
        const bool look = room == 0; // nowhere to put a byte: only see whether there is one
        const int64_t r = antenna_read(s, stage, look ? 1 : room, peek ? static_cast<uint32_t>(done) : 0, peek || look, done != 0);
        if (r > 0) {
            if (look) return done != 0 ? static_cast<int64_t>(done) : total == 0 ? 0 : -14;
            const uint64_t kept = discard ? static_cast<uint64_t>(r) : scatter(me, m.data, done, stage, static_cast<uint64_t>(r));
            done += kept;
            if (kept != static_cast<uint64_t>(r)) return done != 0 ? static_cast<int64_t>(done) : -14;
            continue;
        }
        if (r != -11) return done != 0 ? static_cast<int64_t>(done) : r; // (0: the end)
        if (done >= target) return static_cast<int64_t>(done);
        if (nowait) return -11;
        if (done != 0) (void)finish_receive(me, m, static_cast<int64_t>(done)); // (see receive_channel)
        linux_xfer_note(me, done, m.batch.before, m.batch.until);
        if (done != 0) me->xfer_control = m.control_len;
        g_message_wait[arch::this_cpu_id()].len = static_cast<uint32_t>(peek ? target : target - done);
        if (ipc_park_unless_ready(idx, rest_for(Thing::antenna, s, kHearIn | kHearEnd), frame, stream_has_come))
            return kFdParked;
        if (peek) done = 0;
    }
}

// A message to a unix socket. (Linux __unix_dgram_recvmsg())
[[gnu::noinline]] static int64_t receive_parcel(Esper *me, uint64_t *frame, const Genten &f, Wire w, InMessage &m) {
    const int idx = esper_running_index(), s = f.sock_idx;
    const bool peek = (m.flags & kMsgPeek) != 0;
    const bool nowait = f.nonblock() || (m.flags & kMsgDontwait) != 0 || idx < 0;
    for (;;) {
        ChannelTake take;
        take.peek = peek;
        UserHand to{me, m.data, 0, true};
        const int64_t r = inc_message_recv(s, m.data.total, to.hand(), &take);
        if (r >= 0) {
            if (take.from_len != 0) unix_name(&m.from, take.from, take.from_len); // (no name: no address)
            if (take.length > m.data.total) m.out_flags |= kMsgTrunc;
            tell(me, s, m, take);
            return (m.flags & kMsgTrunc) != 0 ? static_cast<int64_t>(take.length) : r;
        }
        if (r != -11) return r;
        if (take.ended && (w == Wire::UnixPacket || !nowait)) return 0; // (a datagram socket that is shut says so only to who would wait)
        if (nowait) return r;
        linux_xfer_note(me, 0, m.batch.before, m.batch.until);
        if (ipc_park_unless_ready(idx, rest_for(Thing::channel, s, kHearIn | kHearEnd), frame, peek ? inc_peek_ready : inc_recv_ready))
            return kFdParked;
    }
}

// A datagram from the network, one that has come back (MSG_ERRQUEUE), or a message of netlink's.
[[gnu::noinline]] static int64_t receive_letter(Esper *me, uint64_t *frame, const Genten &f, Wire w, InMessage &m) {
    const int idx = esper_running_index(), s = f.sock_idx;
    const bool keeper = w == Wire::Netlink, peek = (m.flags & kMsgPeek) != 0, back = !keeper && (m.flags & kMsgErrqueue) != 0;
    const bool nowait = back || f.nonblock() || (m.flags & kMsgDontwait) != 0 || idx < 0;
    for (;;) {
        m.from.len = 0;
        Letter *l = nullptr;
        KeeperMail sender;
        const int64_t r = keeper ? keeper_receive(s, peek, &l, &sender) : antenna_receive(s, peek, back, !nowait, &l);
        if (l != nullptr) {
            const uint64_t length = l->len, n = length < m.data.total ? length : m.data.total;
            if (keeper) netlink_name(&m.from, sender.portid, sender.groups);
            else inet_name(&m.from, f.is_v6, {slip_of(l).from, slip_of(l).port}, slip_of(l).link);
            const bool whole = scatter(me, m.data, 0, l->begin(), n) == n;
            if (whole && m.header != 0) {
                uint8_t notes[256];
                bool cut = false;
                const uint32_t room = m.control == 0 ? 0 : m.control_len < sizeof notes ? static_cast<uint32_t>(m.control_len) : sizeof notes;
                uint32_t size = keeper ? keeper_notes(s, l, notes, room, &cut) : antenna_notes(s, l, back, notes, room, &cut);
                if (size != 0 && !pr2_copy_to_user(me, m.control, notes, size)) {
                    size = 0;
                    cut = true;
                }
                m.out_control = size;
                if (cut) m.out_flags |= kMsgCtrunc;
            }
            if (length > m.data.total) m.out_flags |= kMsgTrunc;
            if (back) m.out_flags |= kMsgErrqueue;
            letter_free(l);
            if (!whole) return -14; // (the datagram is gone, as on Linux)
            return (m.flags & kMsgTrunc) != 0 ? static_cast<int64_t>(length) : static_cast<int64_t>(n);
        }
        if (r != -11 || nowait) return r; // (0: shut down for reading)
        linux_xfer_note(me, 0, m.batch.before, m.batch.until);
        if (ipc_park_unless_ready(idx, rest_for(keeper ? Thing::keeper : Thing::antenna, s, kHearIn | kHearEnd), frame,
                                  keeper ? keeper_ready : datagram_has_come))
            return kFdParked;
    }
}

static int64_t linux_receive_message(Esper *me, uint64_t *frame, const Genten &f, InMessage &m) {
    const Wire w = wire_of(f);
    if (m.flags & kMsgOob) { // there is never urgent data
        if (is_stream(w)) return -22;
        if (w != Wire::Dgram || antenna_kind(f.sock_idx) != AntennaKind::udp) return -95;
    }
    if ((m.flags & kMsgErrqueue) != 0 && w == Wire::Tcp) return -11; // (nothing comes back from there)
    const int64_t r = w == Wire::UnixStream ? receive_channel(me, frame, f, m)
                    : w == Wire::Tcp        ? receive_tcp(me, frame, f, m)
                    : is_unix(w)            ? receive_parcel(me, frame, f, w, m)
                                            : receive_letter(me, frame, f, w, m);
    if (r == kFdParked) return r;
    linux_xfer_end(me);
    return finish_receive(me, m, r);
}

static int64_t linux_sendto(Esper *me, uint64_t *frame, const Genten &f) {
    OutMessage m;
    m.data = one_buffer(frame[1], frame[2]);
    m.flags = static_cast<uint32_t>(frame[3]);
    if (frame[4] != 0) {
        if (const int64_t bad = take_name(me, frame[4], frame[5], &m.name)) return bad;
        m.named = true;
    }
    return linux_send_message(me, frame, f, m);
}

static int64_t linux_sendmsg(Esper *me, uint64_t *frame, const Genten &f, uint64_t header, uint32_t flags, Batch &batch) {
    UserMsgHdr h;
    if (!pr2_copy_from_user(me, header, &h, sizeof h)) return -14;
    OutMessage m;
    m.batch = batch;
    m.flags = flags;
    if (h.name != 0 && h.namelen != 0) {
        if (static_cast<int32_t>(h.namelen) < 0) return -22;
        m.named = true;
        const uint32_t len = h.namelen < sizeof m.name.b ? h.namelen : sizeof m.name.b;
        if (const int64_t bad = take_name(me, h.name, len, &m.name)) return bad;
    }
    if (const int64_t bad = load_vector(me, h.iov, h.iovlen, -90, &m.data)) return bad;
    if (h.controllen > 131072) return -105; // -ENOBUFS (optmem_max)
    m.control = h.control;
    m.control_len = h.controllen;
    const int64_t r = linux_send_message(me, frame, f, m);
    batch.cut = r >= 0 && static_cast<uint64_t>(r) < m.data.total;
    return r;
}

static int64_t linux_recvfrom(Esper *me, uint64_t *frame, const Genten &f) {
    InMessage m;
    m.data = one_buffer(frame[1], frame[2]);
    m.flags = static_cast<uint32_t>(frame[3]);
    m.name = frame[4];
    m.name_len = frame[5];
    return linux_receive_message(me, frame, f, m);
}

static int64_t linux_recvmsg(Esper *me, uint64_t *frame, const Genten &f, uint64_t header, uint32_t flags, const Batch &batch) {
    UserMsgHdr h;
    if (!pr2_copy_from_user(me, header, &h, sizeof h)) return -14;
    if (h.name != 0 && static_cast<int32_t>(h.namelen) < 0) return -22;
    InMessage m;
    m.batch = batch;
    if (const int64_t bad = load_vector(me, h.iov, h.iovlen, -90, &m.data)) return bad;
    m.flags = flags;
    m.header = header;
    m.name = h.name;
    m.name_len = header + kHdrNamelen;
    m.control = h.control;
    // (An earlier pass of a MSG_WAITALL call has overwritten the header's.)
    m.control_len = linux_xfer_resume(me) != 0 ? me->xfer_control : h.controllen;
    return linux_receive_message(me, frame, f, m);
}

// read, write, readv, writev: without flags, address or control messages.
static int64_t linux_message_rw(Esper *me, uint64_t *frame, const Genten &f) {
    const uint64_t nr = linux_call_meant(frame);
    Buffers data = one_buffer(frame[1], frame[2]);
    if (nr == 65 || nr == 66) {
        data = {};
        if (const int64_t bad = load_vector(me, frame[1], frame[2], -22, &data)) return bad;
    }
    if (data.total == 0 && nr != 64) return 0; // (write() of nothing is an empty datagram)
    if (nr == 64 || nr == 66) {
        OutMessage m;
        m.data = data;
        return linux_send_message(me, frame, f, m);
    }
    InMessage m;
    m.data = data;
    return linux_receive_message(me, frame, f, m);
}

// sendmmsg, recvmmsg: an array of messages, each the business of sendmsg or
// recvmsg. The answer is how many went, or an error when the first did not
// (Linux __sys_sendmmsg, do_recvmmsg). recvmmsg's timeout is only looked at
// after a message has come; it does not end the wait for one.
// A call that sleeps over a message is replayed and goes on with that one: the
// [Accelerator] record has the number of those before it.
static int64_t linux_message_batch(Esper *me, uint64_t *frame, const Genten &f, Batch at) {
    const bool sends = frame[8] == 269;
    const int s = f.sock_idx;
    const Wire w = wire_of(f);
    uint32_t flags = static_cast<uint32_t>(frame[3]);
    // (Linux limits a send only. Interrupts are off in here, and at the end of
    // a stream there is an empty message for every header.)
    const uint32_t asked = static_cast<uint32_t>(frame[2]), count = asked < kMaxSegments ? asked : kMaxSegments;
    if (!sends && at.before == 0 && !(flags & kMsgErrqueue))
        if (const int64_t e = w == Wire::Netlink ? keeper_error(s) : is_unix(w) ? inc_take_error(s) : antenna_sock_error(s, /*soft=*/false)) return -e;
    while (at.before < count) {
        const uint64_t header = frame[1] + at.before * sizeof(UserMmsgHdr);
        at.length = header + sizeof(UserMsgHdr);
        int64_t r = sends ? linux_sendmsg(me, frame, f, header, flags, at)
                          : linux_recvmsg(me, frame, f, header, flags & ~kMsgWaitforone, at);
        if (r == kFdParked) return r;
        if (sends && r >= 0 && !give_length(me, at, r)) r = -14;
        if (r < 0) {
            if (at.before == 0) return r;
            if (sends && r == -32) me->xfer_sigpipe = !me->epipe_quiet;
            if (!sends && r != -11) { // the next call's
                if (f.kind == FdKind::socket) antenna_fail(s, static_cast<int32_t>(-r));
                else if (is_unix(w)) inc_fail(s, static_cast<uint8_t>(-r));
            }
            break;
        }
        ++at.before;
        me->io_wait = {}; // SO_RCVTIMEO and SO_SNDTIMEO are for one message each
        if (at.cut) break;
        if ((flags & kMsgWaitforone) != 0) flags |= kMsgDontwait;
        if (at.until != 0) {
            if (!give_time_left(me, frame[4], at.until)) return -14;
            if (read_cntpct() >= at.until) break;
        }
    }
    return at.before;
}

// writev() on everything that takes bytes: one write of all of them, whatever they are
// scattered over. Where they come out as a stream, small pieces are put together first: what
// one writev() of up to PIPE_BUF bytes puts into a pipe stays in one piece among what others
// write (or nothing of it goes), and the line that stdio hands over in two parts, what was in
// its buffer and what is new, comes out as one on a terminal. (They used to be written one by
// one, and on several CPUs somebody else's text came to stand between them.) Anything else
// takes them one after the other.
// [Accelerator] The count so far is noted before every try: one that sleeps is replayed, and
// goes on from there. A piece that only went in partly ends the call, unless the descriptor
// waits for all of it: what has been transferred is the beginning of the data.
// preadv2()'s and pwritev2()'s flags. The first asks to be quick, and is taken note of.
enum : uint32_t { kRwQuick = 1, kRwDurable = 2 | 4, kRwAppend = 0x10, kRwNoAppend = 0x20 };
// May it be done so? 0, or what Linux says (kiocb_set_rw_flags(); do_loop_readv_writev()). RWF_NOWAIT is for files that can say
// beforehand whether they would have to wait, and there are none.
static int64_t refused_so(const Genten &f, uint32_t how, bool write) {
    if ((how & ~(kRwQuick | kRwDurable | kRwAppend | kRwNoAppend)) != 0) return -95; // -EOPNOTSUPP
    if ((how & (kRwAppend | kRwNoAppend)) == (kRwAppend | kRwNoAppend)) return -22;
    return write && f.kind == FdKind::eventfd && how > kRwQuick ? -95 : 0;
}

// A vector that goes into a file is one write there, and moves its place on once: a line that stdio writes in two pieces is one
// line in a log that others append to as well. (Each piece used to be a write of its own.) `at` nullptr: at the file's own
// place. `how`: pwritev2()'s flags. The vector is this CPU's copy (load_vector()).
static int64_t write_file_vector(Esper *me, Genten &f, const Buffers &data, const uint64_t *at, uint32_t how, bool *hit_limit) {
    if (const int64_t no = disk_has_room(f.file); no != 0) return no;
    // All of it has to be there before the file system is locked. If it ends too early, what is in front of that is written.
    IoVec *const them = g_message_iov[arch::this_cpu_id()];
    uint64_t total = 0, count = 0;
    for (bool all = true; all && count < data.count; ++count) {
        IoVec &piece = them[count];
        const uint64_t good = piece.len != 0 ? usable(me, piece.base, piece.len, false) : 0;
        all = good == piece.len;
        piece.len = good;
        total += good;
    }
    if (total == 0) return data.total != 0 ? -14 : 0;
    const bool append = (how & kRwAppend) != 0 || (f.append() && (how & kRwNoAppend) == 0);
    const int64_t n = linux_file_write_vector(me, f, them, count, at, append, hit_limit);
    if (n <= 0) return n;
    keep_written(me, f, (how & kRwDurable) != 0);
    kazakiri_through(f, IN_MODIFY);
    for (uint64_t i = 0, left = static_cast<uint64_t>(n); i < count && left != 0; ++i) { // cgroup v2 control files
        const uint64_t some = them[i].len < left ? them[i].len : left;
        if (some != 0) cgroup_intercept_write(f, reinterpret_cast<const char *>(them[i].base), some);
        left -= some;
    }
    return n;
}

[[gnu::noinline]] static int64_t linux_write_vector(Esper *me, int idx, Genten &f, const Buffers &data,
                                                    uint64_t *frame, uint32_t how, bool *hit_limit) {
    constexpr uint64_t kTogether = 4096; // PIPE_BUF
    const FdKind kind = f.kind;
    const bool pipe = kind == FdKind::pipe_write || kind == FdKind::pipe_read;
    const bool stream = pipe || kind == FdKind::pty_master || kind == FdKind::pty_slave;
    const bool all = linux_fd_writes_all(f);
    if (!open_for(f, true)) return -9;
    FilePosGuard position(f); // [Genten] one write for the whole vector (a file; what can sleep never holds this)
    if (kind == FdKind::file && !linux_file_in_proc(f)) return write_file_vector(me, f, data, nullptr, how, hit_limit);
    uint64_t done = linux_xfer_resume(me), before = 0, i = 0; // (segment i begins with byte `before`)
    int64_t no = 0;
    while (done < data.total) {
        for (; done - before >= data.at(i).len; ++i) before += data.at(i).len;
        // Where the whole vector is not waited for, nothing sleeps once anything has been
        // transferred: the call ends with the short count, as on Linux when a non-blocking
        // pipe fills up. (Files and devices can always be written.)
        if (!all && done != 0 && (linux_file_revents(me, f) & 0x4u) == 0) break;
        uint64_t from = data.at(i).base + (done - before), n = data.at(i).len - (done - before);
        const uint64_t left = data.total - done;
        const bool together = stream && n < kTogether && n < left;
        if (together) {
            uint8_t *stage = g_message_stage[arch::this_cpu_id()];
            n = left < kTogether ? left : kTogether;
            if (!gather(me, data, done, stage, n)) {
                no = -14;
                break;
            }
            from = reinterpret_cast<uint64_t>(stage);
        }
        if (all) linux_xfer_note(me, done);
        const int64_t r = fd_write_dispatch(me, idx, f, reinterpret_cast<const char *>(from), n, frame, hit_limit, together, /*first=*/done == 0);
        if (r == kFdParked) return r; // replayed from the count noted
        if (r < 0) {
            no = r;
            break;
        }
        done += static_cast<uint64_t>(r);
        if (static_cast<uint64_t>(r) < n && (!all || r == 0)) break;
    }
    if (done != 0 && no == -32 && pipe) me->xfer_sigpipe = true; // the count, and SIGPIPE (linux_syscall_dispatch)
    linux_xfer_end(me);
    return done != 0 ? static_cast<int64_t>(done) : no;
}

[[gnu::noinline]] static int64_t message_call(Esper *me, uint64_t *frame) {
    const uint64_t nr = frame[8];
    const bool batch = nr == 243 || nr == 269;
    const uint32_t flags = static_cast<uint32_t>(frame[batch ? 3 : 2]); // of the calls with headers
    if ((batch || nr == 211 || nr == 212) && (flags & kMsgCmsgCompat) != 0) return -22;
    Batch at;
    if (batch && me->xfer_active) { // (it goes on)
        at.before = me->xfer_messages;
        at.until = me->xfer_until;
    } else if (nr == 243 && frame[4] != 0) {
        uint64_t limit[2];
        if (!pr2_copy_from_user(me, frame[4], limit, sizeof limit)) return -14;
        if (static_cast<int64_t>(limit[0]) < 0 || limit[1] >= 1000000000) return -22;
        at.until = (limit[0] | limit[1]) == 0 ? 1 : linux_relative_counter_deadline(read_cntpct(), limit[0], limit[1]);
    }
    const Genten *const file = file_of(me, frame);
    if (file == nullptr) return -9;
    const Genten &f = *file;
    if (wire_of(f) == Wire::None) return -88; // -ENOTSOCK
    switch (nr) {
    case 206: return linux_sendto(me, frame, f);
    case 207: return linux_recvfrom(me, frame, f);
    case 211: return linux_sendmsg(me, frame, f, frame[1], flags, at);
    case 212: return linux_recvmsg(me, frame, f, frame[1], flags, at);
    case 243:
    case 269: return linux_message_batch(me, frame, f, at);
    default:  return linux_message_rw(me, frame, f);
    }
}
// An error that a call meets when it begins again after a sleep (its header is no longer there,
// say) does not undo what it has done before: the count is the answer, as ever.
static int64_t linux_message_call(Esper *me, uint64_t *frame) {
    const uint64_t done = linux_xfer_progress(me);
    const int64_t r = message_call(me, frame);
    return r < 0 && r != kFdParked && done != 0 ? static_cast<int64_t>(done) : r;
}

// bind() to a path: a file is made for it (Linux unix_bind_bsd()), and by that file the socket is
// found from now on. Whatever has the name already, also the file of a socket that is long
// closed, has to be removed first.
static int64_t bind_to_file(Esper *me, int s, const char *path, uint32_t len) {
    char text[kChannelPathCap + 1] = {};
    __builtin_memcpy(text, path, len);
    Route way(me, text);
    Found at;
    LateranSection section;
    int64_t no = walk_to_new(me, section, way, &at);
    if (no == -17) return -98; // -EADDRINUSE
    if (no != 0) return no;
    if (inc_named(s)) return -22;
    if (!lateran_pins_ready()) return -12;
    if (no = make_file(me, &at, kTypeSock | inc_mode(s)); no != 0) return no;
    if (no = inc_bind(s, path, len, &at.st.handle, at.place.mount); no != 0) { // (another thread's bind() was first)
        (void)lateran_unlink(at.abs);
        return no;
    }
    kazakiri_notify(at, IN_CREATE);
    return 0;
}

static int64_t linux_bind(Esper *me, const uint64_t *frame) {
    const Genten *const file = file_of(me, frame);
    if (file == nullptr) return -9;
    const Genten &f = *file;
    const Wire w = wire_of(f);
    if (w == Wire::None) return -88; // -ENOTSOCK
    SockName n;
    if (const int64_t bad = take_name(me, frame[1], frame[2], &n)) return bad;
    const int s = f.sock_idx;
    if (is_unix(w)) {
        if (n.len == 2 && n.family() == 1) return inc_autobind(s, /*asked=*/false);
        const char *path;
        uint32_t len;
        if (const int64_t bad = unix_path(n, &path, &len)) return bad;
        return path[0] == 0 ? inc_bind(s, path, len, nullptr, 0) : bind_to_file(me, s, path, len);
    }
    if (w == Wire::Netlink) {
        if (n.len < 12 || n.family() != 16) return -22;
        return keeper_bind(s, name_word(n.b + 4), name_word(n.b + 8), number_seen(me->group->number, me), net_rights(me));
    }
    // (An IPv4 socket takes "no family" for its own, with INADDR_ANY.)
    if (!f.is_v6 && n.len >= 16 && n.family() == 0 && name_word(n.b + 4) == 0) n.b[0] = 2;
    End at;
    uint32_t link = 0;
    if (const int64_t bad = inet_place(n, f.is_v6, &at, &link)) return bad;
    return antenna_bind(s, at, link, (me->cap_eff & (1ull << 10 /*CAP_NET_BIND_SERVICE*/)) != 0);
}

// connect() on a network socket. A TCP handshake is not over at once: a non-blocking socket is told
// so (-EINPROGRESS, and -EALREADY as long as it is), the others wait for it asleep, and the call
// that is replayed then collects how it ended. A handler interrupts the wait, and the attempt goes on.
static int64_t connect_inet(uint64_t *frame, const Genten &f, const End &to, uint32_t link, int64_t bad) {
    const int s = f.sock_idx, idx = esper_running_index();
    for (;;) {
        const int64_t r = antenna_connect(s, to, link, bad);
        if ((r != -115 && r != -114) || f.nonblock() || idx < 0) return r;
        if (ipc_park_unless_ready(idx, rest_for(Thing::antenna, s, kHearOut | kHearEnd), frame, antenna_connect_ready))
            return kFdParked;
    }
}

// connect() on a unix socket. (Linux unix_stream_connect(), unix_dgram_connect()) One that makes a
// connection waits for a place in the listener's queue.
static int64_t connect_channel(Esper *me, uint64_t *frame, const Genten &f, const SockName &n) {
    const int idx = esper_running_index(), s = f.sock_idx;
    const char *path;
    uint32_t len;
    if (const int64_t bad = unix_path(n, &path, &len)) return bad;
    if (const int64_t no = inc_autobind(s, /*asked=*/true)) return no;
    MessageWait &wait = g_message_wait[arch::this_cpu_id()];
    for (;;) {
        {
            ChannelHold to;
            if (const int64_t no = socket_called(me, s, n, &to)) return no;
            const int64_t r = inc_connect(s, to, process_cred(me));
            if (r == kChannelGone) continue; // closed since: another may have the name by now
            if (r != -11 || f.nonblock() || idx < 0) return r;
            wait.at = to.who();
        }
        if (ipc_park_unless_ready(idx, rest_for(Thing::channel_room, wait.at.idx, kHearOut | kHearEnd), frame, there_is_a_place))
            return kFdParked;
    }
}

static int64_t linux_connect(Esper *me, uint64_t *frame) {
    const Genten *const file = file_of(me, frame);
    if (file == nullptr) return -9;
    const Genten &f = *file;
    SockName n;
    if (const int64_t bad = take_name(me, frame[1], frame[2], &n)) return bad;
    const Wire w = wire_of(f);
    if (w == Wire::None) return -88;
    if (n.len < 2) return -22;
    const int s = f.sock_idx;
    const bool v6 = f.is_v6, undo = n.family() == 0; // AF_UNSPEC ends the association
    switch (w) {
    case Wire::UnixDgram:
        if (!undo) return connect_channel(me, frame, f, n);
        inc_disconnect(s);
        return 0;
    case Wire::UnixPacket:
    case Wire::UnixStream:
        return connect_channel(me, frame, f, n);
    case Wire::Netlink:
        if (!undo && (n.len < 12 || n.family() != 16)) return -22;
        if (!undo) return keeper_connect(s, name_word(n.b + 4), name_word(n.b + 8), number_seen(me->group->number, me), net_rights(me));
        keeper_disconnect(s);
        return 0;
    default:
        if (undo) return antenna_disconnect(s);
    }
    End to;
    uint32_t link = 0;
    const bool as4 = v6 && w == Wire::Dgram && n.family() == 2; // (it sends to IPv4 addresses, too)
    int64_t bad = as4 && antenna_only6(s) ? -97 : inet_place(n, v6 && !as4, &to, &link);
    return connect_inet(frame, f, to, link, bad);
}

static int64_t linux_accept(Esper *me, uint64_t *frame) {
    const uint32_t flags = frame[8] == 242 /*accept4*/ ? static_cast<uint32_t>(frame[3]) : 0;
    const Genten *const file = file_of(me, frame);
    if (file == nullptr) return -9;
    const Genten &f = *file;
    if ((flags & ~(kOpenNonblock | kOpenCloexec)) != 0) return -22; // (SOCK_NONBLOCK, SOCK_CLOEXEC)
    if (const int no = linux_number(me); no < 0) return no;  // -EMFILE: nothing is taken from the queue
    const Wire w = wire_of(f);
    if (w == Wire::None) return -88;
    if (!is_stream(w) && w != Wire::UnixPacket) return -95;
    const int s = f.sock_idx, idx = esper_running_index();
    const bool nowait = f.nonblock() || idx < 0;
    Genten got;
    got.kind = f.kind;
    got.is_v6 = f.is_v6;
    got.flags = flags & kOpenNonblock;
    End from; // (it is told although they have gone since)
    for (;;) {
        const int child = w == Wire::Tcp ? antenna_accept(s, &from) : inc_try_accept(s, !nowait);
        if (child >= 0) {
            got.sock_idx = child;
            break;
        }
        if (child != -11 || nowait) return child; // (-22: none will ever come)
        if (ipc_park_unless_ready(idx, rest_for(w == Wire::Tcp ? Thing::antenna : Thing::channel, s, kHearIn | kHearEnd), frame,
                                  w == Wire::Tcp ? antenna_accept_ready : inc_accept_ready))
            return kFdParked;
    }
    if (w == Wire::Tcp) { // (how long it waits is the listener's: Linux sk_clone_lock())
        got.rcvtimeo_us = __atomic_load_n(&f.rcvtimeo_us, __ATOMIC_RELAXED);
        got.sndtimeo_us = __atomic_load_n(&f.sndtimeo_us, __ATOMIC_RELAXED);
    }
    // First who it is: a connection that cannot be told about is dropped
    // (Linux do_accept).
    if (frame[1] != 0) {
        SockName n;
        int64_t no = 0;
        if (w == Wire::Tcp) inet_name(&n, got.is_v6, from, 0);
        else if (socket_name(got, true, &n) != 0) no = -103; // -ECONNABORTED
        if (no == 0) no = give_name(me, n, frame[1], frame[2]);
        if (no != 0) {
            genten_let_go(got);
            return no;
        }
    }
    return linux_install_fd(me, got, (flags & kOpenCloexec) != 0);
}

// getsockname, getpeername
static int64_t linux_socket_name(Esper *me, const uint64_t *frame, bool peer) {
    const Genten *const file = file_of(me, frame);
    if (file == nullptr) return -9;
    SockName n;
    const int64_t r = socket_name(*file, peer, &n);
    return r != 0 ? r : give_name(me, n, frame[1], frame[2]);
}

// What FIONREAD, SIOCOUTQ, SIOCOUTQNSD and SIOCATMARK answer; -25 (-ENOTTY): nothing.
static int64_t linux_queued(const Genten &f, uint32_t req) {
    const int s = f.sock_idx;
    if (f.kind == FdKind::socket) {
        const bool tcp = wire_of(f) == Wire::Tcp;
        if (req == 0x8905 /*SIOCATMARK*/) return tcp ? 0 : -25; // no urgent data
        if (req == 0x894b /*SIOCOUTQNSD*/) return tcp ? antenna_queued(s, 2) : -25;
        return antenna_queued(s, req == 0x5411 /*SIOCOUTQ*/ ? 1 : 0);
    }
    if (f.kind == FdKind::unix_sock && req == 0x5411 /*SIOCOUTQ*/) return inc_outstanding(s);
    if (req != 0x541b /*FIONREAD*/) return -25;
    switch (f.kind) {
    case FdKind::unix_sock: return inc_queued(s);
    case FdKind::pipe_read:
    case FdKind::pipe_write: return aiwass_waiting(f.pipe_idx);
    case FdKind::inotify: return kazakiri_queued(s);
    case FdKind::file: {
        LateranEntry entry;
        if (!linux_file_stat(f, &entry) || entry.is_dir) return -25;
        const int64_t left = static_cast<int64_t>(entry.size) - static_cast<int64_t>(f.tell());
        return left > INT32_MAX ? INT32_MAX : left;
    }
    default: return -25;
    }
}

// getdents64(fd, buffer, size). The place of an open directory is the position behind the
// last name that was given (lateran_names()): a listing goes on where it was, whatever has
// been removed and made since. Names are taken a few at a time, so the file system is not
// kept from everybody else while somebody lists a large directory.
//
// Per CPU: a system call is not moved to another one, and nothing lives here while one sleeps.
constexpr uint32_t kNamesAtOnce = 32;
alignas(LateranEntry) uint8_t g_listed[kMaxCpus][kNamesAtOnce * sizeof(LateranEntry)];
alignas(8) uint8_t g_told[kMaxCpus][kNamesAtOnce * 280]; // the longest there is: 19 + 255 + 1, and a multiple of 8

// /dev/pts and /dev/input, where no directory of the disk is: what has been opened, and the keyboard.
static uint32_t device_names(const Place &dir, uint64_t *at, LateranEntry *out, uint32_t max) {
    const bool terminals = str_eq(dir.text, "/dev/pts");
    uint32_t n = 0;
    for (; n < max; ++n) {
        LateranEntry &e = out[n];
        uint32_t rdev = 0;
        Device d;
        if (*at < 2) { // (themselves have no number: getdents64 makes one up)
            e = LateranEntry{};
            e.is_dir = true;
            e.mode = 0040755u;
            e.name[0] = '.';
            if (*at == 1) e.name[1] = '.';
        } else if (*at == 2) {
            (void)device_named(terminals ? "pts/ptmx" : "input/event0", &d);
            (void)device_entry(d, &e, &rdev);
            const char *const name = terminals ? "ptmx" : "event0";
            for (uint32_t i = 0; name[i] != 0; ++i) e.name[i] = name[i];
        } else {
            const int tty = terminals && *at - 3 < kMostRelays ? sr_next(static_cast<int>(*at - 3)) : -1;
            if (tty < 0) break;
            *at = static_cast<uint64_t>(tty) + 3;
            d.tty = tty;
            if (!device_entry(d, &e, &rdev)) e.mode = 0020000u; // (gone in this moment)
            char digits[8];
            uint32_t k = 0;
            for (uint32_t v = static_cast<uint32_t>(tty); k == 0 || v != 0; v /= 10) digits[k++] = static_cast<char>('0' + v % 10);
            for (uint32_t i = 0; i < k; ++i) e.name[i] = digits[k - 1 - i];
        }
        e.after = ++*at;
    }
    return n;
}

static int64_t list_names(Esper *me, Genten &dir, uint64_t to, uint32_t size) {
    if (dir.kind != FdKind::file || !dir.is_dir) return -20; // -ENOTDIR
    FilePosGuard position(dir); // one step for every name of this open directory
    auto *const names = reinterpret_cast<LateranEntry *>(g_listed[arch::this_cpu_id()]);
    uint8_t *const told = g_told[arch::this_cpu_id()];
    uint64_t used = 0;
    for (uint64_t at = dir.tell();;) {
        char path[kLateranPath];
        int overlay = -1;
        uint32_t n = 0;
        {
            LateranSection section;
            LateranEntry itself;
            if (!place_look(dir.place, &itself, path, &overlay) || itself.nlink == 0)
                return used != 0 ? static_cast<int64_t>(used) : -2; // it is gone: -ENOENT
            if (procfs_path(path)) section.leave();
            if (!dir.place.numbered() && !dir.place.layered && str_prefix(dir.place.text, "/dev/")) {
                section.leave(); // (the scheduler's lock comes before the file systems')
                n = device_names(dir.place, &at, names, kNamesAtOnce);
            } else {
                n = overlay >= 0 ? overlay_names(overlay, path, &at, names, kNamesAtOnce) : lateran_names(path, &at, names, kNamesAtOnce);
            }
        }
        if (n == 0 && folios_missed()) return used != 0 ? static_cast<int64_t>(used) : -5; // (not the end: more is to come)
        // struct linux_dirent64 { u64 d_ino; i64 d_off; u16 d_reclen; u8 d_type; char d_name[]; }
        uint32_t k = 0, length = 0;
        uint16_t begin[kNamesAtOnce];
        for (; k < n; ++k) {
            const LateranEntry &e = names[k];
            uint32_t letters = 0;
            while (e.name[letters] != 0) ++letters;
            const uint32_t record = (19 + letters + 1 + 7) & ~7u;
            if (used + length + record > size) break;
            begin[k] = static_cast<uint16_t>(length);
            uint8_t *d = told + length;
            __builtin_memset(d, 0, record);
            // The number that stat() has. (Not 0: glibc takes that for a name that is gone.)
            *reinterpret_cast<uint64_t *>(d + 0) = e.ino != 0 ? e.ino : e.first_cluster + 2u;
            *reinterpret_cast<uint64_t *>(d + 8) = e.after;
            *reinterpret_cast<uint16_t *>(d + 16) = static_cast<uint16_t>(record);
            // The type as st_mode has it. ldconfig believes that a link is one (DT_LNK): with
            // DT_REG it took libX.so.1 and libX.so.1.0 for two libraries and gave up.
            d[18] = static_cast<uint8_t>(e.mode >> 12 & 0xF);
            __builtin_memcpy(d + 19, e.name, letters);
            length += record;
        }
        int64_t no = k < n ? -22 : 0; // -EINVAL: there is no room for one name
        for (; k != 0 && !pr2_copy_to_user(me, to + used, told, length); length = begin[k]) { // (as many as can be put there)
            no = -14; // -EFAULT
            --k;
        }
        used += length;
        if (k != 0 && k < n) at = names[k - 1].after;
        if (k != 0 || n == 0) dir.seek(at);
        if (n == 0 || no != 0) return used != 0 ? static_cast<int64_t>(used) : no;
    }
}

// ioctl() of a socket, about links, addresses, routes and neighbours (netdevice(7), arp(7)): in the
// namespace that the socket was made in. -25: it is not about that.
static int64_t socket_ioctl(Esper *me, Genten &f, uint32_t req, uint64_t arg) {
    if (req >= 0x8901 && req <= 0x8904) { // FIOSETOWN, SIOCSPGRP, FIOGETOWN, SIOCGPGRP
        int32_t pid = 0;
        if (req <= 0x8902) return pr2_copy_from_user(me, arg, &pid, sizeof pid) ? voice_call(me, f, 8, static_cast<uint32_t>(pid)) : -14;
        pid = static_cast<int32_t>(voice_call(me, f, 9, 0));
        return pr2_copy_to_user(me, arg, &pid, sizeof pid) ? 0 : -14;
    }
    const int ns = f.kind == FdKind::socket ? antenna_ns(f.sock_idx) : f.kind == FdKind::netlink ? keeper_ns(f.sock_idx) : me->net_ns;
    const uint32_t rights = net_rights(me);
    if (req == 0x8912 /*SIOCGIFCONF*/) {
        struct { int32_t len, pad; uint64_t to; } c;
        if (!pr2_copy_from_user(me, arg, &c, sizeof c)) return -14;
        uint8_t *stage = g_message_stage[arch::this_cpu_id()];
        const uint32_t room = c.len < 0 ? 0 : static_cast<uint32_t>(c.len) < kStage ? static_cast<uint32_t>(c.len) : kStage;
        c.len = static_cast<int32_t>(goalkeeper_list(ns, c.to != 0 ? stage : nullptr, room)); // (without a buffer: how large)
        if (c.to != 0 && c.len != 0 && !pr2_copy_to_user(me, c.to, stage, static_cast<uint64_t>(c.len))) return -14;
        return pr2_copy_to_user(me, arg, &c.len, sizeof c.len) ? 0 : -14;
    }
    if (req == 0x890b || req == 0x890c) { // SIOCADDRT, SIOCDELRT
        uint8_t entry[kRouteEntry];
        char device[16] = {};
        uint64_t name;
        if (!pr2_copy_from_user(me, arg, entry, sizeof entry)) return -14;
        __builtin_memcpy(&name, entry + kRouteDevice, sizeof name);
        for (uint32_t i = 0; name != 0 && i + 1 < sizeof device; ++i) {
            if (!pr2_copy_from_user(me, name + i, &device[i], 1)) return -14;
            if (device[i] == 0) break;
        }
        return goalkeeper_route(ns, req == 0x890b, entry, device, rights);
    }
    const uint32_t size = goalkeeper_size(req);
    uint8_t asked[68];
    if (size == 0) return -25;
    if (!pr2_copy_from_user(me, arg, asked, size)) return -14;
    const int64_t r = goalkeeper_ioctl(ns, req, asked, rights);
    return r != 0 ? r : pr2_copy_to_user(me, arg, asked, size) ? 0 : -14;
}

// close(). The number is free at once. Whoever closes the last descriptor of a TCP socket with
// SO_LINGER waits until everything has arrived there, or the time is over (Linux inet_release,
// tcp_close; O_NONBLOCK does not matter): the call has the socket until then, also while it sleeps.
// A signal ends only the waiting: it is closed all the same, and the call says so.
static int64_t linux_close(Esper *me, uint64_t *frame) {
    Genten *f = linux_file_kept(me);
    if (f == nullptr) {
        if (!linux_fd_close(me, static_cast<uint32_t>(frame[0]), &f)) return -9; // -EBADF
        linux_file_keep(me, f); // (until the call is over)
    }
    const int idx = esper_running_index();
    if (f->kind != FdKind::socket || idx < 0) return 0;
    while (__atomic_load_n(&f->refs, __ATOMIC_ACQUIRE) == 1 && antenna_linger(f->sock_idx)) {
        if (ipc_park_unless_ready(idx, rest_for(Thing::antenna, f->sock_idx, kHearIn | kHearOut | kHearEnd), frame, antenna_lingered))
            return kFdParked;
    }
    return 0;
}

// socket() in the network: the number of a new one, or -errno. (Linux inet_create, inet6_create)
static int64_t network_socket(Esper *me, bool v6, uint64_t type, uint64_t protocol) {
    if (protocol > 262) return -22;
    if (protocol > 255) return -93; // (262 is MPTCP: whoever asks for it goes on with TCP)
    AntennaKind kind;
    switch (type) {
    case 1: // SOCK_STREAM
        if (protocol != 0 && protocol != 6) return -93; // -EPROTONOSUPPORT
        kind = AntennaKind::tcp;
        protocol = 6;
        break;
    case 2: // SOCK_DGRAM
        if (protocol != 0 && protocol != 17 && protocol != (v6 ? 58u : 1u)) return -93;
        kind = protocol == 0 || protocol == 17 ? AntennaKind::udp : AntennaKind::ping;
        if (protocol == 0) protocol = 17;
        break;
    case 3: // SOCK_RAW
        if (protocol == 0) return -93;
        if (((me->cap_eff >> kCapNetRaw) & 1u) == 0) return -1; // -EPERM
        kind = AntennaKind::raw;
        break;
    default: return -94; // -ESOCKTNOSUPPORT
    }
    return antenna_socket(kind, static_cast<uint8_t>(protocol), me->net_ns, me->fsuid_eff(), v6);
}

static void linux_syscall_dispatch_inner(uint64_t *frame);

// ---- [JohannsPen] calls that wait for the disk ---------------------------------------------------------
// fsync() and the like, and a write() with O_SYNC, have done what they do when they come to this, and it is on its way;
// they come back when the disk has it (Esper::keeps). And what is to change something on the disk while that has more to
// write than it can keep up with waits before it begins. Both sleep like any other call, but nothing ends that sleep
// except SIGKILL.
static bool disk_has_it(int) {
    const Esper *const me = cur_esper();
    const PenTicket t = me->keeps.ticket;
    return pen_failed() || (me->keeps.in_place ? pen_settled(t) : pen_counts(t));
}
static bool disk_takes_more(int) { return !pen_crowded(); }
// (False: it sleeps, and is made again.)
static bool room_on_disk(Esper &me, uint64_t *frame) {
    frame[0] = me.svc.made_with;
    while (!disk_takes_more(0))
        if (ipc_park_unless_ready(esper_index(&me), rest_for(Thing::disk, 0, kHearOut), frame, disk_takes_more)) return false;
    return true;
}
static bool is_on_disk(Esper &me, uint64_t *frame) {
    Esper::Keeps &k = me.keeps;
    if (!k.known) {
        if (static_cast<int64_t>(frame[0]) < 0) { // (it has failed: there is nothing to wait for)
            k = {};
            return true;
        }
        k.known = true;
        k.answer = frame[0];
        const LateranSection section;
        pen_wants(k.ticket, k.in_place);
    }
    frame[0] = me.svc.made_with;
    while (!disk_has_it(0))
        if (ipc_park_unless_ready(esper_index(&me), rest_for(Thing::disk, 0, kHearIn), frame, disk_has_it)) return false;
    frame[0] = pen_lost(k.ticket) ? static_cast<uint64_t>(-5) : k.answer; // -EIO
    k = {};
    return true;
}

// [SIGPIPE] A write to a pipe or a stream socket that nobody can read any more
// fails with EPIPE -- and raises SIGPIPE in the writer (Linux pipe_write,
// unix_stream_sendmsg, sk_stream_error), unless it is a send() that asked for
// MSG_NOSIGNAL -- or sent a datagram (Esper::epipe_quiet; unix_dgram_sendmsg
// raises nothing). The default action ends the writer: that is what stops the
// left side of `producer | head -1`. Index returned the error and nothing
// else, so a producer that does not check its writes ran for ever.
// It is raised here, once the call has its answer. (The arguments are read first: that overwrites x0.)
// A write to a PIPE that had written part of its buffer when the reader left returns that count and raises
// the signal as well (Linux pipe_write; the writer asks for it with Esper::xfer_sigpipe).
//
// The same place forgets, for every call that has come to its end, what it has kept to go on with after a
// sleep: whichever way it left, the next one starts from nothing. And the file it has worked with is let go
// of here ([Genten]), before anybody hears of what was done.
static void sendfile_over(Esper &me, uint64_t *frame);

// [Orsola] May this call begin again if something is still to come from the disk?
static Orsola orsola_of(Esper &me, const uint64_t *frame) {
    switch (linux_call_meant(frame)) {
    case 17 /*getcwd*/: case 43 /*statfs*/: case 44 /*fstatfs*/: case 48 /*faccessat*/: case 78 /*readlinkat*/: case 79 /*newfstatat*/:
    case 80 /*fstat*/: case 291 /*statx*/: case 439 /*faccessat2*/:
        return Orsola::asks;
    case 27 /*inotify_add_watch*/: case 33 /*mknodat*/: case 34 /*mkdirat*/: case 35 /*unlinkat*/: case 36 /*symlinkat*/:
    case 37 /*linkat*/: case 38 /*renameat*/: case 276 /*renameat2*/: case 45 /*truncate*/: case 46 /*ftruncate*/:
    case 49 /*chdir*/: case 50 /*fchdir*/: case 51 /*chroot*/: case 52 /*fchmod*/: case 53 /*fchmodat*/: case 452 /*fchmodat2*/:
    case 54 /*fchownat*/: case 55 /*fchown*/: case 88 /*utimensat*/: case 56 /*openat*/: case 61 /*getdents64*/: case 62 /*lseek*/:
    case 221 /*execve*/: case 281 /*execveat*/:
        return Orsola::does;
    case 63: case 64: case 65: case 66: case 67: case 68: case 69: case 70: { // read() to pwritev(), and those with flags
        const Genten *const f = linux_file(&me, static_cast<uint32_t>(frame[0]));
        return f != nullptr && is_kept_file(*f) ? Orsola::does : Orsola::never; // (what comes out of a pipe is gone)
    }
    default: return Orsola::never; // (sendfile() says so by itself, where it reads)
    }
}

void linux_syscall_dispatch(uint64_t *frame) {
    Esper &me = *esper_running();
    const uint64_t nr = frame[8];
    const bool moves = nr >= 63 && nr <= 70; // read() to pwritev(): what /proc/<pid>/io counts
    const bool writes = linux_socket_wait_direction(nr) == SocketWaitDirection::Send && nr != 203 /*connect*/;
    const uint64_t send_flags = nr == 206 || nr == 269 ? frame[3] : nr == 211 ? frame[2] : 0;
    const uint64_t shifts = esper_shifts();
    me.xfer_sigpipe = me.epipe_quiet = false;
    const Orsola how = orsola_of(me, frame);
    bool here, over;
    for (;;) {
        if (how != Orsola::never) orsola_begins(me);
        if (!me.keeps.known) linux_syscall_dispatch_inner(frame); // (else it has been made)
        const int awaited = folios_awaited();
        // Is this still the caller, and has the call returned? (If the CPU has gone on to another one there may be
        // nothing left of the caller. One that was picked again at once where it went to sleep makes its call anew.)
        const bool returned = esper_shifts() == shifts && me.svc.todo == SystemCall::Todo::none;
        here = esper_shifts() == shifts && esper_task_alive(me);
        over = here && returned;
        const bool nothing = returned && awaited != 0 && (how == Orsola::asks || static_cast<int64_t>(frame[0]) < 0);
        if (how != Orsola::never || awaited != 0) orsola_ends(!nothing);
        if (nothing && over) { // (one that has been ended meanwhile does not make it again: it has done nothing)
            if (!orsola_waits(me, frame, awaited)) return;
            continue;
        }
        const bool later = over && frame[0] == static_cast<uint64_t>(kDiskLater);
        if (!later && !(over && me.keeps.on)) break;
        // [JohannsPen] It is made when the disk has room, or comes back when that has what it has done. (Asleep:
        // `frame` is somebody else's.)
        kazakiri_ring();
        if (later ? !room_on_disk(me, frame) : !is_on_disk(me, frame)) return;
        if (!later) break;
    }
    if (over) {
        if (me.call.source != nullptr) sendfile_over(me, frame);
        linux_call_over(&me);
        if (me.xfer_active) linux_xfer_end(&me);
        if (me.io_wait.identity != 0) {
            linux_forget_io_vector(&me);
            me.io_wait = {};
        }
    }
    kazakiri_ring(); // (whatever was done to files: who watches them hears of it now)
    if (!over) return;
    if (moves) {
        const int64_t got = static_cast<int64_t>(frame[0]);
        scan_io((nr & 1) == 0, got > 0 ? static_cast<uint64_t>(got) : 0);
    }
    if (const int64_t got = static_cast<int64_t>(frame[0]); nr == 71 /*sendfile*/ && got > 0) {
        scan_io(false, static_cast<uint64_t>(got));
        scan_io(true, static_cast<uint64_t>(got));
    }
    if (!writes || (send_flags & 0x4000 /*MSG_NOSIGNAL*/) != 0) return;
    if (me.xfer_sigpipe || (frame[0] == static_cast<uint64_t>(-32) /*-EPIPE*/ && !me.epipe_quiet)) linux_raise_self(&me, 13 /*SIGPIPE*/);
}

// [Collar] fcntl()'s locks on ranges of bytes. F_GETLK, F_SETLK and F_SETLKW: the process has them (they are
// gone when it closes any descriptor of the file, or ends; a child does not have them). The F_OFD_ ones belong
// to the open file, like flock()'s. kFdParked: it waits, and the call is made again.
static int64_t linux_record_lock(Esper *me, const Genten &f, uint32_t cmd, uint64_t *frame) {
    const bool ofd = cmd >= 36, query = cmd == 5 || cmd == 36, wait = cmd == 7 || cmd == 38;
    struct Flock { // struct flock
        int16_t type, whence;
        int32_t pad;
        int64_t start, len;
        int32_t pid, pad2;
    } l;
    static_assert(sizeof(Flock) == 32);
    if (!pr2_copy_from_user(me, frame[2], &l, sizeof l)) return -14;
    const LateranHandle on = linux_lock_on(f);
    constexpr int64_t kLast = INT64_MAX;
    int64_t first = 0, last = kLast;
    if (l.whence == 1 /*SEEK_CUR*/) {
        first = static_cast<int64_t>(f.tell());
    } else if (l.whence == 2 /*SEEK_END*/) {
        uint64_t size = 0;
        if (on.fs != 0 && lateran_handle_size(on, &size)) first = static_cast<int64_t>(size);
    } else if (l.whence != 0) {
        return -22;
    }
    if (l.start > kLast - first) return -75; // -EOVERFLOW
    first += l.start;
    if (first < 0) return -22;
    if (l.len > 0) {
        if (l.len - 1 > kLast - first) return -75;
        last = first + (l.len - 1);
    } else if (l.len < 0) { // the bytes before that place
        if (first + l.len < 0) return -22;
        last = first - 1;
        first += l.len;
    }
    if (l.type < 0 || l.type > 2 || (query && l.type == 2)) return -22;
    // To lock for reading needs a descriptor that can be read, for writing one that can be written.
    if (!query && ((l.type == 0 && f.unreadable) || (l.type == 1 && !f.writable))) return -9;
    if (ofd && l.pid != 0) return -22;
    const uint64_t start = static_cast<uint64_t>(first), end = last == kLast ? kCollarToEnd : static_cast<uint64_t>(last);
    const CollarKind kind = ofd ? CollarKind::Ofd : CollarKind::Posix;
    const uint64_t owner = ofd ? f.identity : me->tgid;
    // (A device, /host, /proc: there is nothing to hang a lock on. It is granted, and nobody is ever in the way.)
    const bool nowhere = on.fs == 0;
    if (query) {
        CollarConflict c;
        if (nowhere || !collar_test(on, kind, owner, l.type == 1, start, end, &c)) l.type = 2; // F_UNLCK
        else l = {static_cast<int16_t>(c.exclusive ? 1 : 0), 0, 0, static_cast<int64_t>(c.start),
                  c.end == kCollarToEnd ? 0 : static_cast<int64_t>(c.end - c.start + 1), c.kind == CollarKind::Posix ? static_cast<int32_t>(esper_seen(c.pid, me)) : -1, 0};
        return pr2_copy_to_user(me, frame[2], &l, sizeof l) ? 0 : -14;
    }
    if (nowhere) return 0;
    const int idx = esper_running_index();
    for (;;) {
        const uint32_t seen = collar_generation();
        uint32_t holder = 0;
        const int64_t r = collar_set(on, kind, owner, me->tgid, l.type, start, end, &holder);
        // Closing any descriptor of the file takes the process's locks from it. If another thread
        // has closed this one meanwhile, what was set after that would stay for good (Linux
        // fcntl_setlk()).
        if (r == 0 && !ofd && l.type != 2 && mokuroku_shared(*me->files) &&
            MokurokuLook(me->files).at(static_cast<uint32_t>(frame[0])) != &f) {
            (void)collar_set(on, kind, owner, me->tgid, 2, start, end, &holder);
            return -9;
        }
        if (r != -11 || !wait || idx < 0) return r;
        if (!ofd && holder != 0 && collar_circle(me, on, seen, holder)) return -35; // -EDEADLK
        const bool left = ipc_park_unless_ready(idx, Rest{collar_bell(on), kHearIn, static_cast<int>(seen & 0x7fffffffu)}, frame,
                                                collar_changed_since);
        if (esper_running() == me) __atomic_store_n(&me->lock_wait.holder, 0u, __ATOMIC_RELEASE); // (it does not sleep, or no longer)
        if (left) return kFdParked;
    }
}

// flock(): a lock on the whole file, which the open file has: a descriptor that was dup()ed or inherited is
// the same holder, and with the last one the lock goes. (On what is no file of the disk or of a tmpfs -- a
// device, /host, /proc -- it is granted, and keeps nobody out.)
static int64_t linux_flock(Esper *me, uint64_t *frame) {
    const uint32_t what = static_cast<uint32_t>(frame[1]) & ~4u; // without LOCK_NB
    const bool wait = (frame[1] & 4u) == 0;
    if (what != 1 /*LOCK_SH*/ && what != 2 /*LOCK_EX*/ && what != 8 /*LOCK_UN*/) return -22;
    const Genten *const f = file_of(me, frame);
    if (f == nullptr) return -9;
    const LateranHandle on = linux_lock_on(*f);
    if (on.fs == 0) return 0;
    const int type = what == 8 ? 2 : what == 2 ? 1 : 0, idx = esper_running_index();
    for (;;) {
        const int seen = static_cast<int>(collar_generation() & 0x7fffffffu);
        const int64_t r = collar_set(on, CollarKind::Flock, f->identity, me->tgid, type, 0, kCollarToEnd);
        if (r != -11 || !wait || idx < 0) return r; // (EWOULDBLOCK is EAGAIN)
        if (ipc_park_unless_ready(idx, Rest{collar_bell(on), kHearIn, seen}, frame, collar_changed_since)) return kFdParked;
    }
}

// fcntl(). (Linux do_fcntl())
// May O_DIRECT be asked of it? It changes nothing: a file on the disk is read into memory all the same. (Linux
// FMODE_CAN_ODIRECT. A pipe's packets are not there, and pipe2() says so as well.)
static bool goes_direct(const Genten &f) { return f.kind == FdKind::file && !f.is_dir && f.file.fs != 0; }

static int64_t linux_fcntl(Esper *me, uint64_t *frame) {
    const uint32_t fd = static_cast<uint32_t>(frame[0]), cmd = static_cast<uint32_t>(frame[1]), arg = static_cast<uint32_t>(frame[2]);
    Genten *const file = linux_file(me, fd);
    if (file == nullptr) return -9; // -EBADF
    Genten &f = *file;
    if (f.name_only() && cmd > 3 && cmd != 1027 && cmd != 1030) return -9; // (of a name only its numbers can be dealt with)
    switch (cmd) {
    case 0:      // F_DUPFD: the lowest number that is free from `arg` on. (A shell puts its script out of the way like that.)
    case 1030: { // F_DUPFD_CLOEXEC
        if (arg >= linux_fd_limit(me)) return -22; // -EINVAL: there can be none
        const int n = mokuroku_reserve(*me->files, arg, linux_fd_limit(me));
        if (n >= 0) mokuroku_lead(*me->files, static_cast<uint32_t>(n), genten_hold(file), cmd == 1030);
        return n;
    }
    case 1: return mokuroku_shut(*me->files, fd);                          // F_GETFD: FD_CLOEXEC, all that belongs to the number
    case 2: return mokuroku_set_shut(*me->files, fd, (arg & 1u) != 0);     // F_SETFD
    case 3: return __atomic_load_n(&f.flags, __ATOMIC_RELAXED);            // F_GETFL: the open file's, the same through all its names
    case 4: { // F_SETFL: O_APPEND, O_NONBLOCK, O_ASYNC, O_DIRECT and O_NOATIME; the rest stays as it was opened
        LateranEntry st;
        if ((arg & ~f.flags & kOpenNoAtime) != 0 && linux_file_stat(f, &st) && !church_owns(visitor(me), st)) return -1; // -EPERM
        if ((arg & kOpenDirect) != 0 && !goes_direct(f)) return -22;
        if (voice_listens(me, f, fd, (arg & kOpenAsync) != 0) == -12) return -12;
        genten_set_flags(f, arg, kOpenAppend | kOpenNonblock | kOpenDirect | kOpenNoAtime);
        return 0;
    }
    case 5: case 6: case 7:    // F_GETLK, F_SETLK, F_SETLKW
    case 36: case 37: case 38: // F_OFD_...
        return linux_record_lock(me, f, cmd, frame);
    case 1031:   // F_SETPIPE_SZ
    case 1032: { // F_GETPIPE_SZ
        if (f.kind != FdKind::pipe_read && f.kind != FdKind::pipe_write) return -9;
        if (cmd == 1032) return aiwass_room(f.pipe_idx);
        const bool resource = (me->cap_eff >> 24 /*CAP_SYS_RESOURCE*/ & 1u) != 0, admin = (me->cap_eff >> 21 /*CAP_SYS_ADMIN*/ & 1u) != 0;
        const int64_t size = aiwass_set_room(f.pipe_idx, arg, resource, resource || admin);
        if (size > 0) (void)item_ring(Thing::pipe, f.pipe_idx, kHearOut); // whoever waits for room may have it now
        return size;
    }
    case 8: case 9: case 10: case 11: case 15: case 16: // F_SETOWN, F_GETOWN, F_SETSIG, F_GETSIG, F_SETOWN_EX, F_GETOWN_EX
        return voice_call(me, f, cmd, frame[2]);
    case 1033: // F_ADD_SEALS
        return !f.writable ? -1 : (arg & ~kSealsAll) != 0 ? -22 : lateran_handle_seal(f.file, arg);
    case 1034: return lateran_handle_seals(f.file); // F_GET_SEALS
    case 1025: return 2; // F_GETLEASE: F_UNLCK, nobody has one
    case 1027: { // F_DUPFD_QUERY: is that the same open file?
        ScopedFdLease other;
        return !other.acquire(me, arg) ? -9 : other.file == file ? 1 : 0;
    }
    default: return -22; // F_SETLEASE and F_NOTIFY, too: nobody would ever be told
    }
}

// posix_fadvise(), and readahead() (`fetch`). Of what a program says beforehand about how it will use a file only one
// thing changes anything here: that it will want some of it soon. (What it has no use for any more goes when there is
// need of the memory, and who reads on and on is noticed without his saying so.)
static int64_t linux_advice(const Genten *f, uint64_t off, uint64_t len, uint32_t advice, bool fetch) {
    constexpr uint32_t kWillNeed = 3, kLast = 5; // POSIX_FADV_WILLNEED, _NOREUSE
    if (f == nullptr || (fetch && f->unreadable)) return -9;
    if (fetch) {
        if (f->kind != FdKind::file || f->is_dir) return -22;
        advice = kWillNeed;
    } else if (f->kind == FdKind::pipe_read || f->kind == FdKind::pipe_write) {
        return -29; // -ESPIPE
    }
    if (static_cast<int64_t>(len) < 0 || advice > kLast) return -22;
    if (advice == kWillNeed && f->file.fs != 0) lateran_handle_ahead(f->file, off, len != 0 ? len : ~uint64_t{0});
    return 0;
}

// close_range(): all from `first` to `last` are closed, or with CLOSE_RANGE_CLOEXEC given up by the next
// exec. With CLOSE_RANGE_UNSHARE that is done to a table of the caller's own.
static int64_t linux_close_range(Esper *me, uint32_t first, uint32_t last, uint32_t flags) {
    if ((flags & ~6u) != 0 || first > last) return -22;
    if ((flags & 2u) != 0)
        if (const int no = esper_files_unshare(me); no != 0) return no;
    for (uint32_t from = first;;) {
        const int64_t n = MokurokuLook(me->files).next(from);
        if (n < 0 || n > last) return 0;
        from = static_cast<uint32_t>(n);
        if ((flags & 4u) != 0) (void)mokuroku_set_shut(*me->files, from, true);
        else (void)linux_fd_close(me, from);
        if (from++ == last) return 0;
    }
}

// lseek(). The position is the open file's: whoever has a name for it sees it move. One step, like a
// read or a write.
static int64_t linux_seek(Genten &f, int64_t off, uint32_t whence) {
    if (whence > 4) return -22;
    if (f.kind == FdKind::devnull || f.kind == FdKind::devzero || f.kind == FdKind::devfull || f.kind == FdKind::devrandom) return 0;
    if (f.kind != FdKind::file) return -29; // -ESPIPE: a pipe, a socket, a terminal
    FilePosGuard position(f);
    int64_t base = 0, pos = 0;
    if (whence == 1 /*SEEK_CUR*/) {
        base = static_cast<int64_t>(f.tell());
    } else if (whence >= 2) {
        if (linux_file_in_proc(f) && !f.is_dir) return -22; // (Linux seq_lseek())
        const int64_t has = linux_file_size(f), size = has > 0 ? has : 0;
        if (folios_missed()) return -5; // (the end is not known yet)
        base = size; // SEEK_END
        if (whence != 2) {
            // SEEK_DATA(3), SEEK_HOLE(4). Without a handle (/host) no holes are known: the data runs
            // from the offset given to the end, and the only hole is the one every file has there.
            pos = off < 0 || off >= size ? -6 : whence == 3 ? off : size; // -ENXIO
            if (pos >= 0 && f.file.fs != 0) pos = lateran_handle_seek(f.file, static_cast<uint64_t>(off), whence == 3);
            if (folios_missed()) return -5;
            if (pos >= 0) f.seek(static_cast<uint64_t>(pos));
            return pos;
        }
    }
    if (__builtin_add_overflow(base, off, &pos) || pos < 0 ||
        (f.file.fs == kLateranHandleExt2 && static_cast<uint64_t>(pos) > ext2_max_file_size())) return -22; // before the start, or too far
    f.seek(static_cast<uint64_t>(pos));
    return pos;
}

// ---- [Orsola] reading a file -------------------------------------------------------------------
//
// read(), readv(), pread64(), preadv(), preadv2() of what is on the disk or in a tmpfs. A long one is made in pieces: the lock
// of the file systems is let go of after each of them, and if an interrupt waits then the call goes out for it and comes
// back (call_goes_on()); if something is still to come from the disk it sleeps, and goes on with that.
//
// So the open file's place is moved at once, to where the read is going to end. Whoever reads from it meanwhile gets what comes
// behind, and nobody gets anything twice, nor in between. (On Linux he would wait until this one is done, f_pos_lock.) If it does
// not get so far in the end, and nobody has moved the place, that is put right.

// It is left in the middle, with `got` bytes. (Its vector may lie in the very memory that it reads into.) False: there is no
// memory for that.
static bool read_is_left(Esper *me, const Buffers &to, uint64_t got, bool ahead) {
    Esper::Call &c = me->call;
    if (to.iov != nullptr && me->io_iov == nullptr) {
        const uint64_t size = to.count * sizeof(IoVec);
        me->io_iov = dark_matter_alloc(size);
        if (me->io_iov == nullptr) return false;
        __builtin_memcpy(me->io_iov, to.iov, size);
    }
    if (got != c.got) me->svc.naps = 0; // (it gets on)
    c.got = got;
    c.reads = true;
    c.ahead = ahead;
    return true;
}
// The vector of a readv(): the program's, or the one that it has begun with.
static int64_t vector_to_read(Esper *me, uint64_t va, uint64_t count, Buffers *out) {
    if (!me->call.reads || me->io_iov == nullptr) return load_vector(me, va, count, -22, out);
    out->iov = static_cast<const IoVec *>(me->io_iov);
    out->count = count;
    return 0;
}

// `at` nullptr: at the open file's own place. That it may be read has been asked.
static int64_t read_file(Esper *me, Genten &f, const Buffers &to, const uint64_t *at) {
    constexpr uint64_t kPiece = 128 * 1024;
    Esper::Call &c = me->call;
    uint64_t done = 0, ready = 0; // (so much of the first piece's destination has been looked at)
    if (c.reads) {
        done = c.got;
    } else {
        if (to.total == 0) return 0;
        const auto begins = [&](uint64_t from) -> int64_t {
            uint64_t size = 0, i = 0;
            if (!lateran_handle_size(f.file, &size)) return -5;
            if (from >= size) return 0;
            c.from = from;
            c.goal = to.total < size - from ? from + to.total : size;
            while (to.at(i).len == 0) ++i;
            uint64_t n = kPiece - from % kPiece;
            if (n > c.goal - from) n = c.goal - from;
            if (n > to.at(i).len) n = to.at(i).len;
            ready = usable(me, to.at(i).base, n, true);
            return ready != 0 ? 1 : -14; // (before anything has moved)
        };
        int64_t yes;
        if (at != nullptr) {
            yes = begins(*at);
        } else {
            FilePosGuard position(f);
            yes = begins(f.tell());
            if (yes > 0) f.seek(c.goal);
        }
        if (yes <= 0) return yes;
    }
    const uint64_t all = c.goal - c.from;
    int64_t no = 0;
    for (uint64_t i = 0, before = 0; done < all;) { // (piece i begins with byte `before`)
        for (; i < to.count && done - before >= to.at(i).len; ++i) before += to.at(i).len;
        if (i == to.count) break;
        const uint64_t there = c.from + done, here = to.at(i).base + (done - before);
        uint64_t n = kPiece - there % kPiece;
        if (n > all - done) n = all - done;
        if (n > to.at(i).len - (done - before)) n = to.at(i).len - (done - before);
        const uint64_t good = ready != 0 ? ready : usable(me, here, n, true);
        ready = 0;
        const int64_t got = good == 0 ? -14 : lateran_handle_pread(f.file, there, reinterpret_cast<char *>(here), static_cast<uint32_t>(good));
        if (got > 0) done += static_cast<uint64_t>(got);
        if (folios_missed()) {
            if (read_is_left(me, to, done, at == nullptr)) return -5; // (void: it goes on from there)
            folios_patient(false);
            continue;
        }
        if (got <= 0) no = got == 0 || got == -14 ? got : -5;
        if (got < static_cast<int64_t>(n)) break; // the file or the destination ends here, or the disk does not deliver
        if (done < all && arch::irq_waits() && read_is_left(me, to, done, at == nullptr)) {
            call_goes_on(*me);
            return kFdParked;
        }
    }
    if (done < all && at == nullptr) f.seek_from(c.goal, c.from + done);
    if (c.reads) {
        c.reads = c.ahead = false;
        linux_forget_io_vector(me);
    }
    if (done == 0) return no;
    kazakiri_through(f, IN_ACCESS);
    return static_cast<int64_t>(done);
}

// pread64(), pwrite64(), preadv(), pwritev(): at a place that is given; the open file's own stays where
// it is. *hit_limit: see linux_file_pwrite(). (The vector calls have the upper half of the place in x4 once more, for
// machines where it does not fit into x3: pos_from_hilo().)
static int64_t linux_at_place(Esper *me, const uint64_t *frame, uint32_t how, bool *hit_limit) {
    const uint64_t nr = linux_call_meant(frame), at = frame[3];
    const bool write = nr == 68 || nr == 70, vector = nr >= 69;
    if (static_cast<int64_t>(at) < 0) return -22;
    Genten *const file = file_of(me, frame);
    if (file == nullptr) return -9;
    Genten &f = *file;
    if (f.kind != FdKind::file) return -29; // -ESPIPE
    Buffers data;
    if (!vector) data = one_buffer(frame[1], frame[2]);
    else if (const int64_t no = write ? load_vector(me, frame[1], frame[2], -22, &data) : vector_to_read(me, frame[1], frame[2], &data)) return no;
    if (write ? !f.writable : f.unreadable) return -9;
    if (!vector && out_of_bounds(frame[1], frame[2])) return -14;
    if (f.is_dir) return -21; // -EISDIR
    if (!write && is_kept_file(f)) return read_file(me, f, data, &at);
    if (write && vector && !linux_file_in_proc(f)) return write_file_vector(me, f, data, &at, how, hit_limit);
    if (const int64_t no = write ? disk_has_room(f.file) : 0; no != 0) return no;
    uint64_t done = 0;
    int64_t n = 0;
    for (uint64_t i = 0; i < data.count; ++i) {
        const IoVec piece = data.at(i);
        if (piece.len == 0) continue;
        const uint64_t reach = write ? piece.len : within_reach(f, piece.len, at + done);
        const uint64_t good = usable(me, piece.base, reach, !write);
        n = good == 0 && reach != 0 ? -14
          : write                   ? linux_file_pwrite(me, f, reinterpret_cast<const char *>(piece.base), good, at + done, hit_limit)
                                    : linux_file_pread(f, reinterpret_cast<char *>(piece.base), good, at + done);
        if (n <= 0) break;
        done += static_cast<uint64_t>(n);
        if (static_cast<uint64_t>(n) < piece.len) break;
    }
    if (done != 0) kazakiri_through(f, write ? IN_MODIFY : IN_ACCESS);
    if (write && done != 0) keep_written(me, f);
    return done != 0 ? static_cast<int64_t>(done) : n < 0 ? n : 0;
}

// ftruncate(). *too_long: see linux_truncate().
static int64_t linux_ftruncate(Esper *me, const uint64_t *frame, bool *too_long) {
    const uint64_t size = frame[1];
    if (static_cast<int64_t>(size) < 0) return -22;
    const Genten *const f = file_of(me, frame);
    if (f == nullptr) return -9;
    // Changing a file's size is writing it: who has it open for reading only cannot (-EINVAL: do_ftruncate()).
    if (f->kind != FdKind::file || f->is_dir || !f->writable) return -22;
    if (linux_fsize_grow_denied(me, linux_file_size(*f), size)) { // [SystemScan]
        *too_long = true;
        return -27; // -EFBIG
    }
    if (const int64_t no = disk_has_room(f->file); no != 0) return no;
    const int64_t r = linux_file_truncate(me, *f, size);
    if (r == 0) kazakiri_through(*f, IN_MODIFY);
    return r;
}

// ---- [BookOfTheLaw] devices without a beginning or an end ------------------
//
// /dev/null, /dev/zero, /dev/full, /dev/random and /dev/urandom (Linux drivers/char/mem.c, random.c). It makes no
// difference there at which place one reads or writes.
static bool endless(FdKind k) { return k == FdKind::devnull || k == FdKind::devzero || k == FdKind::devfull || k == FdKind::devrandom; }

// The bytes of `them` one after the other: `moves(va, n)` moves n bytes, at most `most`, and says how many it could.
// Whoever wants very much can be called away from that as from any other long work: when an interrupt waits the
// call goes out, is made again, and goes on from there. At a signal it ends with what it has done, but not before
// the end of a page: who wants no more than that gets all of it.
template <class Moves> static int64_t without_end(Esper *me, const Buffers &them, uint32_t most, Moves &&moves) {
    uint64_t done = linux_xfer_resume(me), before = 0;
    for (uint64_t i = 0; i < them.count; before += them.at(i).len, ++i) {
        const IoVec piece = them.at(i);
        while (done - before < piece.len) {
            const uint64_t at = piece.base + (done - before), left = piece.len - (done - before), end = most - (at & (most - 1));
            const uint64_t n = left < end ? left : end, good = moves(at, n);
            const bool page = done / 4096 != (done + good) / 4096;
            done += good;
            if (good == n && (!page || done >= them.total)) continue;
            if (good == n && !called_away(*me)) {
                if (!arch::irq_waits()) continue;
                linux_xfer_note(me, done);
                call_goes_on(*me);
                return kFdParked;
            }
            linux_xfer_end(me);
            return done != 0 ? static_cast<int64_t>(done) : -14;
        }
    }
    linux_xfer_end(me);
    return static_cast<int64_t>(done);
}
static int64_t give_zeros(Esper *me, const Buffers &to) {
    return without_end(me, to, 65536, [me](uint64_t at, uint64_t n) {
        const uint64_t good = usable(me, at, n, true);
        __builtin_memset(reinterpret_cast<void *>(at), 0, good);
        return good;
    });
}
// getrandom(), /dev/urandom and /dev/random give the same.
static int64_t give_random(Esper *me, const Buffers &to) {
    law_renew(/*now=*/false);
    uint8_t some[512];
    if (const IoVec &all = to.at(0); to.count == 1 && all.len <= 32 && (all.base & 4095) + all.len <= 4096) {
        law_random(some, all.len);
        const bool there = all.len == 0 || pr2_copy_to_user(me, all.base, some, all.len);
        law_wipe(some, all.len);
        return there ? static_cast<int64_t>(all.len) : -14;
    }
    LawStream stream;
    const int64_t r = without_end(me, to, sizeof some, [&](uint64_t at, uint64_t n) { // (never across the end of a page)
        for (uint64_t i = 0; i < n; i += 64) stream.next(some + i);
        return pr2_copy_to_user(me, at, some, n) ? n : 0;
    });
    law_wipe(some, sizeof some);
    return r;
}
// What is written there goes into the pool. (Nobody is believed to have written what nobody else knows.)
static int64_t take_random(Esper *me, const Buffers &from) {
    return without_end(me, from, 512, [me](uint64_t at, uint64_t n) {
        uint8_t some[512];
        const uint64_t good = usable(me, at, n, false);
        if (good == 0 || !pr2_copy_from_user(me, at, some, good)) return uint64_t(0);
        law_mix(some, static_cast<uint32_t>(good));
        return good;
    });
}
// Its ioctls (random(4)).
static int64_t random_ioctl(Esper *me, uint32_t req, uint64_t arg) {
    constexpr int32_t kBits = 256; // as many as the pool holds; it is never without
    if (req == 0x80045200) return pr2_copy_to_user(me, arg, &kBits, sizeof kBits) ? 0 : -14; // RNDGETENTCNT
    const bool admin = (me->cap_eff >> kCapSysAdmin & 1u) != 0;
    switch (req) {
    case 0x40045201:   // RNDADDTOENTCNT
    case 0x40085203: { // RNDADDENTROPY: {how much of it nobody knows, how long it is}, and that
        struct { int32_t bits, size; } head = {};
        if (!admin) return -1;
        if (!pr2_copy_from_user(me, arg, &head, req == 0x40045201 ? 4 : sizeof head)) return -14;
        if (head.bits < 0) return -22;
        if (req == 0x40045201) return 0;
        const Buffers from = one_buffer(arg + sizeof head, static_cast<uint32_t>(head.size));
        const int64_t r = out_of_bounds(arg, sizeof head + from.total) ? -14 : take_random(me, from);
        return r == kFdParked ? r : r == static_cast<int64_t>(from.total) ? 0 : -14;
    }
    case 0x5204: case 0x5206: return admin ? 0 : -1; // RNDZAPENTCNT, RNDCLEARPOOL: Linux does nothing any more, either
    case 0x5207:                                     // RNDRESEEDCRNG
        if (!admin) return -1;
        law_renew(/*now=*/true);
        return 0;
    default: return -22;
    }
}
// read(), write(), readv(), writev(), pread64(), pwrite64(), preadv(), pwritev() of one of them.
static int64_t endless_device(Esper *me, const Genten &f, const uint64_t *frame) {
    const uint64_t nr = linux_call_meant(frame);
    const bool write = nr % 2 == 0, vector = nr == 65 || nr == 66 || nr >= 69;
    if (nr >= 67 && static_cast<int64_t>(frame[3]) < 0) return -22;
    if (!open_for(f, write)) return -9;
    if (!vector && out_of_bounds(frame[1], frame[2])) return -14;
    Buffers them;
    if (!vector) them = one_buffer(frame[1], frame[2]);
    else if (const int64_t no = load_vector(me, frame[1], frame[2], -22, &them)) return no;
    if (f.kind == FdKind::devrandom) return write ? take_random(me, them) : give_random(me, them);
    if (!write) return f.kind == FdKind::devnull ? 0 : give_zeros(me, them);
    return f.kind == FdKind::devfull && them.total != 0 ? -28 : static_cast<int64_t>(them.total); // (thrown away)
}

// ---- sendfile() -------------------------------------------------------------------
// From a file into anything that can be written, without a detour through the program (Linux fs/read_write.c do_sendfile(),
// fs/splice.c). The file and the place in it are looked at once, when the call begins, however often it sleeps; the place is
// moved on when it is over, by whatever the answer is (sendfile_over()).
//
// What may go into a pipe or a terminal has a room of its own, so that a reader gets it in pieces of a decent size.
[[gnu::noinline]] static int64_t linux_sendfile(Esper *me, uint64_t *frame, bool *hit_limit) {
    constexpr uint32_t kRoom = 65536, kReadOn = 128 * 1024;
    Esper::Call &c = me->call;
    const int idx = esper_running_index();
    uint64_t count = frame[3];
    Genten *const to = file_of(me, frame);
    if (c.source == nullptr) {
        uint64_t at = 0;
        if (frame[2] != 0 && !pr2_copy_from_user(me, frame[2], &at, sizeof at)) return -14;
        Genten *const in = mokuroku_get(*me->files, static_cast<uint32_t>(frame[1]));
        if (in == nullptr) return -9;
        const bool file = in->kind == FdKind::file && !linux_file_in_proc(*in);
        if (frame[2] == 0 && file) at = in->tell();
        // (What is not a file cannot be asked again for what the other side has not taken: -EINVAL, and who wants that reads and
        // writes. The disk's largest file ends where s_maxbytes says: -EOVERFLOW behind that.)
        const int64_t no = in->name_only() || !open_for(*in, false) ? -9
                         : in->kind != FdKind::file && frame[2] != 0 && !endless(in->kind) ? -29
                         : static_cast<int64_t>(at) < 0 || static_cast<int64_t>(count) < 0 || static_cast<int64_t>(at + count) < 0 ? -22
                         : to == nullptr || !open_for(*to, true) ? -9
                         : file && in->file.fs == kLateranHandleExt2 && at >= ext2_max_file_size() ? -75
                         : !file || in->is_dir ? -22 : 0;
        if (no != 0) {
            genten_drop(in);
            return no;
        }
        c.source = in;
        c.from = at;
        c.told = frame[2];
    }
    const bool pipe = to->kind == FdKind::pipe_write || to->kind == FdKind::pipe_read;
    if (to->append() && !pipe) return -22;
    const int64_t size = linux_file_size(*c.source);
    if (count > kMostPerCall) count = kMostPerCall;
    if (size < 0) return -5;
    if (c.from >= static_cast<uint64_t>(size)) return 0;
    if (count > static_cast<uint64_t>(size) - c.from) count = static_cast<uint64_t>(size) - c.from;
    if (count == 0) return 0;
    Buffers data;
    data.file = c.source;
    data.from = c.from;
    data.total = count;
    // The file does not give what it should: it has become shorter meanwhile, or the disk does not deliver.
    const auto none = [&c]() -> int64_t { return linux_file_size(*c.source) > static_cast<int64_t>(c.from) ? -5 : 0; };
    if (endless(to->kind)) return to->kind == FdKind::devfull ? -28 : to->kind == FdKind::devrandom ? -22 : static_cast<int64_t>(count);
    if (is_message_fd(*to)) {
        const Wire w = wire_of(*to);
        if (!is_stream(w)) return -22;
        // (What the socket is about to take is waited for before that is locked: orsola.hpp.)
        orsola_begins(*me);
        for (uint64_t at = linux_xfer_resume(me), end = at + 2 * kReadOn; at < end && at < count; at += kReadOn)
            (void)lateran_handle_here(c.source->file, c.from + at, static_cast<uint32_t>(count - at < kReadOn ? count - at : kReadOn));
        if (folios_missed()) return -5;
        folios_patient(false);
        me->svc.naps = 0;
        OutMessage m;
        m.data = data;
        const int64_t r = linux_send_message(me, frame, *to, m);
        return r == -14 ? none() : r;
    }
    if (!pipe && to->kind != FdKind::file && to->kind != FdKind::pty_master && to->kind != FdKind::pty_slave) return -22;
    // (A pipe takes what there is room for as soon as there is any, and that is all: whoever is to read it may be the caller
    // itself. Linux splice_file_to_pipe().)
    const bool all = !pipe && linux_fd_writes_all(*to);
    if (c.room == nullptr && count > kStage) c.room = static_cast<uint8_t *>(dark_matter_alloc(kRoom));
    uint8_t *const room = c.room != nullptr ? c.room : g_message_stage[arch::this_cpu_id()];
    const uint32_t most = c.room != nullptr ? kRoom : kStage;
    uint64_t done = linux_xfer_resume(me);
    int64_t no = 0;
    while (done < count) {
        const uint64_t n = count - done < most ? count - done : most;
        linux_xfer_note(me, done);
        orsola_begins(*me);
        const bool there = gather(me, data, done, room, n);
        if (!there && folios_missed()) return -5; // (void: it goes on from here when the disk has brought that)
        folios_patient(false);
        if (!there) {
            no = none();
            break;
        }
        me->svc.naps = 0;
        const int64_t r = pipe && done != 0 ? linux_pipe_write(idx, *to, reinterpret_cast<const char *>(room), n, frame, /*waits=*/false)
                                            : fd_write_dispatch(me, idx, *to, reinterpret_cast<const char *>(room), n, frame, hit_limit, /*staged=*/true, /*first=*/done == 0);
        if (r == kFdParked) return r; // (made again from its svc, with the count that has been noted)
        if (r < 0) {
            no = r;
            break;
        }
        done += static_cast<uint64_t>(r);
        if (static_cast<uint64_t>(r) < n && (!all || r == 0)) break;
        if (done < count && arch::irq_waits()) {
            linux_xfer_note(me, done);
            call_goes_on(*me);
            return kFdParked;
        }
    }
    linux_xfer_end(me);
    return done != 0 ? static_cast<int64_t>(done) : no;
}
// It is over, and this is its answer.
static void sendfile_over(Esper &me, uint64_t *frame) {
    const Esper::Call &c = me.call;
    const int64_t n = static_cast<int64_t>(frame[0]);
    const uint64_t end = c.from + (n > 0 ? static_cast<uint64_t>(n) : 0);
    if (n > 0) kazakiri_through(*c.source, IN_ACCESS);
    if (c.told == 0) {
        if (n > 0) c.source->seek(end);
    } else if (!pr2_copy_to_user(&me, c.told, &end, sizeof end)) {
        frame[0] = static_cast<uint64_t>(-14);
    }
}

// A number for an eventfd, a timerfd, a signalfd or an inotify. (EFD_NONBLOCK, IN_CLOEXEC and all of
// those are O_NONBLOCK and O_CLOEXEC.)
static int64_t install_event(Esper *me, FdKind kind, int number, uint32_t flags) {
    Genten opened;
    opened.kind = kind;
    opened.sock_idx = number;
    opened.unwritable = kind == FdKind::inotify; // (O_RDONLY; the others are O_RDWR, though nobody can write to some)
    opened.flags = flags & kOpenNonblock;
    return linux_install_fd(me, opened, (flags & kOpenCloexec) != 0);
}

// get_robust_list(): for whoever may look into that thread.
static int64_t linux_robust_list_of(Esper *me, int32_t pid, uint64_t head_va, uint64_t len_va) {
    int64_t no = 0;
    uint64_t head = me->robust_list;
    if (pid != 0) {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        const Esper *const t = esper_meant_locked(me, pid);
        no = t == nullptr ? -3 : t != me && !church_may_look(me, t, /*attach=*/false) ? -1 : 0;
        if (no == 0) head = t->robust_list;
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
    const uint64_t len = 24;
    return no != 0 ? no : pr2_copy_to_user(me, len_va, &len, sizeof len) && pr2_copy_to_user(me, head_va, &head, sizeof head) ? 0 : -14;
}

// reboot(): the machine is switched off, stands still, or begins anew (Linux kernel/reboot.c). What has not been brought to the
// disk by then (sync()) is lost there; here it is brought there first. For somebody in a pid namespace that is his machine: its
// first process ends, and looks from outside as if a signal had done it, SIGHUP if it was to begin anew, else SIGINT.
// (It used to say "done", and the machine ran on: `poweroff` left it there without its first process.)
static int64_t linux_reboot(Esper *me, uint32_t magic, uint32_t more, uint32_t what, uint64_t word_va) {
    constexpr uint32_t kAgain = 0x01234567, kAgainWith = 0xA1B2C3D4, kHalt = 0xCDEF0123, kOff = 0x4321FEDC, kKeysOn = 0x89ABCDEF, kKeysOff = 0;
    if ((me->cap_eff & (1ull << 22 /*CAP_SYS_BOOT*/)) == 0) return -1;
    if (magic != 0xfee1dead || (more != 672274793 && more != 85072278 && more != 369367448 && more != 537993216)) return -22;
    const bool again = what == kAgain || what == kAgainWith, ends = again || what == kHalt || what == kOff;
    {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        const NumberSpace &space = esper_space(*me);
        const bool inside = space.level != 0;
        if (const int32_t sig = again ? 1 : 2; inside && ends && space.first != nullptr) group_die_locked(*space.first, 128 + sig, sig);
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        if (inside) return ends ? 0 : -22; // (nobody hears the first one)
    }
    if (what == kKeysOn || what == kKeysOff) return 0; // Ctrl-Alt-Del, which nobody can press here
    if (!ends) return -22; // there is no other kernel to go on with, and it cannot be put to sleep
    char word[256];
    if (what == kAgainWith && linux_copy_text(me, word_va, word, sizeof word) == -14) return -14; // (for the firmware, which does not ask)
    lateran_mark_clean();
    namespace district = imaginary_number_district;
    district::writeln(again ? "[Index] reboot: the machine begins anew" : what == kOff ? "[Index] reboot: the machine is switched off" : "[Index] reboot: the machine stands still");
    district::flush();
    if (what == kHalt) misaka_network_halts();
    drivers::othinus_ends(again);
}

// kcmp(): do two tasks have the same open file, the same memory, the same table? 0: yes. If not, 1 or 2 says which of the
// two comes first, in an order that says nothing about where they lie (Linux kernel/kcmp.c).
static int64_t linux_kcmp(Esper *me, int32_t pid1, int32_t pid2, uint32_t what, uint64_t fd1, uint64_t fd2) {
    static uint64_t secret = 0;
    if (__atomic_load_n(&secret, __ATOMIC_RELAXED) == 0) {
        uint64_t some = 0;
        law_random(&some, sizeof some);
        some |= 1;
        uint64_t none = 0;
        (void)__atomic_compare_exchange_n(&secret, &none, some, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
    }
    uint64_t has[2] = {};
    int64_t no = 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *const t[2] = {esper_meant_locked(me, pid1), esper_meant_locked(me, pid2)};
    if (t[0] == nullptr || t[1] == nullptr) no = -3;
    for (const Esper *const one : t)
        if (no == 0 && one != me && !church_may_look(me, one, /*attach=*/false)) no = -1;
    for (int i = 0; i < 2 && no == 0; ++i) {
        const void *it = nullptr;
        switch (what) {
        case 0: { // KCMP_FILE
            const uint64_t fd = i == 0 ? fd1 : fd2;
            it = fd <= UINT32_MAX ? MokurokuLook(t[i]->files).at(static_cast<uint32_t>(fd)) : nullptr;
            if (it == nullptr) no = -9;
            break;
        }
        case 1: it = t[i]->mm; break;
        case 2: it = t[i]->files; break;
        case 3: it = t[i]->fs; break;
        case 4: it = t[i]->actions; break;
        case 5: break;             // KCMP_IO: nobody has a context of his own for that
        case 6: case 7: no = -95; break; // KCMP_SYSVSEM, KCMP_EPOLL_TFD: that is not told here
        default: no = -22; break;
        }
        has[i] = (reinterpret_cast<uint64_t>(it) ^ secret) * secret;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return no != 0 ? no : has[0] == has[1] ? 0 : has[0] < has[1] ? 1 : 2;
}

// membarrier(): a program whose threads pass each other data without barriers, because that has to be quick, has the other side,
// for which it need not be, make all of them at once (Linux kernel/sched/membarrier.c). With the private ones a CPU is only
// disturbed by programs that have a thread on it.
static int64_t linux_membarrier(Esper *me, uint32_t what, uint32_t flags) {
    constexpr uint32_t kGlobal = 1, kGlobalQuick = 2, kEnterGlobal = 4, kPrivate = 8, kEnterPrivate = 16, kCore = 32, kEnterCore = 64, kEntered = 512;
    if (flags != 0) return -22;
    PersonalReality *with = nullptr;
    uint32_t those = 0;
    switch (what) {
    case 0: return kGlobal | kGlobalQuick | kEnterGlobal | kPrivate | kEnterPrivate | kCore | kEnterCore | kEntered; // MEMBARRIER_CMD_QUERY
    case kEnterGlobal: case kEnterPrivate: case kEnterCore: __atomic_fetch_or(&me->mm->barriers, what, __ATOMIC_SEQ_CST); return 0;
    case kEntered: return __atomic_load_n(&me->mm->barriers, __ATOMIC_RELAXED);
    case kGlobal: break;
    case kGlobalQuick: those = kEnterGlobal; break;
    case kPrivate: case kCore: // (the instructions are synchronised by the way back from an interrupt)
        with = me->mm;
        if ((__atomic_load_n(&with->barriers, __ATOMIC_RELAXED) & what << 1) == 0) return -1;
        break;
    default: return -22;
    }
    // Who comes to a CPU after this look, or has left one before it, has been through this lock, and that is as good.
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    const uint64_t irq = anti_skill_lock_irqsave(g_esper_lock);
    const uint32_t cpus = esper_cpus_with_locked(with, those);
    anti_skill_unlock_irqrestore(g_esper_lock, irq);
    misaka_network_barrier(cpus);
    return 0;
}

static void linux_syscall_dispatch_inner(uint64_t *frame) {
    namespace district = imaginary_number_district;
    const uint64_t nr = linux_call_meant(frame);
    Esper *me = cur_esper();
    if (me != nullptr) me->last_syscall = static_cast<uint32_t>(frame[8]); // [WD] hang diag
    if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; } // (nobody but a task makes a call)
    genten_position_reap(); // [Genten] nothing may be held across system calls
    // [Accelerator] preadv2(), pwritev2(): the vector first, then the flags, and only where there is something to be moved.
    const uint32_t how = nr != frame[8] ? static_cast<uint32_t>(frame[5]) : 0;
    if (how != 0 && !me->call.reads) {
        const bool write = nr % 2 == 0, there = nr <= 66 || static_cast<int64_t>(frame[3]) >= 0;
        const Genten *const f = there ? file_of(me, frame) : nullptr;
        Buffers them;
        int64_t no = !there ? -22 : f == nullptr ? -9 : nr > 66 && f->kind != FdKind::file && !endless(f->kind) ? -29 : !open_for(*f, write) ? -9
                   : load_vector(me, frame[1], frame[2], -22, &them);
        if (no == 0 && them.total != 0) no = refused_so(*f, how, write);
        if (no != 0 || them.total == 0) { frame[0] = static_cast<uint64_t>(no); return; }
    }
    if (nr >= 63 && nr <= 70)
        if (const Genten *const f = file_of(me, frame); f != nullptr && endless(f->kind)) {
            if (const int64_t r = endless_device(me, *f, frame); r != kFdParked) frame[0] = static_cast<uint64_t>(r);
            return;
        }
    switch (nr) {

    // ---- I/O ----------------------------------------------------------
    case 64 /*write*/: {
        Genten *const f = file_of(me, frame);
        if (f == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }
        const uint64_t buf = frame[1], len = frame[2];
        const int idx = esper_running_index();
        bool hit_limit = false;
        // [Accelerator] All of it, where a blocking write means that. (An eventfd that had no room for a
        // number has it already, and does not look at the buffer again.)
        const int64_t r = me->io_wait.event_increment != 0 && f->kind == FdKind::eventfd
                              ? eventfd_write_record(me, idx, *f, frame, buf, len, 0)
                              : linux_write_buffer(me, idx, *f, reinterpret_cast<const char *>(buf), len, frame, &hit_limit);
        if (r == kFdParked) return; // the svc is replayed, from the count noted
        // cgroups io.max: charge block-file writes (no-op unless in an io.max cgroup).
        if (r > 0 && f->kind == FdKind::file) cgroup_io_charge(me, static_cast<uint64_t>(r), true);
        frame[0] = static_cast<uint64_t>(r);
        // The filesystem's addressing limit also returns EFBIG, without a signal.
        if (r == -27 && hit_limit) linux_raise_sigxfsz(me);
        return;
    }
    case 66 /*writev*/: {
        Genten *const f = file_of(me, frame);
        if (f == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }
        const int idx = esper_running_index();
        if (is_message_fd(*f)) { // [Telepath] the whole vector is one datagram
            const int64_t r = linux_message_call(me, frame);
            if (r != kFdParked) frame[0] = static_cast<uint64_t>(r);
            return;
        }
        const bool counter = f->kind == FdKind::eventfd, saved = counter && me->io_wait.event_increment != 0 && me->io_iov != nullptr;
        Buffers data; // (a copy: nobody changes it while this goes on)
        if (const int64_t no = saved ? 0 : load_vector(me, frame[1], frame[2], -22, &data); no != 0) {
            frame[0] = linux_xfer_cut_short(me, no); return;
        }
        bool hit_limit = false;
        const int64_t r = !counter ? linux_write_vector(me, idx, *f, data, frame, how, &hit_limit)
                        : frame[2] == 0 ? 0 : eventfd_write_vector(me, idx, *f, frame);
        if (r == kFdParked) return;
        if (r > 0 && f->kind == FdKind::file) cgroup_io_charge(me, static_cast<uint64_t>(r), true);
        frame[0] = static_cast<uint64_t>(r);
        // [SystemScan] Only when the WHOLE call fails: bytes already written make it a short write.
        if (r == -27 && hit_limit) linux_raise_sigxfsz(me);
        return;
    }
    case 63 /*read*/: {
        Genten *const f = file_of(me, frame);
        if (f == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }
        const int64_t r = !is_kept_file(*f) ? fd_read_dispatch(me, esper_running_index(), *f, reinterpret_cast<char *>(frame[1]), frame[2], frame)
                        : f->unreadable ? -9 : out_of_bounds(frame[1], frame[2]) ? -14
                        : read_file(me, *f, one_buffer(frame[1], frame[2]), nullptr);
        if (r == kFdParked) return;
        // cgroups io.max: charge block-file reads (no-op unless in an io.max cgroup).
        if (r > 0 && f->kind == FdKind::file) cgroup_io_charge(me, static_cast<uint64_t>(r), false);
        frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 65 /*readv*/: {
        // Into one piece after the other. (musl's stdio reads like this.)
        Genten *const f = file_of(me, frame);
        if (f == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }
        const uint64_t cnt = frame[2];
        const int idx = esper_running_index();
        if (is_message_fd(*f)) { // [Telepath] the whole vector is one datagram
            const int64_t r = linux_message_call(me, frame);
            if (r != kFdParked) frame[0] = static_cast<uint64_t>(r);
            return;
        }
        const bool counter = is_counter_fd(f->kind), slave = f->kind == FdKind::pty_slave;
        const bool saved = (counter || slave) && me->io_wait.identity != 0 && me->io_iov != nullptr;
        Buffers data; // (a copy: nobody changes it while this goes on)
        if (const int64_t no = saved ? 0 : vector_to_read(me, frame[1], cnt, &data); no != 0) {
            frame[0] = static_cast<uint64_t>(no); return;
        }
        if (!open_for(*f, false)) { frame[0] = static_cast<uint64_t>(-9); return; }
        if (is_kept_file(*f)) {
            const int64_t r = read_file(me, *f, data, nullptr);
            if (r == kFdParked) return;
            if (r > 0) cgroup_io_charge(me, static_cast<uint64_t>(r), false);
            frame[0] = static_cast<uint64_t>(r);
            return;
        }
        if (counter || slave) { // what these give goes over all the pieces at once
            int64_t r = 0;
            if (cnt == 0) {
                // nothing was asked for
            } else if (slave) {
                r = pty_slave_read(me, idx, *f, frame);
            } else {
                if (!saved) linux_begin_io_wait(me, *f);
                r = snapshot_io_vector(me, frame);
                if (r == 0) r = read_counter_record(me, idx, *f, frame, static_cast<const IoVec *>(me->io_iov), cnt, true);
            }
            if (r != kFdParked) frame[0] = static_cast<uint64_t>(r);
            return;
        }
        FilePosGuard position(*f); // [Genten] one read for the whole vector
        int64_t total = 0;
        for (uint64_t i = 0; i < cnt; ++i) {
            const IoVec &piece = data.at(i);
            if (piece.len == 0) continue;
            // What has been taken out of a pipe or a socket is gone: a call that slept now would be made
            // again from the first piece, and lose that. Once there is something it is the answer.
            if (total > 0 && (linux_file_revents(me, *f) & 0x1u) == 0) break;
            const int64_t n = fd_read_dispatch(me, idx, *f, reinterpret_cast<char *>(piece.base), piece.len, frame, /*may_wait=*/total == 0);
            if (n == kFdParked) return; // (nothing has been taken yet)
            // An error at the first piece is the call's; later the count is the answer. (0 for an error
            // would be the end of the stream: stdio took it for that on every non-blocking pipe.)
            if (n < 0 && total == 0) total = n;
            if (n <= 0) break;
            total += n;
            if (static_cast<uint64_t>(n) < piece.len) break; // short read
        }
        if (total > 0 && f->kind == FdKind::file) cgroup_io_charge(me, static_cast<uint64_t>(total), false);
        frame[0] = static_cast<uint64_t>(total);
        return;
    }
    case 67 /*pread64*/:
    case 68 /*pwrite64*/:
    case 69 /*preadv*/:
    case 70 /*pwritev*/: {
        bool hit_limit = false;
        const int64_t r = linux_at_place(me, frame, how, &hit_limit);
        if (r == kFdParked) return;
        if (r > 0) cgroup_io_charge(me, static_cast<uint64_t>(r), nr % 2 == 0);
        frame[0] = static_cast<uint64_t>(r);
        if (r == -27 && hit_limit) linux_raise_sigxfsz(me); // [SystemScan]
        return;
    }
    case 168 /*getcpu*/: {
        // getcpu(*cpu, *node, tcache): current CPU + NUMA node. openjdk25's
        // runtime queries it for thread/heap placement (openjdk8 didn't). tcache
        // is ignored (Linux has since 2.6.24). Index is a single NUMA node (0).
        const uint64_t cpu_va = frame[0];
        const uint64_t node_va = frame[1];
        if (cpu_va != 0) {
            if (!ensure_user_write(me, cpu_va, 4)) { frame[0] = static_cast<uint64_t>(-14); return; }
            *reinterpret_cast<uint32_t *>(cpu_va) = arch::this_cpu_id();
        }
        if (node_va != 0) {
            if (!ensure_user_write(me, node_va, 4)) { frame[0] = static_cast<uint64_t>(-14); return; }
            *reinterpret_cast<uint32_t *>(node_va) = 0;
        }
        frame[0] = 0;
        return;
    }
    case 293 /*rseq*/:
        // rseq (restartable sequences): glibc 2.35+ registers it for fast per-CPU
        // ops. Index has no rseq; return -ENOSYS so glibc uses its non-rseq path
        // (handled gracefully). Explicit so it skips the unknown-syscall warning.
        // Mirrors a Linux kernel built without CONFIG_RSEQ.
        frame[0] = static_cast<uint64_t>(-38); // -ENOSYS
        return;
    case 435 /*clone3*/:
        // clone3: newer clone ABI. Index implements clone(220); glibc/musl fall
        // back to clone() on -ENOSYS, so threads use the supported path. Mirrors
        // an older Linux kernel that predates clone3.
        frame[0] = static_cast<uint64_t>(-38); // -ENOSYS
        return;
    case 62 /*lseek*/: {
        Genten *const f = file_of(me, frame);
        frame[0] = static_cast<uint64_t>(f == nullptr ? -9 : linux_seek(*f, static_cast<int64_t>(frame[1]), static_cast<uint32_t>(frame[2])));
        return;
    }
    case 29 /*ioctl*/: {
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        // musl passes the request as a signed int that gets sign-extended into
        // x1 -- ioctls with bit 31 set (any _IOR with non-zero size) arrive as
        // 0xFFFFFFFF........  Mask to the canonical 32-bit value so the
        // comparisons below stay readable.
        const uint64_t req = frame[1] & 0xFFFFFFFFULL;
        const uint64_t arg = frame[2];
        Genten *const file = file_of(me, frame);
        if (file == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; } // -EBADF
        const FdKind kk = file->kind;
        // Requests every kind of descriptor takes (Linux do_vfs_ioctl handles
        // them before the file's own ioctl). FIONBIO is the same switch as
        // fcntl(F_SETFL, O_NONBLOCK) and belongs to the open file description;
        // FIOCLEX / FIONCLEX set and clear the descriptor's FD_CLOEXEC.
        if (req == 0x5421 /*FIONBIO*/ || req == 0x5451 /*FIOCLEX*/ || req == 0x5450 /*FIONCLEX*/) {
            int32_t on = 0;
            if (req != 0x5421) {
                frame[0] = static_cast<uint64_t>(mokuroku_set_shut(*me->files, fd, req == 0x5451));
            } else if (!pr2_copy_from_user(me, arg, &on, sizeof on)) {
                frame[0] = static_cast<uint64_t>(-14);
            } else {
                genten_set_flags(*file, on != 0 ? kOpenNonblock : 0, kOpenNonblock);
                frame[0] = 0;
            }
            return;
        }
        if (req == 0x5452 /*FIOASYNC*/) {
            int32_t on = 0;
            frame[0] = static_cast<uint64_t>(!pr2_copy_from_user(me, arg, &on, sizeof on) ? -14 : voice_listens(me, *file, fd, on != 0));
            return;
        }
        if (kk == FdKind::pty_master || kk == FdKind::pty_slave) {
            // (Once the other side has been opened, the master hears when nobody has it open any more.)
            if (const int no = req == 0x5441 /*TIOCGPTPEER*/ ? linux_number(me) : 0; no < 0) {
                frame[0] = static_cast<uint64_t>(static_cast<int64_t>(no));
                return;
            }
            frame[0] = static_cast<uint64_t>(terminal_ioctl(me, *file, static_cast<uint32_t>(req), arg));
            return;
        }
        // How much can be read, or is on its way.
        if (req == 0x541b || ((req == 0x5411 || req == 0x8905 || req == 0x894b) && socket_kind(kk))) {
            const int64_t n = linux_queued(*file, static_cast<uint32_t>(req));
            const int32_t out = static_cast<int32_t>(n);
            frame[0] = static_cast<uint64_t>(n == -25 || n == -22 ? n : pr2_copy_to_user(me, arg, &out, sizeof out) ? 0 : -14);
            return;
        }
        if (socket_kind(kk)) {
            frame[0] = static_cast<uint64_t>(socket_ioctl(me, *file, static_cast<uint32_t>(req), arg));
            return;
        }
        if (kk == FdKind::devrandom) {
            if (const int64_t r = random_ioctl(me, static_cast<uint32_t>(req), arg); r != kFdParked) frame[0] = static_cast<uint64_t>(r);
            return;
        }
        // evdev ioctls on /dev/input/event0 -- libinput/SDL/evtest query the
        // device identity + capabilities before reading events. low 16 bits =
        // (type 'E'<<8 | nr); the EVIOCG{NAME,BIT} size is in bits 16..29.
        if (kk == FdKind::evdev) {
            const uint32_t low = static_cast<uint32_t>(req & 0xffff);
            const uint32_t sz = static_cast<uint32_t>((req >> 16) & 0x3fff);
            if (low == 0x4501) { // EVIOCGVERSION -> int (1.0.1)
                if (!ensure_user_write(me, arg, 4)) { frame[0] = static_cast<uint64_t>(-14); return; }
                *reinterpret_cast<int32_t *>(arg) = 0x010001;
                frame[0] = 0; return;
            }
            if (low == 0x4502) { // EVIOCGID -> struct input_id { bustype, vendor, product, version }
                if (!ensure_user_write(me, arg, 8)) { frame[0] = static_cast<uint64_t>(-14); return; }
                uint16_t *id = reinterpret_cast<uint16_t *>(arg);
                id[0] = 0x06 /*BUS_VIRTUAL*/; id[1] = 0x1d1e; id[2] = 0x0001; id[3] = 0x0001;
                frame[0] = 0; return;
            }
            if (low == 0x4506) { // EVIOCGNAME(len) -> device name string
                const char *name = "Index Virtual Keyboard";
                uint32_t i = 0;
                if (sz > 0 && ensure_user_write(me, arg, sz)) {
                    char *d = reinterpret_cast<char *>(arg);
                    for (; name[i] && i + 1 < sz; ++i) d[i] = name[i];
                    d[i] = 0; ++i;
                }
                frame[0] = static_cast<uint64_t>(i); return;
            }
            if (low == 0x4520) { // EVIOCGBIT(0,len) -> supported event-type bitmask: EV_SYN|EV_KEY
                if (sz > 0 && ensure_user_write(me, arg, sz)) {
                    uint8_t *d = reinterpret_cast<uint8_t *>(arg);
                    for (uint32_t i = 0; i < sz; ++i) d[i] = 0;
                    d[0] = (1u << 0) | (1u << 1); // EV_SYN(0), EV_KEY(1)
                }
                frame[0] = static_cast<uint64_t>(sz); return;
            }
            // Which keys there are; and what is held down, lit, sounding or switched, the properties, the axes and lights: there
            // is nothing of that, and that is said in full. EVIOCGKEY.. EVIOCGSW, EVIOCGPROP, EVIOCGBIT(1..). It has no other
            // names (EVIOCGPHYS, EVIOCGUNIQ), and cannot be had by one alone (EVIOCGRAB).
            if ((low >= 0x4518 && low <= 0x451b) || low == 0x4509 || (low > 0x4520 && low < 0x4540)) {
                const uint32_t n = sz < 96 ? sz : 96;
                uint8_t bits[96] = {};
                if (low == 0x4521) __builtin_memset(bits, 0xff, 32); // (the keys: a key goes by the byte that it types)
                frame[0] = static_cast<uint64_t>(pr2_copy_to_user(me, arg, bits, n) ? static_cast<int64_t>(n) : -14);
                return;
            }
            frame[0] = static_cast<uint64_t>(low == 0x4507 || low == 0x4508 ? -2 : -22);
            return;
        }
        // fbdev geometry ioctls on /dev/fb0 -- fbi / SDL linuxfb / Qt read these
        // before mmap()ing the framebuffer. Fill the essential fields for a
        // 32bpp XRGB8888 framebuffer; the rest stay zero.
        if (kk == FdKind::devfb &&
            (req == 0x4600 /*FBIOGET_VSCREENINFO*/ || req == 0x4602 /*FBIOGET_FSCREENINFO*/)) {
            uint64_t fpa = 0; uint32_t w = 0, h = 0, stride = 0;
            if (!drivers::ramfb_info(&fpa, &w, &h, &stride)) { frame[0] = static_cast<uint64_t>(-19); return; }
            if (req == 0x4600) { // struct fb_var_screeninfo (160 bytes)
                if (!ensure_user_write(me, arg, 160)) { frame[0] = static_cast<uint64_t>(-14); return; }
                uint8_t *v = reinterpret_cast<uint8_t *>(arg);
                for (uint32_t i = 0; i < 160; ++i) v[i] = 0;
                auto w32 = [&](uint32_t off, uint32_t val) { *reinterpret_cast<uint32_t *>(v + off) = val; };
                w32(0, w); w32(4, h); w32(8, w); w32(12, h);  // xres,yres,xres_virtual,yres_virtual
                w32(24, 32);                                  // bits_per_pixel
                w32(32, 16); w32(36, 8);                      // red   offset,length
                w32(44, 8);  w32(48, 8);                      // green offset,length
                w32(56, 0);  w32(60, 8);                      // blue  offset,length
                w32(68, 24); w32(72, 0);                      // transp(X) offset,length
            } else { // struct fb_fix_screeninfo (~80 bytes)
                if (!ensure_user_write(me, arg, 80)) { frame[0] = static_cast<uint64_t>(-14); return; }
                uint8_t *f = reinterpret_cast<uint8_t *>(arg);
                for (uint32_t i = 0; i < 80; ++i) f[i] = 0;
                const char *id = "ramfb"; for (int i = 0; i < 5; ++i) f[i] = static_cast<uint8_t>(id[i]);
                *reinterpret_cast<uint32_t *>(f + 24) = w * h * 4; // smem_len
                *reinterpret_cast<uint32_t *>(f + 28) = 0;         // type = FB_TYPE_PACKED_PIXELS
                *reinterpret_cast<uint32_t *>(f + 36) = 2;         // visual = FB_VISUAL_TRUECOLOR
                *reinterpret_cast<uint32_t *>(f + 48) = stride;    // line_length
            }
            frame[0] = 0;
            return;
        }
        frame[0] = static_cast<uint64_t>(-25); // -ENOTTY: isatty() asks like this
        return;
    }
    case 56 /*openat*/: {
        const int64_t r = me == nullptr ? -14 : linux_open(me, frame);
        if (r != kFdParked) frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 35 /*unlinkat*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_unlink(me, static_cast<int32_t>(frame[0]), frame[1], static_cast<uint32_t>(frame[2])));
        return;
    case 33 /*mknodat*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_mknod(me, static_cast<int32_t>(frame[0]), frame[1], static_cast<uint32_t>(frame[2])));
        return;
    case 34 /*mkdirat*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_mkdir(me, static_cast<int32_t>(frame[0]), frame[1], static_cast<uint32_t>(frame[2])));
        return;
    case 78 /*readlinkat*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_readlink(me, static_cast<int32_t>(frame[0]), frame[1], frame[2], static_cast<int32_t>(frame[3])));
        return;
    case 36 /*symlinkat*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_symlink(me, frame[0], static_cast<int32_t>(frame[1]), frame[2]));
        return;
    case 38 /*renameat*/: // (without the fifth argument)
    case 276 /*renameat2*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_rename(me, static_cast<int32_t>(frame[0]), frame[1], static_cast<int32_t>(frame[2]), frame[3], nr == 276 ? static_cast<uint32_t>(frame[4]) : 0u));
        return;
    case 45 /*truncate*/: {
        bool too_long = false;
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_truncate(me, frame[0], frame[1], &too_long));
        if (too_long) linux_raise_sigxfsz(me);
        return;
    }
    case 46 /*ftruncate*/: {
        bool too_long = false;
        frame[0] = static_cast<uint64_t>(linux_ftruncate(me, frame, &too_long));
        if (too_long) linux_raise_sigxfsz(me);
        return;
    }
    case 47 /*fallocate*/: {
        bool too_long = false;
        if (me == nullptr) frame[0] = static_cast<uint64_t>(-14);
        else linux_fallocate(me, frame, &too_long);
        if (too_long) linux_raise_sigxfsz(me);
        return;
    }
    // NOTE: copy_file_range(285) is deliberately LEFT as -ENOSYS. A positioned
    // read/write implementation passed in isolation (file->file, offsets, cp) but
    // made libapt abort with glibc "*** buffer overflow detected ***" during
    // `apt update` -- apt's FileFd takes the copy_file_range fast path and my
    // return/offset semantics didn't match what it expects (its own buffer
    // accounting then overflowed). coreutils/apt fall back to read/write on
    // -ENOSYS (proven working), so leaving it unimplemented is strictly safer.
    // Revisit only with a libapt-FileFd-accurate repro. (See posix-conformance-fixes.)
    case 52 /*fchmod*/:
        frame[0] = static_cast<uint64_t>(chmod_open(me, frame[0], static_cast<uint32_t>(frame[1]), false));
        return;
    case 53 /*fchmodat*/: // (three arguments; libc tries fchmodat2 for AT_SYMLINK_NOFOLLOW)
    case 452 /*fchmodat2*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_chmod(me, static_cast<int32_t>(frame[0]), frame[1], static_cast<uint32_t>(frame[2]), nr == 452 ? static_cast<uint32_t>(frame[3]) : 0u));
        return;
    case 55 /*fchown*/:
        frame[0] = static_cast<uint64_t>(chown_open(me, frame[0], static_cast<uint32_t>(frame[1]),
                                                    static_cast<uint32_t>(frame[2]), false));
        return;
    case 54 /*fchownat*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_chown(me, static_cast<int32_t>(frame[0]), frame[1], static_cast<uint32_t>(frame[2]), static_cast<uint32_t>(frame[3]), static_cast<uint32_t>(frame[4])));
        return;
    case 37 /*linkat*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_link(me, static_cast<int32_t>(frame[0]), frame[1], static_cast<int32_t>(frame[2]), frame[3], static_cast<uint32_t>(frame[4])));
        return;
    // [JohannsPen] What has been written is on its way to the disk in any case, within seconds: these come back when it
    // is there (Esper::keeps). What was stored through a shared mapping of a file is written first.
    case 81 /*sync*/:
        shahon_flush_all();
        me->keeps.until(lateran_last_change(), /*all=*/true);
        frame[0] = 0;
        return;
    case 82 /*fsync*/:
    case 83 /*fdatasync*/:
    case 84 /*sync_file_range*/: // (dpkg calls it while writing its database)
    case 267 /*syncfs*/: {
        const Genten *const f = file_of(me, frame);
        if (f == nullptr) {
            frame[0] = static_cast<uint64_t>(-9); // -EBADF
        } else if (nr == 267) {
            shahon_flush_all();
            me->keeps.until(lateran_last_change(), /*all=*/true);
            frame[0] = 0;
        } else {
            // sync_file_range(fd, offset, bytes, flags) waits only with one of the flags for that, and starts writing.
            constexpr uint32_t kBefore = 1, kWrite = 2, kAfter = 4;
            const uint32_t how = nr == 84 ? static_cast<uint32_t>(frame[3]) : kAfter;
            const int64_t from = nr == 84 ? static_cast<int64_t>(frame[1]) : 0, n = nr == 84 ? static_cast<int64_t>(frame[2]) : 0;
            int64_t end;
            if ((how & ~(kBefore | kWrite | kAfter)) != 0 || from < 0 || n < 0 || __builtin_add_overflow(from, n, &end)) {
                frame[0] = static_cast<uint64_t>(-22); // -EINVAL
                return;
            }
            if (f->kind != FdKind::file || linux_file_in_proc(*f)) { // a pipe, a socket, a terminal: nothing that could be kept
                frame[0] = static_cast<uint64_t>(nr == 84 ? -29 : -22); // -ESPIPE, -EINVAL
                return;
            }
            const int64_t no = how != 0 && f->file.fs != 0 ? shahon_flush_file(f->file) : 0;
            // (A directory, too: whoever has renamed something in it asks that.)
            if (PenTicket in; no == 0 && how != 0 && lateran_changed(f->file.fs != 0 ? f->file : f->place.at, &in)) {
                if ((how & (kBefore | kAfter)) != 0) {
                    me->keeps.until(in);
                } else {
                    const LateranSection section;
                    pen_wants(in, false);
                }
            }
            frame[0] = static_cast<uint64_t>(no);
        }
        return;
    }
    case 227 /*msync*/: {
        // msync(addr, len, flags): write what was stored through shared mappings of
        // files to the files. Other mappings have nothing to write, which is success
        // too (apt syncs its private package cache this way). The arguments are
        // judged first, as Linux does.
        const uint64_t addr = frame[0], len = frame[1];
        const uint32_t how = static_cast<uint32_t>(frame[2]);
        constexpr uint32_t kAsync = 1, kInvalidate = 2, kSync = 4;
        if ((how & ~(kAsync | kInvalidate | kSync)) != 0 || (addr & 0xFFFu) != 0 ||
            (how & (kAsync | kSync)) == (kAsync | kSync)) {
            frame[0] = static_cast<uint64_t>(-22); return; // -EINVAL
        }
        const uint64_t end = addr + ((len + 0xFFFu) & ~uint64_t(0xFFF));
        if (end < addr) { frame[0] = static_cast<uint64_t>(-12); return; } // -ENOMEM
        // MS_ASYNC: "start writing". There is nobody who would do it later, so it is
        // done now; but whether it worked is only for those to hear who wait for it. (They wait
        // until the disk has it: Esper::keeps.)
        const int64_t r = pr2_msync(me, addr, end, (how & (kAsync | kSync)) != 0, (how & kInvalidate) != 0, (how & kSync) != 0);
        frame[0] = static_cast<uint64_t>((how & kSync) == 0 && (r == -5 || r == -28) ? 0 : r);
        return;
    }
    case 213 /*readahead*/: case 223 /*fadvise64*/:
        frame[0] = static_cast<uint64_t>(linux_advice(file_of(me, frame), frame[1], frame[2], static_cast<uint32_t>(frame[3]), /*fetch=*/nr == 213));
        return;
    // Extended attributes: Index's filesystems (ext2/tmpfs as built) carry no
    // xattrs, so report "not supported" rather than -ENOSYS. GNU coreutils ls,
    // tar, and dpkg probe xattrs (security.*, system.posix_acl_*) on every file
    // and treat -ENOSYS as a hard error ("ls: .: Function not implemented"),
    // whereas -EOPNOTSUPP is the documented "this fs has no xattrs" and is
    // handled gracefully (ls shows no '+', tar skips xattrs, dpkg unpacks).
    case 5  /*setxattr*/:   case 6  /*lsetxattr*/:  case 7  /*fsetxattr*/:
    case 8  /*getxattr*/:   case 9  /*lgetxattr*/:  case 10 /*fgetxattr*/:
    case 11 /*listxattr*/:  case 12 /*llistxattr*/: case 13 /*flistxattr*/:
    case 14 /*removexattr*/:case 15 /*lremovexattr*/:case 16 /*fremovexattr*/:
        frame[0] = static_cast<uint64_t>(-95); // -EOPNOTSUPP/-ENOTSUP
        return;
    case 88 /*utimensat*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_utimens(me, static_cast<int32_t>(frame[0]), frame[1], frame[2], static_cast<uint32_t>(frame[3])));
        return;
    case 48 /*faccessat*/: // (three arguments)
    case 439 /*faccessat2*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_access(me, static_cast<int32_t>(frame[0]), frame[1], frame[2], nr == 439 ? static_cast<uint32_t>(frame[3]) : 0u));
        return;
    case 61 /*getdents64*/:
        if (Genten *const dir = file_of(me, frame); dir == nullptr) {
            frame[0] = static_cast<uint64_t>(-9);
        } else {
            const int64_t n = list_names(me, *dir, frame[1], static_cast<uint32_t>(frame[2]));
            if (n >= 0) kazakiri_through(*dir, IN_ACCESS);
            frame[0] = static_cast<uint64_t>(n);
        }
        return;
    case 57 /*close*/: {
        const int64_t r = me != nullptr ? linux_close(me, frame) : -9;
        if (r != kFdParked) frame[0] = static_cast<uint64_t>(r);
        return;
    }

    // ---- memory ([MovePoint] above) -----------------------------------
    case 214 /*brk*/: {
        const uint64_t want = frame[0];
        uint64_t end = 0;
        (void)hound_tried([&] { // (it never says that it has failed, let alone why)
            bool refused = false;
            end = pr2_brk(me, want, &refused);
            return refused ? int64_t{-12} : int64_t{0};
        });
        frame[0] = end;
        return;
    }
    case 222 /*mmap*/:
        frame[0] = static_cast<uint64_t>(linux_mmap(me, frame));
        return;
    case 270 /*process_vm_readv*/: case 271 /*process_vm_writev*/:
        frame[0] = static_cast<uint64_t>(linux_process_vm(me, frame, nr == 271));
        return;
    case 215 /*munmap*/:
        frame[0] = static_cast<uint64_t>(linux_munmap(me, frame[0], frame[1]));
        return;
    case 216 /*mremap*/:
        frame[0] = static_cast<uint64_t>(linux_mremap(me, frame));
        return;
    case 226 /*mprotect*/:
        frame[0] = static_cast<uint64_t>(linux_mprotect(me, frame[0], frame[1], frame[2]));
        return;
    case 233 /*madvise*/:
        frame[0] = static_cast<uint64_t>(linux_madvise(me, frame[0], frame[1], static_cast<uint32_t>(frame[2])));
        return;
    case 232 /*mincore*/:
        linux_mincore(me, frame);
        return;
    case 228 /*mlock*/:
    case 230 /*mlockall*/:
    case 284 /*mlock2*/:
        linux_mlock(me, frame);
        return;
    case 229 /*munlock*/: {
        const uint64_t lo = frame[0] & ~uint64_t(0xFFF), hi = lo + whole_pages(frame[1] + (frame[0] & 0xFFF));
        frame[0] = static_cast<uint64_t>(hi < lo ? -22 : pr2_lock(me, lo, hi, false));
        return;
    }
    case 231 /*munlockall*/:
        frame[0] = static_cast<uint64_t>(pr2_lock_all(me, false, 0));
        return;

    // ---- stat (minimal; musl checks stdout to pick buffering) ---------
    case 80 /*fstat*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_stat(me, static_cast<int32_t>(frame[0]), false, 0, frame[1], 0));
        return;
    case 79 /*newfstatat*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_stat(me, static_cast<int32_t>(frame[0]), true, frame[1], frame[2], static_cast<uint32_t>(frame[3])));
        return;

    case 272 /*kcmp*/:
        frame[0] = static_cast<uint64_t>(linux_kcmp(me, static_cast<int32_t>(frame[0]), static_cast<int32_t>(frame[1]), static_cast<uint32_t>(frame[2]), frame[3], frame[4]));
        return;
    case 291 /*statx*/:
        frame[0] = static_cast<uint64_t>(linux_statx(me, static_cast<int32_t>(frame[0]), frame[1], static_cast<uint32_t>(frame[2]),
                                                     static_cast<uint32_t>(frame[3]), frame[4]));
        return;

    // ---- process / thread identity & signals (mostly no-ops) ----------
    case 96 /*set_tid_address*/:
        // Store the clear_child_tid pointer; the kernel zeroes + futex-wakes it
        // on this Esper's exit (pthread_join rendezvous). Returns the tid.
        if (me != nullptr) {
            me->clear_child_tid = frame[0];
            frame[0] = number_seen(me->number, me);
        } else {
            frame[0] = 1;
        }
        return;
    case 99 /*set_robust_list*/: // (its head, and how long that is)
        if (frame[1] == 24) me->robust_list = frame[0];
        frame[0] = frame[1] == 24 ? 0 : static_cast<uint64_t>(-22);
        return;
    case 100 /*get_robust_list*/:
        frame[0] = static_cast<uint64_t>(linux_robust_list_of(me, static_cast<int32_t>(frame[0]), frame[1], frame[2]));
        return;
    case 129: case 130: case 131: // kill, tkill, tgkill
    case 138: case 240:           // rt_sigqueueinfo, rt_tgsigqueueinfo
    case 132: case 134: case 135: case 136: case 139: // sigaltstack, rt_sigaction, -procmask, -pending, -return
        signal_call(nr, frame, me); // [CapacityDown]
        return;
    // Each has the numbers of the caller's pid namespace; 0 is somebody who is not to be seen from there.
    case 172 /*getpid*/:
        frame[0] = me != nullptr ? number_seen(me->group->number, me) : 1;
        return;
    case 173 /*getppid*/:
        frame[0] = me != nullptr ? linux_getppid(me) : 1;
        return;
    case 178 /*gettid*/:
        frame[0] = me != nullptr ? number_seen(me->number, me) : 1;
        return;
    case 179 /*sysinfo*/: {
        // sysinfo(struct sysinfo *info). aarch64 layout: long uptime; ulong
        // loads[3]; ulong totalram/freeram/sharedram/bufferram/totalswap/
        // freeswap; u16 procs; u16 pad; (4 bytes implicit pad to align);
        // ulong totalhigh/freehigh; u32 mem_unit; char _f[0]. Total 112 bytes.
        const uint64_t st_va = frame[0];
        if (st_va == 0 || !ensure_user_write(me, st_va, 112)) {
            frame[0] = static_cast<uint64_t>(-14); // -EFAULT
            return;
        }
        uint8_t *st = reinterpret_cast<uint8_t *>(st_va);
        for (uint32_t i = 0; i < 112; ++i) st[i] = 0;
        // (CLOCK_BOOTTIME, in whole seconds: one that has begun counts.)
        const uint64_t up = linux_timerfd_now_ns(false);
        *reinterpret_cast<int64_t *>(st + 0) = static_cast<int64_t>((up + 999999999) / 1000000000) + me->time_shift;
        {
            uint64_t average[3];
            scan_load(average);
            for (uint32_t i = 0; i < 3; ++i) *reinterpret_cast<uint64_t *>(st + 8 + 8 * i) = average[i] << 5; // in 1/65536
        }
        // Memory: TreeDiagram bookkeeping is in 4 KiB units; mem_unit reports
        // that so userland can convert back to bytes.
        const uint64_t total_pages = tree_diagram_total_pages();
        const uint64_t used_pages = tree_diagram_used_pages();
        const uint64_t free_pages = total_pages > used_pages ? total_pages - used_pages : 0;
        *reinterpret_cast<uint64_t *>(st + 32) = total_pages; // totalram
        *reinterpret_cast<uint64_t *>(st + 40) = free_pages;  // freeram
        uint64_t files = 0;
        shahon_pages(&files, reinterpret_cast<uint64_t *>(st + 48)); // sharedram: what a tmpfs holds is in it
        *reinterpret_cast<uint64_t *>(st + 56) = folios_state().pages; // bufferram
        // totalswap (64), freeswap (72) stay 0.
        *reinterpret_cast<uint16_t *>(st + 80) = static_cast<uint16_t>(esper_count()); // procs: every thread is one
        // pad (82), implicit pad (84-87), totalhigh (88), freehigh (96) all 0.
        *reinterpret_cast<uint32_t *>(st + 104) = static_cast<uint32_t>(kTreeDiagramPageSize);
        frame[0] = 0;
        return;
    }
    // [Metamorphose] who a task is, and whom it may become.
    case 90 /*capget*/: case 91 /*capset*/: case 92 /*personality*/:
    case 143 /*setregid*/: case 144 /*setgid*/: case 145 /*setreuid*/: case 146 /*setuid*/:
    case 147 /*setresuid*/: case 148 /*getresuid*/: case 149 /*setresgid*/: case 150 /*getresgid*/:
    case 151 /*setfsuid*/: case 152 /*setfsgid*/: case 158 /*getgroups*/: case 159 /*setgroups*/:
    case 174 /*getuid*/: case 175 /*geteuid*/: case 176 /*getgid*/: case 177 /*getegid*/:
        frame[0] = static_cast<uint64_t>(metamorphose_call(nr, frame, me));
        return;
    case 43 /*statfs*/:
    case 44 /*fstatfs*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_statfs(me, frame[0], nr == 43, frame[1]));
        return;
    case 166 /*umask*/:
        if (me != nullptr) frame[0] = __atomic_exchange_n(&esper_fs(me).umask, static_cast<uint32_t>(frame[0]) & 0777u, __ATOMIC_ACQ_REL);
        return;
    case 40 /*mount*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -1 : linux_mount(me, frame));
        return;
    case 39 /*umount2*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -1 : linux_umount(me, frame[0], frame[1]));
        return;
    case 154 /*setpgid*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-1); return; }
        frame[0] = static_cast<uint64_t>(linux_setpgid(me, static_cast<int32_t>(frame[0]), static_cast<int32_t>(frame[1])));
        return;
    }
    case 155 /*getpgid*/:
    case 156 /*getsid*/:
        frame[0] = me != nullptr ? static_cast<uint64_t>(linux_group_of(me, static_cast<int32_t>(frame[0]), nr == 156)) : 1;
        return;
    case 157 /*setsid*/:
        frame[0] = me != nullptr ? static_cast<uint64_t>(linux_setsid(me)) : 1;
        return;
    // (nanosleep(101), clock_nanosleep(115), restart_syscall(128), rt_sigsuspend(133) and rt_sigtimedwait(137):
    // way_out.cpp. exit(93), exit_group(94), waitid(95), futex(98), ptrace(117), clone(220) and wait4(260):
    // linux_call() in usermode.cpp.)
    case 103 /*setitimer*/:
    case 102 /*getitimer*/: {
        // setitimer(which, new, old), getitimer(which, old). ITIMER_REAL goes by the clock on
        // the wall, ITIMER_VIRTUAL by the time the process's programs have run, ITIMER_PROF by
        // all its CPU time. struct itimerval: the interval, then the value, in s and us.
        const bool set = nr == 103;
        const uint64_t which = frame[0], new_va = set ? frame[1] : 0, old_va = frame[set ? 2 : 1];
        if (me == nullptr || which > 2) { frame[0] = static_cast<uint64_t>(-22); return; }
        int64_t want[4] = {};
        if (new_va != 0 && !pr2_copy_from_user(me, new_va, want, sizeof(want))) { frame[0] = static_cast<uint64_t>(-14); return; }
        if (want[0] < 0 || want[1] < 0 || want[1] >= 1000000 || want[2] < 0 || want[3] < 0 || want[3] >= 1000000) {
            frame[0] = static_cast<uint64_t>(-22); return;
        }
        const uint64_t every = sleep_counter_deadline(0, static_cast<uint64_t>(want[0]), static_cast<uint64_t>(want[1]) * 1000);
        const uint64_t ahead = sleep_counter_deadline(0, static_cast<uint64_t>(want[2]), static_cast<uint64_t>(want[3]) * 1000);
        IntervalTimer was;
        uint64_t left = 0;
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        Group &g = *me->group;
        IntervalTimer &t = g.itimers[which];
        uint64_t now = read_cntpct();
        if (which != 0) {
            const Usage u = scan_process_locked(g);
            now = which == 1 ? u.user : u.time();
        }
        was = t;
        // (It is about to go off: 1. While its last signal waits to be taken it rests: nothing is left.)
        if (t.at != 0 && !(which == 0 && g.alarm.at == 0)) left = t.at > now ? t.at - now : 1;
        if (set) {
            t = ahead != 0 ? IntervalTimer{now + ahead < now ? ~0ULL : now + ahead, every} : IntervalTimer{};
            if (which == 0) group_alarm_set_locked(g);
            else group_measured_locked(g);
        }
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        const uint64_t f = sleep_frequency();
        const uint64_t interval = was.at != 0 ? was.every : 0;
        const uint64_t old[4] = {interval / f, interval % f * 1000000u / f, left / f, left % f * 1000000u / f};
        const bool copied = (set && old_va == 0) || pr2_copy_to_user(me, old_va, old, sizeof(old));
        frame[0] = copied ? 0 : static_cast<uint64_t>(-14);
        return;
    }
    // ---- [Jikanwari] POSIX timers (Linux kernel/time/posix-timers.c) ----------
    // They were ENOSYS. A timer counts on the machine's counter whatever its
    // clock: an absolute time is converted here, once, when it is set (a later
    // step of the real-time clock does not move it).
    case 107 /*timer_create*/: {
        // timer_create(clockid, struct sigevent *, timer_t *id). The kernel's
        // sigevent: sigev_value @0 (8 bytes), sigev_signo @8, sigev_notify
        // @12, the thread id for SIGEV_THREAD_ID @16.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        const int32_t clk = static_cast<int32_t>(frame[0]);
        CpuClock cpu;
        const uint64_t sev_va = frame[1];
        const uint64_t id_va = frame[2];
        if (clk >= 4 && clk <= 6) { frame[0] = static_cast<uint64_t>(-95); return; } // -EOPNOTSUPP: for reading only
        if (is_cpu_clock(clk) ? !cpu_clock(me, clk, false, &cpu) : clk == 10 || clk > 11) {
            frame[0] = static_cast<uint64_t>(-22); return; // -EINVAL: no such clock
        }
        if (!ensure_user_write(me, id_va, 4)) { frame[0] = static_cast<uint64_t>(-14); return; }
        JikanwariNotify notify = JikanwariNotify::Signal;
        int signo = 14; // SIGALRM, and the timer's id as the value: what "no sigevent" means
        int32_t target = 0;
        int64_t value = 0;
        bool value_is_id = true;
        if (sev_va != 0) {
            if (!ensure_user(me, sev_va, 24)) { frame[0] = static_cast<uint64_t>(-14); return; }
            const uint8_t *sev = reinterpret_cast<const uint8_t *>(sev_va);
            value = *reinterpret_cast<const int64_t *>(sev);
            value_is_id = false;
            const int32_t sev_signo = *reinterpret_cast<const int32_t *>(sev + 8);
            const int32_t how = *reinterpret_cast<const int32_t *>(sev + 12);
            const int32_t tid = *reinterpret_cast<const int32_t *>(sev + 16);
            if (how == 1 /*SIGEV_NONE*/) {
                notify = JikanwariNotify::None;
            } else if (how == 0 /*SIGEV_SIGNAL*/ || how == 4 /*SIGEV_THREAD_ID*/) {
                if (sev_signo <= 0 || sev_signo > static_cast<int32_t>(kSignals)) { frame[0] = static_cast<uint64_t>(-22); return; }
                signo = sev_signo;
                if (how == 4) { // (it has to be one of the caller's own process)
                    notify = JikanwariNotify::Thread;
                    target = tid;
                }
            } else {
                frame[0] = static_cast<uint64_t>(-22); return; // (SIGEV_THREAD is libc's business)
            }
        }
        const int64_t id = jikanwari_create(me, static_cast<uint8_t>(is_cpu_clock(clk) ? 2 : clk), notify, signo,
                                            target, value, value_is_id, is_cpu_clock(clk) ? &cpu : nullptr);
        const int32_t number = static_cast<int32_t>(id);
        if (id >= 0 && !pr2_copy_to_user(me, id_va, &number, sizeof(number))) {
            (void)jikanwari_delete(*me->group, number);
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        frame[0] = id < 0 ? static_cast<uint64_t>(id) : 0; // -EAGAIN: the user has too many
        return;
    }
    case 110 /*timer_settime*/: {
        // timer_settime(id, flags, const struct itimerspec *new, struct itimerspec *old);
        // itimerspec = { timespec it_interval; timespec it_value; }.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        const int id = static_cast<int32_t>(frame[0]);
        const bool absolute = (frame[1] & 0x1u /*TIMER_ABSTIME*/) != 0;
        const uint64_t new_va = frame[2];
        const uint64_t old_va = frame[3];
        if (new_va == 0) { frame[0] = static_cast<uint64_t>(-22); return; }
        if (!ensure_user(me, new_va, 32)) { frame[0] = static_cast<uint64_t>(-14); return; }
        if (old_va != 0 && !ensure_user_write(me, old_va, 32)) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int64_t *n = reinterpret_cast<const int64_t *>(new_va);
        const int64_t iv_sec = n[0], iv_nsec = n[1], v_sec = n[2], v_nsec = n[3];
        if (iv_sec < 0 || v_sec < 0 || iv_nsec < 0 || iv_nsec >= 1000000000LL ||
            v_nsec < 0 || v_nsec >= 1000000000LL) {
            frame[0] = static_cast<uint64_t>(-22); return;
        }
        const int64_t clock = jikanwari_clock(*me->group, id);
        if (clock < 0) { frame[0] = static_cast<uint64_t>(clock); return; } // -EINVAL: no such timer
        const uint64_t freq = sleep_frequency();
        const uint64_t now = read_cntpct();
        uint64_t deadline = 0;
        if (v_sec != 0 || v_nsec != 0) {
            if (clock == 2) { // CPU time: a value of that clock, or so much from now on
                deadline = sleep_counter_deadline(0, static_cast<uint64_t>(v_sec), static_cast<uint64_t>(v_nsec));
            } else if (absolute) {
                // "At this time on the timer's clock": how far away is that?
                int64_t c_sec = 0, c_nsec = 0;
                if (clock == 0 || clock == 8 || clock == 11) {
                    uint64_t sec = 0, nsec = 0;
                    idol_theory_epoch_nanos(&sec, &nsec);
                    c_sec = static_cast<int64_t>(sec) + wall_offset_seconds();
                    c_nsec = static_cast<int64_t>(nsec);
                } else {
                    c_sec = static_cast<int64_t>(now / freq);
                    c_nsec = static_cast<int64_t>(((now % freq) * 1000000000ULL) / freq);
                    c_sec += me->time_shift;
                }
                int64_t d_sec = v_sec - c_sec, d_nsec = v_nsec - c_nsec;
                if (d_nsec < 0) { d_nsec += 1000000000LL; --d_sec; }
                deadline = d_sec < 0 ? now // already past: at the next tick
                                     : sleep_counter_deadline(now, static_cast<uint64_t>(d_sec), static_cast<uint64_t>(d_nsec));
            } else {
                deadline = sleep_counter_deadline(now, static_cast<uint64_t>(v_sec), static_cast<uint64_t>(v_nsec));
            }
            if (deadline == 0) deadline = 1;
        }
        uint64_t interval = sleep_counter_deadline(0, static_cast<uint64_t>(iv_sec), static_cast<uint64_t>(iv_nsec));
        if ((iv_sec != 0 || iv_nsec != 0) && interval == 0) interval = 1;
        uint64_t old_left = 0, old_interval = 0;
        const int64_t r = jikanwari_settime(*me->group, id, now, deadline, interval, &old_left, &old_interval, !absolute);
        if (r == 0 && old_va != 0) {
            int64_t *o = reinterpret_cast<int64_t *>(old_va);
            o[0] = static_cast<int64_t>(old_interval / freq);
            o[1] = static_cast<int64_t>(((old_interval % freq) * 1000000000ULL) / freq);
            o[2] = static_cast<int64_t>(old_left / freq);
            o[3] = static_cast<int64_t>(((old_left % freq) * 1000000000ULL) / freq);
        }
        frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 108 /*timer_gettime*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        const int id = static_cast<int32_t>(frame[0]);
        const uint64_t cur_va = frame[1];
        if (!ensure_user_write(me, cur_va, 32)) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t freq = sleep_frequency();
        uint64_t left = 0, interval = 0;
        const int64_t r = jikanwari_gettime(*me->group, id, read_cntpct(), &left, &interval);
        if (r == 0) {
            int64_t *c = reinterpret_cast<int64_t *>(cur_va);
            c[0] = static_cast<int64_t>(interval / freq);
            c[1] = static_cast<int64_t>(((interval % freq) * 1000000000ULL) / freq);
            c[2] = static_cast<int64_t>(left / freq);
            c[3] = static_cast<int64_t>(((left % freq) * 1000000000ULL) / freq);
        }
        frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 109 /*timer_getoverrun*/:
        frame[0] = me == nullptr ? static_cast<uint64_t>(-22)
                                 : static_cast<uint64_t>(jikanwari_overrun(*me->group, static_cast<int32_t>(frame[0])));
        return;
    case 111 /*timer_delete*/:
        frame[0] = me == nullptr ? static_cast<uint64_t>(-22)
                                 : static_cast<uint64_t>(jikanwari_delete(*me->group, static_cast<int32_t>(frame[0])));
        return;
    case 142 /*reboot*/:
        frame[0] = static_cast<uint64_t>(linux_reboot(me, static_cast<uint32_t>(frame[0]), static_cast<uint32_t>(frame[1]), static_cast<uint32_t>(frame[2]), frame[3]));
        return;
    case 140 /*setpriority*/: {
        // setpriority(which, who, prio): a process, a process group or a user's
        // processes. Nobody's but one's own without CAP_SYS_NICE, and never upwards.
        int32_t nice = static_cast<int32_t>(frame[2]);
        nice = nice < -20 ? -20 : nice > 19 ? 19 : nice;
        frame[0] = static_cast<uint64_t>(linux_priority(me, static_cast<uint32_t>(frame[0]), static_cast<uint32_t>(frame[1]),
                                                        &nice));
        return;
    }
    case 141 /*getpriority*/:
        // 20 - nice, so that the answer is not negative (the C library turns it back); the
        // highest priority among them.
        frame[0] = static_cast<uint64_t>(linux_priority(me, static_cast<uint32_t>(frame[0]), static_cast<uint32_t>(frame[1]),
                                                        nullptr));
        return;
    case 118: case 119: case 120: case 121: case 122: case 123: case 125: case 126: case 127: case 274: case 275: // sched_*: [MeasureHeart]
        frame[0] = static_cast<uint64_t>(esper_turn_call(me, frame[8], frame));
        return;
    case 436 /*close_range*/:
        frame[0] = static_cast<uint64_t>(linux_close_range(me, static_cast<uint32_t>(frame[0]), static_cast<uint32_t>(frame[1]), static_cast<uint32_t>(frame[2])));
        return;
    // ---- misc ---------------------------------------------------------
    case 278 /*getrandom*/: { // (GRND_NONBLOCK 1, GRND_RANDOM 2, GRND_INSECURE 4: there is always enough, so they make no difference)
        const uint32_t flags = static_cast<uint32_t>(frame[2]);
        const Buffers to = one_buffer(frame[0], frame[1]);
        const int64_t r = flags > 5 ? -22 : out_of_bounds(frame[0], to.total) ? -14 : give_random(me, to);
        if (r != kFdParked) frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 116 /*syslog*/: {
        // syslog(what, buffer, size): the kernel's messages, for dmesg.
        const int32_t what = static_cast<int32_t>(frame[0]), size = static_cast<int32_t>(frame[2]);
        const uint64_t to = frame[1];
        const bool may = me != nullptr && ((me->cap_eff >> kCapSyslog | me->cap_eff >> kCapSysAdmin) & 1u) != 0;
        if (what != 3 && what != 10 && !may) { frame[0] = static_cast<uint64_t>(-1); return; } // -EPERM
        switch (what) {
        case 0: case 1: frame[0] = 0; return; // (closed, opened)
        case 3: case 4: {                      // the last `size` bytes since it was cleared; and clear it
            if (to == 0 || size < 0) { frame[0] = static_cast<uint64_t>(-22); return; }
            const uint64_t end = district::kmsg_total();
            uint64_t at = end - district::kmsg_size();
            const uint64_t cleared = __atomic_load_n(&g_kmsg_cleared, __ATOMIC_RELAXED);
            if (at < cleared) at = cleared;
            if (end - at > static_cast<uint64_t>(size)) at = end - static_cast<uint64_t>(size);
            uint64_t done = 0;
            while (at + done < end) {
                char piece[256];
                const uint64_t left = end - at - done, first = district::kmsg_total() - district::kmsg_size();
                if (at + done < first) break; // (it was written over meanwhile)
                const uint32_t n = district::kmsg_read(piece, left < sizeof(piece) ? static_cast<uint32_t>(left) : sizeof(piece), static_cast<uint32_t>(at + done - first));
                if (n == 0) break;
                if (!pr2_copy_to_user(me, to + done, piece, n)) { frame[0] = static_cast<uint64_t>(-14); return; }
                done += n;
            }
            if (what == 4) __atomic_store_n(&g_kmsg_cleared, end, __ATOMIC_RELAXED);
            frame[0] = done;
            return;
        }
        case 5:
            __atomic_store_n(&g_kmsg_cleared, district::kmsg_total(), __ATOMIC_RELAXED);
            frame[0] = 0;
            return;
        case 9: frame[0] = district::kmsg_size(); return;
        case 10: frame[0] = district::kKmsgSize; return;
        default: // (2, waiting for more, and what the console shows: there is no such thing here)
            frame[0] = static_cast<uint64_t>(-22);
            return;
        }
    }
    // [Exterior] System V: shared memory, and semaphores and messages.
    case 194 /*shmget*/: case 195 /*shmctl*/: case 196 /*shmat*/: case 197 /*shmdt*/:
        exterior_shm(me, frame);
        return;
    case 186 /*msgget*/: case 187 /*msgctl*/: case 188 /*msgrcv*/: case 189 /*msgsnd*/:
    case 190 /*semget*/: case 191 /*semctl*/: case 192 /*semtimedop*/: case 193 /*semop*/:
        exterior_ipc(esper_running_index(), me, frame);
        return;
    case 279 /*memfd_create*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_memfd(me, frame[0], static_cast<uint32_t>(frame[1])));
        return;
    case 113 /*clock_gettime*/: {
        const int32_t clk_id = static_cast<int32_t>(frame[0]);
        const uint64_t ts_va = frame[1];
        CpuClock cpu;
        if (me == nullptr || (is_cpu_clock(clk_id) ? !cpu_clock(me, clk_id, true, &cpu) : clk_id == 10 || clk_id > 11)) {
            frame[0] = static_cast<uint64_t>(-22); return; // -EINVAL: no such clock
        }
        if (!ensure_user_write(me, ts_va, 16)) { frame[0] = static_cast<uint64_t>(-14); return; }
        int64_t *ts = reinterpret_cast<int64_t *>(ts_va);
        if (is_cpu_clock(clk_id)) { // [SystemScan]
            uint64_t used = 0;
            const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
            const bool there = scan_clock_locked(cpu, &used);
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            if (!there) { frame[0] = static_cast<uint64_t>(-22); return; }
            const uint64_t ns = scan_ns(used);
            ts[0] = static_cast<int64_t>(ns / 1000000000u);
            ts[1] = static_cast<int64_t>(ns % 1000000000u);
        } else if (clk_id == 0 /*CLOCK_REALTIME*/ || clk_id == 5 /*CLOCK_REALTIME_COARSE*/ ||
                   clk_id == 8 /*CLOCK_REALTIME_ALARM*/ || clk_id == 11 /*CLOCK_TAI*/) {
            uint64_t sec = 0, nsec = 0;
            idol_theory_epoch_nanos(&sec, &nsec);
            ts[0] = static_cast<int64_t>(sec) + wall_offset_seconds(); // settimeofday offset
            ts[1] = static_cast<int64_t>(nsec);
        } else {
            // CLOCK_MONOTONIC / MONOTONIC_COARSE / RAW: CNTVCT derived seconds.
            const uint64_t cnt = read_cntpct();
            uint64_t freq = 1;
            asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
            if (freq == 0) freq = 62500000;
            ts[0] = static_cast<int64_t>(cnt / freq);
            ts[1] = static_cast<int64_t>(((cnt % freq) * 1000000000ULL) / freq);
            // Time namespace: monotonic, boottime and boottime alarm share the offset.
            if ((clk_id == 1 || clk_id == 7 || clk_id == 9) && me != nullptr) ts[0] += me->time_shift;
        }
        frame[0] = 0;
        return;
    }
    case 114 /*clock_getres*/: {
        // Resolution probe. HotSpot's os::Linux::clock_init() calls this for
        // CLOCK_MONOTONIC; an ENOSYS made it warn "No monotonic clock available"
        // and fall back to gettimeofday. Report the real granularity: ~1 ns for
        // the RTC-derived realtime clock, the CNTVCT period (~16 ns @ 62.5 MHz)
        // for the monotonic clock.
        const int32_t clk_id = static_cast<int32_t>(frame[0]);
        const uint64_t ts_va = frame[1];
        CpuClock cpu;
        if (me == nullptr || (is_cpu_clock(clk_id) ? !cpu_clock(me, clk_id, false, &cpu) : clk_id == 10 || clk_id > 11)) {
            frame[0] = static_cast<uint64_t>(-22); return; // -EINVAL: no such clock
        }
        if (ts_va != 0) {
            if (!ensure_user_write(me, ts_va, 16)) { frame[0] = static_cast<uint64_t>(-14); return; }
            int64_t *ts = reinterpret_cast<int64_t *>(ts_va);
            ts[0] = 0;
            if (is_cpu_clock(clk_id)) { // (Linux posix_cpu_clock_getres())
                ts[1] = clk_id >= 0 || (clk_id & 3) == 2 ? 1 : 10000000;
            } else if (clk_id == 0 /*REALTIME*/ || clk_id == 5 /*REALTIME_COARSE*/) {
                ts[1] = 1; // 1 ns
            } else {
                uint64_t freq = 0; asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
                if (freq == 0) freq = 62500000;
                const int64_t r = static_cast<int64_t>(1000000000ULL / freq);
                ts[1] = (r > 0) ? r : 1;
            }
        }
        frame[0] = 0;
        return;
    }
    case 169 /*gettimeofday*/: {
        const uint64_t tv_va = frame[0];
        if (tv_va != 0) {
            if (!ensure_user_write(me, tv_va, 16)) { frame[0] = static_cast<uint64_t>(-14); return; }
            uint64_t sec = 0, nsec = 0;
            idol_theory_epoch_nanos(&sec, &nsec);
            int64_t *tv = reinterpret_cast<int64_t *>(tv_va);
            tv[0] = static_cast<int64_t>(sec) + wall_offset_seconds(); // settimeofday offset
            tv[1] = static_cast<int64_t>(nsec / 1000); // tv_usec
        }
        frame[0] = 0;
        return;
    }
    case 170 /*settimeofday*/:
    case 112 /*clock_settime*/: {
        // CAP_SYS_TIME(25): adjust the wall clock by storing an offset so a later
        // gettimeofday/clock_gettime(REALTIME) reads back the requested time. Second
        // granularity. clock_settime ignores non-REALTIME clocks (MONOTONIC is fixed).
        if (nr == 112 && frame[0] != 0) { // only CLOCK_REALTIME can be set
            CpuClock cpu;
            const int32_t clk_id = static_cast<int32_t>(frame[0]);
            const bool known = me != nullptr && is_cpu_clock(clk_id) && cpu_clock(me, clk_id, false, &cpu);
            frame[0] = static_cast<uint64_t>(known ? -1 : -22);
            return;
        }
        if (me != nullptr && !(me->cap_eff & (1ull << 25))) { frame[0] = static_cast<uint64_t>(-1); return; } // -EPERM
        const uint64_t tv_va = (nr == 112) ? frame[1] : frame[0]; // clock_settime(clk, ts) vs settimeofday(tv, tz)
        if (tv_va != 0 && ensure_user(me, tv_va, 16)) {
            const int64_t want_sec = reinterpret_cast<const int64_t *>(tv_va)[0];
            uint64_t sec = 0, nsec = 0;
            idol_theory_epoch_nanos(&sec, &nsec);
            // (One after the other with whoever sets a timer at this moment. It tells those whose
            // timers this is about.)
            timerfd_set_wall_offset(g_wall_offset_sec, static_cast<int64_t>(
                static_cast<uint64_t>(want_sec) - sec));
            const uint64_t lock_flags = anti_skill_lock_irqsave(g_esper_lock);
            // Whoever sleeps, or waits at a futex, until this clock shows a certain time follows it, also
            // into the past. (Whoever is awake at the moment, or has been stopped, works it out again
            // before lying down.) A sleep of a certain length is not touched.
            for (Esper *e = esper_next_locked(0); e != nullptr; e = esper_next_locked(e->slot + 1)) {
                if (e->state != EsperState::waiting || !e->svc.wall.on) continue;
                if (e->ipc_wait_kind != Esper::IpcWaitKind::Sleep && e->ipc_wait_kind != Esper::IpcWaitKind::Futex) continue;
                esper_sleep_until_locked(*e, linux_absolute_counter_deadline(e, 0, e->svc.wall.sec, e->svc.wall.nsec));
                esper_deadline_armed_locked(e->wake_cntpct);
            }
            anti_skill_unlock_irqrestore(g_esper_lock, lock_flags);
        }
        frame[0] = 0;
        return;
    }
    case 160 /*uname*/: {
        // struct utsname has 6 fields of 65 bytes: sysname, nodename, release,
        // version, machine, domainname.
        const uint64_t va = frame[0];
        if (!ensure_user_write(me, va, 6 * 65)) { frame[0] = static_cast<uint64_t>(-14); return; }
        char *u = reinterpret_cast<char *>(va);
        for (uint32_t i = 0; i < 6 * 65; ++i) u[i] = 0;
        // This is the LINUX-ABI uname; anything that reaches it is a Linux binary,
        // and many platform-detect on sysname (JDK os.name, glibc/musl) -- so it
        // returns "Linux". Index's OWN tools (e.g. /bin/uname) are native-ABI
        // programs that don't call this and report "Index" themselves. So the
        // identity splits by ABI, not by a kernel-side guess. nodename + release
        // ("5.0.0-Index") still carry the Index brand here.
        // nodename/domainname come from the caller's UTS namespace (settable via
        // sethostname + isolated by unshare(CLONE_NEWUTS)); the rest are constant.
        const UtsNs *ns = uts_of(me);
        const char *const release = (me->persona & kUname26) != 0 ? "2.6.60-Index" : "5.0.0-Index";
        const char *fields[6] = {"Linux", ns->nodename, release, "#1", "aarch64", ns->domainname};
        for (uint32_t f = 0; f < 6; ++f) {
            const char *s = fields[f];
            char *d = u + f * 65;
            for (uint32_t i = 0; i < 64 && s[i]; ++i) d[i] = s[i];
        }
        frame[0] = 0;
        return;
    }
    case 161 /*sethostname*/:
    case 162 /*setdomainname*/: {
        // Write the caller's UTS-namespace nodename (161) / domainname (162). With
        // unshare(CLONE_NEWUTS) this affects only the caller's namespace.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        // CAP_SYS_ADMIN(21): setting the host/domain name needs the capability.
        // cap_eff defaults ~0 so the boot path / container setup is unaffected.
        if (!(me->cap_eff & (1ull << 21))) { frame[0] = static_cast<uint64_t>(-1); return; } // -EPERM
        const uint64_t name_va = frame[0];
        const uint64_t len = frame[1];
        char name[64];
        if (len > sizeof(name)) { frame[0] = static_cast<uint64_t>(-22); return; } // -EINVAL (it used to be cut)
        if (len != 0 && !pr2_copy_from_user(me, name_va, name, len)) { frame[0] = static_cast<uint64_t>(-14); return; }
        linux_uts_rename(me->uts_ns, nr == 162, name, static_cast<uint32_t>(len));
        frame[0] = 0;
        return;
    }
    case 97 /*unshare*/: {
        // unshare(flags): namespaces of the caller's own (linux_new_namespaces), and what it
        // has shared with others so far: the working directory and the root, what is open. A
        // new cgroup namespace is taken and not done.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        const uint64_t flags = frame[0];
        if ((flags & ~0x7E070F80ull) != 0) { frame[0] = static_cast<uint64_t>(-22); return; } // -EINVAL
        // SECURITY: creating a namespace is privileged on Linux (CAP_SYS_ADMIN)
        // for every kind EXCEPT CLONE_NEWUSER, which is deliberately allowed
        // unprivileged (that is what makes rootless containers possible, and
        // metamorphose_apart() grants no real privilege). Without this gate a
        // process that had dropped all capabilities could still mint fresh
        // net/pid/mount/ipc namespaces.
        {
            constexpr uint64_t kPrivNsFlags =
                0x04000000u /*NEWUTS*/ | 0x08000000u /*NEWIPC*/ |
                0x20000000u /*NEWPID*/ | 0x40000000u /*NEWNET*/ |
                0x00020000u /*NEWNS*/  | 0x00000080u /*NEWTIME*/ | 0x02000000u /*NEWCGROUP*/;
            if ((flags & kPrivNsFlags) != 0 && !(me->cap_eff & (1ull << 21))) {
                frame[0] = static_cast<uint64_t>(-1); return; // -EPERM
            }
        }
        // (Nobody shares the working directory and the root across mount namespaces.)
        int64_t no = (flags & (0x200u /*CLONE_FS*/ | 0x00020000u /*CLONE_NEWNS*/)) != 0 ? esper_fs_unshare(me) : 0;
        if (no == 0 && (flags & 0x400u /*CLONE_FILES*/) != 0) no = esper_files_unshare(me);
        if (no == 0) no = linux_new_namespaces(me, flags);
        frame[0] = static_cast<uint64_t>(no);
        return;
    }
    case 268 /*setns*/: {
        // setns(fd, nstype): join the namespace referenced by an nsfd (from
        // open("/proc/<pid>/ns/<kind>")). The nsfd's pipe_idx records which kind
        // it is (NsKind); nstype must be 0 ("any") or match that kind. This +
        // the /proc/<pid>/ns/* handle are the "enter an existing namespace" mechanism
        // (nsenter / docker exec), and the netns handle is what a veth's RTM_SETLINK
        // netns move will reference.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        // SECURITY (CRITICAL): joining an existing namespace is privileged --
        // Linux requires CAP_SYS_ADMIN in the target ns's user namespace. With
        // NO check at all, a process confined to its own netns could simply do
        // open("/proc/1/ns/net") + setns() and step straight back out to the
        // host namespace: full external connectivity and the host port space,
        // i.e. the confinement is decorative. It worked for any uid and even
        // after capset() dropped everything. The sibling privileged operations
        // in this file already gate on CAP_SYS_ADMIN(21) -- mount and
        // sethostname -- so match them. root keeps cap_eff=~0, so nothing that
        // legitimately runs privileged is affected.
        if (!(me->cap_eff & (1ull << 21))) { frame[0] = static_cast<uint64_t>(-1); return; } // -EPERM
        const Genten *const file = file_of(me, frame);
        if (file == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; } // -EBADF
        const Genten &f = *file;
        const uint32_t type = static_cast<uint32_t>(frame[1]);
        static constexpr uint32_t kFlag[kNsKinds] = {0x04000000, 0x40000000, 0x10000000, 0x00020000, 0x20000000,
                                                     0x08000000, 0x00000080, 0x02000000, 0x20000000, 0x00000080};
        if (f.kind != FdKind::nsfd || (type != 0 && type != kFlag[f.pipe_idx])) {
            frame[0] = static_cast<uint64_t>(-22); return; // -EINVAL
        }
        if (f.pipe_idx == kNsNet) {
            me->net_ns = f.sock_idx;
        } else if (f.pipe_idx == kNsUts) {
            me->uts_ns = f.sock_idx;
        } else if (f.pipe_idx == kNsUser || linux_ns_of(*me, static_cast<uint32_t>(f.pipe_idx)) != f.sock_idx) {
            // Nobody goes into one of the others here, unless they are in it already. (It used
            // to be taken for a uts namespace of that number.)
            frame[0] = static_cast<uint64_t>(-22); return;
        }
        frame[0] = 0;
        return;
    }
    case 32 /*flock*/:
    case 25 /*fcntl*/: {
        const int64_t r = nr == 32 ? linux_flock(me, frame) : linux_fcntl(me, frame);
        if (r != kFdParked) frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 261 /*prlimit64*/: {
        // prlimit64(pid, resource, new_limit, old_limit)
        const uint64_t want_va = frame[2], had_va = frame[3];
        Rlim want = {}, had = {};
        if (want_va != 0 && !pr2_copy_from_user(me, want_va, &want, sizeof(want))) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        int64_t r = linux_rlimit(me, static_cast<uint32_t>(frame[0]), static_cast<uint32_t>(frame[1]), want_va != 0, want, &had);
        if (r == 0 && had_va != 0 && !pr2_copy_to_user(me, had_va, &had, sizeof(had))) r = -14;
        frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 163 /*getrlimit*/:
    case 164 /*setrlimit*/: {
        const bool set = frame[8] == 164;
        Rlim limit = {}, had = {};
        if (set && !pr2_copy_from_user(me, frame[1], &limit, sizeof(limit))) { frame[0] = static_cast<uint64_t>(-14); return; }
        int64_t r = linux_rlimit(me, 0, static_cast<uint32_t>(frame[0]), set, limit, &had);
        if (r == 0 && !set && !pr2_copy_to_user(me, frame[1], &had, sizeof(had))) r = -14;
        frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 283 /*membarrier*/:
        frame[0] = static_cast<uint64_t>(linux_membarrier(me, static_cast<uint32_t>(frame[0]), static_cast<uint32_t>(frame[1])));
        return;
    case 73 /*ppoll*/: case 72 /*pselect6*/:
    case 20 /*epoll_create1*/: case 21 /*epoll_ctl*/: case 22 /*epoll_pwait*/: case 441 /*epoll_pwait2*/:
        if (me != nullptr) poll_call(me, frame); // [Kinuhata]
        else frame[0] = static_cast<uint64_t>(-14);
        return;
    case 71 /*sendfile*/: {
        bool hit_limit = false;
        const int64_t r = linux_sendfile(me, frame, &hit_limit);
        if (r == kFdParked) return;
        frame[0] = static_cast<uint64_t>(r);
        if (r == -27 && hit_limit) linux_raise_sigxfsz(me);
        return;
    }
    case 124 /*sched_yield*/:
        // Always succeeds (Linux sched_yield returns 0). The actual hand-over
        // to another ready Esper happens at the end of the syscall return path
        // (el0_sync_dispatch, esper_yield_and_pick), after the ptrace and
        // job-control hooks have run on this task's own frame.
        frame[0] = 0;
        return;
    case 153 /*times*/: {
        // times(struct tms *): user and system time of the process and of the children it has
        // waited for, in 1/100 s; the answer is a clock in the same unit.
        const uint64_t buf_va = frame[0];
        if (buf_va != 0 && me != nullptr) {
            const Usage own = linux_usage(me, Whose::process), children = linux_usage(me, Whose::children);
            const uint64_t t[4] = {scan_ticks(own.user), scan_ticks(own.system), scan_ticks(children.user), scan_ticks(children.system)};
            if (!pr2_copy_to_user(me, buf_va, t, sizeof(t))) {
                frame[0] = static_cast<uint64_t>(-14); // -EFAULT
                return;
            }
        }
        frame[0] = scan_ticks(read_cntpct());
        return;
    }
    case 165 /*getrusage*/: {
        const int32_t who = static_cast<int32_t>(frame[0]);
        if (me == nullptr || who < -1 || who > 1) { frame[0] = static_cast<uint64_t>(-22); return; }
        uint64_t r[18];
        scan_rusage(linux_usage(me, who == 0 ? Whose::process : who < 0 ? Whose::children : Whose::thread), r);
        frame[0] = pr2_copy_to_user(me, frame[1], r, sizeof(r)) ? 0 : static_cast<uint64_t>(-14);
        return;
    }
        // utimensat(88) and faccessat(48) moved up to real implementations.

    case 93 /*exit*/:
    case 94 /*exit_group*/:
        // Handled by the usermode.cpp wrapper (it recognises 93/94 and calls
        // exit_and_schedule). Nothing to do here.
        return;

    // ---- cwd / chdir / getcwd -----------------------------------------
    case 17 /*getcwd*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_getcwd(me, frame[0], frame[1]));
        return;
    case 49 /*chdir*/:
    case 51 /*chroot*/: { // (sshd's child in /var/empty; `chroot /apt-debian apt ...`)
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        Route way(me, kAtFdCwd, frame[0]);
        frame[0] = static_cast<uint64_t>(go_to(me, way, nr == 51));
        return;
    }
    case 50 /*fchdir*/: { // (a name for a directory will do, O_PATH)
        const Genten *const f = linux_file(me, static_cast<uint32_t>(frame[0]));
        if (f == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }                          // -EBADF
        if (f->kind != FdKind::file || !f->is_dir) { frame[0] = static_cast<uint64_t>(-20); return; } // -ENOTDIR
        Route way(me, ".");
        way.from = f->place;
        way.placed = true;
        frame[0] = static_cast<uint64_t>(go_to(me, way, false));
        return;
    }

    // ---- dup / dup3 / pipe2 -------------------------------------------
    case 23 /*dup*/:
        frame[0] = static_cast<uint64_t>(static_cast<int64_t>(linux_dup_fd(me, static_cast<uint32_t>(frame[0]), 0, false)));
        return;
    case 24 /*dup3*/:
        frame[0] = static_cast<uint64_t>(static_cast<int64_t>(linux_dup3_fd(me, static_cast<uint32_t>(frame[0]), static_cast<uint32_t>(frame[1]), static_cast<uint32_t>(frame[2]))));
        return;
    case 59 /*pipe2*/:
        frame[0] = static_cast<uint64_t>(linux_pipe2(me, frame[0], static_cast<uint32_t>(frame[1])));
        return;

    // ---- execve -------------------------------------------------------
    case 221 /*execve*/: {
        // execve(path, argv, envp): this program is replaced by the one at `path`.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        char called[4096];
        Route way(me, kAtFdCwd, frame[0]);
        for (uint32_t k = 0; way.no == 0; ++k) if ((called[k] = way.rest[k]) == 0) break;
        const int64_t no = way.no != 0 ? way.no
            : linux_exec(esper_running_index(), {&way, nullptr, called, false, frame[1], frame[2], false}, frame);
        if (no != 0) frame[0] = static_cast<uint64_t>(no);
        return;
    }
    case 281 /*execveat*/: {
        // execveat(dirfd, path, argv, envp, flags). With an empty path and AT_EMPTY_PATH the
        // program is the file the descriptor has open: fexecve(). A script is found again by
        // its interpreter as /dev/fd/<N>, unless that descriptor is close-on-exec.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int32_t dirfd = static_cast<int32_t>(frame[0]);
        const uint32_t flags = static_cast<uint32_t>(frame[4]);
        if ((flags & ~0x1100u) != 0) { frame[0] = static_cast<uint64_t>(-22); return; }
        const bool itself = names_itself(me, frame[1], flags) && dirfd != kAtFdCwd;
        ScopedFdLease lease;
        Route way(me, dirfd, frame[1]);
        if (way.no != 0 && !itself) { frame[0] = static_cast<uint64_t>(way.no); return; }
        const bool below = dirfd != kAtFdCwd && (itself || way.rest[0] != '/');
        if (below && !lease.acquire(me, static_cast<uint32_t>(dirfd))) { frame[0] = static_cast<uint64_t>(-9); return; } // -EBADF
        char called[4096 + 16];
        uint32_t n = 0;
        const auto put = [&](const char *s) { while (*s != 0 && n + 1 < sizeof(called)) called[n++] = *s++; };
        if (below) {
            char digits[12] = {};
            uint32_t at = sizeof(digits) - 1, v = static_cast<uint32_t>(dirfd);
            do digits[--at] = static_cast<char>('0' + v % 10); while ((v /= 10) != 0);
            put("/dev/fd/");
            put(digits + at);
            if (!itself) put("/");
        }
        if (!itself) put(way.rest);
        called[n] = 0;
        const bool shut = below && mokuroku_shut(*me->files, static_cast<uint32_t>(dirfd)) == 1;
        const int64_t no = linux_exec(esper_running_index(),
                                      {itself ? nullptr : &way, itself ? lease.file : nullptr, called, shut,
                                       frame[2], frame[3], (flags & 0x100u) != 0}, frame);
        if (no != 0) frame[0] = static_cast<uint64_t>(no);
        return;
    }

    // ---- sockets -------------------------------------------------------
    case 198 /*socket*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t domain = frame[0];
        const uint64_t type = frame[1] & 0xf; // without SOCK_NONBLOCK, SOCK_CLOEXEC
        const uint64_t proto = frame[2];
        if ((frame[1] & 0xfff7f7f0u) != 0 || type > 10) { frame[0] = static_cast<uint64_t>(-22); return; }
        int64_t idx = -97; // -EAFNOSUPPORT
        FdKind kind = FdKind::socket;
        const bool v6 = domain == 10;
        if (domain == 2 /*AF_INET*/ || v6) {
            idx = network_socket(me, v6, type, proto);
        } else if (domain == 1 /*AF_UNIX*/) {
            kind = FdKind::unix_sock;
            if (proto > 1) idx = -93; // -EPROTONOSUPPORT
            else if (type != 1 && type != 2 && type != 3 && type != 5) idx = -94; // -ESOCKTNOSUPPORT
            else idx = inc_socket(type == 3 ? 2 : static_cast<uint8_t>(type), me->net_ns); // (SOCK_RAW is SOCK_DGRAM here)
        } else if (domain == 16 /*AF_NETLINK*/) {
            kind = FdKind::netlink;
            idx = keeper_socket(static_cast<uint8_t>(type), static_cast<int32_t>(proto), me->net_ns);
        }
        if (idx < 0) { frame[0] = static_cast<uint64_t>(idx); return; }
        Genten opened;
        opened.kind = kind;
        opened.sock_idx = static_cast<int>(idx);
        opened.flags = static_cast<uint32_t>(frame[1]) & kOpenNonblock; // (SOCK_NONBLOCK)
        opened.is_v6 = v6;
        frame[0] = static_cast<uint64_t>(static_cast<int64_t>(linux_install_fd(me, opened, (frame[1] & kOpenCloexec) != 0)));
        return;
    }
    case 200 /*bind*/:
    case 202 /*accept*/:
    case 203 /*connect*/:
    case 204 /*getsockname*/:
    case 205 /*getpeername*/:
    case 242 /*accept4*/: { // [MagicName]
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int64_t r = nr == 200 ? linux_bind(me, frame)
                        : nr == 203 ? linux_connect(me, frame)
                        : nr == 204 || nr == 205 ? linux_socket_name(me, frame, nr == 205)
                                                 : linux_accept(me, frame);
        if (r != kFdParked) frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 206 /*sendto*/:
    case 207 /*recvfrom*/:
    case 211 /*sendmsg*/:
    case 212 /*recvmsg*/:
    case 243 /*recvmmsg*/:
    case 269 /*sendmmsg*/: { // [Telepath]
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int64_t r = linux_message_call(me, frame);
        if (r == kFdParked) return; // asleep, or the call was ended there
        // (An error in the arguments of a replay does not undo what is done.)
        frame[0] = r < 0 ? linux_xfer_cut_short(me, r) : static_cast<uint64_t>(r);
        return;
    }
    case 201 /*listen*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t backlog = frame[1];
        const Genten *const f = file_of(me, frame);
        if (f == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }
        const FdKind k = f->kind;
        const int s = f->sock_idx;
        if (!socket_kind(k)) { frame[0] = static_cast<uint64_t>(-88); return; } // -ENOTSOCK
        if (const Wire w = wire_of(*f); !is_stream(w) && w != Wire::UnixPacket) {
            frame[0] = static_cast<uint64_t>(-95); return; // -EOPNOTSUPP: it has no connections
        }
        // (-EINVAL: it is connected, or a unix one without a name.)
        frame[0] = static_cast<uint64_t>(k == FdKind::socket ? antenna_listen(s, static_cast<int32_t>(backlog))
                                                               : inc_listen(s, static_cast<uint32_t>(backlog), process_cred(me)));
        return;
    }
    case 19 /*eventfd2*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint32_t initval = static_cast<uint32_t>(frame[0]);
        const uint32_t flags = static_cast<uint32_t>(frame[1]);
        const bool semaphore = (flags & 0x01) != 0; // EFD_SEMAPHORE
        if (flags & ~(0x01u | 0x800u | 0x80000u)) {
            frame[0] = static_cast<uint64_t>(-22); return;
        }
        const int eid = eventfd_alloc(initval, semaphore);
        if (eid < 0) { frame[0] = static_cast<uint64_t>(eid); return; } // -ENFILE, -ENOMEM
        frame[0] = static_cast<uint64_t>(install_event(me, FdKind::eventfd, eid, flags));
        return;
    }
    case 85 /*timerfd_create*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int clock = static_cast<int32_t>(frame[0]);
        const uint32_t flags = static_cast<uint32_t>(frame[1]);
        if ((flags & ~(0x800u | 0x80000u)) ||
            (clock != 0 && clock != 1 && clock != 7 && clock != 8 && clock != 9)) {
            frame[0] = static_cast<uint64_t>(-22); return;
        }
        if ((clock == 8 || clock == 9) && !(me->cap_eff & (1ULL << 35))) {
            frame[0] = static_cast<uint64_t>(-1); return; // CAP_WAKE_ALARM
        }
        const int tid = timerfd_alloc(clock);
        if (tid < 0) { frame[0] = static_cast<uint64_t>(tid); return; }
        frame[0] = static_cast<uint64_t>(install_event(me, FdKind::timerfd, tid, flags));
        return;
    }
    case 86 /*timerfd_settime*/:
    case 87 /*timerfd_gettime*/: {
        if (!me) { frame[0] = static_cast<uint64_t>(-14); return; }
        const bool setting = nr == 86;
        const uint32_t flags = static_cast<uint32_t>(frame[1]);
        const uint64_t result = setting ? frame[3] : frame[1];
        TimerFdSpec next{}, previous{};
        if (setting) {
            // it_interval precedes it_value. The two user addresses may
            // alias or be unaligned; finish the entire input copy first.
            uint64_t its[4];
            if (!pr2_copy_from_user(me, frame[2], its, sizeof its)) {
                frame[0] = static_cast<uint64_t>(-14); return;
            }
            if ((flags & ~3u) || poll_timespec_invalid(its[0], its[1]) ||
                poll_timespec_invalid(its[2], its[3])) {
                frame[0] = static_cast<uint64_t>(-22); return;
            }
            next.interval = timerfd_ns(its[0], its[1]);
            next.value = timerfd_ns(its[2], its[3]);
        }
        const Genten *const f = file_of(me, frame);
        if (f == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }
        if (f->kind != FdKind::timerfd) { frame[0] = static_cast<uint64_t>(-22); return; }
        if (setting) {
            const int rc = timerfd_set_value(f->sock_idx, flags, next, me->time_shift,
                                             (me->cap_eff & (1ULL << 35)) != 0, previous);
            if (rc) { frame[0] = static_cast<uint64_t>(rc); return; }
        } else if (!timerfd_get_value(f->sock_idx, previous)) {
            frame[0] = static_cast<uint64_t>(-9); return;
        }
        if (!setting || result) {
            // Linux commits settime even when copying the old value fails.
            const uint64_t its[] = {previous.interval / 1000000000ULL,
                                    previous.interval % 1000000000ULL,
                                    previous.value / 1000000000ULL,
                                    previous.value % 1000000000ULL};
            if (!pr2_copy_to_user(me, result, its, sizeof its)) {
                frame[0] = static_cast<uint64_t>(-14); return;
            }
        }
        frame[0] = 0;
        return;
    }
    case 74 /*signalfd4*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int32_t fd = static_cast<int32_t>(frame[0]);
        const uint64_t mask_va = frame[1];
        const uint32_t flags = static_cast<uint32_t>(frame[3]); // SFD_NONBLOCK=0x800
        if (frame[2] != 8) { frame[0] = static_cast<uint64_t>(-22); return; }
        uint64_t mask = 0;
        if (!pr2_copy_from_user(me, mask_va, &mask, sizeof(mask))) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        if (flags & ~(0x800u | 0x80000u)) {
            frame[0] = static_cast<uint64_t>(-22); return;
        }
        mask &= ~((1ULL << (9 - 1)) | (1ULL << (19 - 1)));
        if (fd != -1) { // update an existing signalfd's mask
            const Genten *const f = file_of(me, frame);
            if (f == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }
            if (f->kind != FdKind::signalfd) { frame[0] = static_cast<uint64_t>(-22); return; }
            if (!signalfd_set_mask(f->sock_idx, mask)) {
                frame[0] = static_cast<uint64_t>(-9); return;
            }
            // Whoever waits for what it brings looks again, in whatever process they are. (On Linux only
            // those of the caller's do.)
            const uint64_t lock_flags = anti_skill_lock_irqsave(g_esper_lock);
            for (const Group *g = group_first_locked(); g != nullptr; g = g->all.after)
                (void)item_ring_locked(bell_of(Thing::signals, g->identity), kHearIn);
            anti_skill_unlock_irqrestore(g_esper_lock, lock_flags);
            esper_kick_secondaries();
            frame[0] = static_cast<uint64_t>(fd);
            return;
        }
        const int sid = signalfd_alloc(mask);
        if (sid < 0) { frame[0] = static_cast<uint64_t>(sid); return; }
        frame[0] = static_cast<uint64_t>(install_event(me, FdKind::signalfd, sid, flags));
        return;
    }
    case 26 /*inotify_init1*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint32_t flags = static_cast<uint32_t>(frame[0]); // IN_NONBLOCK, IN_CLOEXEC
        if ((flags & ~(0x800u | 0x80000u)) != 0) { frame[0] = static_cast<uint64_t>(-22); return; }
        const int iid = kazakiri_new(me->euid);
        if (iid < 0) { frame[0] = static_cast<uint64_t>(iid); return; } // -EMFILE: this user has too many
        frame[0] = static_cast<uint64_t>(install_event(me, FdKind::inotify, iid, flags));
        return;
    }
    case 27 /*inotify_add_watch*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_watch(me, frame[0], frame[1], static_cast<uint32_t>(frame[2])));
        return;
    case 28 /*inotify_rm_watch*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const Genten *const f = file_of(me, frame);
        frame[0] = static_cast<uint64_t>(f == nullptr ? -9 : f->kind != FdKind::inotify ? -22 : kazakiri_unwatch(f->sock_idx, static_cast<int>(frame[1])));
        return;
    }
    case 199 /*socketpair*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t domain = frame[0], type = frame[1] & 0xf, proto = frame[2];
        const uint64_t out_va = frame[3];
        if ((frame[1] & 0xfff7f7f0u) != 0) { frame[0] = static_cast<uint64_t>(-22); return; }
        int64_t no = 0;
        if (domain != 1 /*AF_UNIX*/) no = domain == 2 || domain == 10 || domain == 16 ? -95 : -97; // -EOPNOTSUPP, -EAFNOSUPPORT
        else if (proto > 1) no = -93;
        else if (type != 1 && type != 2 && type != 3 && type != 5) no = type > 10 ? -22 : -94;
        if (no != 0) { frame[0] = static_cast<uint64_t>(no); return; }
        int pair[2] = {-1, -1};
        no = inc_socketpair(pair, type == 3 ? 2 : static_cast<uint8_t>(type), me->net_ns, process_cred(me));
        if (no != 0) { frame[0] = static_cast<uint64_t>(no); return; }
        Genten a, b;
        a.kind = b.kind = FdKind::unix_sock;
        a.sock_idx = pair[0];
        b.sock_idx = pair[1];
        a.flags = b.flags = static_cast<uint32_t>(frame[1]) & kOpenNonblock;
        frame[0] = static_cast<uint64_t>(linux_install_pair(me, a, b, (frame[1] & kOpenCloexec) != 0, out_va));
        return;
    }
    case 208 /*setsockopt*/:
        if (socket_option_supported(frame)) {
            frame[0] = static_cast<uint64_t>(socket_option_io(me, frame, true));
            return;
        }
        frame[0] = static_cast<uint64_t>(linux_socket_option(me, frame, true));
        return;
    case 209 /*getsockopt*/:
        frame[0] = static_cast<uint64_t>(socket_option_supported(frame) ? socket_option_io(me, frame, false)
                                                                        : linux_socket_option(me, frame, false));
        return;
    case 210 /*shutdown*/: {
        // shutdown(fd, how): end one direction of a connection -- SHUT_RD (0),
        // SHUT_WR (1) -- or both (2), and keep the descriptor. After SHUT_WR
        // the peer reads end-of-file and can still answer; that is how a
        // client says "this was all" without hanging up. It used to return 0
        // and do nothing, so the peer waited for an end that never came.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t how = frame[1];
        const Genten *const f = file_of(me, frame);
        if (f == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; } // -EBADF
        const FdKind k = f->kind;
        if (!socket_kind(k)) { frame[0] = static_cast<uint64_t>(-88); return; }
        if (k == FdKind::netlink) { frame[0] = static_cast<uint64_t>(-95); return; } // -EOPNOTSUPP
        if (how > 2) { frame[0] = static_cast<uint64_t>(-22); return; }    // -EINVAL
        frame[0] = static_cast<uint64_t>(k == FdKind::unix_sock ? inc_shutdown(f->sock_idx, static_cast<int>(how))
                                                                : antenna_shutdown(f->sock_idx, static_cast<int>(how)));
        return;
    }

    // ---- prctl: what is Index's own; the rest is [Metamorphose] ------------------
    case 167 /*prctl*/: {
        if (frame[0] == 0x49444A50u /*PR_INDEX_JOURNAL ('IDJP')*/) {
            // [JohannsPen] journal introspection and the power-loss test hook:
            // prctl('IDJP', op, arg). op 1 ARMS a simulated power loss -- the
            // machine halts just before ext2's device write number `arg`, in the
            // middle of whatever operation issues it. That is at least as
            // destructive as reboot(2), so it takes the same privilege
            // (CAP_SYS_BOOT) and root; the read-only ops share the gate for
            // simplicity. tools/run_journal_crash.py drives it.
            if (me == nullptr || me->euid != 0 || !(me->cap_eff & (1ull << 22))) {
                frame[0] = static_cast<uint64_t>(-1); return; // -EPERM
            }
            frame[0] = static_cast<uint64_t>(lateran_journal_ctl(frame[1], frame[2]));
            return;
        }
        if (frame[0] == 0x49445843u /*PR_INDEX_SET_CPUS ('IDXC')*/) {
            // Index-private: cap the number of cores that schedule EL0. The apt
            // wrapper drops this to 1 around a real-mirror download and restores
            // it after: a large multi-process download at smp>1 intermittently
            // trips the deep-SMP "zeroed-context ELR=0" residual (all tractable
            // code-causes are fixed; it is HVF-level / smp=1 is 100% stable), and
            // apt is download-bound not CPU-bound, so single-core costs ~nothing.
            // SECURITY: this is GLOBAL scheduler policy with no per-process
            // scoping, so it needs a privilege gate like every other privileged
            // knob here. Unprivileged, `prctl(0x49445843, 1)` permanently parks
            // every secondary (pick_and_claim_locked returns -1 for cpu >=
            // g_online_cpus) = a system-wide 8x throughput DoS that no other
            // process can undo. CAP_SYS_ADMIN(21); root keeps cap_eff=~0 so the
            // apt wrapper -- the only intended caller -- is unaffected.
            if (me == nullptr || !(me->cap_eff & (1ull << 21))) {
                frame[0] = static_cast<uint64_t>(-1); return; // -EPERM
            }
            esper_set_online_cpus(static_cast<uint32_t>(frame[1]));
            frame[0] = 0;
            return;
        }
        if (frame[0] == 0x49445856u /*PR_INDEX_VETH ('IDXV')*/ && me != nullptr) {
            // A pair of links (veth) between the first namespace and the caller's, both up, with an
            // address and the way to the other at each end (a.b.c.d: a << 24 | b << 16 | c << 8 | d).
            const uint32_t hu = static_cast<uint32_t>(frame[1]);
            const uint32_t cu = static_cast<uint32_t>(frame[2]);
            const uint8_t host_ip[4] = {static_cast<uint8_t>(hu >> 24), static_cast<uint8_t>(hu >> 16),
                                        static_cast<uint8_t>(hu >> 8), static_cast<uint8_t>(hu)};
            const uint8_t child_ip[4] = {static_cast<uint8_t>(cu >> 24), static_cast<uint8_t>(cu >> 16),
                                         static_cast<uint8_t>(cu >> 8), static_cast<uint8_t>(cu)};
            frame[0] = static_cast<uint64_t>((net_rights(me) & 1) != 0 ? goalkeeper_pair(host_ip, me->net_ns, child_ip) : -1);
            return;
        }
        if (frame[0] == 0x49444844u /*'IDHD'*/ && me != nullptr) { // (for the tests) the caller gets no memory once: hound_trial()
            frame[0] = static_cast<uint64_t>(me->euid != 0 || (me->cap_eff & (1ull << 22)) == 0 ? -1 : hound_trial(static_cast<uint32_t>(frame[1])));
            return;
        }
        if (frame[0] == 0x49444e54u /*'IDNT'*/ && me != nullptr) { // (for the tests) a loopback that loses things
            if (me->euid != 0 || (net_rights(me) & 1) == 0) { frame[0] = static_cast<uint64_t>(-1); return; }
            queens_rough({static_cast<uint32_t>(frame[1]), static_cast<uint32_t>(frame[2]), static_cast<uint32_t>(frame[3]), frame[4]});
            frame[0] = 0;
            return;
        }
        frame[0] = static_cast<uint64_t>(metamorphose_call(nr, frame, me));
        return;
    }
    case 41 /*pivot_root*/:
        frame[0] = static_cast<uint64_t>(me == nullptr ? -14 : linux_pivot(me, frame[0], frame[1]));
        return;

    default:
        // During bring-up, announce anything we haven't implemented so it's
        // obvious which syscall musl is blocked on. Returns -ENOSYS.
        district::write("[Index] ENOSYS syscall ");
        district::dec(nr);
        district::write("\n");
        frame[0] = static_cast<uint64_t>(kEnosys);
        return;
    }
}

// ---- [Bank] what the files of /proc ask -------------------------------------------------

// "monotonic <s> <ns>", "boottime <s> <ns>" (or their numbers, 1 and 7). Both clocks go
// together here, and in whole seconds.
int64_t linux_set_time_offset(const Esper *by, int time_ns, const char *text, uint32_t n) {
    if (by == nullptr || time_ns <= 0) return -1;
    if (((by->cap_eff >> kCapSysTime) & 1u) == 0) return -1;
    int64_t seconds = 0;
    uint32_t lines = 0;
    for (uint32_t i = 0; i < n && text[i] != 0; ++lines) {
        const auto blank = [&] { while (i < n && (text[i] == ' ' || text[i] == '\t')) ++i; };
        const auto word = [&](const char *w) {
            uint32_t k = 0;
            while (w[k] != 0 && i + k < n && text[i + k] == w[k]) ++k;
            if (w[k] != 0 || i + k >= n || (text[i + k] != ' ' && text[i + k] != '\t')) return false;
            i += k;
            return true;
        };
        const auto number = [&](int64_t *v) {
            blank();
            if (!bank_number(text + i, n - i, v)) return false;
            while (i < n && text[i] != ' ' && text[i] != '\t' && text[i] != '\n') ++i;
            return true;
        };
        int64_t nanoseconds = 0;
        blank();
        if (!word("monotonic") && !word("boottime") && !word("1") && !word("7")) return -22;
        if (!number(&seconds) || !number(&nanoseconds) || nanoseconds < 0 || nanoseconds > 999999999) return -22;
        blank();
        if (i < n && text[i] == '\n') ++i;
        else if (i < n && text[i] != 0) return -22;
    }
    // (Not to before the machine was started, nor out of all reason: Linux says ERANGE, too.)
    if (seconds > INT64_MAX / 2000000000 || seconds + static_cast<int64_t>(read_cntpct() / sleep_frequency()) < 0) return -34;
    if (lines == 0) return -22;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    for (Esper *e = esper_next_locked(0); e != nullptr; e = esper_next_locked(e->slot + 1))
        if (e->time_ns == time_ns) e->time_shift = seconds;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return 0;
}

const char *linux_uts_name(int uts_ns, bool domain) {
    const UtsNs *ns = uts_at(uts_ns);
    return domain ? ns->domainname : ns->nodename;
}
void linux_uts_rename(int uts_ns, bool domain, const char *text, uint32_t len) {
    UtsNs *ns = uts_at(uts_ns);
    char *name = domain ? ns->domainname : ns->nodename;
    for (uint32_t i = 0; i <= 64; ++i) name[i] = i < len ? text[i] : 0;
}

uint64_t linux_hwcap() { return compute_hwcap(); }

} // namespace index
