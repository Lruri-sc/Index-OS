#include "index/linux_abi.hpp"

#include "arch/aarch64/cpu.hpp"
#include "drivers/ramfb.hpp"
#include "drivers/random_vector.hpp"
#include "index/aiwass.hpp"
#include "index/event_queue.hpp"
#include "index/antenna.hpp"
#include "index/imaginary_number_channel.hpp"
#include "index/esper.hpp"
#include "index/ext2.hpp"
#include "index/fortis931.hpp"
#include "index/idol_theory.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/last_order.hpp"
#include "index/misaka_network.hpp" // misaka_network_online_cpus (sched_getaffinity)
#include "drivers/misaka_mail.hpp"
#include "index/lateran.hpp"
#include "index/testament.hpp" // tmpfs_owns_path (follow tmpfs symlinks in openat)
#include "index/personal_reality_v2.hpp"
#include "index/sister_relay.hpp"
#include "index/tree_diagram.hpp"
#include "index/usermode.hpp"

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
constexpr uint64_t kAtNull = 0;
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
constexpr uint64_t kAtSecure = 23;
constexpr uint64_t kAtRandom = 25;

uint64_t read_cntpct() {
    uint64_t v = 0;
    asm volatile("mrs %0, cntpct_el0" : "=r"(v));
    return v;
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
UtsNs *uts_of(Esper *e) {
    uts_ensure_init();
    const int n = (e != nullptr && e->uts_ns >= 0 && static_cast<uint32_t>(e->uts_ns) < kMaxUtsNs &&
                   g_uts_ns[e->uts_ns].used) ? e->uts_ns : 0;
    return &g_uts_ns[n];
}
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

// ---- User namespaces (uid/gid mapping -- rootless-container primitive) -------
// Slot 0 is the initial namespace (identity: ids pass through unmapped). A child
// ns (unshare CLONE_NEWUSER) maps the creator's real uid/gid -> ns-id 0, so an
// unprivileged user becomes "root" INSIDE the namespace (getuid()==0) while its
// real (host-side) credentials are unchanged. A program may override the map via
// /proc/self/uid_map ("ns_first host_first count"). getuid/geteuid/getgid/getegid
// report the ns-mapped value. (Full capability scoping in the ns is future work.)
struct UserNs { uint32_t u_first, u_host, u_count; uint32_t g_first, g_host, g_count; bool used; };
constexpr uint32_t kMaxUserNs = 32;
UserNs g_user_ns[kMaxUserNs] = {};
uint32_t userns_map_uid(Esper *e, uint32_t host_uid) {
    if (e == nullptr || e->user_ns <= 0 || static_cast<uint32_t>(e->user_ns) >= kMaxUserNs) return host_uid;
    const UserNs &n = g_user_ns[e->user_ns];
    if (!n.used) return host_uid;
    if (n.u_count && host_uid >= n.u_host && host_uid < n.u_host + n.u_count)
        return n.u_first + (host_uid - n.u_host);
    return 65534; // overflow uid (unmapped)
}
uint32_t userns_map_gid(Esper *e, uint32_t host_gid) {
    if (e == nullptr || e->user_ns <= 0 || static_cast<uint32_t>(e->user_ns) >= kMaxUserNs) return host_gid;
    const UserNs &n = g_user_ns[e->user_ns];
    if (!n.used) return host_gid;
    if (n.g_count && host_gid >= n.g_host && host_gid < n.g_host + n.g_count)
        return n.g_first + (host_gid - n.g_host);
    return 65534;
}
// Does `host_uid` fall inside e's user-ns uid map (i.e. is it a uid the namespace
// has authority over)? A ns-root gets CAP_DAC_OVERRIDE only for such uids, so it
// can't touch host-owned files (no privilege escalation). False outside a user-ns.
bool userns_owns_uid(Esper *e, uint32_t host_uid) {
    if (e == nullptr || e->user_ns <= 0 || static_cast<uint32_t>(e->user_ns) >= kMaxUserNs) return false;
    const UserNs &n = g_user_ns[e->user_ns];
    return n.used && n.u_count && host_uid >= n.u_host && host_uid < n.u_host + n.u_count;
}
bool userns_unshare(Esper *e) {
    if (e == nullptr) return false;
    for (uint32_t i = 1; i < kMaxUserNs; ++i) {
        if (!g_user_ns[i].used) {
            // Auto-map the creator's real uid/gid -> ns-id 0 (becomes ns-root); a
            // program may refine this by writing /proc/self/uid_map | gid_map.
            g_user_ns[i] = UserNs{0, e->uid, 1, 0, e->gid, 1, true};
            e->user_ns = static_cast<int>(i);
            return true;
        }
    }
    return false;
}
// Parse one "ns_first host_first count" line from a uid_map/gid_map write.
bool userns_set_map(Esper *e, bool is_uid, const char *s, uint32_t len) {
    if (e == nullptr || e->user_ns <= 0 || static_cast<uint32_t>(e->user_ns) >= kMaxUserNs) return false;
    uint32_t v[3] = {0, 0, 0}; uint32_t vi = 0; bool indig = false;
    for (uint32_t i = 0; i < len && vi < 3; ++i) {
        const char c = s[i];
        if (c >= '0' && c <= '9') { v[vi] = v[vi] * 10 + (c - '0'); indig = true; }
        else if (indig) { ++vi; indig = false; }
    }
    if (indig) ++vi;
    if (vi < 3) return false;
    UserNs &n = g_user_ns[e->user_ns];
    if (is_uid) { n.u_first = v[0]; n.u_host = v[1]; n.u_count = v[2]; }
    else        { n.g_first = v[0]; n.g_host = v[1]; n.g_count = v[2]; }
    return true;
}

// Time namespace (CLONE_NEWTIME): per-ns CLOCK_MONOTONIC/BOOTTIME offset, in
// seconds. Set by writing /proc/self/timens_offsets ("monotonic <sec> <nsec>").
int64_t g_timens_mono_sec[64] = {};

// settimeofday/clock_settime(CLOCK_REALTIME): a global wall-clock offset (seconds)
// added on top of the RTC-derived epoch. 0 by default so nothing time-dependent
// (cert validation, apt) shifts unless a process with CAP_SYS_TIME sets the clock.
int64_t g_wall_offset_sec = 0;
bool timens_set_offset(Esper *e, const char *s, uint32_t len) {
    if (e == nullptr || e->time_ns <= 0 || e->time_ns >= 64) return false;
    // Parse the seconds field of the first line ("monotonic <sec> <nsec>"): skip
    // the clock-name word, then read the (optionally negative) seconds integer.
    uint32_t i = 0;
    for (; i < len && ((s[i] >= 'a' && s[i] <= 'z') || s[i] == ' '); ++i) {}
    bool neg = false; if (i < len && s[i] == '-') { neg = true; ++i; }
    int64_t sec = 0; bool indig = false;
    for (; i < len && s[i] >= '0' && s[i] <= '9'; ++i) { sec = sec * 10 + (s[i] - '0'); indig = true; }
    if (!indig) return false;
    g_timens_mono_sec[e->time_ns] = neg ? -sec : sec;
    return true;
}
} // namespace

uint64_t linux_build_startup_stack(Esper *e) {
    if (e == nullptr) {
        return 0;
    }
    const uint64_t top = e->stack_top;

    // 16 bytes of randomness for AT_RANDOM (musl seeds its stack canary +
    // malloc from this). Prefer hardware entropy from the RandomVector
    // (virtio-rng); fall back to a counter mix if it's absent or short.
    uint8_t rnd[16];
    if (drivers::random_vector_read(rnd, 16) != 16) {
        uint64_t a = read_cntpct();
        uint64_t b = a * 6364136223846793005ULL + 1442695040888963407ULL;
        for (int i = 0; i < 8; ++i) {
            rnd[i] = static_cast<uint8_t>(a >> (i * 8));
            rnd[i + 8] = static_cast<uint8_t>(b >> (i * 8));
        }
    }
    const uint64_t random_va = (top - 16) & ~uint64_t(15);

    // Collect the argv/envp source. exec_argv is staged by kSysExec / kernel
    // shell / linux_execve right before load_elf_into_slot. When empty, fall
    // back to the legacy single-shot behaviour (argv[0] = process name) so
    // run_elf without argv still works.
    const char *argv_local0 = e->name;
    const char *fallback_argv[1] = { argv_local0 };
    const char *const *argv = (e->exec_argc > 0)
                                  ? e->exec_argv
                                  : fallback_argv;
    const uint32_t argc = (e->exec_argc > 0) ? e->exec_argc : 1;
    const char *const *envp = e->exec_envp;
    const uint32_t envc = e->exec_envc;

    // Step 1: lay out strings (argv[i], envp[j]) high-to-low below random_va.
    // Each string is written verbatim with a trailing NUL; we remember its
    // user VA so the pointer block can reference it.
    uint64_t cursor = random_va;
    uint64_t argv_va[kExecArgvCap] = {};
    uint64_t envp_va[kExecEnvpCap] = {};
    auto push_string = [&](const char *s, uint64_t *out_va) -> bool {
        uint32_t n = 0;
        while (s != nullptr && s[n] != 0) ++n;
        cursor -= (n + 1);
        *out_va = cursor;
        if (!pr2_write_user(e, cursor, s, n + 1)) return false;
        return true;
    };
    for (uint32_t i = 0; i < argc && i < kExecArgvCap; ++i) {
        if (!push_string(argv[i], &argv_va[i])) return 0;
    }
    for (uint32_t i = 0; i < envc && i < kExecEnvpCap; ++i) {
        if (!push_string(envp[i], &envp_va[i])) return 0;
    }
    cursor &= ~uint64_t(15);

    // The aux vector. Pairs of (type, value), AT_NULL last.
    const uint64_t aux[][2] = {
        {kAtPhdr, e->elf_phdr_va},
        {kAtPhent, e->elf_phentsize},
        {kAtPhnum, e->elf_phnum},
        {kAtPagesz, 4096},
        {kAtBase, e->elf_base},
        {kAtFlags, 0},
        {kAtEntry, e->elf_entry},
        {kAtUid, e->uid},
        {kAtEuid, e->euid},
        {kAtGid, e->gid},
        {kAtEgid, e->egid},
        {kAtHwcap, compute_hwcap()},
        // AT_SECURE=1 in a setuid/setgid context (uid!=euid or gid!=egid). musl's
        // libc.secure gates ignoring LD_PRELOAD/LD_LIBRARY_PATH etc. -- without
        // this a setuid-root binary launched by a non-root user would honour an
        // attacker's LD_PRELOAD (classic local privesc). Was absent (always 0).
        {kAtSecure, (e->uid != e->euid || e->gid != e->egid) ? 1u : 0u},
        {kAtRandom, random_va},
        {kAtNull, 0},
    };
    const uint32_t aux_pairs = sizeof(aux) / sizeof(aux[0]);

    // Stack block, low to high: argc, argv[argc] pointers, NULL, envp[envc]
    // pointers, NULL, auxv pairs.
    const uint64_t block_bytes = 8 + (argc + 1) * 8 + (envc + 1) * 8 + aux_pairs * 16;
    uint64_t sp = (cursor - block_bytes) & ~uint64_t(15);

    // Write the random block first (strings already written above).
    if (!pr2_write_user(e, random_va, rnd, 16)) {
        return 0;
    }

    // Now lay down the pointer block at sp.
    uint64_t cur = sp;
    auto put64 = [&](uint64_t value) -> bool {
        const bool ok = pr2_write_user(e, cur, &value, 8);
        cur += 8;
        return ok;
    };
    if (!put64(argc)) return 0;
    for (uint32_t i = 0; i < argc; ++i) {
        if (!put64(argv_va[i])) return 0;
    }
    if (!put64(0)) return 0; // argv terminator
    for (uint32_t i = 0; i < envc; ++i) {
        if (!put64(envp_va[i])) return 0;
    }
    if (!put64(0)) return 0; // envp terminator
    for (uint32_t i = 0; i < aux_pairs; ++i) {
        if (!put64(aux[i][0])) return 0;
        if (!put64(aux[i][1])) return 0;
    }

    // Consume the staging so the next exec on this slot starts clean.
    e->exec_argc = 0;
    e->exec_envc = 0;
    for (uint32_t i = 0; i < kExecArgvCap; ++i) e->exec_argv[i] = nullptr;
    for (uint32_t i = 0; i < kExecEnvpCap; ++i) e->exec_envp[i] = nullptr;
    return sp;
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
    return pr2_prefault_range(e, va, len);
}

// Copy a user C-string into a kernel buffer, prefaulting one page at a time so
// the caller never dereferences an unmapped user page at EL1 (an unhandled data
// abort -> kernel crash). Stops at NUL or cap-1; returns false on a fault before
// NUL (a page the string runs into has no VMA). Mirrors Linux strncpy_from_user.
// dst is always NUL-terminated on a true return.
bool copy_user_cstr(Esper *e, uint64_t va, char *dst, uint32_t cap) {
    if (e == nullptr || va == 0 || dst == nullptr || cap == 0) {
        return false;
    }
    constexpr uint64_t kUserCeiling = 0x8000000000ULL;
    uint64_t mapped_page = ~0ULL;
    for (uint32_t i = 0; i + 1 < cap; ++i) {
        const uint64_t a = va + i;
        if (a >= kUserCeiling) return false;
        const uint64_t pg = a & ~uint64_t(0xFFF);
        if (pg != mapped_page) {
            if (!ensure_user(e, pg, 1)) return false; // prefault this page or fail
            mapped_page = pg;
        }
        const char c = *reinterpret_cast<const char *>(a);
        dst[i] = c;
        if (c == 0) return true;
    }
    dst[cap - 1] = 0; // path longer than cap -> truncate
    return true;
}

// --- TTY / termios (the console line discipline) ---------------------------
// One console, so one termios state. Linux aarch64 struct termios is
// { u32 c_iflag, c_oflag, c_cflag, c_lflag; u8 c_line; u8 c_cc[19]; }. We keep
// a 64-byte blob so TCGETS/TCSETS round-trip whatever the program sets, and
// read the lflag (offset 12) to decide canonical-vs-raw / echo / signals.
constexpr uint32_t kICANON = 0x0002;
constexpr uint32_t kECHO = 0x0008;
constexpr uint32_t kISIG = 0x0001;
// kSigInt (= 2) comes from fortis931.hpp.

uint8_t g_termios[64];
bool g_termios_init = false;

// Scratch buffer for getdents64 (file scope to avoid a function-local static).
// /bin alone already has ~95 entries (busybox applet symlinks); bumped from 64
// after `ls /bin | wc -l` truncated. Each entry is ~104 bytes so 256 ~= 26 KiB.
// PER-CPU: getdents64 fills this then packs it into the user buffer within one
// syscall. EL1 syscalls are never preempted/migrated (esper_preempt bails when
// it interrupts EL1), so this_cpu_id() is stable across fill+pack -- but two
// CPUs running getdents64 concurrently would otherwise clobber a single shared
// buffer (concurrent `ls` in two SSH sessions => corrupted listings). One row
// per CPU makes it race-free with no lock. ~26 KiB * 8 = ~208 KiB bss.
constexpr uint32_t kGetdentsScratchCpus = 8; // >= kMaxCpus (artificial_heaven.hpp)
LateranEntry g_dirents[kGetdentsScratchCpus][2048]; // 256->2048: /var/lib/dpkg/info has 485+ files (base), /usr/bin 293; a 256 cap truncated readdir
// Second per-CPU row used only by overlayfs getdents union: each non-primary
// lowerdir is listed here, then its fresh entries are merged into g_dirents.
// 1024 (< g_dirents' 2048) is generous for an overlay merge dir; a lowerdir with
// more entries has the overflow dropped from the union (never happens for normal
// listings -- this row is untouched unless an overlay is mounted).
constexpr uint32_t kOvlUnionCap = 1024;
LateranEntry g_dirents_ovl[kGetdentsScratchCpus][kOvlUnionCap];

// AT_FDCWD: openat/unlinkat/etc. dirfd value that means "resolve relative
// paths against the caller's cwd". Linux defines it as -100.
constexpr int32_t kAtFdCwd = -100;

// Reusable scratch for path resolution. Two slots so the cwd/relative input
// and the normalized result don't have to share. File-scope (the same reason
// g_dirents is): a freestanding C++ build has no __cxa_guard_* for function
// statics.
char g_path_join[kCwdCap];
char g_path_norm[kCwdCap];

// Resolve `path` against the Esper's cwd (or `dirfd_path` if non-null and the
// caller passed a real dirfd). Writes a normalized absolute path to `out` and
// returns true. Absolute paths get normalized in place; relative paths are
// prepended with the base. The normalizer collapses "//" / "." / ".." per
// POSIX, but does not touch symlinks (none here).
bool resolve_path(Esper *e, const char *dirfd_path, const char *path,
                  char *out, uint32_t cap) {
    if (path == nullptr || cap < 2 || out == nullptr) {
        return false;
    }
    // Stage 1: build a flat "base + / + path" into g_path_join.
    // chroot: absolute paths resolve UNDER e->root_dir (empty == no chroot, so
    // this is identical to before); ".." is floored at root_depth in stage 2 so
    // the jail can't be escaped. Relative paths inherit the prefix through the
    // cwd / dirfd base, both of which are stored as REAL (root-prefixed) paths.
    const char *root = (e != nullptr) ? e->root_dir : "";
    const uint32_t root_floor = (e != nullptr) ? e->root_depth : 0;
    // Tell the ext2 resolver this caller's chroot so absolute symlink targets
    // (e.g. the dpkg /usr/bin/awk -> /etc/alternatives/awk -> /usr/bin/mawk
    // alternatives chain) re-root inside the jail instead of escaping to the
    // real fs root. Refreshed on every path resolution; "" for non-chrooted.
    ext2_set_chroot_prefix(root);
    uint32_t n = 0;
    if (path[0] == '/') {
        // Absolute: ignore the cwd base, but prepend the chroot root (if any).
        uint32_t ri = 0;
        while (root[ri] != 0 && n + 1 < kCwdCap) g_path_join[n++] = root[ri++];
        uint32_t pi = 0;
        while (path[pi] != 0 && n + 1 < kCwdCap) g_path_join[n++] = path[pi++];
        g_path_join[n] = 0;
    } else {
        const char *base = (dirfd_path != nullptr && dirfd_path[0] != 0)
                               ? dirfd_path
                               : (e != nullptr ? e->cwd : "/");
        uint32_t bi = 0;
        while (base[bi] != 0 && n + 1 < kCwdCap) {
            g_path_join[n++] = base[bi++];
        }
        if (n == 0 || g_path_join[n - 1] != '/') {
            if (n + 1 < kCwdCap) g_path_join[n++] = '/';
        }
        uint32_t pi = 0;
        while (path[pi] != 0 && n + 1 < kCwdCap) {
            g_path_join[n++] = path[pi++];
        }
        g_path_join[n] = 0;
    }

    // Stage 2: normalize. Walk components, build a stack of offsets into out
    // so ".." can pop the previous component cheaply. out always begins with
    // exactly one '/'.
    out[0] = '/';
    uint32_t out_n = 1;
    uint32_t starts[kCwdCap / 2];
    uint32_t depth = 0;

    uint32_t i = 0;
    while (g_path_join[i] != 0) {
        while (g_path_join[i] == '/') ++i;
        if (g_path_join[i] == 0) break;
        // [i .. j) is the next component.
        uint32_t j = i;
        while (g_path_join[j] != 0 && g_path_join[j] != '/') ++j;
        const uint32_t clen = j - i;
        const bool is_dot = clen == 1 && g_path_join[i] == '.';
        const bool is_dotdot = clen == 2 && g_path_join[i] == '.' && g_path_join[i + 1] == '.';
        if (is_dot) {
            // no-op
        } else if (is_dotdot) {
            // Floor at root_floor (the chroot root's component count) so ".."
            // can never climb above the jail root. root_floor==0 == no chroot.
            if (depth > root_floor) {
                --depth;
                out_n = starts[depth];
            }
        } else {
            if (out_n + clen + 1 >= cap) return false;
            // Reserve a '/' separator: out always has a trailing slash *between*
            // components. The first component is appended directly after the
            // root '/' (out_n == 1). Subsequent components get their own '/'.
            if (out_n > 1) out[out_n++] = '/';
            starts[depth++] = out_n;
            for (uint32_t k = 0; k < clen; ++k) out[out_n++] = g_path_join[i + k];
        }
        i = j;
    }
    out[out_n] = 0;
    if (out_n == 1) {
        // Root: ensure it's just "/".
        out[0] = '/';
        out[1] = 0;
    }
    return true;
}

// openat-style: pick the right base path for a dirfd. AT_FDCWD or any dirfd
// that isn't a real open dir → use cwd via resolve_path(e, nullptr, ...).
// ---- AF_NETLINK (NETLINK_ROUTE). Minimal responder: a write/sendmsg of an
// RTM_GETLINK request generates an RTM_NEWLINK dump (lo + eth0) + NLMSG_DONE into
// a per-socket buffer the program reads back -- the common "enumerate interfaces"
// path (libnl/iproute2). RTM_GETADDR (lo + eth0 addrs) and RTM_GETROUTE (default
// + subnet route) are served too -- enough for `ip addr` / `ip route`.
struct NetlinkSock { bool used; uint32_t len, off; uint8_t buf[2048]; };
NetlinkSock g_netlink[8] = {};
int netlink_alloc() {
    for (uint32_t i = 0; i < 8; ++i) if (!g_netlink[i].used) { g_netlink[i] = NetlinkSock{}; g_netlink[i].used = true; return static_cast<int>(i); }
    return -1;
}
void netlink_free(int s) { if (s >= 0 && s < 8) g_netlink[s].used = false; }
void nl_w32(uint8_t *b, uint32_t v) { for (int i = 0; i < 4; ++i) b[i] = (v >> (i * 8)) & 0xff; }
void nl_w16(uint8_t *b, uint16_t v) { b[0] = v & 0xff; b[1] = (v >> 8) & 0xff; }
uint32_t nl_r32(const uint8_t *b) { return b[0] | (b[1] << 8) | (b[2] << 16) | (static_cast<uint32_t>(b[3]) << 24); }
uint16_t nl_r16(const uint8_t *b) { return static_cast<uint16_t>(b[0] | (b[1] << 8)); }

// ---- Dynamically-created interfaces (veth), driven by RTM_NEWLINK ----------
// `ip link add <a> type veth peer name <b>` sends one RTM_NEWLINK carrying a
// nested IFLA_LINKINFO{IFLA_INFO_KIND="veth", IFLA_INFO_DATA{VETH_INFO_PEER{...}}}.
// We model the two ends as name-keyed NetIf entries (block-4 control plane on top
// of antenna.cpp's IP-keyed veth routing, which the later RTM_NEWADDR/SETLINK wire
// up). lo(1)/eth0(2) stay synthetic in the dumps; created ifindexes start at 3.
struct NetIf {
    char name[16];
    uint32_t ifindex;
    int net_ns;      // 0 = host ns
    uint8_t ip[4];
    bool has_ip;
    int peer;        // index into g_netif of the veth peer, or -1
    bool up;
    bool wired;      // antenna_veth_connect already called for this pair
    bool used;
};
NetIf g_netif[16] = {};
uint32_t g_next_ifindex = 3;

int netif_alloc() {
    // Reserve the slot (used=true) before returning so a second alloc for the same
    // pair doesn't hand back the same index.
    for (uint32_t i = 0; i < 16; ++i) if (!g_netif[i].used) { g_netif[i] = NetIf{}; g_netif[i].used = true; return static_cast<int>(i); }
    return -1;
}
// Find a type-`type` attribute within a [attrs, attrs+len) rtattr stream. Returns
// its payload (and *plen) or nullptr. rtattr = {u16 len, u16 type, payload}, the
// len covers the 4-byte header, and each entry is 4-byte aligned.
const uint8_t *nl_find_attr(const uint8_t *attrs, uint32_t len, uint16_t type, uint32_t *plen) {
    uint32_t off = 0;
    while (off + 4 <= len) {
        const uint16_t alen = nl_r16(attrs + off);
        const uint16_t atype = nl_r16(attrs + off + 2);
        if (alen < 4 || off + alen > len) break;
        if (atype == type) { *plen = alen - 4u; return attrs + off + 4; }
        off += (alen + 3u) & ~3u;
    }
    return nullptr;
}
void netif_name_copy(char *dst, const uint8_t *src, uint32_t n) {
    if (n > 15) n = 15;
    uint32_t k = 0;
    for (; k < n && src[k] != 0; ++k) dst[k] = static_cast<char>(src[k]);
    dst[k] = 0;
}
// Handle an RTM_NEWLINK create for a veth pair. `data` is the whole netlink msg
// (nlmsghdr(16) + ifinfomsg(16) + attrs). Creates two paired NetIf entries in the
// host ns with no IP yet (RTM_NEWADDR/RTM_SETLINK fill those in). Returns 0 on
// success, a negative errno on malformed / non-veth / table-full.
int netlink_do_newlink(const uint8_t *data, uint32_t len) {
    if (len < 32) return -22; // -EINVAL
    const uint8_t *attrs = data + 32;
    const uint32_t attrs_len = len - 32;
    uint32_t nlen = 0;
    const uint8_t *ifname = nl_find_attr(attrs, attrs_len, 3 /*IFLA_IFNAME*/, &nlen);
    uint32_t li_len = 0;
    const uint8_t *linkinfo = nl_find_attr(attrs, attrs_len, 18 /*IFLA_LINKINFO*/, &li_len);
    if (ifname == nullptr || linkinfo == nullptr) return -22;
    uint32_t kind_len = 0;
    const uint8_t *kind = nl_find_attr(linkinfo, li_len, 1 /*IFLA_INFO_KIND*/, &kind_len);
    if (kind == nullptr || kind_len < 4 ||
        !(kind[0] == 'v' && kind[1] == 'e' && kind[2] == 't' && kind[3] == 'h'))
        return -95; // -EOPNOTSUPP: only veth is supported here
    // Peer name from IFLA_INFO_DATA -> VETH_INFO_PEER{ifinfomsg + IFLA_IFNAME}.
    // Default to "<name>p" if the peer name attr is absent (ip always sends it).
    const uint8_t *peer_name = nullptr; uint32_t peer_nlen = 0;
    uint32_t data_len = 0;
    const uint8_t *info_data = nl_find_attr(linkinfo, li_len, 2 /*IFLA_INFO_DATA*/, &data_len);
    if (info_data != nullptr) {
        uint32_t peer_len = 0;
        const uint8_t *peer = nl_find_attr(info_data, data_len, 1 /*VETH_INFO_PEER*/, &peer_len);
        if (peer != nullptr && peer_len >= 16)
            peer_name = nl_find_attr(peer + 16, peer_len - 16, 3 /*IFLA_IFNAME*/, &peer_nlen);
    }
    const int a = netif_alloc();
    const int b = netif_alloc();
    if (a < 0 || b < 0) { if (a >= 0) g_netif[a].used = false; if (b >= 0) g_netif[b].used = false; return -28; } // -ENOSPC
    g_netif[a].net_ns = 0; g_netif[a].peer = b; g_netif[a].ifindex = g_next_ifindex++;
    g_netif[b].net_ns = 0; g_netif[b].peer = a; g_netif[b].ifindex = g_next_ifindex++;
    netif_name_copy(g_netif[a].name, ifname, nlen);
    if (peer_name != nullptr) netif_name_copy(g_netif[b].name, peer_name, peer_nlen);
    else { netif_name_copy(g_netif[b].name, ifname, nlen); uint32_t k = 0; while (g_netif[b].name[k]) ++k; if (k < 15) { g_netif[b].name[k] = 'p'; g_netif[b].name[k + 1] = 0; } }
    return 0;
}

int netif_by_index(uint32_t ifindex) {
    for (uint32_t i = 0; i < 16; ++i) if (g_netif[i].used && g_netif[i].ifindex == ifindex) return static_cast<int>(i);
    return -1;
}
// Resolve a pid to its net_ns (RTM_SETLINK's IFLA_NET_NS_PID move). -1 if no such pid.
int netif_pid_net_ns(uint32_t pid) {
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        Esper *e = esper_at(i);
        if (e != nullptr && e->state != EsperState::free && static_cast<uint32_t>(e->pid) == pid) return e->net_ns;
    }
    return -1;
}
// Once a veth pair is fully configured -- both ends have an IP, one end sits in the
// host ns (0) and the other in a container ns, and both are UP -- wire it into
// antenna.cpp's IP-keyed veth routing (the data plane vethpair/vethtcp already
// exercise). Idempotent (the `wired` flag guards against re-wiring).
void netif_try_wire(int idx) {
    if (idx < 0 || idx >= 16 || !g_netif[idx].used) return;
    const int p = g_netif[idx].peer;
    if (p < 0 || p >= 16 || !g_netif[p].used) return;
    NetIf &a = g_netif[idx]; NetIf &b = g_netif[p];
    if (a.wired || b.wired) return;
    if (!a.has_ip || !b.has_ip || !a.up || !b.up) return;
    NetIf *host = nullptr, *child = nullptr;
    if (a.net_ns == 0 && b.net_ns != 0) { host = &a; child = &b; }
    else if (b.net_ns == 0 && a.net_ns != 0) { host = &b; child = &a; }
    else return;
    if (antenna_veth_connect(host->ip, child->net_ns, child->ip)) { a.wired = true; b.wired = true; }
}
// RTM_SETLINK / modify (also RTM_NEWLINK with a non-zero ifi_index): move an
// interface to a netns (IFLA_NET_NS_PID) and/or set its UP flag.
int netlink_do_setlink(const uint8_t *data, uint32_t len, uint32_t ifindex) {
    if (len < 32) return -22;
    const uint32_t ifi_flags = nl_r32(data + 24);
    const uint32_t ifi_change = nl_r32(data + 28);
    const int ni = netif_by_index(ifindex);
    if (ni < 0) return -19; // -ENODEV
    const uint8_t *attrs = data + 32;
    const uint32_t attrs_len = len - 32;
    uint32_t plen = 0;
    const uint8_t *nspid = nl_find_attr(attrs, attrs_len, 19 /*IFLA_NET_NS_PID*/, &plen);
    if (nspid != nullptr && plen >= 4) {
        const int ns = netif_pid_net_ns(nl_r32(nspid));
        if (ns >= 0) g_netif[ni].net_ns = ns;
    }
    // IFLA_NET_NS_FD (attr 28): move the interface into the netns referenced by an
    // open nsfd (/proc/<pid>/ns/net). iproute2 `ip link set <if> netns <name>` and
    // container runtimes (runc/docker) pass the target netns as an fd, not a pid.
    // The nsfd already carries the target net_ns id (sock_idx) + kind (pipe_idx==1
    // for net), captured at open time -- the same fields setns(2) consumes.
    uint32_t flen = 0;
    const uint8_t *nsfd = nl_find_attr(attrs, attrs_len, 28 /*IFLA_NET_NS_FD*/, &flen);
    if (nsfd != nullptr && flen >= 4) {
        const int32_t fd = static_cast<int32_t>(nl_r32(nsfd));
        Esper *me = cur_esper();
        if (me == nullptr || fd < 0 || static_cast<uint32_t>(fd) >= kMaxFds ||
            me->fds[fd].kind != FdKind::nsfd)
            return -9;                        // -EBADF: not an open namespace fd
        if (me->fds[fd].pipe_idx != 1 /*net*/)
            return -22;                       // -EINVAL: a uts nsfd, not a net one
        g_netif[ni].net_ns = me->fds[fd].sock_idx; // the captured target net_ns id
    }
    if (ifi_change & 1u /*IFF_UP*/) g_netif[ni].up = (ifi_flags & 1u) != 0;
    netif_try_wire(ni);
    return 0;
}
// RTM_NEWADDR: assign an IPv4 address to an interface (by ifa_index).
int netlink_do_newaddr(const uint8_t *data, uint32_t len) {
    if (len < 24) return -22; // nlmsghdr(16) + ifaddrmsg(8)
    const uint32_t ifindex = nl_r32(data + 20);
    const uint8_t *attrs = data + 24;
    const uint32_t attrs_len = len - 24;
    uint32_t alen = 0;
    const uint8_t *addr = nl_find_attr(attrs, attrs_len, 2 /*IFA_LOCAL*/, &alen);
    if (addr == nullptr) addr = nl_find_attr(attrs, attrs_len, 1 /*IFA_ADDRESS*/, &alen);
    if (addr == nullptr || alen < 4) return -22;
    const int ni = netif_by_index(ifindex);
    if (ni < 0) return -19;
    for (int k = 0; k < 4; ++k) g_netif[ni].ip[k] = addr[k];
    g_netif[ni].has_ip = true;
    netif_try_wire(ni);
    return 0;
}
// Dispatch an RTM_NEWLINK: ifi_index 0 + veth LINKINFO = create; else a modify.
int netlink_do_link(const uint8_t *data, uint32_t len) {
    const uint32_t ifindex = (len >= 24) ? nl_r32(data + 20) : 0;
    if (ifindex == 0) return netlink_do_newlink(data, len);
    return netlink_do_setlink(data, len, ifindex);
}
// RTM_DELLINK (`ip link del`): remove an interface and its veth peer, unwire the
// routing, and reclaim both g_netif slots.
int netlink_do_dellink(const uint8_t *data, uint32_t len) {
    if (len < 24) return -22;
    const int ni = netif_by_index(nl_r32(data + 20));
    if (ni < 0) return -19; // -ENODEV
    const int p = g_netif[ni].peer;
    if (g_netif[ni].wired) antenna_veth_disconnect(g_netif[ni].ip); // frees both g_veth slots
    if (p >= 0 && p < 16) g_netif[p].used = false;
    g_netif[ni].used = false;
    return 0;
}

uint32_t netlink_build_getlink(uint8_t *buf, uint32_t cap, uint32_t seq) {
    uint32_t o = 0;
    // Emit one RTM_NEWLINK message for interface (name,type,index,flags).
    auto emit_link = [&](const char *name, uint16_t iftype, uint32_t index, uint32_t flags) {
        uint32_t nl = 0; while (name[nl]) ++nl;
        const uint32_t rta_len = 4 + nl + 1, rta_pad = (rta_len + 3) & ~3u;
        const uint32_t msglen = 16 + 16 + rta_pad;
        if (o + msglen > cap) return;
        uint8_t *m = buf + o;
        nl_w32(m + 0, msglen); nl_w16(m + 4, 16); nl_w16(m + 6, 2); nl_w32(m + 8, seq); nl_w32(m + 12, 0); // nlmsghdr (RTM_NEWLINK, MULTI)
        m[16] = 0; m[17] = 0; nl_w16(m + 18, iftype); nl_w32(m + 20, index); nl_w32(m + 24, flags); nl_w32(m + 28, 0); // ifinfomsg
        uint8_t *a = m + 32;
        nl_w16(a + 0, static_cast<uint16_t>(rta_len)); nl_w16(a + 2, 3); // IFLA_IFNAME
        for (uint32_t k = 0; k < nl; ++k) a[4 + k] = static_cast<uint8_t>(name[k]);
        for (uint32_t k = rta_len; k < rta_pad; ++k) a[k] = 0;
        o += msglen;
    };
    emit_link("lo", 772, 1, 1u | 8u | 64u);
    emit_link("eth0", 1, 2, 1u | 2u | 64u);
    // Dynamically-created veth interfaces (only those in the host ns show in a
    // host-ns `ip link` dump; ARPHRD_ETHER=1, IFF_BROADCAST|MULTICAST, UP if set).
    for (uint32_t i = 0; i < 16; ++i) {
        if (!g_netif[i].used || g_netif[i].net_ns != 0) continue;
        const uint32_t fl = 2u | 16u | (g_netif[i].up ? 1u : 0u); // BROADCAST|MULTICAST[|UP]
        emit_link(g_netif[i].name, 1, g_netif[i].ifindex, fl);
    }
    if (o + 20 <= cap) { // NLMSG_DONE
        uint8_t *m = buf + o;
        nl_w32(m + 0, 20); nl_w16(m + 4, 3); nl_w16(m + 6, 2); nl_w32(m + 8, seq); nl_w32(m + 12, 0); nl_w32(m + 16, 0);
        o += 20;
    }
    return o;
}
// RTM_GETADDR -> RTM_NEWADDR dump: lo (127.0.0.1/8, scope host) + eth0 (the
// current IPv4/24, scope universe) when DHCP has assigned one. Each message is
// nlmsghdr(16) + ifaddrmsg(8) + IFA_ADDRESS(8) + IFA_LOCAL(8) = 40 bytes. This is
// what `ip addr` reads after its RTM_GETLINK pass; without it `ip addr` shows the
// interfaces but no addresses.
uint32_t netlink_build_getaddr(uint8_t *buf, uint32_t cap, uint32_t seq) {
    struct AddrDef { uint8_t prefixlen, scope; uint32_t index; uint8_t ip[4]; };
    AddrDef addrs[8]; // lo + eth0 + up to 6 veth addresses
    uint32_t n_addr = 0;
    addrs[n_addr++] = AddrDef{ 8, 254 /*RT_SCOPE_HOST*/, 1, {127, 0, 0, 1} }; // lo
    uint8_t eth_ip[4] = {};
    if (drivers::misaka_mail_get_ip(eth_ip)) {
        addrs[n_addr++] = AddrDef{ 24, 0 /*RT_SCOPE_UNIVERSE*/, 2,
                                   {eth_ip[0], eth_ip[1], eth_ip[2], eth_ip[3]} }; // eth0
    }
    // Dynamically-created veth interfaces (host ns) with an assigned IP, so
    // `ip addr show` lists their addresses alongside lo/eth0.
    for (uint32_t i = 0; i < 16 && n_addr < 8; ++i) {
        if (!g_netif[i].used || g_netif[i].net_ns != 0 || !g_netif[i].has_ip) continue;
        addrs[n_addr++] = AddrDef{ 24, 0 /*UNIVERSE*/, g_netif[i].ifindex,
                                   {g_netif[i].ip[0], g_netif[i].ip[1], g_netif[i].ip[2], g_netif[i].ip[3]} };
    }
    uint32_t o = 0;
    for (uint32_t i = 0; i < n_addr; ++i) {
        const uint32_t msglen = 16 + 8 + 8 + 8;
        if (o + msglen > cap) break;
        uint8_t *m = buf + o;
        nl_w32(m + 0, msglen); nl_w16(m + 4, 20 /*RTM_NEWADDR*/); nl_w16(m + 6, 2 /*NLM_F_MULTI*/);
        nl_w32(m + 8, seq); nl_w32(m + 12, 0); // nlmsghdr
        m[16] = 2 /*AF_INET*/; m[17] = addrs[i].prefixlen; m[18] = 0 /*flags*/; m[19] = addrs[i].scope;
        nl_w32(m + 20, addrs[i].index); // ifaddrmsg
        uint8_t *a = m + 24;
        nl_w16(a + 0, 8); nl_w16(a + 2, 1 /*IFA_ADDRESS*/); for (int k = 0; k < 4; ++k) a[4 + k] = addrs[i].ip[k];
        nl_w16(a + 8, 8); nl_w16(a + 10, 2 /*IFA_LOCAL*/); for (int k = 0; k < 4; ++k) a[12 + k] = addrs[i].ip[k];
        o += msglen;
    }
    if (o + 20 <= cap) { // NLMSG_DONE
        uint8_t *m = buf + o;
        nl_w32(m + 0, 20); nl_w16(m + 4, 3); nl_w16(m + 6, 2); nl_w32(m + 8, seq); nl_w32(m + 12, 0); nl_w32(m + 16, 0);
        o += 20;
    }
    return o;
}
// RTM_GETROUTE -> RTM_NEWROUTE dump: the default route (0/0 via the gateway, dev
// eth0) plus the eth0 on-link subnet route (/24), when DHCP has an address. This
// is what `ip route` reads. Each msg = nlmsghdr(16) + rtmsg(12) + two rtattrs(8).
uint32_t netlink_build_getroute(uint8_t *buf, uint32_t cap, uint32_t seq) {
    uint8_t ip[4] = {};
    const bool have = drivers::misaka_mail_get_ip(ip);
    uint32_t o = 0;
    auto emit = [&](uint8_t dst_len, uint8_t scope, bool with_dst, const uint8_t d[4],
                    bool with_gw, const uint8_t gw[4]) {
        const uint32_t msglen = 16 + 12 + (with_dst ? 8u : 0u) + (with_gw ? 8u : 0u) + 8u /*OIF*/;
        if (o + msglen > cap) return;
        uint8_t *m = buf + o;
        nl_w32(m + 0, msglen); nl_w16(m + 4, 24 /*RTM_NEWROUTE*/); nl_w16(m + 6, 2 /*NLM_F_MULTI*/);
        nl_w32(m + 8, seq); nl_w32(m + 12, 0); // nlmsghdr
        m[16] = 2 /*AF_INET*/; m[17] = dst_len; m[18] = 0; m[19] = 0; // family,dst_len,src_len,tos
        m[20] = 254 /*RT_TABLE_MAIN*/; m[21] = 3 /*RTPROT_BOOT*/; m[22] = scope; m[23] = 1 /*RTN_UNICAST*/;
        nl_w32(m + 24, 0); // rtm_flags
        uint8_t *a = m + 28;
        if (with_dst) { nl_w16(a, 8); nl_w16(a + 2, 1 /*RTA_DST*/); for (int k = 0; k < 4; ++k) a[4 + k] = d[k]; a += 8; }
        if (with_gw)  { nl_w16(a, 8); nl_w16(a + 2, 5 /*RTA_GATEWAY*/); for (int k = 0; k < 4; ++k) a[4 + k] = gw[k]; a += 8; }
        nl_w16(a, 8); nl_w16(a + 2, 4 /*RTA_OIF*/); nl_w32(a + 4, 2 /*eth0 index*/);
        o += msglen;
    };
    if (have) {
        const uint8_t gw[4] = {ip[0], ip[1], ip[2], 1};        // x.y.z.1 (misaka gateway)
        const uint8_t net[4] = {ip[0], ip[1], ip[2], 0};       // x.y.z.0/24
        emit(0, 0 /*UNIVERSE*/, false, nullptr, true, gw);     // default via gw
        emit(24, 253 /*RT_SCOPE_LINK*/, true, net, false, nullptr); // subnet on-link
    }
    if (o + 20 <= cap) { // NLMSG_DONE
        uint8_t *m = buf + o;
        nl_w32(m + 0, 20); nl_w16(m + 4, 3); nl_w16(m + 6, 2); nl_w32(m + 8, seq); nl_w32(m + 12, 0); nl_w32(m + 16, 0);
        o += 20;
    }
    return o;
}
int64_t netlink_send(int slot, const uint8_t *data, uint32_t len) {
    if (slot < 0 || slot >= 8 || !g_netlink[slot].used) return -9;
    NetlinkSock &s = g_netlink[slot];
    const uint16_t type = (len >= 6) ? nl_r16(data + 4) : 0;
    const uint32_t seq = (len >= 12) ? nl_r32(data + 8) : 0;
    if (type == 18 /*RTM_GETLINK*/) s.len = netlink_build_getlink(s.buf, sizeof(s.buf), seq);
    else if (type == 22 /*RTM_GETADDR*/) s.len = netlink_build_getaddr(s.buf, sizeof(s.buf), seq);
    else if (type == 26 /*RTM_GETROUTE*/) s.len = netlink_build_getroute(s.buf, sizeof(s.buf), seq);
    else if (type == 16 /*RTM_NEWLINK*/ || type == 17 /*RTM_DELLINK*/ ||
             type == 19 /*RTM_SETLINK*/ || type == 20 /*RTM_NEWADDR*/) {
        // `ip link add/del/set` and `ip addr add` requests. Reply with an
        // NLMSG_ERROR ack carrying the result (0 = success) + echoed request header.
        int rc;
        if (type == 20) rc = netlink_do_newaddr(data, len);
        else if (type == 19) rc = netlink_do_setlink(data, len, (len >= 24) ? nl_r32(data + 20) : 0);
        else if (type == 17) rc = netlink_do_dellink(data, len);
        else rc = netlink_do_link(data, len);
        uint8_t *m = s.buf;
        nl_w32(m + 0, 36); nl_w16(m + 4, 2 /*NLMSG_ERROR*/); nl_w16(m + 6, 0);
        nl_w32(m + 8, seq); nl_w32(m + 12, 0);
        nl_w32(m + 16, static_cast<uint32_t>(rc)); // error: 0 ack, else -errno
        for (uint32_t k = 0; k < 16 && k < len; ++k) m[20 + k] = data[k];
        s.len = 36;
    }
    else { uint8_t *m = s.buf; nl_w32(m + 0, 20); nl_w16(m + 4, 3); nl_w16(m + 6, 0); nl_w32(m + 8, seq); nl_w32(m + 12, 0); nl_w32(m + 16, 0); s.len = 20; }
    s.off = 0;
    return len;
}
int64_t netlink_recv(int slot, uint8_t *out, uint32_t cap) {
    if (slot < 0 || slot >= 8 || !g_netlink[slot].used) return -9;
    NetlinkSock &s = g_netlink[slot];
    const uint32_t avail = (s.len > s.off) ? (s.len - s.off) : 0;
    const uint32_t n = (avail < cap) ? avail : cap;
    for (uint32_t k = 0; k < n; ++k) out[k] = s.buf[s.off + k];
    s.off += n;
    return static_cast<int64_t>(n);
}

// ---- Native IPv6 loopback (真原生 v6 milestone 1) --------------------------
// The existing AF_INET6 path collapses every v6 address to a v4 one (::1->127.x,
// ::ffff:a.b.c.d/low-32 otherwise) and routes over the v4 Antenna. That works for
// dual-stack apps talking to v4 hosts but LOSES the full 16-byte address -- two
// distinct v6 addresses sharing low bytes collide, and recvfrom reports a v4-mapped
// source. This adds a small NATIVE v6 loopback: a socket bound to a real v6 address
// (a6[0] != 0, i.e. fe80::/fec0::/fd00:: -- NOT ::1 or ::ffff:) registers its FULL
// address; a native-v6 sendto to such an address is delivered locally by full
// address, and recvfrom returns the true 16-byte source. Purely additive: ::1 and
// ::ffff: still take the v4 path unchanged, and non-v6 traffic never touches this.
bool v6_is_native(const uint8_t a6[16]) { return a6[0] != 0; }
bool v6_eq(const uint8_t a[16], const uint8_t b[16]) { for (int i = 0; i < 16; ++i) if (a[i] != b[i]) return false; return true; }
struct V6Dgram { bool used; uint8_t src[16]; uint16_t sport; uint32_t len; uint8_t data[512]; };
struct V6Sock {
    bool used; int sock_slot; uint8_t addr[16]; uint16_t port; V6Dgram rx[4];
    bool listening; int backlog[8]; int nback; // native-v6 TCP loopback accept queue (M2)
};
V6Sock g_v6socks[16] = {};
int v6_find_bound(const uint8_t addr[16], uint16_t port) {
    for (uint32_t i = 0; i < 16; ++i)
        if (g_v6socks[i].used && g_v6socks[i].port == port && v6_eq(g_v6socks[i].addr, addr)) return static_cast<int>(i);
    return -1;
}
int v6_entry_for_slot(int sock_slot) {
    for (uint32_t i = 0; i < 16; ++i) if (g_v6socks[i].used && g_v6socks[i].sock_slot == sock_slot) return static_cast<int>(i);
    return -1;
}
// Register a v6 socket's full bound address. Reuses an existing entry for the slot.
void v6_bind(int sock_slot, const uint8_t addr[16], uint16_t port) {
    int e = v6_entry_for_slot(sock_slot);
    if (e < 0) { for (uint32_t i = 0; i < 16; ++i) if (!g_v6socks[i].used) { e = static_cast<int>(i); break; } }
    if (e < 0) return;
    g_v6socks[e] = V6Sock{}; g_v6socks[e].used = true; g_v6socks[e].sock_slot = sock_slot;
    for (int i = 0; i < 16; ++i) g_v6socks[e].addr[i] = addr[i];
    g_v6socks[e].port = port;
}
void v6_release_slot(int sock_slot) { int e = v6_entry_for_slot(sock_slot); if (e >= 0) g_v6socks[e].used = false; }

// Forward decl: native v6 TCP wire-format round-trip (defined with the UDP wire
// stack below). v6stream_write routes every byte through it so a native-v6 TCP
// write goes over a REAL IPv6+TCP encode/decode/checksum, mirroring v6 UDP M2b.
bool v6_tcp_roundtrip(const uint8_t src[16], const uint8_t dst[16],
                      uint16_t sport, uint16_t dport,
                      const uint8_t *payload, uint32_t plen,
                      uint8_t *out_payload, uint32_t *out_plen);

// ---- native IPv6 TCP loopback (M2) ------------------------------------------
// A connected pair of byte streams keyed by the FULL 16-byte v6 address, kept
// entirely separate from the v4 antenna (FdKind::v6_stream) so v4/apt/SSH TCP is
// byte-identical. The g_v6streams array INDEX is the endpoint's identity: an fd's
// sock_idx holds it directly, and the same value is the ipc wake/park key. Each
// endpoint's rbuf holds bytes the PEER wrote; write pushes into the peer's rbuf
// and wakes it, read drains this endpoint's rbuf.
struct V6Stream {
    bool used;
    int peer;         // the other endpoint's index (-1 once the peer closed)
    uint8_t laddr[16]; uint16_t lport; // this endpoint's local v6 address (peer's getpeername)
    uint8_t rbuf[4096]; uint32_t rhead, rtail; // ring of bytes readable here
    bool eof;         // peer closed -> read returns 0 once rbuf drains
};
V6Stream g_v6streams[16] = {};
int v6stream_alloc() { for (uint32_t i = 0; i < 16; ++i) if (!g_v6streams[i].used) { g_v6streams[i] = V6Stream{}; g_v6streams[i].used = true; g_v6streams[i].peer = -1; return static_cast<int>(i); } return -1; }
bool v6stream_valid(int i) { return i >= 0 && i < 16 && g_v6streams[i].used; }
bool v6stream_readable(int i) { return v6stream_valid(i) && ((g_v6streams[i].rtail - g_v6streams[i].rhead) > 0 || g_v6streams[i].eof); }
// Push bytes into the PEER's rbuf and wake it; returns bytes accepted. Each
// chunk is carried through a REAL IPv6+TCP wire frame (v6_tcp_roundtrip: build
// the segment, parse it back, verify the TCP checksum) and the DECODED bytes are
// what get delivered -- so a wire encode/decode/checksum bug corrupts the stream
// and the byte-exact test (v6tcpw) catches it. Mirrors v6 UDP M2b. On the
// (deterministic, should-never-happen) round-trip miss it falls back to the raw
// bytes, so the loopback data path is never regressed.
int64_t v6stream_write(int i, const uint8_t *buf, uint32_t len) {
    if (!v6stream_valid(i)) return -9;
    const int p = g_v6streams[i].peer;
    if (p < 0 || !g_v6streams[p].used) return -32; // -EPIPE: peer closed
    V6Stream &st = g_v6streams[i];
    V6Stream &ps = g_v6streams[p];
    uint32_t wrote = 0;
    uint8_t dec[1024];
    while (wrote < len && (ps.rtail - ps.rhead) < sizeof ps.rbuf) {
        uint32_t space = static_cast<uint32_t>(sizeof ps.rbuf - (ps.rtail - ps.rhead));
        uint32_t chunk = len - wrote;
        if (chunk > 1024) chunk = 1024;
        if (chunk > space) chunk = space; // space >= 1 (while-guard); chunk >= 1
        uint32_t dplen = 0;
        const uint8_t *out = buf + wrote; // fallback: raw bytes
        if (v6_tcp_roundtrip(st.laddr, ps.laddr, st.lport, ps.lport,
                             buf + wrote, chunk, dec, &dplen) && dplen == chunk) {
            out = dec; // bytes that survived the real v6+TCP wire encode/decode
        }
        for (uint32_t k = 0; k < chunk; ++k) {
            ps.rbuf[ps.rtail % sizeof ps.rbuf] = out[k];
            ps.rtail++;
        }
        wrote += chunk;
    }
    if (wrote > 0) linux_ipc_wake(Esper::IpcWaitKind::AntennaRecv, p);
    return wrote > 0 ? static_cast<int64_t>(wrote) : (len == 0 ? 0 : -11 /*EAGAIN: full*/);
}
// Drain up to `cap` bytes from this endpoint's rbuf. peer_gone set at EOF.
int64_t v6stream_read(int i, uint8_t *buf, uint32_t cap, bool *peer_gone) {
    if (!v6stream_valid(i)) return -9;
    V6Stream &st = g_v6streams[i];
    uint32_t got = 0;
    while (got < cap && (st.rtail - st.rhead) > 0) {
        buf[got++] = st.rbuf[st.rhead % sizeof st.rbuf];
        st.rhead++;
    }
    if (got > 0) return static_cast<int64_t>(got);
    if (st.eof || st.peer < 0) { if (peer_gone) *peer_gone = true; return 0; }
    return -11; // -EAGAIN (caller parks)
}
void v6stream_close(int i) {
    if (!v6stream_valid(i)) return;
    const int p = g_v6streams[i].peer;
    if (p >= 0 && g_v6streams[p].used) {
        g_v6streams[p].eof = true;   // tell the peer we're gone
        g_v6streams[p].peer = -1;
        linux_ipc_wake(Esper::IpcWaitKind::AntennaRecv, p);
    }
    g_v6streams[i].used = false;
}
// The listening native-v6 socket bound to (addr,port), or -1.
int v6_find_listening(const uint8_t addr[16], uint16_t port) {
    for (uint32_t i = 0; i < 16; ++i)
        if (g_v6socks[i].used && g_v6socks[i].listening &&
            g_v6socks[i].port == port && v6_eq(g_v6socks[i].addr, addr)) return static_cast<int>(i);
    return -1;
}

// ---- native IPv6 UDP wire-format packet stack (M2) --------------------------
// The real encode/decode + checksum, exercised on every native-v6 datagram via
// internal loopback (build a genuine IPv6+UDP frame, parse it back, verify the
// UDP checksum, deliver the DECODED fields). This proves the wire format is
// correct end-to-end without needing an external v6 peer; only the SLIRP
// transport (handing the built frame to the NIC) is left for external interop.
// UDP-over-IPv6 checksum: RFC 2460 pseudo-header (src16 + dst16 + upper-len32 +
// zero24 + nexthdr8) + the UDP header (checksum field 0) + payload.
uint16_t v6_udp_checksum(const uint8_t src[16], const uint8_t dst[16],
                         uint16_t sport, uint16_t dport,
                         const uint8_t *payload, uint32_t plen) {
    uint32_t sum = 0;
    const uint32_t ulen = 8 + plen;
    for (int i = 0; i < 16; i += 2) sum += static_cast<uint32_t>((src[i] << 8) | src[i + 1]);
    for (int i = 0; i < 16; i += 2) sum += static_cast<uint32_t>((dst[i] << 8) | dst[i + 1]);
    sum += (ulen >> 16) & 0xffff; sum += ulen & 0xffff;
    sum += 17; // next header = UDP
    sum += sport; sum += dport; sum += ulen & 0xffff; // UDP hdr (checksum field = 0)
    uint32_t i = 0;
    for (; i + 1 < plen; i += 2) sum += static_cast<uint32_t>((payload[i] << 8) | payload[i + 1]);
    if (i < plen) sum += static_cast<uint32_t>(payload[i] << 8); // odd trailing byte
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    const uint16_t cs = static_cast<uint16_t>(~sum & 0xffff);
    return cs == 0 ? 0xffff : cs; // 0 means "no checksum"; send all-ones instead
}
// Build an IPv6+UDP frame, then parse it back verifying version(6)/next-header
// (17)/lengths/checksum, returning the decoded fields. false = the round-trip
// didn't validate (a build/checksum/parse bug), so the datagram is dropped.
bool v6_udp_roundtrip(const uint8_t src[16], const uint8_t dst[16],
                      uint16_t sport, uint16_t dport,
                      const uint8_t *payload, uint32_t plen,
                      uint8_t out_src[16], uint8_t out_dst[16],
                      uint16_t *out_sport, uint16_t *out_dport,
                      uint8_t *out_payload, uint32_t *out_plen) {
    if (plen > 1024) return false;
    uint8_t pkt[40 + 8 + 1024];
    const uint16_t ulen = static_cast<uint16_t>(8 + plen);
    pkt[0] = 0x60; pkt[1] = 0; pkt[2] = 0; pkt[3] = 0; // v6, TC 0, flow 0
    pkt[4] = static_cast<uint8_t>(ulen >> 8); pkt[5] = static_cast<uint8_t>(ulen & 0xff);
    pkt[6] = 17; pkt[7] = 64; // next header UDP, hop limit 64
    for (int i = 0; i < 16; ++i) pkt[8 + i] = src[i];
    for (int i = 0; i < 16; ++i) pkt[24 + i] = dst[i];
    pkt[40] = static_cast<uint8_t>(sport >> 8); pkt[41] = static_cast<uint8_t>(sport & 0xff);
    pkt[42] = static_cast<uint8_t>(dport >> 8); pkt[43] = static_cast<uint8_t>(dport & 0xff);
    pkt[44] = static_cast<uint8_t>(ulen >> 8);  pkt[45] = static_cast<uint8_t>(ulen & 0xff);
    pkt[46] = 0; pkt[47] = 0;
    for (uint32_t i = 0; i < plen; ++i) pkt[48 + i] = payload[i];
    const uint16_t cs = v6_udp_checksum(src, dst, sport, dport, payload, plen);
    pkt[46] = static_cast<uint8_t>(cs >> 8); pkt[47] = static_cast<uint8_t>(cs & 0xff);
    // ---- decode ----
    if ((pkt[0] >> 4) != 6 || pkt[6] != 17) return false;
    if (static_cast<uint16_t>((pkt[4] << 8) | pkt[5]) != ulen) return false;
    for (int i = 0; i < 16; ++i) out_src[i] = pkt[8 + i];
    for (int i = 0; i < 16; ++i) out_dst[i] = pkt[24 + i];
    *out_sport = static_cast<uint16_t>((pkt[40] << 8) | pkt[41]);
    *out_dport = static_cast<uint16_t>((pkt[42] << 8) | pkt[43]);
    const uint16_t ulen_hdr = static_cast<uint16_t>((pkt[44] << 8) | pkt[45]);
    if (ulen_hdr < 8 || static_cast<uint32_t>(ulen_hdr - 8) != plen) return false;
    const uint16_t got = static_cast<uint16_t>((pkt[46] << 8) | pkt[47]);
    pkt[46] = 0; pkt[47] = 0;
    if (got != v6_udp_checksum(out_src, out_dst, *out_sport, *out_dport, pkt + 48, plen)) return false;
    *out_plen = plen;
    for (uint32_t i = 0; i < plen; ++i) out_payload[i] = pkt[48 + i];
    return true;
}
// TCP-over-IPv6 checksum: RFC 2460 pseudo-header (src16 + dst16 + tcp-len32 +
// zero24 + nexthdr8=6) + the TCP segment (header+payload) with its checksum
// field (seg[16..17]) already zeroed. Same folding as v6_udp_checksum.
uint16_t v6_tcp_checksum(const uint8_t src[16], const uint8_t dst[16],
                         const uint8_t *seg, uint32_t seglen) {
    uint32_t sum = 0;
    for (int i = 0; i < 16; i += 2) sum += static_cast<uint32_t>((src[i] << 8) | src[i + 1]);
    for (int i = 0; i < 16; i += 2) sum += static_cast<uint32_t>((dst[i] << 8) | dst[i + 1]);
    sum += (seglen >> 16) & 0xffff; sum += seglen & 0xffff; // TCP length (pseudo-header)
    sum += 6; // next header = TCP
    uint32_t i = 0;
    for (; i + 1 < seglen; i += 2) sum += static_cast<uint32_t>((seg[i] << 8) | seg[i + 1]);
    if (i < seglen) sum += static_cast<uint32_t>(seg[i] << 8); // odd trailing byte
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return static_cast<uint16_t>(~sum & 0xffff);
}
// Build an IPv6+TCP frame (20-byte TCP header, PSH|ACK, one data segment), then
// parse it back verifying version(6)/next-header(6)/data-offset/checksum, and
// return the decoded payload. false = the round-trip didn't validate (a build/
// checksum/parse bug) -> caller keeps the raw bytes (no data-path regression).
bool v6_tcp_roundtrip(const uint8_t src[16], const uint8_t dst[16],
                      uint16_t sport, uint16_t dport,
                      const uint8_t *payload, uint32_t plen,
                      uint8_t *out_payload, uint32_t *out_plen) {
    if (plen > 1024) return false;
    const uint32_t seglen = 20 + plen; // TCP header + payload
    uint8_t pkt[40 + 20 + 1024];
    // IPv6 header
    pkt[0] = 0x60; pkt[1] = 0; pkt[2] = 0; pkt[3] = 0; // v6, TC 0, flow 0
    pkt[4] = static_cast<uint8_t>(seglen >> 8); pkt[5] = static_cast<uint8_t>(seglen & 0xff);
    pkt[6] = 6; pkt[7] = 64; // next header = TCP, hop limit 64
    for (int i = 0; i < 16; ++i) pkt[8 + i] = src[i];
    for (int i = 0; i < 16; ++i) pkt[24 + i] = dst[i];
    // TCP header at offset 40
    uint8_t *t = pkt + 40;
    t[0] = static_cast<uint8_t>(sport >> 8); t[1] = static_cast<uint8_t>(sport & 0xff);
    t[2] = static_cast<uint8_t>(dport >> 8); t[3] = static_cast<uint8_t>(dport & 0xff);
    t[4] = t[5] = t[6] = t[7] = 0;    // seq 0
    t[8] = t[9] = t[10] = t[11] = 0;  // ack 0
    t[12] = 0x50;                     // data offset 5 (20-byte header), reserved 0
    t[13] = 0x18;                     // flags PSH|ACK
    t[14] = 0xff; t[15] = 0xff;       // window
    t[16] = 0; t[17] = 0;             // checksum (filled below)
    t[18] = 0; t[19] = 0;             // urgent pointer
    for (uint32_t i = 0; i < plen; ++i) t[20 + i] = payload[i];
    const uint16_t cs = v6_tcp_checksum(src, dst, t, seglen);
    t[16] = static_cast<uint8_t>(cs >> 8); t[17] = static_cast<uint8_t>(cs & 0xff);
    // ---- decode ----
    if ((pkt[0] >> 4) != 6 || pkt[6] != 6) return false;
    if (static_cast<uint32_t>((pkt[4] << 8) | pkt[5]) != seglen) return false;
    const uint32_t doff = static_cast<uint32_t>((t[12] >> 4) * 4);
    if (doff < 20 || doff > seglen) return false;
    const uint16_t got = static_cast<uint16_t>((t[16] << 8) | t[17]);
    t[16] = 0; t[17] = 0;
    if (got != v6_tcp_checksum(pkt + 8, pkt + 24, t, seglen)) return false;
    if (seglen - doff != plen) return false;
    *out_plen = plen;
    for (uint32_t i = 0; i < plen; ++i) out_payload[i] = t[doff + i];
    return true;
}
// Deliver a datagram to the v6 socket bound to (dst,dport). Returns true if queued.
bool v6_deliver(const uint8_t dst[16], uint16_t dport, const uint8_t src[16], uint16_t sport,
                const uint8_t *data, uint32_t len) {
    const int e = v6_find_bound(dst, dport);
    if (e < 0) return false;
    if (len > 512) len = 512;
    for (int q = 0; q < 4; ++q) {
        if (g_v6socks[e].rx[q].used) continue;
        V6Dgram &d = g_v6socks[e].rx[q];
        d.used = true; d.sport = sport; d.len = len;
        for (int i = 0; i < 16; ++i) d.src[i] = src[i];
        for (uint32_t i = 0; i < len; ++i) d.data[i] = data[i];
        // Wake a receiver blocked on this socket (parked on AntennaRecv/sock_slot).
        // Mirrors antenna_deliver_udp's linux_ipc_wake -- closes the lost wakeup for
        // a cross-process / blocking native-v6 recv.
        linux_ipc_wake(Esper::IpcWaitKind::AntennaRecv, g_v6socks[e].sock_slot);
        return true;
    }
    return false; // queue full -> drop (UDP semantics)
}
// Readiness probe for a native-v6 socket (a queued datagram). For ipc_park_unless_ready.
bool v6_readable(int sock_slot) {
    const int e = v6_entry_for_slot(sock_slot);
    return e >= 0 && g_v6socks[e].rx[0].used;
}

// ---- ICMPv6 loopback echo (ping6 to a local/loopback v6 addr) --------------
// A raw/dgram ICMPv6 socket that sends an Echo Request (type 128) to a v6 address
// gets an Echo Reply (type 129) generated locally -- self-contained ping6, no NDP
// or external v6 needed. The pending reply is keyed by (owner Esper, fd). This is
// the first ICMPv6 brick of the native v6 stack (external ping6 needs the full
// 0x86DD RX/TX + NDP, deferred).
struct Icmp6Echo { bool used; void *owner; int fd; uint8_t src[16]; uint8_t data[96]; uint32_t len; };
Icmp6Echo g_icmp6[16] = {};
// Queue an Echo Reply for a just-sent Echo Request. `req` is the ICMPv6 message
// the app wrote (type@0=128, code@1, csum@2..3, id@4..5, seq@6..7, payload@8..).
bool icmp6_echo(void *owner, int fd, const uint8_t dst[16], const uint8_t *req, uint32_t rlen) {
    if (rlen < 8 || req[0] != 128 /*Echo Request*/) return false;
    int e = -1;
    for (uint32_t i = 0; i < 16; ++i) if (g_icmp6[i].used && g_icmp6[i].owner == owner && g_icmp6[i].fd == fd) { e = static_cast<int>(i); break; }
    if (e < 0) for (uint32_t i = 0; i < 16; ++i) if (!g_icmp6[i].used) { e = static_cast<int>(i); break; }
    if (e < 0) return false;
    Icmp6Echo &q = g_icmp6[e];
    q.used = true; q.owner = owner; q.fd = fd;
    for (int i = 0; i < 16; ++i) q.src[i] = dst[i]; // reply comes FROM the pinged addr
    uint32_t n = rlen; if (n > 96) n = 96;
    for (uint32_t i = 0; i < n; ++i) q.data[i] = req[i];
    q.data[0] = 129; // Echo Reply (id/seq/payload echoed unchanged)
    q.data[2] = 0; q.data[3] = 0; // checksum recomputed by the stack; 0 for loopback
    q.len = n;
    return true;
}
// Pop a pending Echo Reply for (owner,fd). Returns bytes + source, or -1.
int64_t icmp6_recv(void *owner, int fd, uint8_t out_src[16], uint8_t *buf, uint32_t cap) {
    for (uint32_t i = 0; i < 16; ++i) {
        if (!g_icmp6[i].used || g_icmp6[i].owner != owner || g_icmp6[i].fd != fd) continue;
        uint32_t n = g_icmp6[i].len < cap ? g_icmp6[i].len : cap;
        for (uint32_t k = 0; k < n; ++k) buf[k] = g_icmp6[i].data[k];
        for (int k = 0; k < 16; ++k) out_src[k] = g_icmp6[i].src[k];
        g_icmp6[i].used = false;
        return static_cast<int64_t>(n);
    }
    return -1;
}
// Pop the oldest queued v6 datagram for `sock_slot`. Returns bytes copied or -1.
int64_t v6_recv(int sock_slot, uint8_t out_src[16], uint16_t *out_sport, uint8_t *buf, uint32_t cap) {
    const int e = v6_entry_for_slot(sock_slot);
    if (e < 0) return -1;
    if (!g_v6socks[e].rx[0].used) return -1;
    V6Dgram &d = g_v6socks[e].rx[0];
    uint32_t n = d.len < cap ? d.len : cap;
    for (uint32_t i = 0; i < n; ++i) buf[i] = d.data[i];
    for (int i = 0; i < 16; ++i) out_src[i] = d.src[i];
    *out_sport = d.sport;
    for (int q = 0; q < 3; ++q) g_v6socks[e].rx[q] = g_v6socks[e].rx[q + 1]; // shift FIFO
    g_v6socks[e].rx[3] = V6Dgram{};
    return static_cast<int64_t>(n);
}

// ---- Bind mounts (mount --bind / MS_BIND). A bind makes `source` visible at
// `target`: any resolved path under `target` is rewritten to `source` + the
// remainder, in resolve_at (the single path chokepoint), so EVERY path syscall
// honours it. Scoped to the creator's mount namespace. Empty table -> no rewrite
// -> zero behaviour change when no binds exist.
struct BindMount { char target[128]; char source[128]; int mount_ns; bool used; };
BindMount g_binds[16] = {};
void bind_str_copy(char *dst, const char *src, uint32_t cap) {
    uint32_t i = 0; for (; src[i] && i < cap - 1; ++i) dst[i] = src[i]; dst[i] = 0;
}
bool bind_str_eq(const char *a, const char *b) {
    for (uint32_t k = 0; ; ++k) { if (a[k] != b[k]) return false; if (a[k] == 0) return true; }
}
bool bind_mount_add(Esper *e, const char *target, const char *source) {
    if (e == nullptr) return false;
    for (uint32_t i = 0; i < 16; ++i) {
        if (!g_binds[i].used) {
            bind_str_copy(g_binds[i].target, target, sizeof(g_binds[i].target));
            bind_str_copy(g_binds[i].source, source, sizeof(g_binds[i].source));
            g_binds[i].mount_ns = e->mount_ns;
            g_binds[i].used = true;
            return true;
        }
    }
    return false; // table full
}
void bind_mount_remove(Esper *e, const char *target) {
    if (e == nullptr) return;
    for (uint32_t i = 0; i < 16; ++i)
        if (g_binds[i].used && g_binds[i].mount_ns == e->mount_ns && bind_str_eq(g_binds[i].target, target))
            g_binds[i].used = false;
}
// Rewrite `out` if it falls under a bind target (longest match wins). Single pass.
void bind_mount_rewrite(Esper *e, char *out, uint32_t cap) {
    if (e == nullptr) return;
    int best = -1; uint32_t best_len = 0;
    for (uint32_t i = 0; i < 16; ++i) {
        if (!g_binds[i].used || g_binds[i].mount_ns != e->mount_ns) continue;
        const char *t = g_binds[i].target;
        uint32_t tl = 0; while (t[tl]) ++tl;
        bool match = true;
        for (uint32_t k = 0; k < tl; ++k) if (out[k] != t[k]) { match = false; break; }
        if (match && (out[tl] == '/' || out[tl] == 0) && tl > best_len) { best = static_cast<int>(i); best_len = tl; }
    }
    if (best < 0) return;
    char tmp[kCwdCap];
    const char *src = g_binds[best].source;
    uint32_t o = 0;
    for (uint32_t k = 0; src[k] && o < cap - 1; ++k) tmp[o++] = src[k];
    for (uint32_t k = best_len; out[k] && o < cap - 1; ++k) tmp[o++] = out[k];
    tmp[o] = 0;
    for (uint32_t k = 0; k <= o && k < cap; ++k) out[k] = tmp[k];
}

// ---- overlayfs (read-only merge) --------------------------------------------
// `mount -t overlay -o lowerdir=/a:/b <target>` merges the lowerdirs so a path
// under <target> resolves to the FIRST lowerdir that has that file (upper layers
// win). Read-only M1: a file lookup is redirected in resolve_at (same chokepoint
// as bind mounts); directory-listing union and a writable upperdir are later work.
// Empty table -> no rewrite -> zero behaviour change when no overlay is mounted.
struct Overlay {
    char target[120]; char lower[3][120]; int n_lower; int mount_ns; bool used;
    char upper[120]; bool has_upper; // M3: writable top layer (copy-up)
};
Overlay g_overlays[8] = {};
bool overlay_add(Esper *e, const char *target, const char *lowerdirs, const char *upperdir) {
    if (e == nullptr) return false;
    int slot = -1;
    for (uint32_t i = 0; i < 8; ++i) if (!g_overlays[i].used) { slot = static_cast<int>(i); break; }
    if (slot < 0) return false;
    Overlay &o = g_overlays[slot];
    o = Overlay{};
    bind_str_copy(o.target, target, sizeof o.target);
    o.mount_ns = e->mount_ns;
    if (upperdir != nullptr && upperdir[0] == '/') {
        // Copy the upperdir path up to the next -o key separator (',') or end.
        uint32_t u = 0;
        for (; upperdir[u] && upperdir[u] != ',' && u < sizeof(o.upper) - 1; ++u) o.upper[u] = upperdir[u];
        o.upper[u] = 0;
        o.has_upper = (u > 0);
    }
    int n = 0; char cur[120]; uint32_t cl = 0;
    for (uint32_t p = 0;; ++p) {
        const char c = lowerdirs[p];
        if (c == ':' || c == ',' || c == 0) {
            if (cl > 0 && n < 3) { cur[cl] = 0; bind_str_copy(o.lower[n], cur, sizeof o.lower[n]); ++n; }
            cl = 0;
            if (c == 0 || c == ',') break; // stop at end or the next -o key
        } else if (cl < 119) cur[cl++] = c;
    }
    o.n_lower = n;
    o.used = (n > 0);
    return o.used;
}
// overlayfs M4 (whiteout): a ".wh.<name>" file in the upperdir marks <name> as
// deleted -- it hides any lowerdir version and is itself never listed (our
// simplified stand-in for real overlayfs's char-dev 0/0 whiteouts). Build the
// marker path "<upper><dir>/.wh.<name>" into out.
void overlay_wh_build(const char *upper, const char *dir, const char *name, char *out, uint32_t cap) {
    uint32_t o = 0;
    for (uint32_t k = 0; upper[k] && o < cap - 1; ++k) out[o++] = upper[k];
    for (uint32_t k = 0; dir[k] && o < cap - 1; ++k) out[o++] = dir[k];
    if ((o == 0 || out[o - 1] != '/') && o < cap - 1) out[o++] = '/';
    const char *wh = ".wh.";
    for (uint32_t k = 0; wh[k] && o < cap - 1; ++k) out[o++] = wh[k];
    for (uint32_t k = 0; name[k] && o < cap - 1; ++k) out[o++] = name[k];
    out[o < cap ? o : cap - 1] = 0;
}
// mkdir -p "<upper><sub>" -- create <sub>'s every path component (sub starts with
// '/'), INCLUDING its final leaf, inside the upperdir. Used to materialize the
// parent directory of a whiteout marker for a lowerdir-only path in a subdir.
void overlay_mkdir_p(const char *upper, const char *sub) {
    char dir[kCwdCap]; uint32_t d = 0;
    for (uint32_t k = 0; upper[k] && d < sizeof(dir) - 1; ++k) dir[d++] = upper[k];
    const uint32_t base = d;
    for (uint32_t k = 0; sub[k] && d < sizeof(dir) - 1; ++k) {
        dir[d++] = sub[k];
        if ((sub[k + 1] == '/' || sub[k + 1] == 0) && sub[k] != '/' && d > base) {
            dir[d] = 0;
            if (!lateran_is_dir(dir)) lateran_mkdir(dir);
        }
    }
}
// Split rem ("/a/b/c", "/c", or "") into parent ("/a/b", "", "") and base ("c").
void overlay_split_rem(const char *rem, char *parent, uint32_t pcap, char *base, uint32_t bcap) {
    int last = -1;
    for (int k = 0; rem[k]; ++k) if (rem[k] == '/') last = k;
    uint32_t p = 0;
    for (int k = 0; k < last && p < pcap - 1; ++k) parent[p++] = rem[k];
    parent[p] = 0;
    uint32_t b = 0;
    for (int k = last + 1; rem[k] && b < bcap - 1; ++k) base[b++] = rem[k];
    base[b] = 0;
}
// Is the file at sub-path `rem` inside overlay `o` whiteouted? (has_upper only)
bool overlay_is_whiteouted(const Overlay &o, const char *rem) {
    if (!o.has_upper) return false;
    char par[kCwdCap], base[256];
    overlay_split_rem(rem, par, sizeof par, base, sizeof base);
    if (base[0] == 0) return false;
    char wh[kCwdCap];
    overlay_wh_build(o.upper, par, base, wh, sizeof wh);
    LateranEntry st;
    return lateran_stat(wh, &st);
}
// Is the upper version of directory `rem` opaque? An opaque dir (marked by a
// ".wh..wh..opq" file inside its upper copy) hides ALL lowerdir entries at that
// path -- set when a dir is deleted then recreated, so resurrected lower children
// don't merge back. overlay_wh_build(upper, rem, ".wh..opq") yields
// "<upper><rem>/.wh..wh..opq" (the ".wh." prefix makes union hidden() drop it).
bool overlay_dir_opaque(const Overlay &o, const char *rem) {
    if (!o.has_upper) return false;
    char opq[kCwdCap];
    overlay_wh_build(o.upper, rem, ".wh..opq", opq, sizeof opq);
    LateranEntry st;
    return lateran_stat(opq, &st);
}
void overlay_rewrite(Esper *e, char *out, uint32_t cap) {
    if (e == nullptr) return;
    for (uint32_t i = 0; i < 8; ++i) {
        if (!g_overlays[i].used || g_overlays[i].mount_ns != e->mount_ns) continue;
        const char *t = g_overlays[i].target;
        uint32_t tl = 0; while (t[tl]) ++tl;
        bool match = true;
        for (uint32_t k = 0; k < tl; ++k) if (out[k] != t[k]) { match = false; break; }
        if (!match || (out[tl] != '/' && out[tl] != 0)) continue;
        const char *rem = out + tl; // remainder incl. leading '/' (empty at the mount root)
        // Helper: build `<dir><rem>` into cand, return whether it exists.
        char cand[kCwdCap];
        auto build = [&](const char *dir) {
            uint32_t o2 = 0;
            for (uint32_t k = 0; dir[k] && o2 < sizeof(cand) - 1; ++k) cand[o2++] = dir[k];
            for (uint32_t k = 0; rem[k] && o2 < sizeof(cand) - 1; ++k) cand[o2++] = rem[k];
            cand[o2] = 0;
        };
        // M4: a whiteouted path reads as absent -- resolve to the (non-existent)
        // upper location and stop, so open/stat return ENOENT and no lowerdir
        // version is consulted.
        if (overlay_is_whiteouted(g_overlays[i], rem)) {
            build(g_overlays[i].upper);
            uint32_t k = 0;
            for (; cand[k] && k < cap - 1; ++k) out[k] = cand[k];
            out[k] = 0;
            return;
        }
        // Dir-whiteout opaque: if this path's immediate parent dir is opaque, a
        // lower-only entry under it is masked -- resolve to the (absent) upper
        // location so it reads ENOENT, UNLESS the upper actually has it.
        {
            char par[kCwdCap], base[256];
            overlay_split_rem(rem, par, sizeof par, base, sizeof base);
            if (base[0] != 0 && overlay_dir_opaque(g_overlays[i], par)) {
                build(g_overlays[i].upper);
                LateranEntry st;
                if (!lateran_is_dir(cand) && !lateran_stat(cand, &st)) {
                    uint32_t k = 0;
                    for (; cand[k] && k < cap - 1; ++k) out[k] = cand[k];
                    out[k] = 0;
                    return;
                }
            }
        }
        // Layer priority: upperdir (M3, writable top) wins, then lowerdirs in order.
        const char *win = nullptr;
        if (g_overlays[i].has_upper) {
            build(g_overlays[i].upper);
            LateranEntry st;
            if (lateran_is_dir(cand) || lateran_stat(cand, &st)) { win = g_overlays[i].upper; }
        }
        for (int L = 0; win == nullptr && L < g_overlays[i].n_lower; ++L) {
            build(g_overlays[i].lower[L]);
            LateranEntry st;
            if (lateran_is_dir(cand) || lateran_stat(cand, &st)) { win = g_overlays[i].lower[L]; }
        }
        // Absent in every layer: land on the upperdir (so O_CREAT writes there) if
        // there is one, else the first lower (M1 behaviour, consistent ENOENT).
        if (win == nullptr) win = g_overlays[i].has_upper ? g_overlays[i].upper : g_overlays[i].lower[0];
        char tmp[kCwdCap]; uint32_t o2 = 0;
        for (uint32_t k = 0; win[k] && o2 < cap - 1; ++k) tmp[o2++] = win[k];
        for (uint32_t k = 0; rem[k] && o2 < cap - 1; ++k) tmp[o2++] = rem[k];
        tmp[o2] = 0;
        for (uint32_t k = 0; k <= o2 && k < cap; ++k) out[k] = tmp[k];
        return;
    }
}

// overlayfs M3 (copy-up): a file that lives only in a lowerdir, opened for
// writing, must be copied up into the writable upperdir first, then the open
// redirected there -- the modification lands on the top layer and the lowerdir
// stays pristine (real overlayfs semantics). `abs` is the already-rewritten
// path; if it points into a lowerdir of an overlay that has an upperdir, copy
// the file up (creating parent dirs) and rewrite `abs` to the upper path.
// No-op otherwise (no overlay / no upperdir / already on the upper layer), so
// zero behaviour change when overlays aren't in use. Per-CPU copy buffer (EL1
// syscalls don't migrate, so this_cpu_id() is stable across the call).
LateranEntry g_ovl_st; // scratch for existence checks (kernel stack is tight)
char g_ovl_copybuf[kGetdentsScratchCpus][8192];
void overlay_copyup(Esper *e, char *abs, uint32_t cap) {
    if (e == nullptr) return;
    const uint32_t cpu = (arch::this_cpu_id() < kGetdentsScratchCpus) ? arch::this_cpu_id() : 0;
    for (uint32_t i = 0; i < 8; ++i) {
        Overlay &o = g_overlays[i];
        if (!o.used || o.mount_ns != e->mount_ns || !o.has_upper) continue;
        // Is `abs` under one of this overlay's lowerdirs? (If it's already under
        // the upperdir, overlay_rewrite put it there -- nothing to copy up.)
        int matched = -1; uint32_t ll = 0;
        for (int L = 0; L < o.n_lower; ++L) {
            const char *low = o.lower[L];
            uint32_t l = 0; while (low[l]) ++l;
            bool m = true;
            for (uint32_t k = 0; k < l; ++k) if (abs[k] != low[k]) { m = false; break; }
            if (m && (abs[l] == '/' || abs[l] == 0)) { matched = L; ll = l; break; }
        }
        if (matched < 0) continue;
        const char *rem = abs + ll; // sub-path within the overlay (incl leading '/')
        char up[kCwdCap]; uint32_t uo = 0;
        for (uint32_t k = 0; o.upper[k] && uo < sizeof(up) - 1; ++k) up[uo++] = o.upper[k];
        for (uint32_t k = 0; rem[k] && uo < sizeof(up) - 1; ++k) up[uo++] = rem[k];
        up[uo] = 0;
        if (!lateran_stat(up, &g_ovl_st) && !lateran_is_dir(up)) {
            // Not yet on the upper layer: mkdir -p the parent chain, then copy the
            // lower file's bytes up (creating the upper file via ext2_pwrite).
            for (uint32_t k = 1; rem[k]; ++k) {
                if (rem[k] == '/') {
                    char dir[kCwdCap]; uint32_t d = 0;
                    for (uint32_t j = 0; o.upper[j] && d < sizeof(dir) - 1; ++j) dir[d++] = o.upper[j];
                    for (uint32_t j = 0; j < k && d < sizeof(dir) - 1; ++j) dir[d++] = rem[j];
                    dir[d] = 0;
                    if (!lateran_is_dir(dir)) lateran_mkdir(dir);
                }
            }
            char *buf = g_ovl_copybuf[cpu];
            uint64_t off = 0;
            for (;;) {
                int64_t got = lateran_pread(abs, off, buf, sizeof g_ovl_copybuf[0]);
                if (got <= 0) break;
                lateran_pwrite(up, off, buf, static_cast<uint32_t>(got));
                off += static_cast<uint64_t>(got);
                if (static_cast<uint32_t>(got) < sizeof g_ovl_copybuf[0]) break;
            }
            if (off == 0) lateran_write_file(up, "", 0); // empty lower file -> empty upper
        }
        for (uint32_t k = 0; k <= uo && k < cap; ++k) abs[k] = up[k]; // redirect to upper
        return;
    }
}

// Is directory `rem` empty across the MERGED overlay view? (used to gate rmdir:
// real overlayfs refuses ENOTEMPTY on the union, not per-layer.) An opaque upper
// dir hides all lower entries. ".", "..", ".wh.*" markers, and names hidden by an
// upper ".wh.<name>" don't count as live entries.
bool overlay_merged_dir_empty(const Overlay &o, const char *rem) {
    const uint32_t cpu = (arch::this_cpu_id() < kGetdentsScratchCpus) ? arch::this_cpu_id() : 0;
    LateranEntry *tmp = g_dirents_ovl[cpu];
    const bool opaque = overlay_dir_opaque(o, rem);
    const char *layers[4]; int nl = 0;
    if (o.has_upper) layers[nl++] = o.upper;
    if (!opaque) for (int L = 0; L < o.n_lower; ++L) layers[nl++] = o.lower[L];
    for (int L = 0; L < nl; ++L) {
        char d[kCwdCap]; uint32_t p = 0;
        for (uint32_t k = 0; layers[L][k] && p < sizeof(d) - 1; ++k) d[p++] = layers[L][k];
        for (uint32_t k = 0; rem[k] && p < sizeof(d) - 1; ++k) d[p++] = rem[k];
        d[p] = 0;
        const uint32_t n = lateran_list_dir(d, tmp, kOvlUnionCap);
        for (uint32_t x = 0; x < n; ++x) {
            const char *nm = tmp[x].name;
            if (nm[0] == '.' && (nm[1] == 0 || (nm[1] == '.' && nm[2] == 0))) continue; // . ..
            if (nm[0] == '.' && nm[1] == 'w' && nm[2] == 'h' && nm[3] == '.') continue; // .wh.*
            char wh[kCwdCap];
            overlay_wh_build(o.upper, rem, nm, wh, sizeof wh);
            LateranEntry st;
            if (lateran_stat(wh, &st)) continue; // whiteouted -> not a live entry
            return false;
        }
    }
    return true;
}
// overlayfs M4/M5 (whiteout on delete): deleting a file OR directory through an
// overlay must not touch the read-only lowerdir. Drop any copy in the upperdir
// and, if a lowerdir still has the name, leave a ".wh.<name>" marker in the
// upperdir so it reads as gone. For directories (is_dir), first refuse ENOTEMPTY
// on the MERGED view. `abs` is the resolved path (upper- or lower-side). Returns
// true if this was an overlay path and was handled (result written to *res:
// 0 ok, negative errno); false => not an overlay path, caller unlinks normally.
bool overlay_unlink_intercept(Esper *e, const char *abs, bool is_dir, int *res) {
    if (e == nullptr) return false;
    for (uint32_t i = 0; i < 8; ++i) {
        Overlay &o = g_overlays[i];
        if (!o.used || o.mount_ns != e->mount_ns || !o.has_upper) continue;
        // Which layer (upper or a lower) is `abs` under? Record the sub-path rem.
        const char *rem = nullptr; bool on_upper = false;
        auto under = [&](const char *d) -> const char * {
            uint32_t l = 0; while (d[l]) ++l;
            for (uint32_t k = 0; k < l; ++k) if (abs[k] != d[k]) return nullptr;
            return (abs[l] == '/' || abs[l] == 0) ? abs + l : nullptr;
        };
        if ((rem = under(o.upper)) != nullptr) on_upper = true;
        for (int L = 0; rem == nullptr && L < o.n_lower; ++L) rem = under(o.lower[L]);
        if (rem == nullptr) continue; // not this overlay
        if (rem[0] == 0) { *res = -21; return true; } // the mount root itself -> EISDIR-ish
        // rmdir must refuse a directory that is non-empty in the merged view.
        if (is_dir && !overlay_merged_dir_empty(o, rem)) { *res = -39; return true; } // -ENOTEMPTY
        // Does a lowerdir still hold this name? (then we must whiteout to hide it)
        bool in_lower = false;
        for (int L = 0; !in_lower && L < o.n_lower; ++L) {
            char lp[kCwdCap]; uint32_t p = 0;
            for (uint32_t k = 0; o.lower[L][k] && p < sizeof(lp) - 1; ++k) lp[p++] = o.lower[L][k];
            for (uint32_t k = 0; rem[k] && p < sizeof(lp) - 1; ++k) lp[p++] = rem[k];
            lp[p] = 0;
            LateranEntry st;
            if (lateran_stat(lp, &st) || lateran_is_dir(lp)) in_lower = true; // dirs: is_dir probe too
        }
        // If it only ever existed via a lowerdir and isn't even there, it's gone.
        LateranEntry ust;
        const bool up_exists = on_upper && (lateran_stat(abs, &ust) || lateran_is_dir(abs));
        if (!up_exists && !in_lower) { *res = -2; return true; } // -ENOENT
        // Remove the upper copy if present (the writable instance). For a dir, first
        // purge any ".wh.*"/opaque markers it holds (leftovers from whiteouting its
        // children) so the now-logically-empty dir can actually be rmdir'd.
        if (up_exists) {
            if (is_dir) {
                const uint32_t cpu = (arch::this_cpu_id() < kGetdentsScratchCpus) ? arch::this_cpu_id() : 0;
                LateranEntry *tmp = g_dirents_ovl[cpu];
                const uint32_t n = lateran_list_dir(abs, tmp, kOvlUnionCap);
                for (uint32_t x = 0; x < n; ++x) {
                    const char *nm = tmp[x].name;
                    if (!(nm[0] == '.' && nm[1] == 'w' && nm[2] == 'h' && nm[3] == '.')) continue;
                    char mp[kCwdCap]; uint32_t p = 0;
                    for (uint32_t k = 0; abs[k] && p < sizeof(mp) - 1; ++k) mp[p++] = abs[k];
                    if (p < sizeof(mp) - 1 && (p == 0 || mp[p - 1] != '/')) mp[p++] = '/';
                    for (uint32_t k = 0; nm[k] && p < sizeof(mp) - 1; ++k) mp[p++] = nm[k];
                    mp[p] = 0;
                    lateran_unlink(mp);
                }
            }
            lateran_unlink(abs);
        }
        // Leave a whiteout so any lowerdir version is hidden.
        if (in_lower) {
            char par[kCwdCap], base[256];
            overlay_split_rem(rem, par, sizeof par, base, sizeof base);
            // Materialize the marker's parent dir (all of `par`) inside the upperdir.
            if (par[0] != 0) overlay_mkdir_p(o.upper, par);
            char wh[kCwdCap];
            overlay_wh_build(o.upper, par, base, wh, sizeof wh);
            lateran_write_file(wh, "", 0);
        }
        *res = 0;
        return true;
    }
    return false;
}

// overlayfs M5: after mkdir succeeds on an overlay path (resolved into the upper
// layer), if it recreates a name that was previously whiteouted, drop the stale
// ".wh.<name>" marker; and if a lowerdir still holds that name, mark the fresh
// upper dir OPAQUE so the resurrected lower contents don't merge back into it.
// No-op unless an overlay with an upperdir covers `abs`.
void overlay_mkdir_finish(Esper *e, const char *abs) {
    if (e == nullptr) return;
    for (uint32_t i = 0; i < 8; ++i) {
        Overlay &o = g_overlays[i];
        if (!o.used || o.mount_ns != e->mount_ns || !o.has_upper) continue;
        uint32_t l = 0; while (o.upper[l]) ++l;
        bool m = true;
        for (uint32_t k = 0; k < l; ++k) if (abs[k] != o.upper[k]) { m = false; break; }
        if (!m || (abs[l] != '/' && abs[l] != 0)) continue; // not under this upper
        const char *rem = abs + l;
        if (rem[0] == 0) return;
        char par[kCwdCap], base[256];
        overlay_split_rem(rem, par, sizeof par, base, sizeof base);
        char wh[kCwdCap];
        overlay_wh_build(o.upper, par, base, wh, sizeof wh);
        LateranEntry st;
        if (!lateran_stat(wh, &st)) return; // not a recreate-over-delete
        lateran_unlink(wh);                 // drop the stale whiteout
        bool in_lower = false;
        for (int L = 0; !in_lower && L < o.n_lower; ++L) {
            char lp[kCwdCap]; uint32_t p = 0;
            for (uint32_t k = 0; o.lower[L][k] && p < sizeof(lp) - 1; ++k) lp[p++] = o.lower[L][k];
            for (uint32_t k = 0; rem[k] && p < sizeof(lp) - 1; ++k) lp[p++] = rem[k];
            lp[p] = 0;
            LateranEntry s2;
            if (lateran_stat(lp, &s2) || lateran_is_dir(lp)) in_lower = true;
        }
        if (in_lower) {
            char opq[kCwdCap];
            overlay_wh_build(o.upper, rem, ".wh..opq", opq, sizeof opq); // <upper><rem>/.wh..wh..opq
            lateran_write_file(opq, "", 0);
        }
        return;
    }
}

// overlayfs M2 (directory union): a getdents on an overlay dir must show the
// union of every lowerdir's entries, not just the one layer overlay_rewrite
// resolved the fd's path to. `path` is that already-rewritten path
// (lower[matched]+rem); if it sits under a lowerdir of an active overlay, merge
// in the entries of the OTHER lowerdirs, deduped by name -- the layer already in
// `dents` (the higher-priority lowerdir picked by overlay_rewrite) wins on a
// name collision, matching "upper lowerdir wins". Returns the new entry count.
// No overlay mounted => returns `count` unchanged, so normal listings and apt
// are byte-identical.
uint32_t overlay_union_dents(Esper *e, uint32_t cpu, const char *path,
                             LateranEntry *dents, uint32_t count) {
    if (e == nullptr) return count;
    for (uint32_t i = 0; i < 8; ++i) {
        Overlay &o = g_overlays[i];
        if (!o.used || o.mount_ns != e->mount_ns) continue;
        // Layer list: upperdir (M3, if any) is the top layer, then the lowerdirs.
        const char *layers[4]; int nl = 0;
        if (o.has_upper) layers[nl++] = o.upper;
        for (int L = 0; L < o.n_lower; ++L) layers[nl++] = o.lower[L];
        int matched = -1; uint32_t ll = 0;
        for (int L = 0; L < nl; ++L) {
            const char *d = layers[L];
            uint32_t l = 0; while (d[l]) ++l;
            bool m = true;
            for (uint32_t k = 0; k < l; ++k) if (path[k] != d[k]) { m = false; break; }
            if (m && (path[l] == '/' || path[l] == 0)) { matched = L; ll = l; break; }
        }
        if (matched < 0) continue;
        const char *rem = path + ll; // sub-path within the overlay (incl leading '/')
        // M4: an entry is hidden if it's a ".wh.*" marker itself, or if a
        // ".wh.<name>" marker for it exists in the upperdir version of this dir.
        auto hidden = [&](const char *nm) -> bool {
            if (nm[0] == '.' && nm[1] == 'w' && nm[2] == 'h' && nm[3] == '.') return true;
            if (!o.has_upper) return false;
            char wh[kCwdCap];
            overlay_wh_build(o.upper, rem, nm, wh, sizeof wh);
            LateranEntry st;
            return lateran_stat(wh, &st);
        };
        // Filter the matched layer's entries already in `dents` (compact in place).
        uint32_t kept = 0;
        for (uint32_t y = 0; y < count; ++y) {
            if (!hidden(dents[y].name)) { if (kept != y) dents[kept] = dents[y]; ++kept; }
        }
        count = kept;
        // M5: an opaque dir hides ALL lowerdir entries -- keep only the upper
        // layer's (already in `dents`, filtered above) and skip the lower merge.
        const bool opaque = o.has_upper && overlay_dir_opaque(o, rem);
        LateranEntry *extra = g_dirents_ovl[cpu];
        for (int L = 0; L < nl; ++L) {
            if (L == matched || count >= 2048 || opaque) continue;
            char other[kCwdCap]; uint32_t oo = 0;
            const char *d = layers[L];
            for (uint32_t k = 0; d[k] && oo < sizeof(other) - 1; ++k) other[oo++] = d[k];
            for (uint32_t k = 0; rem[k] && oo < sizeof(other) - 1; ++k) other[oo++] = rem[k];
            other[oo] = 0;
            const uint32_t n = lateran_list_dir(other, extra, kOvlUnionCap);
            for (uint32_t x = 0; x < n && count < 2048; ++x) {
                if (hidden(extra[x].name)) continue;
                bool dup = false;
                for (uint32_t y = 0; y < count && !dup; ++y) {
                    bool same = true;
                    for (uint32_t z = 0;; ++z) {
                        if (dents[y].name[z] != extra[x].name[z]) { same = false; break; }
                        if (dents[y].name[z] == 0) break;
                    }
                    if (same) dup = true;
                }
                if (!dup) dents[count++] = extra[x];
            }
        }
        return count;
    }
    return count;
}

bool resolve_at(Esper *e, int32_t dirfd, const char *path, char *out, uint32_t cap) {
    // Copy the user path into a kernel buffer up front (prefaulting page by page)
    // so resolve_path never dereferences an unmapped user page at EL1. Every
    // caller passes a user pointer (a syscall's path_va).
    char kpath[kCwdCap];
    if (!copy_user_cstr(e, reinterpret_cast<uint64_t>(path), kpath, sizeof(kpath))) {
        return false;
    }
    path = kpath;
    bool ok;
    if (path[0] == '/' || dirfd == kAtFdCwd) {
        ok = resolve_path(e, nullptr, path, out, cap);
    } else if (e != nullptr && static_cast<uint32_t>(dirfd) < kMaxFds &&
               e->fds[dirfd].kind == FdKind::file) {
        ok = resolve_path(e, e->fds[dirfd].path, path, out, cap);
    } else {
        ok = resolve_path(e, nullptr, path, out, cap);
    }
    if (ok) bind_mount_rewrite(e, out, cap); // redirect bind-mounted paths
    if (ok) overlay_rewrite(e, out, cap);    // redirect overlay-merged paths to a lowerdir
    return ok;
}

uint32_t *termios_lflag() { return reinterpret_cast<uint32_t *>(g_termios + 12); }

void termios_default() {
    for (auto &b : g_termios) b = 0;
    *reinterpret_cast<uint32_t *>(g_termios + 0) = 0x0500;   // c_iflag: ICRNL|IXON
    *reinterpret_cast<uint32_t *>(g_termios + 4) = 0x0005;   // c_oflag: OPOST|ONLCR
    *reinterpret_cast<uint32_t *>(g_termios + 8) = 0x00bf;   // c_cflag: B38400|CS8|CREAD
    *reinterpret_cast<uint32_t *>(g_termios + 12) = kISIG | kICANON | kECHO | 0x10 | 0x8000;
    g_termios[16] = 0;        // c_line
    g_termios[17 + 0] = 3;    // VINTR = Ctrl-C
    g_termios[17 + 2] = 0x7f; // VERASE = DEL
    g_termios[17 + 4] = 4;    // VEOF  = Ctrl-D
    g_termios[17 + 6] = 1;    // VMIN  = 1
    g_termios[17 + 10] = 26;  // VSUSP = Ctrl-Z (job-control stop)
    g_termios_init = true;
}

uint8_t *termios_blob() {
    if (!g_termios_init) termios_default();
    return g_termios;
}

// Sentinel: the read was interrupted by Ctrl-C (VINTR) and the caller should
// deliver SIGINT. Distinct from a normal byte count / EOF.
constexpr int64_t kTtyInterrupted = -100;

// Sentinel: this syscall parked (load_ctx already swapped the trap frame to
// another Esper); caller should propagate up the chain and NOT write frame[0].
// Defined earlier than its original site (fd_read_dispatch precedent) because
// console_read_tty now uses it too. The numeric value must match line 466.
constexpr int64_t kFdParked = -1000;

// Read from the console honouring the current termios. Canonical mode does
// line editing (backspace) + optional echo and returns at newline; raw mode
// returns the first available byte(s) with no echo. Ctrl-C with ISIG set
// returns kTtyInterrupted so the caller can raise SIGINT.
int64_t console_read_tty(int idx, char *buf, uint64_t cap, uint64_t *frame) {
    namespace district = imaginary_number_district;
    const uint32_t lflag = *termios_lflag();
    const bool canon = (lflag & kICANON) != 0;
    const bool echo = (lflag & kECHO) != 0;
    const bool isig = (lflag & kISIG) != 0;

    if (!canon) {
        // Raw mode: block for one byte, then drain whatever else is ready (up
        // to cap). No echo -- the program is responsible for display.
        // No-data path used to yield-spin (this was the idle CPU heat source
        // -- busybox interactive reads land here). Now we park on ConsoleRead
        // and the 100 Hz network_tick PL011 poll wakes us when a byte arrives.
        uint64_t n = 0;
        for (;;) {
            const int ch = district::try_read();
            if (ch < 0) {
                if (n > 0) break; // nothing more pending
                if (linux_ipc_park(idx, Esper::IpcWaitKind::ConsoleRead, -1,
                                   frame) >= 0) {
                    return kFdParked;
                }
                __builtin_unreachable();
            }
            if (ch == 3 && isig) return kTtyInterrupted; // Ctrl-C
            if (n < cap) buf[n++] = static_cast<char>(ch);
            if (n >= cap) break;
        }
        return static_cast<int64_t>(n);
    }

    // Linux's n_tty keeps the in-progress canonical line in tty->read_buf
    // (a tty-struct field, not the syscall's stack) so blocking on more
    // input never loses what's been typed. Mirror that: accumulate into
    // me->tty_line_buf, park when the ring empties, return the whole line
    // on '\n'. Without this the busybox login on a secondary core hangs --
    // svc retry after park restarts console_read_tty with n=0 and the
    // already-typed bytes (which were popped from the ring during the
    // previous attempt) are gone forever.
    Esper *me = esper_at(static_cast<uint32_t>(idx));
    if (me == nullptr) return -14; // -EFAULT
    uint32_t n = me->tty_line_n;
    constexpr uint32_t kLineCap = sizeof(me->tty_line_buf);
    for (;;) {
        const int ch = district::try_read();
        if (ch < 0) {
            // No bytes ready. Park: the in-progress line lives in the Esper
            // struct so it survives the svc-retry on wake. PL011 RX IRQ's
            // linux_ipc_wake(ConsoleRead, -1) flips us back to ready.
            me->tty_line_n = n;
            if (linux_ipc_park(idx, Esper::IpcWaitKind::ConsoleRead, -1,
                               frame) >= 0) {
                return kFdParked;
            }
            __builtin_unreachable();
        }
        if (ch == 3 && isig) {
            me->tty_line_n = 0; // SIGINT discards the line
            return kTtyInterrupted;
        }
        if (ch == '\r' || ch == '\n') {
            if (echo) district::putc('\n');
            if (n < kLineCap) me->tty_line_buf[n++] = '\n';
            // Hand the completed line to the caller's buffer; truncate to cap.
            const uint64_t out = n < cap ? n : cap;
            for (uint64_t i = 0; i < out; ++i) buf[i] = me->tty_line_buf[i];
            me->tty_line_n = 0;
            return static_cast<int64_t>(out);
        }
        if ((ch == '\b' || ch == 0x7f) && n > 0) {
            --n;
            if (echo) district::write("\b \b");
            continue;
        }
        if (ch != '\t' && ch != 0x1b && (ch < 0x20 || ch == 0x7f || ch > 0xff)) {
            continue;
        }
        if (n < kLineCap) {
            me->tty_line_buf[n++] = static_cast<char>(ch);
            if (echo && ch >= 0x20 && ch <= 0x7e) district::putc(static_cast<char>(ch));
        } else {
            break;
        }
    }
    // Line buffer full (no newline) -- flush what we have and reset.
    const uint64_t out = n < cap ? n : cap;
    for (uint64_t i = 0; i < out; ++i) buf[i] = me->tty_line_buf[i];
    me->tty_line_n = 0;
    return static_cast<int64_t>(out);
}

// Ctrl-C (VINTR) was typed: raise SIGINT on the running Esper. Sets frame[0]
// itself (caller must not write it after). Makes the interrupted read look
// like -EINTR; runs a SIGINT handler if installed, else terminates the process.
void deliver_sigint(Esper *me, uint64_t *frame) {
    frame[0] = static_cast<uint64_t>(-4); // -EINTR (saved into the sigframe)
    if (me != nullptr && linux_deliver_signal(me, kSigInt, frame)) {
        return; // handler entered; frame already set up by linux_deliver_signal
    }
    const int idx = esper_running_index();
    if (idx >= 0) {
        linux_exit_running(idx, 128 + kSigInt, frame);
    }
}

// Console read for fd 0 that also handles Ctrl-C, setting frame[0] itself.
void console_read_signalled(Esper *me, int idx, char *buf, uint64_t cap,
                             uint64_t *frame) {
    const int64_t n = console_read_tty(idx, buf, cap, frame);
    if (n == kTtyInterrupted) {
        deliver_sigint(me, frame);
    } else if (n == kFdParked) {
        // frame[0] must NOT be set: ipc_park's load_ctx already swapped the
        // trap frame to the next Esper's saved context, and the dispatcher
        // returns kFdParked so the syscall path won't overwrite frame[0]
        // either. When this Esper later wakes (timer-tick ConsoleRead wake),
        // run_espers calls resume_user and the svc re-executes (elr -= 4),
        // landing back in console_read_tty with the byte now drainable.
        return;
    } else {
        frame[0] = static_cast<uint64_t>(n);
    }
}

// Write `len` bytes from a kernel buffer to fd 1/2 (the console). Returns the
// count written or -EBADF.
int64_t console_write(uint64_t fd, const char *buf, uint64_t len) {
    if (fd != 1 && fd != 2) {
        return -9; // -EBADF
    }
    for (uint64_t i = 0; i < len; ++i) {
        imaginary_number_district::putc(buf[i]);
    }
    return static_cast<int64_t>(len);
}

// Forward decl: defined in usermode.cpp. The Linux ABI dispatcher delegates to
// these so a Linux write/read to a pipe-redirected fd 1/0 actually crosses the
// pipe instead of bypassing it to the console. Mirrors the Index ABI's
// kind-aware dispatch path.
int64_t linux_pipe_write(int idx, uint32_t fd, const char *buf, uint64_t len,
                         uint64_t *frame);
int64_t linux_pipe_read(int idx, uint32_t fd, char *buf, uint64_t len,
                        uint64_t *frame);

// Kind-aware write to fd `fd` for the running Esper. Routes to console / pipe
// / file based on what's actually installed in e->fds[fd] (so dup3'd
// redirections take effect). Returns the byte count, -errno, or kFdParked
// (defined earlier; means "parked, caller must just return").

bool str_eq(const char *a, const char *b) {
    while (*a && *b && *a == *b) { ++a; ++b; }
    return *a == 0 && *b == 0;
}
bool str_prefix(const char *s, const char *pfx) {
    while (*pfx) { if (*s != *pfx) return false; ++s; ++pfx; }
    return true;
}

// inotify IN_* event bits (Linux uapi/inotify.h).
constexpr uint32_t IN_MODIFY      = 0x00000002;
constexpr uint32_t IN_MOVED_FROM  = 0x00000040;
constexpr uint32_t IN_MOVED_TO    = 0x00000080;
constexpr uint32_t IN_CREATE      = 0x00000100;
constexpr uint32_t IN_DELETE      = 0x00000200;
constexpr uint32_t IN_ISDIR       = 0x40000000;

// Kazakiri: the inotify producer. Called from the VFS mutation syscalls after a
// successful change to `abs`. Scans every inotify instance's watches: a watch on
// the parent directory of `abs` gets a child event carrying the basename; a watch
// on `abs` itself gets a name-less self event. Cheap when no watches exist (the
// common case) -- it only enqueues + wakes when an interested watch is present.
static void kazakiri_notify(const char *abs, uint32_t mask, uint32_t cookie = 0) {
    if (abs == nullptr || abs[0] == 0) return;
    if (!inotify_any_watches()) return; // fast path: nobody is watching
    uint32_t len = 0; while (abs[len] != 0) ++len;
    int slash = -1;
    for (int i = static_cast<int>(len) - 1; i >= 0; --i)
        if (abs[i] == '/') { slash = i; break; }
    char dir[kInotifyPathCap];
    char base[kInotifyNameCap];
    if (slash < 0) {
        dir[0] = 0; // relative path -> no parent to match (absolute watches won't hit)
        uint32_t j = 0; for (; j + 1 < kInotifyNameCap && abs[j]; ++j) base[j] = abs[j]; base[j] = 0;
    } else {
        const uint32_t dl = static_cast<uint32_t>(slash);
        if (dl == 0) { dir[0] = '/'; dir[1] = 0; }          // parent is root
        else { uint32_t j = 0; for (; j + 1 < kInotifyPathCap && j < dl; ++j) dir[j] = abs[j]; dir[j] = 0; }
        const char *b = abs + slash + 1;
        uint32_t j = 0; for (; j + 1 < kInotifyNameCap && b[j]; ++j) base[j] = b[j]; base[j] = 0;
    }
    const uint32_t core = mask & 0xfffu; // selector bits (exclude IN_ISDIR etc.)
    bool any = false;
    for (uint32_t i = 0; i < kMaxInotify; ++i) {
        Inotify *in = inotify_at(static_cast<int>(i));
        if (in == nullptr) continue;
        for (uint32_t w = 0; w < kInotifyWatches; ++w) {
            InotifyWatch &wt = in->watches[w];
            if (!wt.in_use || (wt.mask & core) == 0) continue;
            if (str_eq(wt.path, dir)) { inotify_enqueue(in, wt.wd, mask, cookie, base); any = true; }
            else if (str_eq(wt.path, abs)) { inotify_enqueue(in, wt.wd, mask, cookie, ""); any = true; }
        }
    }
    if (any) {
        linux_ipc_wake(Esper::IpcWaitKind::InotifyRead, -1);
        linux_ipc_wake(Esper::IpcWaitKind::PollWait, -1);
        linux_ipc_wake(Esper::IpcWaitKind::EpollWait, -1);
    }
}
// Resolve fd -> the pathname /proc/<pid>/fd/<n> symlinks to. This is the Linux
// mechanism musl/glibc ttyname() relies on: a pty slave fd resolves to the
// "/dev/pts/N" string it then stats. Returns false for fds with no stable path
// (sockets, pipes, eventfds -- Linux uses "socket:[ino]" etc., not needed here).
bool fd_link_target(Esper *me, int fdn, char *out, uint32_t cap) {
    if (me == nullptr || fdn < 0 || static_cast<uint32_t>(fdn) >= kMaxFds || cap < 2) {
        return false;
    }
    auto put = [&](const char *s) {
        uint32_t i = 0;
        while (s[i] != 0 && i + 1 < cap) { out[i] = s[i]; ++i; }
        out[i] = 0;
    };
    // "<prefix>[<n>]" -- the Linux form for anonymous-inode fds (pipe:[12345],
    // socket:[12345]). `prefix` already ends with '['.
    auto put_anon = [&](const char *prefix, int n) {
        char buf[40];
        uint32_t i = 0;
        while (prefix[i] != 0 && i + 1 < sizeof(buf)) { buf[i] = prefix[i]; ++i; }
        if (n < 0) n = 0;
        char d[12]; int k = 0;
        if (n == 0) d[k++] = '0';
        while (n > 0) { d[k++] = static_cast<char>('0' + n % 10); n /= 10; }
        while (k > 0 && i + 1 < sizeof(buf)) buf[i++] = d[--k];
        if (i + 1 < sizeof(buf)) buf[i++] = ']';
        buf[i] = 0;
        put(buf);
    };
    const Fd &f = me->fds[fdn];
    switch (f.kind) {
    case FdKind::pty_slave: {
        // "/dev/pts/<sock_idx>" (sock_idx == SisterRelay id == pts number).
        char buf[24];
        const char *pfx = "/dev/pts/";
        uint32_t i = 0;
        while (pfx[i] != 0) { buf[i] = pfx[i]; ++i; }
        int n = f.sock_idx < 0 ? 0 : f.sock_idx;
        char d[12]; int k = 0;
        if (n == 0) d[k++] = '0';
        while (n > 0) { d[k++] = static_cast<char>('0' + n % 10); n /= 10; }
        while (k > 0 && i + 1 < sizeof(buf)) buf[i++] = d[--k];
        buf[i] = 0;
        put(buf);
        return true;
    }
    case FdKind::pty_master: put("/dev/ptmx");   return true;
    case FdKind::devnull:    put("/dev/null");   return true;
    case FdKind::devzero:    put("/dev/zero");   return true;
    case FdKind::devrandom:  put("/dev/urandom"); return true;
    case FdKind::devtty:     put("/dev/tty");    return true;
    case FdKind::console:    put("/dev/console"); return true;
    case FdKind::file: {
        const char *p = linux_fd_path(me, static_cast<uint32_t>(fdn));
        if (p == nullptr || p[0] == 0) return false;
        put(p);
        return true;
    }
    // Anonymous-inode fds: match Linux's /proc/<pid>/fd/<N> link text so lsof,
    // ttyname, and `ls -l /proc/self/fd` see a stable name instead of ENOENT.
    case FdKind::pipe_read:
    case FdKind::pipe_write: put_anon("pipe:[", f.pipe_idx);   return true;
    case FdKind::socket:
    case FdKind::unix_sock:  put_anon("socket:[", f.sock_idx); return true;
    case FdKind::eventfd:    put("anon_inode:[eventfd]");      return true;
    case FdKind::epoll:      put("anon_inode:[eventpoll]");    return true;
    case FdKind::timerfd:    put("anon_inode:[timerfd]");      return true;
    case FdKind::signalfd:   put("anon_inode:[signalfd]");     return true;
    case FdKind::inotify:    put("anon_inode:inotify");        return true;
    default:
        return false;
    }
}
// cgroup v2 control-file writes: a write to /sys/fs/cgroup/<g>/pids.max sets that
// cgroup's process cap; a write to .../cgroup.procs moves a pid into it. The bytes
// also land in the tmpfs file (so reads echo them back); this just updates the
// kernel cgroup table that gates fork().
static void cgroup_intercept_write(const char *path, const char *buf, uint64_t len) {
    if (path == nullptr || !str_prefix(path, "/sys/fs/cgroup/")) return;
    uint32_t plen = 0; while (path[plen]) ++plen;
    int slash = -1;
    for (int i = static_cast<int>(plen) - 1; i >= 0; --i) if (path[i] == '/') { slash = i; break; }
    if (slash <= 0) return;
    const char *leaf = path + slash + 1;
    char dir[128];
    int dn = slash < 127 ? slash : 127;
    for (int i = 0; i < dn; ++i) dir[i] = path[i]; dir[dn] = 0;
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
        cgroup_assign_pid(static_cast<uint32_t>(val), cgroup_find_or_create(dir));
    }
}

int64_t fd_write_dispatch(Esper *me, int idx, uint32_t fd, const char *buf,
                          uint64_t len, uint64_t *frame) {
    if (me == nullptr) return -14; // -EFAULT
    if (fd >= kMaxFds) return -9;
    const FdKind kind = me->fds[fd].kind;
    if (kind == FdKind::usermap) {
        // write to /proc/self/{uid,gid}_map -> install the user-ns mapping.
        userns_set_map(me, me->fds[fd].sock_idx == 0, buf, static_cast<uint32_t>(len));
        return static_cast<int64_t>(len);
    }
    if (kind == FdKind::timens) {
        // write to /proc/self/timens_offsets -> set the time-ns MONOTONIC offset.
        timens_set_offset(me, buf, static_cast<uint32_t>(len));
        return static_cast<int64_t>(len);
    }
    if (kind == FdKind::netlink) { // write/send of a netlink request -> generate the dump
        return netlink_send(me->fds[fd].sock_idx, reinterpret_cast<const uint8_t *>(buf), static_cast<uint32_t>(len));
    }
    if (kind == FdKind::file) {
        if (!me->fds[fd].writable) return -9; // -EBADF: opened read-only
        const int64_t w = linux_file_write(me, fd, buf, len);
        if (w > 0 && me->fds[fd].path[0] != 0) {
            kazakiri_notify(me->fds[fd].path, IN_MODIFY);
            cgroup_intercept_write(me->fds[fd].path, buf, len); // cgroup v2 control files
        }
        return w;
    }
    if (kind == FdKind::pipe_write) {
        return linux_pipe_write(idx, fd, buf, len, frame);
    }
    if (kind == FdKind::socket) {
        const int s = me->fds[fd].sock_idx;
        // UDP write() == sendto() to the connect()ed remote (nullptr dst -> the
        // connected peer; antenna returns -EDESTADDRREQ if never connected).
        // connect()+write on a UDP socket is legal & common: busybox nslookup,
        // some getaddrinfo paths. Was wrongly routed through the TCP send path.
        if (antenna_is_udp(s)) {
            return antenna_sendto(s, nullptr, 0,
                                  reinterpret_cast<const uint8_t *>(buf),
                                  static_cast<uint32_t>(len));
        }
        return antenna_tcp_send(s, reinterpret_cast<const uint8_t *>(buf),
                                static_cast<uint32_t>(len));
    }
    if (kind == FdKind::v6_stream) {
        // native-v6 TCP loopback: push into the peer's rbuf and wake it.
        return v6stream_write(me->fds[fd].sock_idx,
                              reinterpret_cast<const uint8_t *>(buf),
                              static_cast<uint32_t>(len));
    }
    if (kind == FdKind::unix_sock) {
        return inc_send(me->fds[fd].sock_idx,
                        reinterpret_cast<const uint8_t *>(buf),
                        static_cast<uint32_t>(len));
    }
    if (kind == FdKind::eventfd) {
        if (len < 8) return -22; // -EINVAL: eventfd write needs a u64
        EventFd *e = eventfd_at(me->fds[fd].sock_idx);
        if (e == nullptr) return -9;
        const uint64_t v = *reinterpret_cast<const uint64_t *>(buf);
        if (v == 0xffffffffffffffffULL) return -22; // reserved sentinel
        // Saturate just below the sentinel.
        const uint64_t max = 0xfffffffffffffffeULL;
        if (max - e->counter < v) e->counter = max;
        else e->counter += v;
        if (e->counter > 0) {
            linux_ipc_wake(Esper::IpcWaitKind::EventfdRead,
                           me->fds[fd].sock_idx);
            linux_ipc_wake(Esper::IpcWaitKind::EpollWait, -1); // wildcard
        }
        return 8;
    }
    if (kind == FdKind::pty_master) {
        return sr_master_write(me->fds[fd].sock_idx,
                               reinterpret_cast<const uint8_t *>(buf),
                               static_cast<uint32_t>(len));
    }
    if (kind == FdKind::pty_slave) {
        return sr_slave_write(me->fds[fd].sock_idx,
                              reinterpret_cast<const uint8_t *>(buf),
                              static_cast<uint32_t>(len));
    }
    // Check the explicit device kinds BEFORE the `fd <= 2` console fallback:
    // a shell redirect (dup2(devnull, 1)) leaves fd 1 with kind devnull, and a
    // write to it must be DISCARDED, not leaked to the console. The fallback only
    // applies to fds 0/1/2 that are still the (default) console.
    if (kind == FdKind::devnull || kind == FdKind::devzero) {
        return static_cast<int64_t>(len); // discard (incl. `>/dev/null` redirects)
    }
    if (kind == FdKind::devrandom) {
        return static_cast<int64_t>(len); // entropy sink; accept silently
    }
    if (kind == FdKind::console || kind == FdKind::devtty || fd <= 2) {
        return console_write(fd, buf, len);
    }
    return -9; // -EBADF
}

// Non-consuming readiness probes for ipc_park_unless_ready (invoked under
// g_esper_lock; must not take any lock themselves). The POLLIN bit (0x1) covers
// both "bytes available" and "peer gone -> EOF is readable".
static bool channel_readable(int s) { return (inc_poll(s) & 0x1u) != 0; }
static bool antenna_readable(int s) { return (antenna_poll(s) & 0x1u) != 0; }
// A blocking timerfd read is "ready" once the timer has expired.
static bool timerfd_expired(int tid) {
    TimerFd *t = timerfd_at(tid);
    return t != nullptr && t->expire_cnt != 0 && read_cntpct() >= t->expire_cnt;
}
static bool pty_master_readable(int s) { return (sr_poll_master(s) & 0x1u) != 0; }
static bool pty_slave_readable(int s) { return (sr_poll_slave(s) & 0x1u) != 0; }
// ppoll's "readiness" probe: not a per-fd check but "did any producer fire since
// the snapshot `snap`?". A changed generation means an fd may have become ready
// in the check-then-park window, so ipc_park_unless_ready returns false (don't
// sleep) and ppoll re-scans. O(1) -- no under-lock fd rescan. (`snap` is the
// uint32_t generation round-tripped through the int `id` parameter.)
static bool poll_gen_changed(int snap) {
    return linux_poll_gen() != static_cast<uint32_t>(snap);
}

int64_t fd_read_dispatch(Esper *me, int idx, uint32_t fd, char *buf,
                         uint64_t len, uint64_t *frame) {
    if (me == nullptr) return -14;
    if (fd >= kMaxFds) return -9;
    const FdKind kind = me->fds[fd].kind;
    if (kind == FdKind::file) {
        return linux_file_read(me, fd, buf, len);
    }
    if (kind == FdKind::pipe_read) {
        return linux_pipe_read(idx, fd, buf, len, frame);
    }
    if (kind == FdKind::socket) {
        const int s = me->fds[fd].sock_idx;
        // UDP read() == recvfrom() from the connect()ed peer (no src address
        // returned). Mirrors recvfrom(207)'s blocking pattern (1000-tick RX
        // pump) and honours the fd's O_NONBLOCK. connect()+read on a UDP socket:
        // busybox nslookup, some getaddrinfo paths.
        if (antenna_is_udp(s)) {
            return antenna_recvfrom(s, reinterpret_cast<uint8_t *>(buf),
                                    static_cast<uint32_t>(len), nullptr, nullptr,
                                    1000, me->fds[fd].nonblock);
        }
        // Try non-blocking first to short-circuit synchronous loopback (where
        // the producer side just delivered into our rx ring); otherwise park.
        for (;;) {
            bool peer_gone = false;
            const int64_t r = antenna_tcp_try_recv(s,
                                                   reinterpret_cast<uint8_t *>(buf),
                                                   static_cast<uint32_t>(len),
                                                   &peer_gone);
            if (r > 0) return r;
            if (peer_gone) return 0; // EOF
            // NB: we deliberately do NOT honour O_NONBLOCK here with -EAGAIN.
            // busybox wget (and curl/apt) set the socket non-blocking for the
            // connect() timeout and then fread()/read() the body WITHOUT clearing
            // it; musl's buffered fread treats a mid-stream EAGAIN as a hard error
            // and aborts ("connection closed prematurely" at ~40 KB). Parking
            // until data arrives (the long-standing behaviour) is what makes those
            // downloaders work over this stack. A true non-blocking client that
            // wants EAGAIN uses recvfrom/recvmsg with MSG_DONTWAIT, handled there.
            // Drain the NIC right now instead of waiting for the 100 Hz
            // network_tick. A receiver that only advances its window once per
            // 10 ms tick is slow enough that the mirror's TCP idle-timeout fires
            // mid-transfer -- SLIRP/the CDN FIN the connection after only tens of
            // KB, truncating large apt index downloads ("connection closed
            // prematurely", non-deterministic by timing). Pulling in-flight
            // segments here + the arrival-ACK they trigger keeps the receive
            // window moving at wire speed, so a 1.8 MB Packages.gz completes.
            // CPU0 only: misaka_mail_drain() is the lock-free virtio consumer
            // that network_tick (also CPU0-gated) owns; EL1 syscalls run with
            // IRQs masked so network_tick can't re-enter us here, but a drain on
            // another core WOULD race CPU0's tick over the used-ring index. Off
            // CPU0 we just park -- CPU0's 100 Hz tick still drives RX. (apt caps
            // EL0 to 1 core for downloads, so its reads always take this path.)
            if (arch::this_cpu_id() == 0 && drivers::misaka_mail_drain() != 0) {
                const int64_t r2 = antenna_tcp_try_recv(
                    s, reinterpret_cast<uint8_t *>(buf),
                    static_cast<uint32_t>(len), &peer_gone);
                if (r2 > 0) return r2;
                if (peer_gone) return 0;
            }
            // Atomic re-check under g_esper_lock before parking: deliver_tcp runs
            // from network_tick on CPU0 and wakes AntennaRecv when the HTTP
            // response lands; if that delivery+wake fell between try_recv (saw
            // empty) and a plain park, the wake was LOST and the reader slept
            // forever -- exactly the unix_sock lost-wakeup the line below already
            // guards. apt's http method blocking-reads the socket after sending
            // GET, so on -smp >1 it intermittently hung waiting on a response
            // that had already arrived. ipc_park_unless_ready makes park-vs-wake
            // one critical section (the waker takes the same lock).
            if (ipc_park_unless_ready(idx, Esper::IpcWaitKind::AntennaRecv, s,
                                      frame, antenna_readable)) {
                return kFdParked;
            }
            // Became ready in the park window -- loop and re-read.
        }
    }
    if (kind == FdKind::unix_sock) {
        const int s = me->fds[fd].sock_idx;
        for (;;) {
            bool peer_gone = false;
            const int64_t r = inc_try_recv(s,
                                           reinterpret_cast<uint8_t *>(buf),
                                           static_cast<uint32_t>(len),
                                           &peer_gone);
            if (r > 0) return r;
            if (peer_gone) return 0;
            // Park on ChannelRecv, but re-check readiness atomically under
            // g_esper_lock so a peer that delivered + woke between inc_try_recv
            // and the park (on another CPU) can't be missed -- the privsep
            // monitor<->child RPC lost-wakeup hang on -smp >1. If it became
            // ready in that window, loop and re-read instead of sleeping.
            if (ipc_park_unless_ready(idx, Esper::IpcWaitKind::ChannelRecv, s,
                                      frame, channel_readable)) {
                return kFdParked;
            }
        }
    }
    if (kind == FdKind::v6_stream) {
        const int i = me->fds[fd].sock_idx;
        for (;;) {
            bool peer_gone = false;
            const int64_t r = v6stream_read(i, reinterpret_cast<uint8_t *>(buf),
                                            static_cast<uint32_t>(len), &peer_gone);
            if (r > 0) return r;
            if (peer_gone) return 0; // EOF (peer closed and buffer drained)
            if (me->fds[fd].nonblock) return -11; // -EAGAIN
            // Park on AntennaRecv keyed by this stream's index; the peer's write /
            // close wakes it. Atomic re-check under g_esper_lock avoids the lost
            // wakeup if the peer delivered between v6stream_read and the park.
            if (ipc_park_unless_ready(idx, Esper::IpcWaitKind::AntennaRecv, i,
                                      frame, v6stream_readable)) {
                return kFdParked;
            }
        }
    }
    if (kind == FdKind::timerfd) {
        if (len < 8) return -22;
        TimerFd *t = timerfd_at(me->fds[fd].sock_idx);
        if (t == nullptr) return -9;
        for (;;) {
            uint64_t exp = 0;
            const uint64_t now = read_cntpct();
            if (t->expire_cnt != 0 && now >= t->expire_cnt) {
                exp = 1;
                if (t->interval_cnt != 0) {
                    exp += (now - t->expire_cnt) / t->interval_cnt;
                    t->expire_cnt += exp * t->interval_cnt; // advance past all missed periods
                } else {
                    t->expire_cnt = 0; // one-shot: disarm
                }
            }
            if (exp != 0) { *reinterpret_cast<uint64_t *>(buf) = exp; return 8; }
            // Not expired. A non-blocking fd (or a disarmed timer, which would
            // block forever) returns -EAGAIN; epoll/poll already report readiness
            // on expiry, so event loops use that. A BLOCKING read parks until the
            // deadline (re-polled at 100 Hz via PollWait) -- previously it wrongly
            // returned -EAGAIN, which busy-loops a read-without-poll caller.
            if (me->fds[fd].nonblock || t->expire_cnt == 0) return -11; // -EAGAIN
            if ((me->sig_pending & ~me->sig_mask) != 0) return -4;      // -EINTR
            if (ipc_park_unless_ready(idx, Esper::IpcWaitKind::PollWait,
                                      me->fds[fd].sock_idx, frame, timerfd_expired,
                                      me->sig_mask)) {
                return kFdParked;
            }
            // woken (expiry or signal) -> loop and re-check
        }
    }
    if (kind == FdKind::signalfd) {
        SignalFd *s = signalfd_at(me->fds[fd].sock_idx);
        if (s == nullptr) return -9;
        const uint64_t deliverable = me->sig_pending & s->mask;
        if (deliverable == 0) return -11; // -EAGAIN: nothing pending in the mask
        if (len < 128) return -22;        // struct signalfd_siginfo is 128 bytes
        const int sig = __builtin_ctzll(deliverable) + 1;
        sig_consume_pending(me, sig); // consume: delivered via the fd
        for (uint32_t i = 0; i < 128; ++i) buf[i] = 0;
        *reinterpret_cast<uint32_t *>(buf) = static_cast<uint32_t>(sig); // ssi_signo
        return 128;
    }
    if (kind == FdKind::inotify) {
        Inotify *in = inotify_at(me->fds[fd].sock_idx);
        if (in == nullptr) return -9;
        const int64_t r = inotify_read_one(in, reinterpret_cast<uint8_t *>(buf), len);
        if (r != -11) return r; // an event (>0) or -EINVAL (buffer too small)
        if (in->nonblock) return -11; // -EAGAIN: ring empty, non-blocking
        // Block until a mutation queues an event (kazakiri_notify wakes us).
        if (linux_ipc_park(idx, Esper::IpcWaitKind::InotifyRead,
                           me->fds[fd].sock_idx, frame) >= 0) {
            return kFdParked;
        }
        return -11;
    }
    if (kind == FdKind::eventfd) {
        if (len < 8) return -22;
        const int s = me->fds[fd].sock_idx;
        EventFd *e = eventfd_at(s);
        if (e == nullptr) return -9;
        if (e->counter == 0) {
            if (e->nonblock) return -11; // -EAGAIN
            if (linux_ipc_park(idx, Esper::IpcWaitKind::EventfdRead, s, frame) >= 0) {
                return kFdParked;
            }
            return -11;
        }
        const uint64_t v = e->semaphore ? 1ULL : e->counter;
        e->counter -= v;
        *reinterpret_cast<uint64_t *>(buf) = v;
        return 8;
    }
    if (kind == FdKind::pty_master) {
        const int s = me->fds[fd].sock_idx;
        for (;;) {
            bool peer_gone = false;
            const int64_t r = sr_master_try_read(s, reinterpret_cast<uint8_t *>(buf),
                                                 static_cast<uint32_t>(len), &peer_gone);
            if (r > 0) return r;
            if (peer_gone) return 0;
            if (me->fds[fd].nonblock) return -11; // -EAGAIN: empty, non-blocking
            // Recheck-under-lock park: a slave write + wake on another CPU
            // between the try and the park must not be lost (SMP pty hang).
            if (ipc_park_unless_ready(idx, Esper::IpcWaitKind::PtyMasterRead, s,
                                      frame, pty_master_readable))
                return kFdParked;
        }
    }
    if (kind == FdKind::pty_slave) {
        const int s = me->fds[fd].sock_idx;
        for (;;) {
            bool peer_gone = false;
            const int64_t r = sr_slave_try_read(s, reinterpret_cast<uint8_t *>(buf),
                                                static_cast<uint32_t>(len), &peer_gone);
            if (r > 0) return r;
            if (peer_gone) return 0;
            // O_NONBLOCK: a non-blocking pty read with no data returns -EAGAIN
            // instead of parking. apt's dpkg pty child sets stdin non-blocking
            // and read()s 1 byte to drain the terminal before exec'ing dpkg;
            // without this it parked forever holding the --status-fd pipe write
            // end, so apt's pselect on the status read end never saw EOF and the
            // whole `apt-get install` deadlocked. (The pipe/eventfd read paths
            // already honour nonblock; the pty paths silently ignored it.)
            if (me->fds[fd].nonblock) return -11; // -EAGAIN
            if (ipc_park_unless_ready(idx, Esper::IpcWaitKind::PtySlaveRead, s,
                                      frame, pty_slave_readable))
                return kFdParked;
        }
    }
    if (kind == FdKind::netlink) { // read/recv of the generated netlink dump
        return netlink_recv(me->fds[fd].sock_idx, reinterpret_cast<uint8_t *>(buf), static_cast<uint32_t>(len));
    }
    if (kind == FdKind::devnull) {
        return 0; // immediate EOF
    }
    if (kind == FdKind::devzero) {
        for (uint64_t i = 0; i < len; ++i) buf[i] = 0;
        return static_cast<int64_t>(len);
    }
    if (kind == FdKind::devrandom) {
        // Prefer hardware entropy from the RandomVector (virtio-rng); fall
        // back to a CNTPCT-mixed LCG when the device isn't present.
        const uint32_t hw = drivers::random_vector_read(
            reinterpret_cast<uint8_t *>(buf), static_cast<uint32_t>(len));
        if (hw > 0) return static_cast<int64_t>(hw);
        uint64_t s = read_cntpct() ^ 0x9e3779b97f4a7c15ULL;
        for (uint64_t i = 0; i < len; ++i) {
            s = s * 6364136223846793005ULL + 1442695040888963407ULL;
            buf[i] = static_cast<char>(s >> 33);
        }
        return static_cast<int64_t>(len);
    }
    if (kind == FdKind::evdev) {
        // Deliver queued console keystrokes as input_event records. Empty -> EAGAIN
        // (evdev consumers poll/epoll for readiness before reading -- see poll's
        // evdev branch -- so they don't spin on this).
        const int n = imaginary_number_district::evdev_read(buf, static_cast<int>(len));
        return n > 0 ? static_cast<int64_t>(n) : static_cast<int64_t>(-11); // -EAGAIN
    }
    if (kind == FdKind::console || kind == FdKind::devtty || fd == 0) {
        // Sets frame[0] itself (or parks; either way the syscall dispatcher
        // must not touch frame[0] -- that's the contract of kFdParked).
        console_read_signalled(me, idx, buf, len, frame);
        return kFdParked;
    }
    return 0; // EOF for unbacked fds (1/2 etc.)
}

// Linux struct iovec { void *iov_base; size_t iov_len; } -- 16 bytes each.
struct IoVec {
    uint64_t base;
    uint64_t len;
};

// EL0t, IRQ enabled, F/A/D masked -- the PSTATE a signal handler starts with
// (matches how the loader starts EL0 code).
constexpr uint64_t kSpsrEl0Handler = 0x340;

// Signal numbers that cannot be blocked, ignored, or caught (POSIX).
constexpr uint64_t kSigKillBit = 1ULL << (9 - 1);
constexpr uint64_t kSigStopBit = 1ULL << (19 - 1);
constexpr uint64_t kNonmaskable = kSigKillBit | kSigStopBit;

// Does a signal's DEFAULT action (SIG_DFL, no handler) terminate the process?
// True for most signals (SIGHUP/INT/QUIT/TERM/ABRT/ALRM/USR1/USR2/PIPE/...).
// False for the default-IGNORE set (SIGCHLD/SIGCONT/SIGURG/SIGWINCH) and the
// default-STOP set (SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU -- Index has no job-control
// stop, so those are dropped rather than killing). Used to decide whether a
// pending SIG_DFL signal, once unblocked/drained, kills the process. (Non-static:
// linux_nanosleep_park in usermode.cpp uses it to deliver signals during sleep.)
bool sig_default_is_terminate(int sig) {
    switch (sig) {
    case 17: /*SIGCHLD*/ case 18: /*SIGCONT*/ case 23: /*SIGURG*/ case 28: /*SIGWINCH*/
        return false; // default: ignore
    case 19: /*SIGSTOP*/ case 20: /*SIGTSTP*/ case 21: /*SIGTTIN*/ case 22: /*SIGTTOU*/
        return false; // default: stop (not implemented -> don't kill)
    default:
        return true;  // default: terminate
    }
}

// Internal helper: assumes caller holds g_esper_lock. Used by both the
// public linux_deliver_signal wrapper below and by fortis931_kill, which
// needs to hold the lock across the abi/state check + the signal delivery
// + the teardown writes as one atomic block.
bool linux_deliver_signal_locked(Esper *e, int sig, uint64_t *frame) {
    if (e == nullptr || e->abi != Abi::Linux || sig <= 0 || sig >= 64) {
        return false;
    }
    const uint64_t bit = 1ULL << (sig - 1);

    // ptrace "Mental Out" intercept: a traced tracee turns most signals into a
    // pending ptrace signal-stop (the syscall-return drain parks it + reports to
    // the tracer's wait4) instead of delivering them. SIGKILL is never trapped.
    // A signal injected by the tracer (CONT/SYSCALL data arg) passes through once
    // via ptrace_inject_sig so the tracer can actually deliver a signal. Setting
    // the sig_pending bit makes an interruptible blocking syscall (ppoll/read)
    // wake so the tracee reaches the drain and stops.
    if (e->ptrace_tracer >= 0 && sig != 9 /*SIGKILL*/) {
        if (e->ptrace_inject_sig == sig) {
            e->ptrace_inject_sig = 0; // one-shot pass-through -> deliver normally
        } else {
            if (e->ptrace_pending_stop == 0) e->ptrace_pending_stop = sig;
            e->sig_pending |= bit;
            return true; // consumed: turned into a pending ptrace-stop
        }
    }

    // rt_sigsuspend wake: a signal arriving at a sigsuspend-parked Esper
    // restores its pre-sigsuspend mask and flips it back to ready. The
    // signal is then delivered to the handler unconditionally (the kernel
    // unblocked it for sigsuspend's duration by definition). Mirrors Linux:
    // restore task->blocked = saved_sigmask BEFORE the handler is set up,
    // so the sigframe gets the original mask and rt_sigreturn restores it
    // after the handler returns.
    const bool waking_sigsuspend = e->wait_sigsuspend;
    if (waking_sigsuspend) {
        e->sig_mask = e->sigsuspend_saved_mask;
        e->wait_sigsuspend = false;
        if (e->state == EsperState::waiting) {
            const uint32_t cpu = arch::this_cpu_id();
            (void)cpu;
            e->state = EsperState::ready;
        }
    }

    // Blocked? Queue as pending unless this is SIGKILL/SIGSTOP which never
    // get blocked. The pending bit is drained when the mask clears (in
    // rt_sigprocmask / rt_sigreturn). The sigsuspend-wake path skips this
    // mask check -- that signal is what we were waiting for, deliver it.
    if (!waking_sigsuspend && !(bit & kNonmaskable) && (e->sig_mask & bit)) {
        e->sig_pending |= bit;
        return true; // "delivered" by being queued
    }

    const uint64_t handler = e->sig_handler[sig];
    if (handler == 0 /*SIG_DFL*/ || handler == 1 /*SIG_IGN*/) {
        return false; // caller applies the default action
    }

    // Any non-current target (frame == nullptr): just mark the signal pending
    // and let the TARGET build its own signal frame on ITS cpu, at its next
    // preempt / syscall-return signal drain. Mainstream kernels deliver signals
    // on the target's return-to-user path -- the sender never writes the
    // target's user stack or mutates its page tables (CoW) off-core. The old
    // code did that off-core write for waiting/ready targets; under SMP that
    // races the target's own faults/execution and intermittently corrupts its
    // user memory (the cpu-N user-pointer smashes 0x11 / 0x40081318). frame !=
    // nullptr means the target IS this cpu's running Esper, so building now is
    // safe and immediate.
    if (frame == nullptr) {
        e->sig_pending |= bit;
        return true;
    }

    // Gather the interrupted EL0 context. For the running Esper (frame != null)
    // it's the live trap frame + system registers; otherwise it's the saved
    // context in the Esper struct (stable under g_esper_lock since target
    // is not running on another CPU -- ruled out above).
    uint64_t regs[31];
    uint64_t user_sp, user_pc, user_pstate;
    if (frame != nullptr) {
        for (uint32_t i = 0; i < 31; ++i) regs[i] = frame[i];
        asm volatile("mrs %0, sp_el0" : "=r"(user_sp));
        asm volatile("mrs %0, elr_el1" : "=r"(user_pc));
        asm volatile("mrs %0, spsr_el1" : "=r"(user_pstate));
    } else {
        if (!e->started) return false;
        for (uint32_t i = 0; i < 31; ++i) regs[i] = e->regs[i];
        user_sp = e->sp_el0;
        user_pc = e->elr;
        user_pstate = e->spsr;
    }

    // Lay out an rt_sigframe below the current SP: { siginfo info(128);
    // ucontext uc; } with uc.uc_sigmask at uc+40 (the current process mask
    // we save here so rt_sigreturn can restore it) and uc.uc_mcontext at
    // uc+168 holding the saved regs.
    constexpr uint64_t kFrameSize = 0x600;
    // SA_ONSTACK (sa_flags bit 0x08000000): if this handler asked for the
    // alternate signal stack and one is installed (ss_flags != SS_DISABLE) and
    // we're not already running on it, build the sigframe at the top of the alt
    // stack instead of below the interrupted SP. This is what lets a SIGSEGV
    // handler run after the normal stack overflowed.
    uint64_t frame_sp = user_sp;
    constexpr uint64_t kSaOnstack = 0x08000000ULL;
    if ((e->sig_flags[sig] & kSaOnstack) && e->ss_flags == 0 && e->ss_size != 0) {
        const bool on_alt = (user_sp > e->ss_sp && user_sp <= e->ss_sp + e->ss_size);
        if (!on_alt) frame_sp = e->ss_sp + e->ss_size; // grows down from the top
    }
    const uint64_t base = (frame_sp - kFrameSize) & ~uint64_t(15);
    const uint64_t uc = base + 128;
    const uint64_t mc = uc + 168;

    // Zero the fixed region, then fill siginfo.si_signo and the mcontext.
    // pr2_write_user only touches page_ref/page_unref (atomic, no lock) so
    // it's safe to invoke while holding g_esper_lock. Zero in 64-byte chunks
    // rather than from a kFrameSize (0x600 = 1.5 KiB) stack buffer: this runs on
    // the boot core's idle-Sister kernel stack (only 8 KiB, vs 64 KiB on
    // secondaries) deep in the syscall/IRQ chain (-> pr2_write_user -> fault ->
    // page alloc), and a preempt here can nest a SECOND signal build -- a 1.5 KiB
    // frame doubled the kernel-stack high-water mark and risked overrunning the
    // 8 KiB stack into adjacent kernel memory (the broad SMP wild-write class).
    uint8_t zero[64] = {};
    for (uint64_t off = 0; off < kFrameSize; off += sizeof(zero)) {
        const uint64_t chunk = (kFrameSize - off < sizeof(zero)) ? kFrameSize - off : sizeof(zero);
        if (!pr2_write_user(e, base + off, zero, chunk)) return false;
    }
    const uint32_t signo = static_cast<uint32_t>(sig);
    if (!pr2_write_user(e, base, &signo, 4)) return false; // siginfo.si_signo

    // A signal with a queued instance (sigqueue/rt_sigqueueinfo) reports
    // si_code=SI_QUEUE and the sender's si_value. The frame was zeroed, so an
    // ordinary signal keeps si_code=SI_USER(0). Offsets: si_code@8, si_value@24.
    // PEEK the oldest queued instance here; the pending bit + queue entry are
    // consumed together by sig_consume_pending at the drain site after delivery.
    int32_t queued_val = 0;
    if (rt_sig_peek(e, sig, &queued_val) >= 0) {
        const int32_t si_code_queue = -1; // SI_QUEUE
        if (!pr2_write_user(e, base + 8, &si_code_queue, 4)) return false;
        if (!pr2_write_user(e, base + 24, &queued_val, 4)) return false; // si_value.sival_int
    }

    // Save current mask in uc_sigmask (the low 8 bytes; the full sigset_t is
    // 128 bytes but we only ever track signals 1..64).
    const uint64_t saved_mask = e->sig_mask;
    if (!pr2_write_user(e, uc + 40, &saved_mask, 8)) return false;

    // Linux semantics: while the handler runs, block this signal itself plus
    // anything in sigaction's sa_mask (SA_NODEFER would suppress the first;
    // we don't honour that flag yet).
    e->sig_mask = (saved_mask | e->sig_act_mask[sig] | bit) & ~kNonmaskable;

    // mcontext: fault_address(0), regs[31], sp, pc, pstate.
    if (!pr2_write_user(e, mc + 8, regs, 31 * 8)) return false;
    if (!pr2_write_user(e, mc + 8 + 31 * 8, &user_sp, 8)) return false;
    if (!pr2_write_user(e, mc + 8 + 32 * 8, &user_pc, 8)) return false;
    if (!pr2_write_user(e, mc + 8 + 33 * 8, &user_pstate, 8)) return false;

    // Build the new EL0 state: enter the handler with (sig, &info, &uc),
    // SP at the frame base, LR = the program's restorer (musl __restore_rt,
    // which issues rt_sigreturn).
    uint64_t nregs[31] = {};
    nregs[0] = static_cast<uint64_t>(sig);
    nregs[1] = base;        // siginfo*
    nregs[2] = uc;          // ucontext*
    nregs[30] = e->sig_restorer[sig]; // LR -> restorer
    if (frame != nullptr) {
        for (uint32_t i = 0; i < 31; ++i) frame[i] = nregs[i];
        asm volatile("msr sp_el0, %0" ::"r"(base));
        asm volatile("msr elr_el1, %0" ::"r"(handler));
        asm volatile("msr spsr_el1, %0" ::"r"(kSpsrEl0Handler));
    } else {
        for (uint32_t i = 0; i < 31; ++i) e->regs[i] = nregs[i];
        e->sp_el0 = base;
        e->elr = handler;
        e->spsr = kSpsrEl0Handler;
    }
    return true;
}

// Public entry point: acquires/releases g_esper_lock around the locked
// helper. Use this from non-fortis931 call sites (rt_sigreturn,
// kSysTgkill / kSysKill, raise) where the caller is not already holding
// the lock.
bool linux_deliver_signal(Esper *e, int sig, uint64_t *frame) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const bool delivered = linux_deliver_signal_locked(e, sig, frame);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return delivered;
}

// Poll/epoll readiness mask for one fd (POLLIN=1, POLLOUT=4, POLLERR=8,
// POLLHUP=0x10, POLLNVAL=0x20), non-consuming. Real poll() needs per-fd
// readiness instead of the old "always ready"; the socket case unblocks sshd.
static uint32_t linux_fd_revents(Esper *me, int fd) {
    if (fd < 0 || static_cast<uint32_t>(fd) >= kMaxFds) return 0x20; // POLLNVAL
    switch (me->fds[fd].kind) {
    case FdKind::socket:     return antenna_poll(me->fds[fd].sock_idx);
    case FdKind::v6_stream:  return v6stream_readable(me->fds[fd].sock_idx) ? 0x5u : 0x4u; // POLLIN|POLLOUT / POLLOUT
    case FdKind::unix_sock:  return inc_poll(me->fds[fd].sock_idx);
    case FdKind::eventfd: {
        EventFd *e = eventfd_at(me->fds[fd].sock_idx);
        uint32_t re = 0x4; if (e != nullptr && e->counter > 0) re |= 0x1; return re;
    }
    case FdKind::timerfd: {
        TimerFd *t = timerfd_at(me->fds[fd].sock_idx);
        return (t != nullptr && t->expire_cnt != 0 && read_cntpct() >= t->expire_cnt) ? 0x1u : 0u;
    }
    case FdKind::signalfd: {
        SignalFd *s = signalfd_at(me->fds[fd].sock_idx);
        return (s != nullptr && (me->sig_pending & s->mask) != 0) ? 0x1u : 0u;
    }
    case FdKind::inotify: {
        Inotify *in = inotify_at(me->fds[fd].sock_idx);
        return inotify_has_events(in) ? 0x1u : 0u;
    }
    case FdKind::pipe_read:  return aiwass_readable(me->fds[fd].pipe_idx) ? 0x1u : 0u;
    case FdKind::pipe_write: return aiwass_writable(me->fds[fd].pipe_idx) ? 0x4u : 0u;
    case FdKind::console:
    case FdKind::devtty:
        // POLLOUT always writable; POLLIN only when a byte is actually waiting.
        // Returning 0x5 (always POLLIN-ready) made ppoll(stdin, POLLIN) report
        // ready every iteration -- busybox ash in SCRIPT mode ppoll's fd 0 and
        // busy-looped forever (`sh file.sh` / `#!/bin/sh` hung at 100% CPU, never
        // running the script). has_input() is a non-destructive PL011 FIFO peek;
        // with no byte we report not-readable so ppoll parks (100 Hz network_tick
        // re-scans + wakes PollWait), and the parked reader drains via try_read.
        return 0x4u | (imaginary_number_district::has_input() ? 0x1u : 0u);
    case FdKind::pty_master: return sr_poll_master(me->fds[fd].sock_idx);
    case FdKind::pty_slave:  return sr_poll_slave(me->fds[fd].sock_idx);
    case FdKind::evdev:
        // /dev/input/event0: POLLIN only when the input-event queue actually holds a
        // record, so a poll/epoll/select-based reader parks instead of busy-looping
        // on an empty device (the standard way to wait for keyboard input). Input-
        // only, so never POLLOUT. (Was falling through to the always-ready default.)
        return imaginary_number_district::evdev_avail() > 0 ? 0x1u : 0u;
    case FdKind::closed:     return 0x20;
    default:                 return 0x5; // file/dev*: always ready
    }
}

// Does `me` have search (execute) permission on directory `st`? Picks the class
// the same way the openat file-perm check does: owner if euid==uid, else group
// if egid==gid, else other; the x bit (1) grants traversal.
static bool dir_search_ok(Esper *me, const LateranEntry &st) {
    uint32_t shift;
    if (me->euid == st.uid)      shift = 6;
    else if (me->egid == st.gid) shift = 3;
    else                         shift = 0;
    return ((st.mode >> shift) & 0x1u) != 0;
}
// POSIX directory-search enforcement: to reach a file you need x on EVERY ancestor
// directory. Returns true if traversal is DENIED (some ancestor dir positively
// lacks search permission for `me`). Fail-open on anything ambiguous -- a path we
// can't stat, a non-directory prefix, mode 0, or an over-long path -- so this only
// ever blocks when it is certain a real directory withholds x. The caller gates
// this behind the same non-root / dropped-CAP_DAC_OVERRIDE check as file perms, so
// crowley (euid 0) never enters here and every all-root program is unaffected.
static bool path_search_denied(Esper *me, const char *abs) {
    if (abs == nullptr || abs[0] != '/') return false;
    int last = 0; // index of the final '/', separating the leaf component
    for (int i = 0; abs[i]; ++i) { if (abs[i] == '/') last = i; }
    LateranEntry st = {};
    if (lateran_stat("/", &st) && st.mode != 0 &&
        (st.mode & 0170000u) == 0040000u /*S_IFDIR*/ && !dir_search_ok(me, st))
        return true;
    char buf[512];
    for (int i = 1; i <= last; ++i) {
        if (abs[i] != '/') continue;
        if (i >= static_cast<int>(sizeof(buf))) return false; // too long -> don't block
        for (int k = 0; k < i; ++k) buf[k] = abs[k];
        buf[i] = '\0';
        LateranEntry ps = {};
        if (lateran_stat(buf, &ps) && ps.mode != 0 &&
            (ps.mode & 0170000u) == 0040000u /*S_IFDIR*/ && !dir_search_ok(me, ps))
            return true;
    }
    return false;
}

void linux_syscall_dispatch(uint64_t *frame) {
    namespace district = imaginary_number_district;
    const uint64_t nr = frame[8];
    Esper *me = cur_esper();
    if (me != nullptr) me->last_syscall = static_cast<uint32_t>(nr); // [WD] hang diag
    switch (nr) {

    // ---- I/O ----------------------------------------------------------
    case 64 /*write*/: {
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        const uint64_t buf = frame[1];
        const uint64_t len = frame[2];
        if (buf != 0 && !ensure_user(me, buf, len)) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        const int idx = esper_running_index();
        const int64_t r = fd_write_dispatch(me, idx, fd,
                                            reinterpret_cast<const char *>(buf),
                                            len, frame);
        if (r == kFdParked) return; // frame[0] is set on resume
        // cgroups io.max: charge block-file writes (no-op unless in an io.max cgroup).
        if (r > 0 && fd < kMaxFds && me->fds[fd].kind == FdKind::file)
            cgroup_io_charge(me, static_cast<uint64_t>(r), true);
        frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 66 /*writev*/: {
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        const uint64_t iov_va = frame[1];
        const uint64_t cnt = frame[2];
        if (cnt > 1024) { frame[0] = static_cast<uint64_t>(-22); return; } // UIO_MAXIOV: bound before cnt*16 can overflow
        if (!ensure_user(me, iov_va, cnt * sizeof(IoVec))) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        const IoVec *iov = reinterpret_cast<const IoVec *>(iov_va);
        const int idx = esper_running_index();
        int64_t total = 0;
        for (uint64_t i = 0; i < cnt; ++i) {
            if (iov[i].len == 0) continue;
            if (!ensure_user(me, iov[i].base, iov[i].len)) {
                frame[0] = static_cast<uint64_t>(-14); return;
            }
            const char *vb = reinterpret_cast<const char *>(iov[i].base);
            const int64_t n = fd_write_dispatch(me, idx, fd, vb, iov[i].len, frame);
            if (n == kFdParked) return;
            if (n < 0) {
                frame[0] = static_cast<uint64_t>(total > 0 ? total : n);
                return;
            }
            total += n;
        }
        frame[0] = static_cast<uint64_t>(total);
        return;
    }
    case 63 /*read*/: {
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        const uint64_t buf = frame[1];
        const uint64_t len = frame[2];
        if (!ensure_user(me, buf, len)) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        const int idx = esper_running_index();
        const int64_t r = fd_read_dispatch(me, idx, fd, reinterpret_cast<char *>(buf), len, frame);
        if (r == kFdParked) return; // frame[0] is set (console or pipe)
        // cgroups io.max: charge block-file reads (no-op unless in an io.max cgroup).
        if (r > 0 && fd < kMaxFds && me->fds[fd].kind == FdKind::file)
            cgroup_io_charge(me, static_cast<uint64_t>(r), false);
        frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 65 /*readv*/: {
        // readv(fd, iov, cnt): read sequentially into each iovec. Used by
        // musl's buffered stdio fread path. Backed by the same fd dispatch.
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        const uint64_t iov_va = frame[1];
        const uint64_t cnt = frame[2];
        if (cnt > 1024) { frame[0] = static_cast<uint64_t>(-22); return; } // UIO_MAXIOV: bound before cnt*16 can overflow
        if (!ensure_user(me, iov_va, cnt * sizeof(IoVec))) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        const IoVec *iov = reinterpret_cast<const IoVec *>(iov_va);
        const int idx = esper_running_index();
        int64_t total = 0;
        for (uint64_t i = 0; i < cnt; ++i) {
            if (iov[i].len == 0) continue;
            if (!ensure_user(me, iov[i].base, iov[i].len)) {
                frame[0] = static_cast<uint64_t>(-14); return;
            }
            char *b = reinterpret_cast<char *>(iov[i].base);
            const int64_t n = fd_read_dispatch(me, idx, fd, b, iov[i].len, frame);
            if (n == kFdParked) return;
            if (n <= 0) break;
            total += n;
            if (static_cast<uint64_t>(n) < iov[i].len) break; // short read
        }
        frame[0] = static_cast<uint64_t>(total);
        return;
    }
    case 67 /*pread64*/: {
        // pread64(fd, buf, count, offset): read at `offset` WITHOUT moving the
        // fd position (POSIX). openjdk25's nio/zip uses it where openjdk8 used a
        // plain read. Implement by save-seek-read-restore on the existing fd
        // cursor (same primitives lseek uses). Mirrors Linux's pread64 contract.
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        const uint64_t buf = frame[1];
        const uint64_t len = frame[2];
        const uint64_t offset = frame[3];
        if (!ensure_user(me, buf, len)) { frame[0] = static_cast<uint64_t>(-14); return; }
        if (!linux_fd_is_file(me, fd)) { frame[0] = static_cast<uint64_t>(-29); return; } // -ESPIPE
        const uint64_t save = linux_fd_tell(me, fd);
        linux_fd_seek(me, fd, offset);
        const int64_t r = linux_file_read(me, fd, reinterpret_cast<char *>(buf), len);
        linux_fd_seek(me, fd, save); // restore: pread must not move the cursor
        frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 68 /*pwrite64*/: {
        // pwrite64(fd, buf, count, offset): write at `offset` WITHOUT moving the
        // fd position (POSIX). The seek-write-restore mirror of pread64 above;
        // SQLite and other random-access writers rely on it (it was -ENOSYS, so
        // those silently lost data). Same save-seek-write-restore primitives.
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        const uint64_t buf = frame[1];
        const uint64_t len = frame[2];
        const uint64_t offset = frame[3];
        if (!ensure_user(me, buf, len)) { frame[0] = static_cast<uint64_t>(-14); return; }
        if (!linux_fd_is_file(me, fd)) { frame[0] = static_cast<uint64_t>(-29); return; } // -ESPIPE
        const uint64_t save = linux_fd_tell(me, fd);
        linux_fd_seek(me, fd, offset);
        const int64_t w = linux_file_write(me, fd, reinterpret_cast<const char *>(buf), len);
        linux_fd_seek(me, fd, save); // restore: pwrite must not move the cursor
        frame[0] = static_cast<uint64_t>(w);
        return;
    }
    case 69 /*preadv*/:
    case 70 /*pwritev*/: {
        // p{read,write}v(fd, iov, iovcnt, pos_l, pos_h): scatter/gather at an
        // explicit offset WITHOUT moving the fd cursor. The vectored siblings of
        // pread64/pwrite64 (were -ENOSYS, and unlike readv/writev some libs use
        // ONLY the positioned form, so there was no fallback). 64-bit splits the
        // offset across two arg slots; recombine. Seek-once, run the iovecs
        // contiguously from there, then restore the cursor.
        const bool is_write = (nr == 70);
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        const uint64_t iov_va = frame[1];
        const uint64_t cnt = frame[2];
        const uint64_t off = frame[3] | (frame[4] << 32);
        if (cnt > 1024) { frame[0] = static_cast<uint64_t>(-22); return; } // UIO_MAXIOV
        if (!ensure_user(me, iov_va, cnt * sizeof(IoVec))) { frame[0] = static_cast<uint64_t>(-14); return; }
        if (!linux_fd_is_file(me, fd)) { frame[0] = static_cast<uint64_t>(-29); return; } // -ESPIPE
        const IoVec *iov = reinterpret_cast<const IoVec *>(iov_va);
        const uint64_t save = linux_fd_tell(me, fd);
        linux_fd_seek(me, fd, off);
        int64_t total = 0;
        for (uint64_t i = 0; i < cnt; ++i) {
            if (iov[i].len == 0) continue;
            if (!ensure_user(me, iov[i].base, iov[i].len)) { total = total ? total : -14; break; }
            const int64_t n = is_write
                ? linux_file_write(me, fd, reinterpret_cast<const char *>(iov[i].base), iov[i].len)
                : linux_file_read(me, fd, reinterpret_cast<char *>(iov[i].base), iov[i].len);
            if (n <= 0) { if (total == 0 && n < 0) total = n; break; }
            total += n;
            if (static_cast<uint64_t>(n) < iov[i].len) break; // short transfer
        }
        linux_fd_seek(me, fd, save); // positioned I/O must not move the cursor
        frame[0] = static_cast<uint64_t>(total);
        return;
    }
    case 168 /*getcpu*/: {
        // getcpu(*cpu, *node, tcache): current CPU + NUMA node. openjdk25's
        // runtime queries it for thread/heap placement (openjdk8 didn't). tcache
        // is ignored (Linux has since 2.6.24). Index is a single NUMA node (0).
        const uint64_t cpu_va = frame[0];
        const uint64_t node_va = frame[1];
        if (cpu_va != 0) {
            if (!ensure_user(me, cpu_va, 4)) { frame[0] = static_cast<uint64_t>(-14); return; }
            *reinterpret_cast<uint32_t *>(cpu_va) = arch::this_cpu_id();
        }
        if (node_va != 0) {
            if (!ensure_user(me, node_va, 4)) { frame[0] = static_cast<uint64_t>(-14); return; }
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
        const uint64_t fd = frame[0];
        const int64_t off = static_cast<int64_t>(frame[1]);
        const uint64_t whence = frame[2];
        if (!linux_fd_is_file(me, static_cast<uint32_t>(fd))) {
            frame[0] = static_cast<uint64_t>(-29); // -ESPIPE for console/pipe
            return;
        }
        uint64_t base = 0;
        if (whence == 1 /*SEEK_CUR*/) {
            base = linux_fd_tell(me, static_cast<uint32_t>(fd));
        } else if (whence == 2 /*SEEK_END*/) {
            const int64_t sz = linux_fd_size(me, static_cast<uint32_t>(fd));
            base = (sz > 0) ? static_cast<uint64_t>(sz) : 0;
        }
        const uint64_t pos = base + static_cast<uint64_t>(off);
        linux_fd_seek(me, static_cast<uint32_t>(fd), pos);
        frame[0] = pos;
        return;
    }
    case 29 /*ioctl*/: {
        const uint64_t fd = frame[0];
        // musl passes the request as a signed int that gets sign-extended into
        // x1 -- ioctls with bit 31 set (any _IOR with non-zero size) arrive as
        // 0xFFFFFFFF........  Mask to the canonical 32-bit value so the
        // comparisons below stay readable.
        const uint64_t req = frame[1] & 0xFFFFFFFFULL;
        const uint64_t arg = frame[2];
        // "Is this fd a tty?"  An explicit openat("/dev/console") / "/dev/tty"
        // / "/dev/pts/N" returns one of the FdKind tty variants; fd 0/1/2
        // start out as FdKind::console at exec time and dup2(pipe_w, 1) etc.
        // will overwrite that. Checking the kind (not the fd number) is what
        // lets `cmd | wc` look like a pipe to the child and not a terminal.
        const FdKind kk = (me != nullptr && fd < kMaxFds) ? me->fds[fd].kind
                                                           : FdKind::closed;
        const bool is_tty = kk == FdKind::console || kk == FdKind::devtty ||
                            kk == FdKind::pty_master || kk == FdKind::pty_slave;
        const bool is_master = (kk == FdKind::pty_master);
        // evdev ioctls on /dev/input/event0 -- libinput/SDL/evtest query the
        // device identity + capabilities before reading events. low 16 bits =
        // (type 'E'<<8 | nr); the EVIOCG{NAME,BIT} size is in bits 16..29.
        if (kk == FdKind::evdev) {
            const uint32_t low = static_cast<uint32_t>(req & 0xffff);
            const uint32_t sz = static_cast<uint32_t>((req >> 16) & 0x3fff);
            if (low == 0x4501) { // EVIOCGVERSION -> int (1.0.1)
                if (!ensure_user(me, arg, 4)) { frame[0] = static_cast<uint64_t>(-14); return; }
                *reinterpret_cast<int32_t *>(arg) = 0x010001;
                frame[0] = 0; return;
            }
            if (low == 0x4502) { // EVIOCGID -> struct input_id { bustype, vendor, product, version }
                if (!ensure_user(me, arg, 8)) { frame[0] = static_cast<uint64_t>(-14); return; }
                uint16_t *id = reinterpret_cast<uint16_t *>(arg);
                id[0] = 0x06 /*BUS_VIRTUAL*/; id[1] = 0x1d1e; id[2] = 0x0001; id[3] = 0x0001;
                frame[0] = 0; return;
            }
            if (low == 0x4506) { // EVIOCGNAME(len) -> device name string
                const char *name = "Index Virtual Keyboard";
                uint32_t i = 0;
                if (sz > 0 && ensure_user(me, arg, sz)) {
                    char *d = reinterpret_cast<char *>(arg);
                    for (; name[i] && i + 1 < sz; ++i) d[i] = name[i];
                    d[i] = 0; ++i;
                }
                frame[0] = static_cast<uint64_t>(i); return;
            }
            if (low == 0x4520) { // EVIOCGBIT(0,len) -> supported event-type bitmask: EV_SYN|EV_KEY
                if (sz > 0 && ensure_user(me, arg, sz)) {
                    uint8_t *d = reinterpret_cast<uint8_t *>(arg);
                    for (uint32_t i = 0; i < sz; ++i) d[i] = 0;
                    d[0] = (1u << 0) | (1u << 1); // EV_SYN(0), EV_KEY(1)
                }
                frame[0] = static_cast<uint64_t>(sz); return;
            }
            frame[0] = 0; return; // other evdev probes: succeed quietly
        }
        // fbdev geometry ioctls on /dev/fb0 -- fbi / SDL linuxfb / Qt read these
        // before mmap()ing the framebuffer. Fill the essential fields for a
        // 32bpp XRGB8888 framebuffer; the rest stay zero.
        if (kk == FdKind::devfb &&
            (req == 0x4600 /*FBIOGET_VSCREENINFO*/ || req == 0x4602 /*FBIOGET_FSCREENINFO*/)) {
            uint64_t fpa = 0; uint32_t w = 0, h = 0, stride = 0;
            if (!drivers::ramfb_info(&fpa, &w, &h, &stride)) { frame[0] = static_cast<uint64_t>(-19); return; }
            if (req == 0x4600) { // struct fb_var_screeninfo (160 bytes)
                if (!ensure_user(me, arg, 160)) { frame[0] = static_cast<uint64_t>(-14); return; }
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
                if (!ensure_user(me, arg, 80)) { frame[0] = static_cast<uint64_t>(-14); return; }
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
        if (req == 0x5413 /*TIOCGWINSZ*/ && is_tty && arg != 0 && ensure_user(me, arg, 8)) {
            // Must reject non-tty fds: musl's isatty() probes by issuing this
            // ioctl, so always-succeed had ls/grep treating piped stdout as
            // a terminal and emitting columnar+color output instead of one
            // file per line, breaking `ls | wc -l` (94 files reported as 9).
            uint16_t *ws = reinterpret_cast<uint16_t *>(arg); // {row,col,xpixel,ypixel}
            ws[2] = 0; ws[3] = 0;
            if (kk == FdKind::pty_master || kk == FdKind::pty_slave) {
                SisterRelay *r = sr_at(me->fds[fd].sock_idx);
                ws[0] = r ? r->rows : 24;
                ws[1] = r ? r->cols : 80;
            } else {
                ws[0] = 24; ws[1] = 80;
            }
            frame[0] = 0;
        } else if (req == 0x5414 /*TIOCSWINSZ*/ && is_tty && arg != 0 && ensure_user(me, arg, 8)) {
            const uint16_t *ws = reinterpret_cast<const uint16_t *>(arg);
            if (kk == FdKind::pty_master || kk == FdKind::pty_slave) {
                SisterRelay *r = sr_at(me->fds[fd].sock_idx);
                if (r) { r->rows = ws[0]; r->cols = ws[1]; }
            }
            frame[0] = 0;
        } else if (req == 0x80045430 /*TIOCGPTN*/ && is_master && arg != 0 &&
                   ensure_user(me, arg, 4)) {
            // Master fd -> slave number for /dev/pts/N lookup.
            *reinterpret_cast<int32_t *>(arg) = me->fds[fd].sock_idx;
            frame[0] = 0;
        } else if (req == 0x40045431 /*TIOCSPTLCK*/ && is_master && arg != 0 &&
                   ensure_user(me, arg, 4)) {
            const int lock = *reinterpret_cast<const int32_t *>(arg);
            SisterRelay *r = sr_at(me->fds[fd].sock_idx);
            if (r) r->slave_locked = (lock != 0);
            frame[0] = 0;
        } else if (req == 0x5401 /*TCGETS*/ && is_tty && arg != 0 && ensure_user(me, arg, 36)) {
            // The kernel `struct termios` TCGETS fills is EXACTLY 36 bytes
            // (4 tcflag_t + c_line + c_cc[NCCS=19]); glibc's tcgetattr passes a
            // 36-byte __kernel_termios. Writing 44 (a termios2-sized blob) here
            // overran the caller's buffer by 8 bytes and smashed its stack canary
            // -- "*** stack smashing detected ***" aborted dpkg-deb's file
            // extraction whenever its stdout was a tty (so `apt install`'s dpkg
            // --unpack died; the bug hid when stdout was redirected to a file).
            const uint8_t *t = termios_blob();
            if (kk == FdKind::pty_master || kk == FdKind::pty_slave) {
                SisterRelay *r = sr_at(me->fds[fd].sock_idx);
                if (r) t = r->termios;
            }
            for (uint32_t i = 0; i < 36; ++i) reinterpret_cast<uint8_t *>(arg)[i] = t[i];
            frame[0] = 0;
        } else if ((req == 0x5402 || req == 0x5403 || req == 0x5404) /*TCSETS/W/F*/ &&
                   is_tty && arg != 0 && ensure_user(me, arg, 36)) {
            uint8_t *t = termios_blob();
            if (kk == FdKind::pty_master || kk == FdKind::pty_slave) {
                SisterRelay *r = sr_at(me->fds[fd].sock_idx);
                if (r) t = r->termios;
            }
            for (uint32_t i = 0; i < 36; ++i) t[i] = reinterpret_cast<const uint8_t *>(arg)[i];
            // If this TCSETS is for the console (not a pty), republish ISIG +
            // VINTR for the PL011 IRQ-path SIGINT generator. c_lflag at byte
            // 12 (bit 0 = ISIG); c_cc[VINTR] at byte 17.
            if (kk == FdKind::console) {
                const uint32_t lflag = *reinterpret_cast<const uint32_t *>(t + 12);
                const bool isig_on = (lflag & 0x01) != 0;
                const char vintr = static_cast<char>(t[17]);
                district::set_console_isig(isig_on, vintr != 0 ? vintr : 3);
                const char vsusp = static_cast<char>(t[17 + 10]); // c_cc[VSUSP]
                district::set_console_vsusp(vsusp != 0 ? vsusp : 26);
            }
            frame[0] = 0;
        } else if (req == 0x540E /*TIOCSCTTY*/ && is_tty) {
            // Acquire the controlling tty. Linux sets the tty's foreground
            // process group (and session) to the acquirer's right here: the
            // session leader that opens a pty becomes its foreground group.
            // WITHOUT this, the pty kept a STALE fg pgrp (the sshd session's,
            // e.g. 8) so the freshly setsid+exec'd shell (pgrp 9) ran its
            // job-control init -- while (tcgetpgrp(tty) != getpgrp()) kill(0,
            // SIGTTIN); -- forever, SIGTTIN'd itself and died (no prompt). It
            // "worked" before only when the fg pgrp raced to the right value.
            // Stamping it here at ctty-acquire makes it deterministic. ptys
            // carry it in the SisterRelay; the console keeps its existing
            // (working) global behaviour.
            if ((kk == FdKind::pty_master || kk == FdKind::pty_slave) &&
                me != nullptr) {
                SisterRelay *r = sr_at(me->fds[fd].sock_idx);
                if (r != nullptr) {
                    r->fg_pgid = static_cast<int>(me->pgrp);
                    r->sid = static_cast<int>(me->sid);
                }
            }
            frame[0] = 0;
        } else if (req == 0x540F /*TIOCGPGRP*/ && is_tty && arg != 0 && ensure_user(me, arg, 4)) {
            // Foreground process group of the *controlling tty* -- MUST be
            // per-tty. A single global value let the console shell's pgrp leak
            // onto the SSH pty, so the pty shell's job-control init loop
            //   while (tcgetpgrp(tty) != getpgrp()) kill(0, SIGTTIN);
            // never matched and spun forever (ioctl<->kill), so it never printed
            // its prompt. ptys carry their own fg pgrp in the SisterRelay; the
            // console keeps the global (the PL011 VINTR IRQ path reads it for
            // SIGINT). If this tty's fg pgrp is unset, report the CALLER as
            // foreground so the loop exits on its first iteration.
            int32_t fg = 0;
            if (kk == FdKind::pty_master || kk == FdKind::pty_slave) {
                SisterRelay *r = sr_at(me->fds[fd].sock_idx);
                if (r != nullptr && r->fg_pgid > 0) fg = r->fg_pgid;
            } else {
                fg = static_cast<int32_t>(district::get_fg_pgrp());
            }
            *reinterpret_cast<int32_t *>(arg) =
                (fg > 0) ? fg : (me != nullptr ? static_cast<int32_t>(me->pgrp) : 1);
            frame[0] = 0;
        } else if (req == 0x5410 /*TIOCSPGRP*/ && is_tty && arg != 0 && ensure_user(me, arg, 4)) {
            // tcsetpgrp: install the new fg pgrp on THIS tty. ptys store it in
            // their own SisterRelay; the console updates the global the VINTR
            // IRQ path reads when delivering SIGINT.
            const uint32_t newpg = *reinterpret_cast<const uint32_t *>(arg);
            if (kk == FdKind::pty_master || kk == FdKind::pty_slave) {
                SisterRelay *r = sr_at(me->fds[fd].sock_idx);
                if (r != nullptr) r->fg_pgid = static_cast<int>(newpg);
            } else {
                district::set_fg_pgrp(newpg);
            }
            frame[0] = 0;
        } else if (req == 0x5421 /*FIONBIO*/) {
            // Set non-blocking mode -- accept silently.
            frame[0] = 0;
        } else if (req == 0x540B /*TCFLSH*/) {
            // Flush tty input/output: we have no pending buffers per-tty yet.
            frame[0] = 0;
        } else {
            frame[0] = static_cast<uint64_t>(-25); // -ENOTTY
        }
        return;
    }
    case 56 /*openat*/: {
        // openat(dirfd, path, flags, mode): resolve cwd-relative paths against
        // either the dirfd's stored path (a real open dir) or the caller's
        // cwd (AT_FDCWD or anything else). Honours O_CREAT/O_TRUNC/O_WRONLY/
        // O_RDWR/O_APPEND so programs can create + write files.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int32_t dirfd = static_cast<int32_t>(frame[0]);
        const uint64_t path_va = frame[1];
        const uint64_t flags = frame[2];
        if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        const bool tmpfile = (flags & 0x400000) != 0;   // __O_TMPFILE: anon temp in a dir
        const bool writable = (flags & 0x3) != 0 || tmpfile; // O_WRONLY(1) | O_RDWR(2)
        const bool create = (flags & 0x40) != 0 || tmpfile;  // O_CREAT (O_TMPFILE always creates)
        const bool excl = (flags & 0x80) != 0 && !tmpfile;   // O_EXCL (with O_CREAT)
        const bool trunc = (flags & 0x200) != 0;        // O_TRUNC
        const bool append = (flags & 0x400) != 0;       // O_APPEND
        char abs[kCwdCap];
        if (!resolve_at(me, dirfd, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        // overlayfs M3: opening a lowerdir-only file for write copies it up into
        // the writable upperdir and redirects the open there (no-op unless an
        // overlay with an upperdir covers `abs`).
        if (writable || create) overlay_copyup(me, abs, kCwdCap);
        // /proc/<pid>/ns/{uts,net} (and /proc/self/ns/...): a namespace handle.
        // open() returns an nsfd carrying the target's ns slot; setns(fd, nstype)
        // then joins it. This is the "join an existing namespace" primitive that
        // nsenter / docker exec use (and the RTM_SETLINK netns move a veth needs).
        // ns_kind (stored in the nsfd's pipe_idx, unused for nsfds): 0=uts, 1=net.
        if (me != nullptr) {
            int ns_target = -1;
            int ns_kind = -1;
            auto ns_leaf_kind = [](const char *leaf) -> int {
                if (str_eq(leaf, "uts")) return 0;
                if (str_eq(leaf, "net")) return 1;
                return -1;
            };
            if (str_prefix(abs, "/proc/self/ns/")) {
                ns_kind = ns_leaf_kind(abs + 14);
                if (ns_kind == 0) ns_target = me->uts_ns;
                else if (ns_kind == 1) ns_target = me->net_ns;
            } else if (str_prefix(abs, "/proc/")) {
                const char *q = abs + 6;
                uint32_t pid = 0;
                while (*q >= '0' && *q <= '9') { pid = pid * 10 + (*q - '0'); ++q; }
                if (q != abs + 6 && str_prefix(q, "/ns/")) {
                    ns_kind = ns_leaf_kind(q + 4);
                    if (ns_kind >= 0) {
                        for (uint32_t i = 0; i < kMaxEspers; ++i) {
                            Esper *c = esper_at(i);
                            if (c != nullptr && c->pid == pid && c->state != EsperState::free &&
                                c->state != EsperState::exited && c->state != EsperState::faulted) {
                                ns_target = (ns_kind == 0) ? c->uts_ns : c->net_ns; break;
                            }
                        }
                        if (ns_target < 0) { frame[0] = static_cast<uint64_t>(-3); return; } // -ESRCH
                    }
                }
            }
            if (ns_target >= 0 && ns_kind >= 0) {
                const uint32_t lim = me->rlimits[7].cur < kMaxFds
                                         ? static_cast<uint32_t>(me->rlimits[7].cur) : kMaxFds;
                int nfd = -1;
                for (uint32_t i = 0; i < lim; ++i) {
                    if (me->fds[i].kind == FdKind::closed) { nfd = static_cast<int>(i); break; }
                }
                if (nfd < 0) { frame[0] = static_cast<uint64_t>(-24); return; } // -EMFILE
                me->fds[nfd] = Fd{};
                me->fds[nfd].kind = FdKind::nsfd;
                me->fds[nfd].sock_idx = ns_target;  // the ns slot; close() is kind-gated
                me->fds[nfd].pipe_idx = ns_kind;    // 0=uts, 1=net (which ns this handle joins)
                frame[0] = static_cast<uint64_t>(nfd);
                return;
            }
            // /proc/self/{uid,gid}_map: opened for writing to install a user-ns map.
            const int mapkind = str_eq(abs, "/proc/self/uid_map") ? 0
                              : str_eq(abs, "/proc/self/gid_map") ? 1 : -1;
            if (mapkind >= 0) {
                const uint32_t lim = me->rlimits[7].cur < kMaxFds
                                         ? static_cast<uint32_t>(me->rlimits[7].cur) : kMaxFds;
                int nfd = -1;
                for (uint32_t i = 0; i < lim; ++i) {
                    if (me->fds[i].kind == FdKind::closed) { nfd = static_cast<int>(i); break; }
                }
                if (nfd < 0) { frame[0] = static_cast<uint64_t>(-24); return; }
                me->fds[nfd] = Fd{};
                me->fds[nfd].kind = FdKind::usermap;
                me->fds[nfd].sock_idx = mapkind; // 0 = uid_map, 1 = gid_map
                me->fds[nfd].writable = true;
                frame[0] = static_cast<uint64_t>(nfd);
                return;
            }
            // /proc/self/timens_offsets: write sets the time-ns MONOTONIC offset.
            if (str_eq(abs, "/proc/self/timens_offsets")) {
                int nfd = -1;
                for (uint32_t i = 0; i < kMaxFds; ++i)
                    if (me->fds[i].kind == FdKind::closed) { nfd = static_cast<int>(i); break; }
                if (nfd < 0) { frame[0] = static_cast<uint64_t>(-24); return; }
                me->fds[nfd] = Fd{};
                me->fds[nfd].kind = FdKind::timens;
                me->fds[nfd].writable = true;
                frame[0] = static_cast<uint64_t>(nfd);
                return;
            }
        }
        // O_CREAT|O_EXCL on an existing path must fail EEXIST. GNU tar extracts
        // every file with open(O_CREAT|O_EXCL) and falls back to unlink+retry on
        // EEXIST -- with O_EXCL ignored, extraction over a leftover file silently
        // skipped both the truncate and the unlink, so a shorter new file kept
        // the old file's tail bytes (dpkg-deb --control over dpkg's lingering
        // tmp.ci produced a control file with the previous package's trailing
        // lines -- the apt "parsing file tmp.ci/control: field name 'ano'" abort).
        if (create && excl) {
            LateranEntry exst = {};
            if (lateran_stat_nofollow(abs, &exst) || lateran_is_dir(abs)) {
                frame[0] = static_cast<uint64_t>(-17); // -EEXIST
                return;
            }
        }
        // Chroot-relative view for the synthetic /dev/* lookups below: resolve_at
        // prepends the chroot root (me->root_dir) to absolute paths, so inside a
        // chroot abs is e.g. "/apt-debian/dev/null" -- which str_eq(abs,"/dev/null")
        // never matches. The rootfs's /dev is usually empty, so /dev/null etc.
        // then failed ENOENT *inside every chroot*. dpkg --unpack opens /dev/null
        // to wire its decompressor's stdin: that ENOENT broke the control-tar
        // stream and surfaced as "package control information contained directory".
        const char *dev = abs;
        if (me->root_dir[0] != 0) {
            uint32_t rl = 0; while (me->root_dir[rl] != 0) ++rl;
            bool pref = true;
            for (uint32_t i = 0; i < rl; ++i) if (abs[i] != me->root_dir[i]) { pref = false; break; }
            // Component boundary: "/apt-debianX" must NOT match root "/apt-debian".
            if (pref && (abs[rl] == '/' || abs[rl] == 0)) { dev = abs + rl; if (dev[0] == 0) dev = "/"; }
        }

        // /dev/* synthetic devices come ahead of the on-disk lookup so they
        // work even when the rootfs has no device nodes.
        {
            FdKind dk = FdKind::closed;
            if (str_eq(dev, "/dev/null")) dk = FdKind::devnull;
            else if (str_eq(dev, "/dev/zero")) dk = FdKind::devzero;
            else if (str_eq(dev, "/dev/random") || str_eq(dev, "/dev/urandom"))
                dk = FdKind::devrandom;
            else if (str_eq(dev, "/dev/tty") || str_eq(dev, "/dev/console"))
                dk = FdKind::devtty;
            else if (str_eq(dev, "/dev/fb0") &&
                     drivers::ramfb_info(nullptr, nullptr, nullptr, nullptr))
                dk = FdKind::devfb; // framebuffer present -> graphical fbdev
            else if (str_eq(dev, "/dev/input/event0"))
                dk = FdKind::evdev; // console keystrokes as Linux input_event records
            if (dk != FdKind::closed) {
                int dfd = -1;
                for (uint32_t i = 0; i < kMaxFds; ++i) {
                    if (me->fds[i].kind == FdKind::closed) { dfd = static_cast<int>(i); break; }
                }
                if (dfd < 0) { frame[0] = static_cast<uint64_t>(-24); return; } // -EMFILE
                me->fds[dfd] = Fd{};
                me->fds[dfd].kind = dk;
                me->fds[dfd].writable = writable || (dk != FdKind::devnull); // /dev/null read returns EOF anyway
                frame[0] = static_cast<uint64_t>(dfd);
                return;
            }
        }

        // /dev/ptmx -- allocate a fresh SisterRelay pair, hand back the master.
        // /dev/pts/N -- open the slave end of pair N (must be unlocked).
        if (str_eq(dev, "/dev/ptmx")) {
            const int si = sr_alloc();
            if (si < 0) { frame[0] = static_cast<uint64_t>(-23); return; }
            int dfd = -1;
            for (uint32_t i = 0; i < kMaxFds; ++i) {
                if (me->fds[i].kind == FdKind::closed) { dfd = static_cast<int>(i); break; }
            }
            if (dfd < 0) {
                sr_close_master(si);
                frame[0] = static_cast<uint64_t>(-24); return;
            }
            me->fds[dfd] = Fd{};
            me->fds[dfd].kind = FdKind::pty_master;
            me->fds[dfd].sock_idx = si;
            frame[0] = static_cast<uint64_t>(dfd);
            return;
        }
        if (dev[0] == '/' && dev[1] == 'd' && dev[2] == 'e' && dev[3] == 'v' &&
            dev[4] == '/' && dev[5] == 'p' && dev[6] == 't' && dev[7] == 's' &&
            dev[8] == '/') {
            int n = 0;
            const char *p = dev + 9;
            if (*p < '0' || *p > '9') { frame[0] = static_cast<uint64_t>(-2); return; }
            while (*p >= '0' && *p <= '9') { n = n * 10 + (*p - '0'); ++p; }
            if (*p != 0) { frame[0] = static_cast<uint64_t>(-2); return; }
            const int si = sr_open_slave(n);
            if (si < 0) { frame[0] = static_cast<uint64_t>(-13); return; } // -EACCES (locked or invalid)
            int dfd = -1;
            for (uint32_t i = 0; i < kMaxFds; ++i) {
                if (me->fds[i].kind == FdKind::closed) { dfd = static_cast<int>(i); break; }
            }
            if (dfd < 0) {
                sr_close_slave(si);
                frame[0] = static_cast<uint64_t>(-24); return;
            }
            me->fds[dfd] = Fd{};
            me->fds[dfd].kind = FdKind::pty_slave;
            me->fds[dfd].sock_idx = si;
            frame[0] = static_cast<uint64_t>(dfd);
            return;
        }

        // O_TMPFILE: `abs` is a DIRECTORY and the caller wants an unnamed temp file
        // in it. Index has no anonymous inodes, so synthesize a uniquely-named
        // regular file ".idxtmp.<hex>" inside the directory and hand that fd back
        // (writable). apt-key/gpg and apt's acquire methods use O_TMPFILE; without
        // this the open resolved the directory itself -> write() returned -1
        // (EPERM) -> "Write error - write (1: Operation not permitted)".
        if (tmpfile) {
            static uint64_t g_otmpfile_ctr = 0;
            const uint64_t id = __atomic_add_fetch(&g_otmpfile_ctr, 1, __ATOMIC_RELAXED);
            char tpath[kCwdCap];
            uint32_t n = 0;
            for (uint32_t i = 0; abs[i] != 0 && n + 1 < sizeof(tpath); ++i) tpath[n++] = abs[i];
            if (n > 0 && tpath[n - 1] != '/' && n + 1 < sizeof(tpath)) tpath[n++] = '/';
            const char *pfx = ".idxtmp.";
            for (uint32_t i = 0; pfx[i] != 0 && n + 1 < sizeof(tpath); ++i) tpath[n++] = pfx[i];
            for (int sh = 60; sh >= 0 && n + 1 < sizeof(tpath); sh -= 4) {
                const uint32_t nib = static_cast<uint32_t>((id >> sh) & 0xF);
                tpath[n++] = static_cast<char>(nib < 10 ? ('0' + nib) : ('a' + nib - 10));
            }
            tpath[n] = 0;
            const int tfd = linux_file_open_ex(me, tpath, /*create=*/true, /*trunc=*/true, /*writable=*/true);
            frame[0] = (tfd >= 0) ? static_cast<uint64_t>(tfd) : static_cast<uint64_t>(-2);
            return;
        }

        // Follow a final-component symlink that lives on tmpfs before opening
        // (reads only). ext2 symlinks are followed by ext2's resolve_from at read
        // time, but a tmpfs symlink's read returns the link BODY -- so apt's file:
        // repo lists entry (lists is a tmpfs mount; the entry is a symlink to the
        // on-disk Packages) read back as its 51-byte target path -> "Unable to
        // parse package file". Gated to tmpfs so ext2/JVM symlink behaviour is
        // untouched; bounded for symlink chains. resolve_path re-roots an absolute
        // target under the chroot (and a relative one against the link's dir).
        if (!create && !writable) {
            for (int sl = 0; sl < 8; ++sl) {
                if (!tmpfs_owns_path(abs)) break;
                // Detect a symlink via readlink (NOT lateran_stat_nofollow: for
                // tmpfs/9p/proc that falls back to follow-stat and never reports
                // S_IFLNK). readlink returns the target length for a symlink, <=0
                // otherwise -- so a non-symlink tmpfs read breaks out immediately.
                char tgt[kCwdCap];
                const int32_t tl = lateran_readlink(abs, tgt, sizeof(tgt));
                if (tl <= 0 || static_cast<uint32_t>(tl) >= sizeof(tgt)) break;
                tgt[tl] = 0;
                char nx[kCwdCap];
                bool ok2;
                if (tgt[0] == '/') {
                    ok2 = resolve_path(me, nullptr, tgt, nx, sizeof(nx));
                } else {
                    // Relative target: resolve against the link's (chroot-prefixed) dir.
                    char dir[kCwdCap]; uint32_t lastslash = 0, k = 0;
                    for (; abs[k] != 0 && k + 1 < sizeof(dir); ++k) { dir[k] = abs[k]; if (abs[k] == '/') lastslash = k; }
                    dir[lastslash == 0 ? 1 : lastslash] = 0; // keep leading '/'
                    ok2 = resolve_path(me, dir, tgt, nx, sizeof(nx));
                }
                if (!ok2) break;
                uint32_t c = 0; for (; nx[c] != 0 && c + 1 < kCwdCap; ++c) abs[c] = nx[c]; abs[c] = 0;
            }
        }

        // ---- Filesystem permission enforcement (real multi-user) ----
        // euid 0 (crowley) bypasses ALL checks -- so every existing all-root program
        // (apt/dpkg/sshd/java, chrooted or not) is completely unaffected; only a
        // genuinely non-root opener (after su/setuid-drop) is checked. For an
        // EXISTING file, pick the permission class -- owner if euid==file uid, else
        // group if egid==file gid (Index tracks only the primary gid), else other --
        // and require: O_RDONLY->r, O_WRONLY->w, O_RDWR->r+w. Creating a brand-new
        // file isn't blocked here (directory write/search-bit traversal is a
        // separate, deeper concern), so this enforces FILE read/write perms.
        // CAP_DAC_OVERRIDE(1) gates the euid-0 bypass: root keeps cap_eff=~0 by
        // default so apt/SSH/java still bypass, but a root process that has
        // dropped CAP_DAC_OVERRIDE becomes subject to the same file-perm checks.
        if (me->euid != 0 || !(me->cap_eff & (1ull << 1))) {
            LateranEntry pst = {};
            // user-ns CAP_DAC_OVERRIDE: a ns-root (its euid maps to ns-uid 0) has
            // full access to files owned by a uid mapped INTO its namespace -- but
            // NOT to unmapped host-owned files, so it cannot read /etc/shadow etc.
            // (no privilege escalation). The plain perm check runs for everyone else.
            const bool ns_root_owns = me->user_ns > 0 &&
                userns_map_uid(me, me->euid) == 0 &&
                lateran_stat(abs, &pst) && userns_owns_uid(me, pst.uid);
            if (!ns_root_owns && lateran_stat(abs, &pst) && pst.mode != 0) {
                uint32_t shift; // 6=owner, 3=group, 0=other
                if (me->euid == pst.uid)      shift = 6;
                else if (me->egid == pst.gid) shift = 3;
                else                          shift = 0;
                const uint32_t perm = (pst.mode >> shift) & 0x7u; // r=4 w=2 x=1
                const uint32_t acc = static_cast<uint32_t>(flags) & 0x3u;
                bool denied = false;
                if (acc == 0 /*O_RDONLY*/ && !(perm & 0x4u)) denied = true;
                if (acc == 1 /*O_WRONLY*/ && !(perm & 0x2u)) denied = true;
                if (acc == 2 /*O_RDWR*/   && (perm & 0x6u) != 0x6u) denied = true;
                if (denied) { frame[0] = static_cast<uint64_t>(-13); return; } // -EACCES
            }
            // Directory search (x) bit on every ancestor -- a file is unreachable if
            // any parent dir withholds search permission, even when the file itself
            // is readable. ns_root (CAP_DAC_OVERRIDE within its user-ns) bypasses,
            // matching the file-perm branch above.
            if (!ns_root_owns && path_search_denied(me, abs)) {
                frame[0] = static_cast<uint64_t>(-13); return; // -EACCES
            }
        }

        // inotify IN_CREATE fires only when O_CREAT actually makes a new file, so
        // record prior existence -- but only for O_CREAT opens, so the common
        // non-creating open pays nothing.
        bool pre_exists = true;
        if (create) { LateranEntry cst; pre_exists = lateran_is_dir(abs) || lateran_stat(abs, &cst); }

        // A newly-created file is owned by the caller's euid/egid (so a non-root
        // user owns what it makes). Reset to 0/0 afterwards so internal FS writes
        // default to root. No-op effect while logged in as crowley (euid 0).
        if (create) ext2_set_create_owner(me->fsuid_eff(), me->fsgid_eff());
        int fd = (writable || create)
                     ? linux_file_open_ex(me, abs, create, trunc, writable)
                     : linux_file_open(me, abs);
        if (create) ext2_set_create_owner(0, 0);
        if (fd < 0 && !writable && !create && lateran_is_dir(abs)) {
            // Opening a directory (e.g. for getdents64): give it an fd whose
            // path is the directory, even though it has no file content.
            fd = linux_dir_open(me, abs);
        }
        if (fd >= 0 && append) {
            const int64_t sz = linux_fd_size(me, static_cast<uint32_t>(fd));
            if (sz > 0) linux_fd_seek(me, static_cast<uint32_t>(fd), static_cast<uint64_t>(sz));
        }
        if (fd == -24) { frame[0] = static_cast<uint64_t>(-24); return; } // -EMFILE (RLIMIT_NOFILE)
        if (fd >= 0 && create && !pre_exists) kazakiri_notify(abs, IN_CREATE);
        // NOTE: O_CLOEXEC deliberately NOT applied (see pipe2) -- apt's file
        // method relies on Index's historical fd-survives-exec behaviour, and
        // honouring it here broke `apt update`. Load-bearing leak; revisit with
        // apt's fd handling as a separate task.
        frame[0] = (fd >= 0) ? static_cast<uint64_t>(fd) : static_cast<uint64_t>(-2); // -ENOENT
        return;
    }
    case 35 /*unlinkat*/: {
        // unlinkat(dirfd, path, flags): remove a file, or a directory when
        // AT_REMOVEDIR (0x200) is set (that's how glibc rmdir() is implemented).
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int32_t dirfd = static_cast<int32_t>(frame[0]);
        const uint64_t path_va = frame[1];
        const uint64_t flags = frame[2];
        if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        char abs[kCwdCap];
        if (!resolve_at(me, dirfd, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        const bool want_dir = (flags & 0x200) != 0; // AT_REMOVEDIR
        const bool is_dir = lateran_is_dir(abs);
        // Enforce the type/flag contract. rmdir() on a non-directory MUST fail
        // with ENOTDIR, and unlink() on a directory MUST fail with EISDIR --
        // ignoring the flag (the old behaviour: unlink anything, return 0) broke
        // dpkg's control-info validation, which does rmdir(tmp.ci/control) and
        // reads the expected ENOTDIR as proof the entry is a regular file. With
        // rmdir() spuriously succeeding, dpkg both DELETED the control file and
        // aborted with "package control information contained directory".
        if (want_dir != is_dir) {
            LateranEntry st = {};
            const bool exists = is_dir || lateran_stat(abs, &st);
            if (!exists) { frame[0] = static_cast<uint64_t>(-2); return; } // -ENOENT
            frame[0] = static_cast<uint64_t>(want_dir ? -20 /*ENOTDIR*/ : -21 /*EISDIR*/);
            return;
        }
        // overlayfs M4/M5: deleting a file OR directory through an overlay leaves a
        // whiteout in the upperdir instead of touching the read-only lowerdir (rmdir
        // first refuses ENOTEMPTY on the merged view). No-op / falls through when no
        // overlay with an upperdir covers `abs`.
        {
            int wres = 0;
            if (overlay_unlink_intercept(me, abs, is_dir, &wres)) {
                if (wres == 0) kazakiri_notify(abs, IN_DELETE | (is_dir ? IN_ISDIR : 0u));
                frame[0] = static_cast<uint64_t>(wres);
                return;
            }
        }
        const bool ok = lateran_unlink(abs);
        if (ok) kazakiri_notify(abs, IN_DELETE | (is_dir ? IN_ISDIR : 0u));
        // rmdir() of an EXISTING but non-empty directory must be -ENOTEMPTY,
        // not -ENOENT. dpkg's recursive remove (path_remove) tries rmdir first
        // and recurses into the contents ONLY on ENOTEMPTY; our old ENOENT told
        // it "already gone", so /var/lib/dpkg/tmp.ci survived between installs
        // and the next dpkg-deb control extraction landed on stale files (the
        // "field name 'ano'" parse aborts -- nano's control tail bleeding into
        // htop's). The dir is known to exist here (is_dir above), so a failed
        // dir unlink means "not empty".
        frame[0] = ok ? 0
                      : static_cast<uint64_t>(want_dir ? -39 /*ENOTEMPTY*/
                                                       : -2 /*ENOENT*/);
        return;
    }
    case 34 /*mkdirat*/: {
        // mkdirat(dirfd, path, mode): create a directory (dirfd → cwd base).
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int32_t dirfd = static_cast<int32_t>(frame[0]);
        const uint64_t path_va = frame[1];
        if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        char abs[kCwdCap];
        if (!resolve_at(me, dirfd, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        ext2_set_create_owner(me->fsuid_eff(), me->fsgid_eff()); // new dir owned by the caller's fsuid
        const bool mok = lateran_mkdir(abs);
        ext2_set_create_owner(0, 0);
        if (mok) {
            kazakiri_notify(abs, IN_CREATE | IN_ISDIR);
            overlay_mkdir_finish(me, abs); // M5: clear stale whiteout / mark opaque on recreate
        }
        frame[0] = mok ? 0 : static_cast<uint64_t>(-17); // -EEXIST / failure
        return;
    }
    case 78 /*readlinkat*/: {
        // readlinkat(dirfd, path, buf, bufsiz): copy the symlink target into
        // `buf` (NOT NUL-terminated -- musl handles that). Returns the byte
        // count, or -EINVAL if the path isn't a symlink.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int32_t dirfd = static_cast<int32_t>(frame[0]);
        const uint64_t path_va = frame[1];
        const uint64_t buf_va = frame[2];
        const uint64_t cap = frame[3];
        if (!ensure_user(me, path_va, 1) || !ensure_user(me, buf_va, cap)) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        char abs[kCwdCap];
        if (!resolve_at(me, dirfd, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        // /proc/self/exe (and /proc/<pid>/exe for self) -> the running image's
        // absolute path. The musl dynamic loader readlink()s this to resolve
        // $ORIGIN in a binary's RUNPATH -- without it the OpenJDK launcher can't
        // locate libjli.so ($ORIGIN/../lib/aarch64/jli) and dies at startup.
        if (me != nullptr && me->exe_path[0] != 0) {
            bool is_exe = str_eq(abs, "/proc/self/exe");
            if (!is_exe && str_prefix(abs, "/proc/")) {
                const char *q = abs + 6;
                uint32_t pid = 0;
                while (*q >= '0' && *q <= '9') { pid = pid * 10 + (*q - '0'); ++q; }
                is_exe = (q != abs + 6 && pid == me->pid &&
                          q[0] == '/' && q[1] == 'e' && q[2] == 'x' && q[3] == 'e' && q[4] == 0);
            }
            if (is_exe) {
                uint32_t ln = 0; while (me->exe_path[ln] != 0) ++ln;
                const uint32_t w = (ln < cap) ? ln : static_cast<uint32_t>(cap);
                uint8_t *out = reinterpret_cast<uint8_t *>(buf_va);
                for (uint32_t i = 0; i < w; ++i) out[i] = static_cast<uint8_t>(me->exe_path[i]);
                frame[0] = w;
                return;
            }
        }
        // /proc/self/fd/<N> and /proc/<pid>/fd/<N> are symlinks to the open
        // file's path -- the Linux mechanism musl/glibc ttyname() uses to turn
        // a pty slave fd into "/dev/pts/N". Resolve the fd before Lateran.
        {
            const char *rest = nullptr;
            if (str_prefix(abs, "/proc/self/fd/")) {
                rest = abs + 14;
            } else if (str_prefix(abs, "/proc/")) {
                const char *q = abs + 6;
                uint32_t pid = 0;
                while (*q >= '0' && *q <= '9') { pid = pid * 10 + (*q - '0'); ++q; }
                if (q != abs + 6 && q[0] == '/' && q[1] == 'f' && q[2] == 'd' &&
                    q[3] == '/' && me != nullptr && pid == me->pid) {
                    rest = q + 4;
                }
            }
            if (rest != nullptr && *rest >= '0' && *rest <= '9') {
                int fdn = 0;
                const char *q = rest;
                while (*q >= '0' && *q <= '9') { fdn = fdn * 10 + (*q - '0'); ++q; }
                char fp[kCwdCap];
                if (*q == 0 && fd_link_target(me, fdn, fp, kCwdCap)) {
                    uint32_t ln = 0; while (fp[ln] != 0) ++ln;
                    const uint32_t w = (ln < cap) ? ln : static_cast<uint32_t>(cap);
                    uint8_t *out = reinterpret_cast<uint8_t *>(buf_va);
                    for (uint32_t i = 0; i < w; ++i) out[i] = static_cast<uint8_t>(fp[i]);
                    frame[0] = w;
                    return;
                }
                if (*q == 0) { frame[0] = static_cast<uint64_t>(-2); return; } // -ENOENT
            }
        }
        char tgt[256];
        const int32_t n = lateran_readlink(abs, tgt, sizeof(tgt));
        if (n < 0) { frame[0] = static_cast<uint64_t>(-22); return; } // -EINVAL
        const uint32_t w = (static_cast<uint32_t>(n) < cap) ? static_cast<uint32_t>(n)
                                                            : static_cast<uint32_t>(cap);
        uint8_t *out = reinterpret_cast<uint8_t *>(buf_va);
        for (uint32_t i = 0; i < w; ++i) out[i] = static_cast<uint8_t>(tgt[i]);
        frame[0] = w;
        return;
    }
    case 36 /*symlinkat*/: {
        // symlinkat(target, newdirfd, linkpath): create a symbolic link. The
        // target string is stored as-is (no resolution at create time).
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t target_va = frame[0];
        const int32_t dirfd = static_cast<int32_t>(frame[1]);
        const uint64_t path_va = frame[2];
        if (!ensure_user(me, target_va, 1) || !ensure_user(me, path_va, 1)) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        char abs[kCwdCap];
        if (!resolve_at(me, dirfd, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        const bool ok = lateran_symlink(reinterpret_cast<const char *>(target_va), abs);
        frame[0] = ok ? 0 : static_cast<uint64_t>(-17); // -EEXIST or unsupported
        return;
    }
    case 38 /*renameat*/:
    case 276 /*renameat2*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int32_t old_dirfd = static_cast<int32_t>(frame[0]);
        const uint64_t old_va = frame[1];
        const int32_t new_dirfd = static_cast<int32_t>(frame[2]);
        const uint64_t new_va = frame[3];
        if (!ensure_user(me, old_va, 1) || !ensure_user(me, new_va, 1)) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        char old_abs[kCwdCap], new_abs[kCwdCap];
        if (!resolve_at(me, old_dirfd, reinterpret_cast<const char *>(old_va), old_abs, kCwdCap) ||
            !resolve_at(me, new_dirfd, reinterpret_cast<const char *>(new_va), new_abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        const bool rdir = lateran_is_dir(old_abs); // capture before the move (IN_ISDIR)
        const bool rok = lateran_rename(old_abs, new_abs);
        if (rok) {
            // MOVED_FROM + MOVED_TO carry a shared nonzero cookie so a watcher can
            // pair the two halves of a rename (Linux semantics).
            static uint32_t g_mv_cookie = 0;
            uint32_t cookie = __atomic_add_fetch(&g_mv_cookie, 1, __ATOMIC_RELAXED);
            if (cookie == 0) cookie = 1;
            const uint32_t dirbit = rdir ? IN_ISDIR : 0u;
            kazakiri_notify(old_abs, IN_MOVED_FROM | dirbit, cookie);
            kazakiri_notify(new_abs, IN_MOVED_TO | dirbit, cookie);
        }
        frame[0] = rok ? 0 : static_cast<uint64_t>(-2);
        return;
    }
    case 45 /*truncate*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t path_va = frame[0];
        const uint64_t new_size = frame[1];
        if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        char abs[kCwdCap];
        if (!resolve_at(me, -100, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        frame[0] = lateran_truncate(abs, new_size) ? 0 : static_cast<uint64_t>(-2);
        return;
    }
    case 46 /*ftruncate*/: {
        if (me == nullptr || frame[0] >= kMaxFds) { frame[0] = static_cast<uint64_t>(-9); return; }
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        const uint64_t new_size = frame[1];
        if (!linux_fd_is_file(me, fd)) { frame[0] = static_cast<uint64_t>(-9); return; }
        frame[0] = lateran_truncate(linux_fd_path(me, fd), new_size) ? 0 : static_cast<uint64_t>(-2);
        return;
    }
    case 47 /*fallocate*/: {
        // fallocate(fd, mode, offset, len). mode 0 = allocate, growing the file to
        // offset+len when larger (the "reserve space then write" pattern -- which
        // has NO read/write fallback, unlike copy_file_range, so -ENOSYS actually
        // broke such programs). KEEP_SIZE(1)/PUNCH_HOLE(2)/etc. are accepted as a
        // no-op: Index files fill in on write and have no explicit extent mgmt.
        if (me == nullptr || frame[0] >= kMaxFds) { frame[0] = static_cast<uint64_t>(-9); return; }
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        const uint64_t mode = frame[1];
        const uint64_t offset = frame[2];
        const uint64_t len = frame[3];
        if (!linux_fd_is_file(me, fd)) { frame[0] = static_cast<uint64_t>(-9); return; } // -EBADF
        if (mode == 0 && len > 0) {
            const uint64_t want = offset + len;
            const int64_t cur = linux_fd_size(me, fd);
            if (cur >= 0 && want > static_cast<uint64_t>(cur)) {
                if (!lateran_truncate(linux_fd_path(me, fd), want)) {
                    frame[0] = static_cast<uint64_t>(-28); return; // -ENOSPC
                }
            }
        }
        frame[0] = 0;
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
    case 52 /*fchmod*/: {
        if (me == nullptr || frame[0] >= kMaxFds) { frame[0] = static_cast<uint64_t>(-9); return; }
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        const uint32_t mode = static_cast<uint32_t>(frame[1]);
        if (!linux_fd_is_file(me, fd)) { frame[0] = static_cast<uint64_t>(-9); return; }
        const char *fpath = linux_fd_path(me, fd);
        // CAP_FOWNER(3): chmod on a file whose owner != euid needs the capability --
        // same rule fchmodat(53) enforces below; it was missing here, letting fchmod
        // bypass the check. Owner-matched chmod is always allowed (dpkg unaffected).
        {
            LateranEntry st = {};
            if (fpath != nullptr && lateran_stat(fpath, &st) && me->euid != st.uid &&
                !(me->cap_eff & (1ull << 3))) {
                frame[0] = static_cast<uint64_t>(-1); return; // -EPERM
            }
        }
        frame[0] = lateran_chmod(fpath, mode) ? 0 : static_cast<uint64_t>(-2);
        return;
    }
    case 53 /*fchmodat*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int32_t dirfd = static_cast<int32_t>(frame[0]);
        const uint64_t path_va = frame[1];
        const uint32_t mode = static_cast<uint32_t>(frame[2]);
        if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        char abs[kCwdCap];
        if (!resolve_at(me, dirfd, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        // Dynamic pty char devices have no ext2 inode; sshd's pty_setowner
        // chmod()s /dev/pts/N -- accept it as a no-op (the SisterRelay owns perms).
        if (str_prefix(abs, "/dev/pts/") || str_eq(abs, "/dev/ptmx")) { frame[0] = 0; return; }
        // CAP_FOWNER(3): chmod on a file whose owner != euid needs the capability.
        // Owner-matched chmod is always allowed, so root chmodding its own (and
        // dpkg's freshly-extracted root-owned) files is unaffected; cap_eff defaults
        // ~0 so only a process that dropped CAP_FOWNER is held to the owner rule.
        {
            LateranEntry st = {};
            if (lateran_stat(abs, &st) && me->euid != st.uid && !(me->cap_eff & (1ull << 3))) {
                frame[0] = static_cast<uint64_t>(-1); return; // -EPERM
            }
        }
        frame[0] = lateran_chmod(abs, mode) ? 0 : static_cast<uint64_t>(-2);
        return;
    }
    case 55 /*fchown*/: {
        if (me == nullptr || frame[0] >= kMaxFds) { frame[0] = static_cast<uint64_t>(-9); return; }
        if (!(me->cap_eff & (1ull << 0))) { frame[0] = static_cast<uint64_t>(-1); return; } // CAP_CHOWN(0)
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        const uint32_t uid = static_cast<uint32_t>(frame[1]);
        const uint32_t gid = static_cast<uint32_t>(frame[2]);
        if (!linux_fd_is_file(me, fd)) { frame[0] = static_cast<uint64_t>(-9); return; }
        frame[0] = lateran_chown(linux_fd_path(me, fd), uid, gid) ? 0 : static_cast<uint64_t>(-2);
        return;
    }
    case 54 /*fchownat*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        if (!(me->cap_eff & (1ull << 0))) { frame[0] = static_cast<uint64_t>(-1); return; } // CAP_CHOWN(0)
        const int32_t dirfd = static_cast<int32_t>(frame[0]);
        const uint64_t path_va = frame[1];
        const uint32_t uid = static_cast<uint32_t>(frame[2]);
        const uint32_t gid = static_cast<uint32_t>(frame[3]);
        if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        char abs[kCwdCap];
        if (!resolve_at(me, dirfd, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        if (str_prefix(abs, "/dev/pts/") || str_eq(abs, "/dev/ptmx")) { frame[0] = 0; return; }
        if (lateran_chown(abs, uid, gid)) { frame[0] = 0; return; }
        // lateran_chown resolves THROUGH a final symlink, so lchown()
        // (AT_SYMLINK_NOFOLLOW) of a symlink whose target doesn't exist (yet)
        // failed ENOENT -- dpkg does exactly that on every extracted symlink
        // ("error setting ownership of symlink 'lessfile.dpkg-new'"), aborting
        // less/nano/htop installs. If the LEAF itself is a symlink, treat the
        // chown as a no-op success (single-user system: link ownership is
        // cosmetic). The readlink probe runs only on this cold failure path.
        {
            // 512B: ext2_readlink fails (-1) when the target exceeds the cap,
            // so a tiny probe buffer would mis-classify ordinary symlinks.
            char sl[512];
            if (lateran_readlink(abs, sl, sizeof(sl)) >= 0) {
                frame[0] = 0; return;
            }
        }
        frame[0] = static_cast<uint64_t>(-2);
        return;
    }
    case 37 /*linkat*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int32_t old_dirfd = static_cast<int32_t>(frame[0]);
        const uint64_t old_va = frame[1];
        const int32_t new_dirfd = static_cast<int32_t>(frame[2]);
        const uint64_t new_va = frame[3];
        if (!ensure_user(me, old_va, 1) || !ensure_user(me, new_va, 1)) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        char old_abs[kCwdCap], new_abs[kCwdCap];
        if (!resolve_at(me, old_dirfd, reinterpret_cast<const char *>(old_va), old_abs, kCwdCap) ||
            !resolve_at(me, new_dirfd, reinterpret_cast<const char *>(new_va), new_abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        frame[0] = lateran_link(old_abs, new_abs) ? 0 : static_cast<uint64_t>(-2);
        return;
    }
    case 81 /*sync*/:
    case 82 /*fsync*/:
    case 83 /*fdatasync*/:
        // QEMU is mounted cache=directsync, so guest writes already hit the
        // host image atomically; nothing buffered to flush. Honest answer is 0.
        frame[0] = 0;
        return;
    case 227 /*msync*/:
        // Flush a file-backed MAP_SHARED (FileShared) mapping's dirty pages back to
        // the file. Anonymous/private/tmpfs mappings have nothing to flush (their
        // writes are already in the mapped pages), so pr2_msync no-ops on them --
        // it only writes back page-cache pages in the range. (apt's pkgcache.bin on
        // the tmpfs /var/cache/apt overlay still needs msync to succeed silently.)
        if (me != nullptr) pr2_msync(me, frame[0], frame[1]);
        frame[0] = 0;
        return;
    case 84 /*sync_file_range*/:
        // Flush a byte range of a file. Same story as fsync (writes already hit
        // the backing store / are in-memory on tmpfs): nothing buffered to flush.
        // dpkg calls this while writing its database; returning -ENOSYS aborted it.
        frame[0] = 0;
        return;
    case 223 /*fadvise64*/:
        // Access-pattern hint (WILLNEED/DONTNEED/SEQUENTIAL). Purely advisory;
        // ignoring it is always correct. dpkg/tar issue it while reading archives.
        frame[0] = 0;
        return;
    case 232 /*mincore*/:
        // mincore(addr, length, vec): report page residency. Answering SUCCESS
        // with "all resident" perturbed the JDK's CDS archive validation (the
        // JVM mincores classes.jsa and a resident verdict broke its mapping
        // check -> "[cds] error processing the shared archive file"). The HotSpot
        // and glibc callers all tolerate -ENOSYS, so answer it *quietly* via this
        // explicit case (suppresses the generic unknown-syscall console flood
        // dpkg/apt produced) -- identical behaviour to the pre-existing fallback.
        frame[0] = static_cast<uint64_t>(-38); // -ENOSYS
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
    case 88 /*utimensat*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int32_t dirfd = static_cast<int32_t>(frame[0]);
        const uint64_t path_va = frame[1];
        const uint64_t times_va = frame[2];
        // path NULL means "the fd is the file" (Linux extension). We don't
        // support that without an fd-only path -- emulate by reading the fd's
        // stored path.
        char abs[kCwdCap];
        if (path_va != 0) {
            if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
            if (!resolve_at(me, dirfd, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
                frame[0] = static_cast<uint64_t>(-2); return;
            }
        } else {
            if (dirfd < 0 || static_cast<uint32_t>(dirfd) >= kMaxFds ||
                !linux_fd_is_file(me, static_cast<uint32_t>(dirfd))) {
                frame[0] = static_cast<uint64_t>(-9); return;
            }
            const char *fp = linux_fd_path(me, static_cast<uint32_t>(dirfd));
            uint32_t i = 0;
            for (; fp[i] && i + 1 < kCwdCap; ++i) abs[i] = fp[i];
            abs[i] = 0;
        }
        // times[2] = { atime, mtime }, each timespec{tv_sec, tv_nsec}. NULL
        // means UTIME_NOW for both. Special tv_nsec values: UTIME_NOW
        // (1073741823), UTIME_OMIT (1073741822).
        int64_t atime = -1, mtime = -1;
        const uint32_t kUtimeNow = 0x3fffffffu;
        const uint32_t kUtimeOmit = 0x3ffffffeu;
        const uint32_t now = static_cast<uint32_t>(idol_theory_epoch_seconds());
        if (times_va == 0) {
            atime = now; mtime = now;
        } else if (ensure_user(me, times_va, 32)) {
            const int64_t *ts = reinterpret_cast<const int64_t *>(times_va);
            const uint32_t a_ns = static_cast<uint32_t>(ts[1]);
            const uint32_t m_ns = static_cast<uint32_t>(ts[3]);
            if (a_ns == kUtimeNow) atime = now;
            else if (a_ns != kUtimeOmit) atime = ts[0];
            if (m_ns == kUtimeNow) mtime = now;
            else if (m_ns != kUtimeOmit) mtime = ts[2];
        }
        if (lateran_utime(abs, atime, mtime)) { frame[0] = 0; return; }
        // Same symlink hazard as fchownat: lateran_utime follows a final symlink,
        // so utimensat on a symlink whose target doesn't exist yet (dpkg sets the
        // timestamp of every extracted symlink, e.g. 'lessfile.dpkg-new' ->
        // 'less' before 'less' lands) fails ENOENT and aborts the install. A
        // symlink leaf has no meaningful mtime of its own here -> treat as a
        // no-op success when the leaf itself is a symlink.
        {
            char sl[512];
            if (lateran_readlink(abs, sl, sizeof(sl)) >= 0) { frame[0] = 0; return; }
        }
        frame[0] = static_cast<uint64_t>(-2);
        return;
    }
    case 48 /*faccessat*/:
    case 439 /*faccessat2*/: {
        // faccessat(dirfd, path, mode, flags). R_OK/W_OK aren't enforced (every
        // process is crowley/euid 0, which bypasses read/write perms anyway), so
        // those map to "does the file exist?". X_OK is the exception: even root
        // gets EACCES executing a file with NO execute bit (Linux semantics), and
        // `configure`/`command -v`/PATH probes use access(f, X_OK) to decide if a
        // file is runnable -- mapping X_OK to mere existence made every data file
        // look executable.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int32_t dirfd = static_cast<int32_t>(frame[0]);
        const uint64_t path_va = frame[1];
        const uint64_t amode = frame[2];
        if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        char abs[kCwdCap];
        if (!resolve_at(me, dirfd, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        LateranEntry meta = {};
        const bool statted = lateran_stat(abs, &meta);
        const bool isdir = meta.is_dir || lateran_is_dir(abs);
        bool exists = statted || isdir;
        if (!exists) {
            const int64_t sz = linux_file_size(abs);
            exists = (sz >= 0);
        }
        if (!exists) { frame[0] = static_cast<uint64_t>(-2); return; } // -ENOENT
        // X_OK on a regular file whose mode is known and carries no execute bit
        // -> EACCES. Directories are always searchable; an unknown mode (0) stays
        // permissive so we never wrongly block exec of a real binary.
        if ((amode & 1u /*X_OK*/) && !isdir && meta.mode != 0 &&
            (meta.mode & 0111u) == 0) {
            frame[0] = static_cast<uint64_t>(-13); // -EACCES
            return;
        }
        frame[0] = 0;
        return;
    }
    case 61 /*getdents64*/: {
        // getdents64(fd, dirp, count): list the directory the fd was opened on.
        // We don't keep a real dir fd, so we list by the fd's stored path; the
        // fd's offset doubles as a "已经返回到第几个条目" cursor so repeated
        // calls eventually return 0 (end). struct linux_dirent64 is
        // { u64 d_ino; i64 d_off; u16 d_reclen; u8 d_type; char d_name[]; }.
        if (me == nullptr || frame[0] >= kMaxFds) { frame[0] = static_cast<uint64_t>(-9); return; }
        const uint32_t fd = static_cast<uint32_t>(frame[0]);
        const uint64_t dirp = frame[1];
        const uint64_t cap = frame[2];
        if (!linux_fd_is_file(me, fd)) { frame[0] = static_cast<uint64_t>(-20); return; } // -ENOTDIR
        if (!ensure_user(me, dirp, cap)) { frame[0] = static_cast<uint64_t>(-14); return; }
        // Per-CPU scratch row (race-free vs a concurrent getdents64 on another
        // CPU; EL1 syscalls don't migrate, so this_cpu_id() is stable here).
        const uint32_t cpu = (arch::this_cpu_id() < kGetdentsScratchCpus)
                                 ? arch::this_cpu_id() : 0;
        LateranEntry *dents = g_dirents[cpu];
        uint32_t total = lateran_list_dir(linux_fd_path(me, fd), dents, 2048);
        // overlayfs: if this fd is an overlay dir, merge in the other lowerdirs'
        // entries (deduped). No-op when no overlay is mounted.
        total = overlay_union_dents(me, cpu, linux_fd_path(me, fd), dents, total);
        const uint64_t start = linux_fd_tell(me, fd); // resume cursor
        uint8_t *out = reinterpret_cast<uint8_t *>(dirp);
        uint64_t used = 0;
        uint32_t i = static_cast<uint32_t>(start);
        for (; i < total; ++i) {
            uint32_t nlen = 0;
            while (dents[i].name[nlen]) ++nlen;
            const uint64_t reclen = (19 + nlen + 1 + 7) & ~uint64_t(7); // align 8
            if (used + reclen > cap) break;
            uint8_t *d = out + used;
            for (uint32_t b = 0; b < reclen; ++b) d[b] = 0;
            *reinterpret_cast<uint64_t *>(d + 0) = dents[i].first_cluster + 2; // d_ino
            *reinterpret_cast<int64_t *>(d + 8) = static_cast<int64_t>(i + 1); // d_off
            *reinterpret_cast<uint16_t *>(d + 16) = static_cast<uint16_t>(reclen);
            // d_type = the S_IFMT nibble (DTTOIF is d_type<<12), so symlinks
            // report DT_LNK(10), not DT_REG. ldconfig trusts d_type for its
            // is_link decision: with symlinks mislabelled DT_REG it skipped the
            // follow-stat, processed both libX.so.1 AND libX.so.1.0 links to the
            // same real library, and inserted the same (ino,ctime,size,dev) id
            // twice into its aux-cache -- insert_to_aux_cache() abort()s on a
            // duplicate (exit 134), failing libc-bin's ldconfig trigger.
            d[18] = dents[i].mode != 0
                        ? static_cast<uint8_t>((dents[i].mode >> 12) & 0xF)
                        : (dents[i].is_dir ? 4 /*DT_DIR*/ : 8 /*DT_REG*/);
            for (uint32_t b = 0; b < nlen; ++b) d[19 + b] = static_cast<uint8_t>(dents[i].name[b]);
            used += reclen;
        }
        linux_fd_seek(me, fd, i); // advance cursor past what we returned
        frame[0] = used;
        return;
    }
    case 57 /*close*/:
        if (me != nullptr) {
            linux_fd_close(me, static_cast<uint32_t>(frame[0]));
        }
        frame[0] = 0;
        return;

    // ---- memory -------------------------------------------------------
    case 214 /*brk*/: {
        const uint64_t req = frame[0];
        if (me == nullptr || me->mm == nullptr) { frame[0] = 0; return; }
        PersonalReality *mm = me->mm; // brk lives in the shared address space
        if (req == 0) {
            frame[0] = mm->brk_cur; // query
            return;
        }
        if (req >= mm->brk_start && req <= mm->brk_start + 0x4000000ULL) {
            mm->brk_cur = req; // pages fault in (zero) on demand
            frame[0] = mm->brk_cur;
        } else {
            frame[0] = mm->brk_cur; // refuse out-of-range; return unchanged break
        }
        return;
    }
    case 222 /*mmap*/: {
        // mmap(addr, len, prot, flags, fd, off). Anonymous (MAP_ANONYMOUS=0x20)
        // bumps a fresh VMA out of the per-process mmap region; file-backed
        // (MAP_PRIVATE) snapshots the file into a resident buffer and backs
        // the VMA with it. MAP_FIXED (0x10) honours the caller's `addr`
        // verbatim and displaces any overlapping mapping -- ld-musl's PT_LOAD
        // layout (wide R|X cover, then RW MAP_FIXED on top for .data/.bss)
        // doesn't work without this.
        const uint64_t addr = frame[0];
        const uint64_t len = frame[1];
        const uint64_t prot = frame[2];
        const uint64_t flags = frame[3];
        const uint64_t fd = frame[4];
        const uint64_t offset = frame[5];
        if (me == nullptr || me->mm == nullptr || len == 0) { frame[0] = static_cast<uint64_t>(-12); return; }
        const uint64_t alen = (len + 0xFFF) & ~uint64_t(0xFFF);
        // Bound the length: the page-round must not wrap (alen < len), and the
        // mapping must fit under the 39-bit EL0 ceiling. Mainstream mmap caps
        // length to TASK_SIZE; without this a len near 2^64 wraps alen to 0 /
        // garbage and pr2_add_vma's own (end+mask) round then stores a bogus or
        // inverted VMA. (#3-class integer overflow on a user-controlled length.)
        constexpr uint64_t kUserCeiling = 0x8000000000ULL;
        if (alen == 0 || alen < len || alen > kUserCeiling) {
            frame[0] = static_cast<uint64_t>(-12); return; // -ENOMEM
        }
        const bool fixed = (flags & 0x10) != 0;
        uint64_t at;
        if (fixed) {
            if (addr == 0) { frame[0] = static_cast<uint64_t>(-22); return; } // -EINVAL
            at = addr & ~uint64_t(0xFFF);
        } else if (addr != 0) {
            // Honor a non-NULL hint when that range is free (Linux mmap places a
            // mapping at the hint if possible). HotSpot reserves its heap at a
            // computed narrow-oop base via a hint; a bump-only allocator that
            // ignores it makes HotSpot retry across the whole address space and
            // eventually MAP_FIXED over the dynamic linker (gap 10). Fall back to
            // the bump pointer if the hint range is already taken.
            const uint64_t h = addr & ~uint64_t(0xFFF);
            // Don't honor a low hint (Linux mmap_min_addr): placing a mapping
            // at/near 0 would defeat NULL-deref protection. Fall back to the
            // bump pointer for low or already-taken hints.
            constexpr uint64_t kMmapMinAddr = 0x10000; // 64 KiB
            at = (h >= kMmapMinAddr && h <= kUserCeiling - alen && pr2_range_free(me, h, h + alen))
                     ? h : me->mm->mmap_next;
        } else {
            at = me->mm->mmap_next;
        }
        if (at > kUserCeiling - alen) { // at + alen would overflow / exceed the ceiling
            frame[0] = static_cast<uint64_t>(-12); return; // -ENOMEM
        }
        if (fixed) {
            pr2_remove_vma_range(me, at, at + alen);
        }
        uint8_t vprot = kVmaProtR;
        if (prot & 0x2) vprot |= kVmaProtW; // PROT_WRITE
        if (prot & 0x4) vprot |= kVmaProtX; // PROT_EXEC
        bool ok;
        if ((flags & 0x01 /*MAP_SHARED*/) && (flags & 0x20 /*MAP_ANONYMOUS*/)) {
            // Anonymous shared memory: back it with a fresh shm segment so the
            // pages stay shared writable across fork (and any process that maps
            // the same segment). file_off = the segment's base PA.
            const int seg = pr2_shm_get(0 /*IPC_PRIVATE*/, alen, /*create=*/true, me->ipc_ns, /*anon=*/true);
            if (seg < 0) { frame[0] = static_cast<uint64_t>(-12); return; } // -ENOMEM (pool full)
            pr2_shm_attach(seg);
            ok = pr2_add_vma(me, at, at + alen, vprot,
                             static_cast<uint8_t>(VmaKind::Shared), nullptr,
                             pr2_shm_base_pa(seg), 0, 0);
            // If the VMA couldn't be installed (per-process VMA table full), undo the
            // fresh segment: detach (nattach 1->0) frees it since it is anon. No VMA
            // was added, so no later munmap/teardown path can double-detach it.
            if (!ok) { pr2_shm_detach(seg); }
        } else if (flags & 0x20 /*MAP_ANONYMOUS*/) {
            ok = pr2_add_vma(me, at, at + alen, vprot,
                             static_cast<uint8_t>(VmaKind::Anon), nullptr, 0, 0, 0);
        } else if (fd < kMaxFds && me->fds[static_cast<uint32_t>(fd)].kind == FdKind::devfb) {
            // /dev/fb0 mmap: map straight to the framebuffer's physical memory.
            // file_off carries the device base PA (+ the requested offset); the
            // fault handler installs PTEs pointing there (no allocation, no
            // refcount -- page_ref/unref skip this PA range). MAP_SHARED RW so the
            // process's writes land directly on the screen.
            uint64_t fpa = 0;
            if (!drivers::ramfb_info(&fpa, nullptr, nullptr, nullptr)) {
                frame[0] = static_cast<uint64_t>(-19); return; // -ENODEV
            }
            ok = pr2_add_vma(me, at, at + alen, vprot,
                             static_cast<uint8_t>(VmaKind::Device), nullptr, fpa + offset, 0, 0);
        } else if (linux_fd_is_file(me, static_cast<uint32_t>(fd))) {
            // Demand-paged file mmap: record path + offset and fault pages in from
            // the filesystem on first touch, instead of slurping the whole file
            // into the kernel heap (rt.jar is 33 MB; the old whole-file buffer
            // OOM'd the 64 MB heap and was capped at 8 buffers). file_src=nullptr
            // + file_path marks the VMA demand-paged (see pr2_handle_fault).
            const char *fpath = me->fds[static_cast<uint32_t>(fd)].path;
            const int64_t fsz = linux_file_size(fpath);
            if (fsz < 0) { frame[0] = static_cast<uint64_t>(-12); return; }
            const uint64_t avail = (offset < static_cast<uint64_t>(fsz))
                                       ? (static_cast<uint64_t>(fsz) - offset) : 0;
            // A WRITABLE MAP_SHARED file mapping goes through the shared page cache
            // (VmaKind::FileShared): mappers see each other's writes and dirty pages
            // are flushed back to the file. A read-only or MAP_PRIVATE mapping stays
            // a private demand-paged copy (VmaKind::File) -- no coherence needed, and
            // it doesn't consume the (small) page cache.
            const bool file_shared = (flags & 0x01 /*MAP_SHARED*/) && (prot & 0x2 /*PROT_WRITE*/);
            const uint8_t vk = file_shared ? static_cast<uint8_t>(VmaKind::FileShared)
                                           : static_cast<uint8_t>(VmaKind::File);
            ok = pr2_add_vma(me, at, at + alen, vprot, vk, nullptr, offset, avail, at, fpath);
            // Cache the file's inode NOW so page faults read by inode rather than
            // re-walking the path (which races with concurrent directory writes --
            // see Vma::file_ino). For a shared mapping resolve via the fcache key
            // (also yields the tmpfs high-bit inode) so faults survive the path
            // being unlinked while mapped -- musl sem_open unlinks its temp before
            // the first fault. Private File mappings keep the ext2-only resolver
            // (0 for tmpfs -> read by path, which is fine without the unlink race).
            if (ok) pr2_set_vma_ino(me, at,
                        file_shared ? pr2_fcache_key_ino(fpath) : lateran_resolve_disk_ino(fpath));
        } else {
            frame[0] = static_cast<uint64_t>(-9); // -EBADF
            return;
        }
        if (!ok) {
            frame[0] = static_cast<uint64_t>(-12); // -ENOMEM (VMA table full)
            return;
        }
        // Bump the pointer past this mapping. With a honored hint `at` may be
        // above the old mmap_next, so advance to at+alen (not just +=alen) to
        // keep later anonymous mmaps from colliding with the hinted placement.
        if (!fixed && at + alen > me->mm->mmap_next) {
            me->mm->mmap_next = at + alen;
        }
        frame[0] = at;
        return;
    }
    case 215 /*munmap*/: {
        // munmap(addr, len): tear down the VMA(s) covering this range AND
        // free the leaf pages they backed. Was a silent no-op (bump-allocator
        // grew mmap_next monotonically + VMA table filled at kMaxVmas=32) --
        // exhausted with ~20 shell commands because busybox malloc rounds
        // every alloc to a fresh mmap. pr2_remove_vma_range handles both
        // the VMA table compaction and the page_unref for any leaf pages
        // that were faulted in.
        if (me == nullptr) { frame[0] = 0; return; }
        const uint64_t addr = frame[0];
        const uint64_t len = frame[1];
        const uint64_t alen = (len + 0xFFF) & ~uint64_t(0xFFF);
        if (addr == 0 || alen == 0) { frame[0] = 0; return; }
        pr2_remove_vma_range(me, addr, addr + alen);
        frame[0] = 0;
        return;
    }
    case 216 /*mremap*/: {
        // mremap(old_addr, old_len, new_len, flags, new_addr). Resize the mapping
        // at old_addr. Was ENOSYS, which broke apt: libapt's DynamicMMap grows an
        // anonymous mapping with mremap(MREMAP_MAYMOVE) as it builds the package
        // cache, so a missing mremap left the cache stuck at its initial size --
        // `apt-get update` wrote a 51-byte index and parsed only ~375 of 5968
        // packages (the "375 packages" / mmap-truncation bug).
        if (me == nullptr || me->mm == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        const uint64_t old_addr = frame[0] & ~uint64_t(0xFFF);
        const uint64_t new_len  = frame[2];
        const uint64_t flags    = frame[3];
        if (new_len == 0) { frame[0] = static_cast<uint64_t>(-22); return; }
        const uint64_t new_a = (new_len + 0xFFF) & ~uint64_t(0xFFF);
        constexpr uint64_t kUserCeiling = 0x8000000000ULL;
        if (new_a == 0 || new_a < new_len || new_a > kUserCeiling) {
            frame[0] = static_cast<uint64_t>(-12); return; // -ENOMEM
        }
        // Locate the VMA that starts at old_addr (apt remaps a whole region).
        uint64_t os_start = 0, os_end = 0; uint8_t os_prot = 0; bool found = false;
        for (uint32_t i = 0; i < me->mm->vma_count; ++i) {
            const Vma &v = me->mm->vmas[i];
            if (v.kind != VmaKind::Free && v.start == old_addr) {
                os_start = v.start; os_end = v.end; os_prot = v.prot; found = true; break;
            }
        }
        if (!found) { frame[0] = static_cast<uint64_t>(-22); return; } // -EINVAL
        const uint64_t old_size = os_end - os_start;
        const uint64_t new_end = os_start + new_a;
        // Shrink: drop the tail (free its pages), keep the head in place.
        if (new_a <= old_size) {
            if (new_a < old_size) pr2_remove_vma_range(me, new_end, os_end);
            frame[0] = os_start; return;
        }
        // Grow in place if the range just above is unmapped: extend the VMA end
        // (new pages fault in lazily -- zero for anon). Mutating end is what the
        // bump-allocated mmap region usually allows (nothing mapped above yet).
        if (pr2_range_free(me, os_end, new_end) && new_end <= kUserCeiling) {
            for (uint32_t i = 0; i < me->mm->vma_count; ++i) {
                Vma &v = me->mm->vmas[i];
                if (v.kind != VmaKind::Free && v.start == os_start) { v.end = new_end; break; }
            }
            if (new_end > me->mm->mmap_next) me->mm->mmap_next = new_end;
            frame[0] = os_start; return;
        }
        // Must move. MREMAP_MAYMOVE (0x1) required; else -ENOMEM.
        if ((flags & 0x1) == 0) { frame[0] = static_cast<uint64_t>(-12); return; }
        uint64_t nat = me->mm->mmap_next;
        if (nat > kUserCeiling - new_a) { frame[0] = static_cast<uint64_t>(-12); return; }
        if (!pr2_add_vma(me, nat, nat + new_a, os_prot,
                         static_cast<uint8_t>(VmaKind::Anon), nullptr, 0, 0, 0)) {
            frame[0] = static_cast<uint64_t>(-12); return;
        }
        // Copy the old contents into the new region (page-chunked through the
        // kernel; both VAs live in this mm). Then drop the old mapping.
        static uint8_t g_mremap_buf[4096];
        for (uint64_t off = 0; off < old_size; off += sizeof(g_mremap_buf)) {
            uint64_t chunk = old_size - off;
            if (chunk > sizeof(g_mremap_buf)) chunk = sizeof(g_mremap_buf);
            if (!pr2_read_user(me, os_start + off, g_mremap_buf, chunk)) break;
            if (!pr2_write_user(me, nat + off, g_mremap_buf, chunk)) break;
        }
        pr2_remove_vma_range(me, os_start, os_end);
        me->mm->mmap_next = nat + new_a;
        frame[0] = nat;
        return;
    }
    case 226 /*mprotect*/: {
        // mprotect(addr, len, prot): actually apply it. musl maps a thread
        // stack and then mprotects it writable; ignoring that loops forever.
        const uint64_t addr = frame[0];
        const uint64_t len = frame[1];
        const uint64_t prot = frame[2];
        uint8_t vprot = 0;
        if (prot & 0x1) vprot |= kVmaProtR; // PROT_READ
        if (prot & 0x2) vprot |= kVmaProtW | kVmaProtR; // PROT_WRITE (imply R)
        if (prot & 0x4) vprot |= kVmaProtX; // PROT_EXEC
        if (me != nullptr) {
            pr2_mprotect(me, addr, len, vprot);
        }
        frame[0] = 0;
        return;
    }

    // ---- stat (minimal; musl checks stdout to pick buffering) ---------
    case 80 /*fstat*/:
    case 79 /*newfstatat*/: {
        // struct stat is 128 bytes on aarch64. fds 0/1/2 report as a character
        // device (tty); an open file fd reports S_IFREG/S_IFDIR with its real
        // size at st_size (offset 48). newfstatat(dirfd, path, statbuf, flags)
        // resolves a path through Lateran when the empty-path flag is unset.
        const uint64_t fd = frame[0];
        uint64_t st_va = (nr == 80) ? frame[1] : frame[2];
        bool by_path = false;
        bool nofollow = false; // AT_SYMLINK_NOFOLLOW: lstat() must NOT follow
        char abs[kCwdCap];
        if (nr == 79) {
            const uint64_t path_va = frame[1];
            const uint64_t flags = frame[3];
            nofollow = (flags & 0x100) != 0;
            st_va = frame[2];
            // AT_EMPTY_PATH (0x1000): stat the dirfd itself; else resolve path.
            if (!(flags & 0x1000) && path_va != 0) {
                if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
                const char *path = reinterpret_cast<const char *>(path_va);
                if (path[0] != 0) {
                    if (!resolve_at(me, static_cast<int32_t>(fd), path, abs, kCwdCap)) {
                        frame[0] = static_cast<uint64_t>(-2); return;
                    }
                    by_path = true;
                }
            }
        }
        if (!ensure_user(me, st_va, 128)) { frame[0] = static_cast<uint64_t>(-14); return; }
        uint8_t *st = reinterpret_cast<uint8_t *>(st_va);
        for (uint32_t i = 0; i < 128; ++i) st[i] = 0;
        const uint32_t S_IFCHR = 0020000, S_IFDIR = 0040000, S_IFREG = 0100000;
        uint64_t *st_dev = reinterpret_cast<uint64_t *>(st + 0);
        uint64_t *st_ino = reinterpret_cast<uint64_t *>(st + 8);
        uint32_t *mode = reinterpret_cast<uint32_t *>(st + 16);
        int64_t *size = reinterpret_cast<int64_t *>(st + 48);
        int64_t *st_atime = reinterpret_cast<int64_t *>(st + 72);
        int64_t *st_mtime = reinterpret_cast<int64_t *>(st + 88);
        int64_t *st_ctime = reinterpret_cast<int64_t *>(st + 104);
        uint32_t *st_uid = reinterpret_cast<uint32_t *>(st + 24);
        uint32_t *st_gid = reinterpret_cast<uint32_t *>(st + 28);
        uint32_t *st_nlink = reinterpret_cast<uint32_t *>(st + 20);
        *st_nlink = 1; // baseline; ext2_stat could override
        // Single virtual device for Lateran. Non-zero so musl ld's dlopen
        // dedup (which keys on (st_dev, st_ino)) doesn't collapse distinct
        // files to the same identity.
        *st_dev = 1;
        if (by_path) {
            // Dynamic char devices with no ext2 inode: /dev/pts/<N> + /dev/ptmx.
            // ttyname() stats the path /proc/self/fd gave it and matches st_rdev
            // against fstat(fd) -- synthesize a char device with the SAME rdev
            // (Linux pts major 136, ptmx 5:2).
            if (str_prefix(abs, "/dev/pts/")) {
                int n = 0; const char *p = abs + 9; bool digit = (*p >= '0' && *p <= '9');
                while (*p >= '0' && *p <= '9') { n = n * 10 + (*p - '0'); ++p; }
                if (digit && *p == 0) {
                    *mode = S_IFCHR | 0620;
                    *reinterpret_cast<uint64_t *>(st + 32) =
                        (136u << 8) | (static_cast<uint32_t>(n) & 0xffu);
                    frame[0] = 0; return;
                }
            }
            if (str_eq(abs, "/dev/ptmx")) {
                *mode = S_IFCHR | 0666;
                *reinterpret_cast<uint64_t *>(st + 32) = (5u << 8) | 2u;
                frame[0] = 0; return;
            }
            // lstat (AT_SYMLINK_NOFOLLOW): report the LEAF itself. For a
            // symlink that means S_IFLNK, size = target length, and -- just as
            // important -- the link's OWN ino/ctime: glibc ldconfig keys its
            // aux-cache on (st_ino, st_ctime, st_size, st_dev) from lstat, and
            // partial/zeroed identity here collides ids across files, tripping
            // insert_to_aux_cache's abort() (exit 134 in libc-bin's trigger).
            // update-alternatives also needs the S_IFLNK type for
            // /etc/alternatives/<name> or it bails "cannot stat".
            LateranEntry meta = {};
            const bool got = nofollow ? lateran_stat_nofollow(abs, &meta)
                                      : lateran_stat(abs, &meta);
            if (got) {
                *mode = meta.mode != 0 ? meta.mode : (meta.is_dir ? (S_IFDIR | 0755) : (S_IFREG | 0644));
                *size = meta.is_dir ? 0 : meta.size;
                *st_uid = meta.uid;
                *st_gid = meta.gid;
                *st_nlink = meta.nlink;
                *st_atime = meta.atime;
                *st_mtime = meta.mtime;
                *st_ctime = meta.ctime;
                *st_ino = meta.ino;
            } else if (lateran_is_dir(abs)) {
                *mode = S_IFDIR | 0755;
                *size = 0;
            } else {
                const int64_t sz = linux_file_size(abs);
                if (sz < 0) { frame[0] = static_cast<uint64_t>(-2); return; }
                *mode = S_IFREG | 0644;
                *size = sz;
            }
        } else if (fd <= 2) {
            *mode = S_IFCHR | 0644;
        } else if (me != nullptr && fd < kMaxFds &&
                   (me->fds[fd].kind == FdKind::devnull ||
                    me->fds[fd].kind == FdKind::devzero ||
                    me->fds[fd].kind == FdKind::devrandom ||
                    me->fds[fd].kind == FdKind::devtty)) {
            *mode = S_IFCHR | 0666;
        } else if (linux_fd_is_file(me, static_cast<uint32_t>(fd))) {
            const char *fp = linux_fd_path(me, static_cast<uint32_t>(fd));
            if (fp[0] != 0 && lateran_is_dir(fp)) {
                *mode = S_IFDIR | 0755;
                *size = 0;
            } else {
                // Same lateran_stat call the path branch uses, so st_ino is
                // a real per-file value when ext2 has it.
                LateranEntry meta = {};
                if (fp[0] != 0 && lateran_stat(fp, &meta)) {
                    *mode = meta.mode != 0 ? meta.mode : (S_IFREG | 0644);
                    *size = meta.is_dir ? 0 : meta.size;
                    *st_uid = meta.uid;
                    *st_gid = meta.gid;
                    *st_nlink = meta.nlink;
                    *st_atime = meta.atime;
                    *st_mtime = meta.mtime;
                    *st_ctime = meta.ctime;
                    *st_ino = meta.ino;
                } else {
                    *mode = S_IFREG | 0644;
                    const int64_t sz = linux_fd_size(me, static_cast<uint32_t>(fd));
                    *size = (sz > 0) ? sz : 0;
                }
            }
        } else if (me != nullptr && fd < kMaxFds &&
                   (me->fds[fd].kind == FdKind::pty_slave ||
                    me->fds[fd].kind == FdKind::pty_master)) {
            // pty endpoints are char devices. st_rdev must equal what the path
            // stat of /dev/pts/N (pts major 136) or /dev/ptmx (5:2) reports, so
            // musl ttyname()'s rdev comparison passes.
            *mode = S_IFCHR | 0620;
            if (me->fds[fd].kind == FdKind::pty_slave) {
                const uint32_t n = static_cast<uint32_t>(me->fds[fd].sock_idx) & 0xffu;
                *reinterpret_cast<uint64_t *>(st + 32) = (136u << 8) | n;
            } else {
                *reinterpret_cast<uint64_t *>(st + 32) = (5u << 8) | 2u;
            }
        } else if (me != nullptr && fd < kMaxFds &&
                   (me->fds[fd].kind == FdKind::pipe_read ||
                    me->fds[fd].kind == FdKind::pipe_write)) {
            // POSIX: fstat of a pipe end reports S_IFIFO. (Was the S_IFREG
            // catch-all below; correct type only -- still success, so it does
            // not perturb apt's lax-fd reliance. Closed/anon-inode fds keep the
            // legacy S_IFREG-success in the final else.)
            *mode = 0010000 /*S_IFIFO*/ | 0644;
        } else if (me != nullptr && fd < kMaxFds &&
                   (me->fds[fd].kind == FdKind::socket ||
                    me->fds[fd].kind == FdKind::unix_sock)) {
            *mode = 0140000 /*S_IFSOCK*/ | 0644;
        } else {
            *mode = S_IFREG | 0644;
        }
        frame[0] = 0;
        return;
    }

    case 291 /*statx*/:
        // statx: kept on the proven newfstatat(79) fallback path. A real statx
        // that returns SUCCESS perturbs the JDK's CDS/file-attribute path
        // (classes.jsa validation fails) and does NOT fix dpkg's control-info
        // type check, so answer -ENOSYS quietly (suppresses javac's per-call spam).
        frame[0] = static_cast<uint64_t>(-38); // -ENOSYS
        return;

    // ---- process / thread identity & signals (mostly no-ops) ----------
    case 96 /*set_tid_address*/:
        // Store the clear_child_tid pointer; the kernel zeroes + futex-wakes it
        // on this Esper's exit (pthread_join rendezvous). Returns the tid.
        if (me != nullptr) {
            me->clear_child_tid = frame[0];
            frame[0] = me->pid;
        } else {
            frame[0] = 1;
        }
        return;
    case 99 /*set_robust_list*/:
        frame[0] = 0;
        return;
    case 134 /*rt_sigaction*/: {
        // rt_sigaction(sig, const struct sigaction* act, struct sigaction* old,
        // size_t setsize). Kernel struct sigaction: {handler@0, flags@8,
        // restorer@16, mask@24}. We record handler/restorer/flags per signal.
        const uint64_t sig = frame[0];
        const uint64_t act_va = frame[1];
        const uint64_t old_va = frame[2];
        if (me == nullptr || sig == 0 || sig >= 64) {
            frame[0] = static_cast<uint64_t>(-22); // -EINVAL
            return;
        }
        if (old_va != 0 && ensure_user(me, old_va, 32)) {
            uint64_t *o = reinterpret_cast<uint64_t *>(old_va);
            o[0] = me->sig_handler[sig];
            o[1] = me->sig_flags[sig];
            o[2] = me->sig_restorer[sig];
            o[3] = 0;
        }
        if (act_va != 0 && ensure_user(me, act_va, 32)) {
            const uint64_t *a = reinterpret_cast<const uint64_t *>(act_va);
            me->sig_handler[sig] = a[0];
            me->sig_flags[sig] = a[1];
            me->sig_restorer[sig] = a[2];
            // sa_mask is at offset 24 in struct sigaction. Only the low 64
            // signals are tracked; SIGKILL/SIGSTOP are silently stripped.
            me->sig_act_mask[sig] = a[3] & ~kNonmaskable;
        }
        frame[0] = 0;
        return;
    }
    case 135 /*rt_sigprocmask*/: {
        // rt_sigprocmask(how, *set, *oldset, sigsetsize). On aarch64 sigset_t
        // is 128 bytes / 1024 bits; we track only the low 64 (the rest stays
        // zeroed). how: 0=SIG_BLOCK, 1=SIG_UNBLOCK, 2=SIG_SETMASK.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        const uint64_t how = frame[0];
        const uint64_t set_va = frame[1];
        const uint64_t old_va = frame[2];
        if (old_va != 0 && ensure_user(me, old_va, 8)) {
            *reinterpret_cast<uint64_t *>(old_va) = me->sig_mask;
        }
        if (set_va != 0 && ensure_user(me, set_va, 8)) {
            const uint64_t newset = *reinterpret_cast<const uint64_t *>(set_va) & ~kNonmaskable;
            switch (how) {
            case 0 /*SIG_BLOCK*/:   me->sig_mask |= newset; break;
            case 1 /*SIG_UNBLOCK*/: me->sig_mask &= ~newset; break;
            case 2 /*SIG_SETMASK*/: me->sig_mask = newset; break;
            default: frame[0] = static_cast<uint64_t>(-22); return;
            }
            // Mask just dropped -- deliver any pending signals it was blocking.
            uint64_t deliverable = me->sig_pending & ~me->sig_mask;
            while (deliverable) {
                // Find the lowest set bit (lowest signal number).
                int sig = 1;
                uint64_t d = deliverable;
                while (!(d & 1)) { d >>= 1; ++sig; }
                if (linux_deliver_signal(me, sig, frame)) {
                    // Handler entered (frame built): consume the pending bit now.
                    // Subsequent pending signals deliver after rt_sigreturn.
                    sig_consume_pending(me, sig);
                    return;
                }
                // Delivery returned false. Distinguish two cases -- the old code
                // pre-cleared the bit and on SIGCHLD just continued, so a TRANSIENT
                // frame-build failure (pr2_write_user couldn't fault in the user
                // stack page under SMP) silently DROPPED SIGCHLD -> sshd never
                // reaped the exited shell -> ssh logout hung. Only consume the bit
                // for a genuine SIG_DFL/SIG_IGN; for an installed handler, leave it
                // pending so it is redelivered on the next signal-check / return.
                const uint64_t h = me->sig_handler[sig];
                if (h != 0 /*SIG_DFL*/ && h != 1 /*SIG_IGN*/) {
                    break; // installed handler, build failed transiently -> keep pending
                }
                sig_consume_pending(me, sig); // genuine default/ignore disposition
                // A pending SIG_DFL signal just became deliverable on unblock. If
                // its default action TERMINATES (SIGTERM/SIGINT/SIGABRT/... -- the
                // musl raise()/abort() path lands here, since raise blocks app sigs
                // around the tgkill then unblocks), kill the process. term_signal
                // makes the parent see WIFSIGNALED/WTERMSIG instead of a normal exit
                // with code 128+sig. Default-IGNORE/STOP signals (was only sparing
                // SIGCHLD -- SIGURG/SIGWINCH/SIGCONT wrongly terminated) are dropped.
                const int idx = esper_running_index();
                if (idx >= 0 && sig_default_is_terminate(sig)) {
                    me->term_signal = sig;
                    linux_exit_running(idx, 128 + sig, frame);
                    return;
                }
                deliverable = me->sig_pending & ~me->sig_mask;
            }
        }
        frame[0] = 0;
        return;
    }
    case 136 /*rt_sigpending*/: {
        // rt_sigpending(*set, sigsetsize): copy the bitmask of signals raised
        // while blocked. We track 64; the wire-format sigset is 128 bytes so
        // we write 8 bytes then zero the rest (already 0 from frame init).
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        const uint64_t set_va = frame[0];
        const uint64_t sz = frame[1];
        if (set_va != 0 && ensure_user(me, set_va, sz < 128 ? sz : 128)) {
            uint8_t *p = reinterpret_cast<uint8_t *>(set_va);
            const uint64_t pend = me->sig_pending;
            for (uint32_t i = 0; i < (sz < 128 ? sz : 128); ++i) p[i] = 0;
            *reinterpret_cast<uint64_t *>(p) = pend;
        }
        frame[0] = 0;
        return;
    }
    case 139 /*rt_sigreturn*/: {
        // Restore the EL0 context saved in the rt_sigframe at sp_el0. Layout:
        // sp -> rt_sigframe{ siginfo(128); ucontext }. uc_sigmask is at
        // sp+128+40 (which we restore to revert mask changes from delivery);
        // uc_mcontext at sp+128+168 holds the saved regs/sp/pc/pstate.
        uint64_t sp = 0;
        asm volatile("mrs %0, sp_el0" : "=r"(sp));
        const uint64_t uc = sp + 128;
        const uint64_t mc = uc + 168;
        if (!ensure_user(me, mc, 280)) {
            frame[0] = static_cast<uint64_t>(-14);
            return;
        }
        // Restore mask first, then registers. This way if a still-pending
        // signal becomes deliverable post-restore the loop below can chain.
        if (me != nullptr) {
            const uint64_t saved_mask = *reinterpret_cast<const uint64_t *>(uc + 40);
            me->sig_mask = saved_mask & ~kNonmaskable;
        }
        const uint64_t *m = reinterpret_cast<const uint64_t *>(mc);
        // m[0] = fault_address; m[1..31] = x0..x30; m[32] = sp; m[33] = pc;
        // m[34] = pstate.
        for (uint32_t i = 0; i < 31; ++i) {
            frame[i] = m[1 + i];
        }
        const uint64_t user_sp = m[32];
        const uint64_t user_pc = m[33];
        const uint64_t user_pstate = m[34];
        // SECURITY: the rt_sigframe lives on the user stack and is fully
        // attacker-controllable. Restoring spsr_el1 verbatim would let EL0 set the
        // PSTATE mode bits to EL1 -- on the eret out of this syscall the CPU would
        // then run the (also attacker-chosen) PC at EL1 = full EL0->EL1 privilege
        // escalation (classic sigreturn / SROP). It would also let EL0 set DAIF to
        // mask IRQs and run un-preemptibly (scheduler-starving DoS). Sanitize like
        // Linux valid_user_regs(): keep only the user-owned condition flags (NZCV)
        // and force every other bit to the canonical EL0 PSTATE (kSpsrEl0 = EL0t,
        // IRQ-enabled/preemptible, AArch64). NZCV must survive so the interrupted
        // code resumes with its arithmetic flags (POSIX).
        constexpr uint64_t kNzcvMask = 0xF0000000ULL; // N,Z,C,V (bits 31..28)
        const uint64_t safe_pstate = (user_pstate & kNzcvMask) |
                                     (kSpsrEl0Handler & ~kNzcvMask); // 0x340 = EL0t, preemptible
        asm volatile("msr sp_el0, %0" ::"r"(user_sp));
        asm volatile("msr elr_el1, %0" ::"r"(user_pc));
        asm volatile("msr spsr_el1, %0" ::"r"(safe_pstate));
        // If the mask dropped enough that a pending signal is now deliverable,
        // chain-deliver one -- otherwise the handler we just returned from
        // could leave queued signals stranded forever.
        if (me != nullptr) {
            uint64_t deliverable = me->sig_pending & ~me->sig_mask;
            if (deliverable) {
                int sig = 1;
                while (!(deliverable & 1)) { deliverable >>= 1; ++sig; }
                if (linux_deliver_signal(me, sig, frame)) {
                    sig_consume_pending(me, sig); // chained handler entered -> consume
                } else if (me->sig_handler[sig] == 0 || me->sig_handler[sig] == 1) {
                    sig_consume_pending(me, sig); // genuine SIG_DFL/SIG_IGN
                }
                // else: handler installed but frame build failed transiently ->
                // keep pending so it is redelivered (never silently drop it).
            }
        }
        // frame[0] (x0) was restored from the saved context above, so the
        // interrupted code resumes with its original x0.
        return;
    }
    case 132 /*sigaltstack*/: {
        // sigaltstack(const stack_t *ss, stack_t *old_ss). stack_t on aarch64:
        // { void *ss_sp@0; int ss_flags@8; size_t ss_size@16; } = 24 bytes.
        // SS_ONSTACK=1, SS_DISABLE=2. We store per-task; SA_ONSTACK in signal
        // delivery picks it up. MINSIGSTKSZ = 5 KiB on aarch64 (kernel value).
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        const uint64_t ss_va = frame[0];
        const uint64_t old_va = frame[1];
        constexpr uint64_t kSsDisable = 2;
        constexpr uint64_t kMinSigStkSz = 5120;
        if (old_va != 0) {
            if (!ensure_user(me, old_va, 24)) { frame[0] = static_cast<uint64_t>(-14); return; }
            uint64_t *o = reinterpret_cast<uint64_t *>(old_va);
            o[0] = me->ss_sp;
            // ss_flags (int@8) | upper 32 zero; report SS_DISABLE when unset.
            reinterpret_cast<uint32_t *>(old_va)[2] = me->ss_flags;
            reinterpret_cast<uint32_t *>(old_va)[3] = 0;
            o[2] = me->ss_size;
        }
        if (ss_va != 0) {
            if (!ensure_user(me, ss_va, 24)) { frame[0] = static_cast<uint64_t>(-14); return; }
            const uint64_t new_sp = reinterpret_cast<const uint64_t *>(ss_va)[0];
            const uint32_t new_flags = reinterpret_cast<const uint32_t *>(ss_va)[2];
            const uint64_t new_size = reinterpret_cast<const uint64_t *>(ss_va)[2];
            if (new_flags & kSsDisable) {
                me->ss_sp = 0;
                me->ss_size = 0;
                me->ss_flags = static_cast<uint32_t>(kSsDisable);
            } else if (new_flags != 0) {
                frame[0] = static_cast<uint64_t>(-22); // -EINVAL: unknown flags
                return;
            } else {
                if (new_size < kMinSigStkSz) { frame[0] = static_cast<uint64_t>(-12); return; } // -ENOMEM
                me->ss_sp = new_sp;
                me->ss_size = new_size;
                me->ss_flags = 0;
            }
        }
        frame[0] = 0;
        return;
    }
    case 138 /*rt_sigqueueinfo*/:
    case 240 /*rt_tgsigqueueinfo*/: {
        // sigqueue()/pthread_sigqueue(): deliver `sig` carrying a value (si_value).
        //   rt_sigqueueinfo(pid, sig, uinfo);  rt_tgsigqueueinfo(tgid, tid, sig, uinfo)
        // Record the value on the target (coalesced per signal) + deliver the signal;
        // the sigframe build then reports si_code=SI_QUEUE with that si_value instead
        // of a bare SI_USER. (True multi-instance FIFO queuing is a separate item.)
        const bool tg = (nr == 240);
        const uint64_t tid = tg ? frame[1] : frame[0];
        const uint64_t sig = tg ? frame[2] : frame[1];
        const uint64_t uinfo = tg ? frame[3] : frame[2];
        if (sig == 0 || sig >= 64) { frame[0] = static_cast<uint64_t>(-22); return; } // -EINVAL
        int32_t sival = 0;
        if (uinfo != 0 && ensure_user(me, uinfo + 24, 4)) {
            sival = *reinterpret_cast<const int32_t *>(uinfo + 24); // siginfo.si_value.sival_int
        }
        // Self-signal: record + deliver on the live trap frame (like tgkill's self path).
        if (me != nullptr && (me->pid == tid || (me->pid_ns > 0 && me->ns_pid == tid))) {
            rt_sig_enqueue(me, static_cast<int>(sig), sival);
            frame[0] = 0;
            if (sig != 0 && !linux_deliver_signal(me, static_cast<int>(sig), frame)) {
                me->term_signal = static_cast<int>(sig);
                const int idx = esper_running_index();
                if (idx >= 0) linux_exit_running(idx, 128 + static_cast<int64_t>(sig), frame);
            }
            return;
        }
        const bool ns_local = (me != nullptr && me->pid_ns > 0);
        int target = -1;
        for (uint32_t i = 0; i < kMaxEspers; ++i) {
            Esper *c = esper_at(i);
            if (c == nullptr || c->state == EsperState::free ||
                c->state == EsperState::exited || c->state == EsperState::faulted) continue;
            const bool match = ns_local ? (c->pid_ns == me->pid_ns && c->ns_pid == tid)
                                        : (c->pid == tid);
            if (match) { target = static_cast<int>(i); break; }
        }
        if (target < 0) { frame[0] = static_cast<uint64_t>(-3); return; } // -ESRCH
        Esper *t = esper_at(static_cast<uint32_t>(target));
        if (t != nullptr && me != nullptr && t->uid != me->uid && t->uid != me->euid &&
            !(me->cap_eff & (1ull << 5))) { frame[0] = static_cast<uint64_t>(-1); return; } // -EPERM (CAP_KILL)
        if (t != nullptr) rt_sig_enqueue(t, static_cast<int>(sig), sival);
        frame[0] = fortis931_kill(target, static_cast<int>(sig)) ? 0 : static_cast<uint64_t>(-3);
        return;
    }
    case 129 /*kill*/:    // kill(pid, sig) -- our model is one Esper per pid, so
                          // routing it through the tkill path (tid=frame[0],
                          // sig=frame[1]) targets the right process. (Was here
                          // originally; the sigaltstack case-label insertion
                          // accidentally orphaned it into sigaltstack -- which
                          // silently broke kill(2) for one keeper. Restored.)
    case 130 /*tkill*/:   // tkill(tid, sig)
    case 131 /*tgkill*/: {// tgkill(tgid, tid, sig)
        // Normalise to (tid, sig): tgkill has an extra leading tgid arg.
        const uint64_t tid = (nr == 131) ? frame[1] : frame[0];
        const uint64_t sig = (nr == 131) ? frame[2] : frame[1];
        // Self-signal (e.g. raise()): the live trap frame is the interrupted
        // context, so deliver directly with it -- the handler runs on eret. In a
        // pid-ns the caller refers to itself by its ns-local pid.
        if (me != nullptr && (me->pid == tid ||
                              (me->pid_ns > 0 && me->ns_pid == tid))) {
            frame[0] = 0; // tgkill "succeeds"; saved x0 in the sigframe is 0
            if (sig != 0 && !linux_deliver_signal(me, static_cast<int>(sig), frame)) {
                // No handler: default action. For most signals that's terminate.
                // Record the terminating signal so the parent's wait sees
                // WIFSIGNALED/WTERMSIG (raise()/abort() reach default death here,
                // NOT through fortis931_kill -- that was why a raise(SIGKILL)
                // child looked like a normal exit with code 128+sig).
                me->term_signal = static_cast<int>(sig);
                const int idx = esper_running_index();
                if (idx >= 0) {
                    linux_exit_running(idx, 128 + static_cast<int64_t>(sig), frame);
                }
            }
            return;
        }
        // Resolve the target. A caller in a pid-ns names the victim by its
        // ns-local pid (so `kill 2` inside a container hits the container's pid 2,
        // not the host's); the initial namespace uses global pids.
        const bool ns_local = (me != nullptr && me->pid_ns > 0);
        int target = -1;
        for (uint32_t i = 0; i < kMaxEspers; ++i) {
            Esper *c = esper_at(i);
            if (c == nullptr || c->state == EsperState::free ||
                c->state == EsperState::exited || c->state == EsperState::faulted) continue;
            const bool match = ns_local ? (c->pid_ns == me->pid_ns && c->ns_pid == tid)
                                        : (c->pid == tid);
            if (match) { target = static_cast<int>(i); break; }
        }
        // CAP_KILL(5): signalling a process whose real uid differs from the
        // sender's real AND effective uid needs the capability. Same-uid
        // signalling is always allowed, so every all-root service (apt/dpkg/sshd
        // and their children) is unaffected -- only a process that dropped
        // CAP_KILL is denied cross-uid signals (matches Linux's kill(2) rule).
        if (target >= 0 && me != nullptr) {
            Esper *t = esper_at(static_cast<uint32_t>(target));
            if (t != nullptr && t->uid != me->uid && t->uid != me->euid &&
                !(me->cap_eff & (1ull << 5))) {
                frame[0] = static_cast<uint64_t>(-1); return; // -EPERM
            }
        }
        if (sig == 0) {
            // kill(pid, 0): a pure existence + permission probe -- POSIX requires
            // it deliver NO signal. The CAP_KILL check above already ran, so just
            // report whether the target exists. Falling through to fortis931_kill
            // would reach kill_one_locked's fatal branch with sig 0 (no signal
            // matches the SIGCONT/stop/handler cases) and wrongly terminate the
            // target with exit code 128 -- silently killing every process that a
            // liveness probe (`kill -0`, start-stop-daemon, PID-file checks) polls.
            frame[0] = (target >= 0) ? 0 : static_cast<uint64_t>(-3); // 0=exists, -ESRCH
            return;
        }
        frame[0] = (target >= 0 && fortis931_kill(target, static_cast<int>(sig)))
                       ? 0 : static_cast<uint64_t>(-3); // -ESRCH
        return;
    }
    case 172 /*getpid*/:
        // In a pid-ns, report the ns-local pid (1 for the ns init).
        frame[0] = me != nullptr ? (me->pid_ns > 0 ? me->ns_pid : me->pid) : 1;
        return;
    case 173 /*getppid*/: {
        if (me == nullptr) { frame[0] = 1; return; }
        if (me->pid_ns > 0) {
            // pid-ns init (ns_pid 1) sees no parent; otherwise the parent's
            // ns-local pid if it shares the ns, else 0 (parent outside the ns).
            if (me->ns_pid == 1 || me->parent < 0) { frame[0] = 0; return; }
            Esper *pp = esper_at(static_cast<uint32_t>(me->parent));
            frame[0] = (pp != nullptr && pp->pid_ns == me->pid_ns) ? pp->ns_pid : 0;
            return;
        }
        frame[0] = (me->parent >= 0)
                       ? esper_at(static_cast<uint32_t>(me->parent))->pid : 1;
        return;
    }
    case 178 /*gettid*/:
        frame[0] = me != nullptr ? me->pid : 1;
        return;
    case 179 /*sysinfo*/: {
        // sysinfo(struct sysinfo *info). aarch64 layout: long uptime; ulong
        // loads[3]; ulong totalram/freeram/sharedram/bufferram/totalswap/
        // freeswap; u16 procs; u16 pad; (4 bytes implicit pad to align);
        // ulong totalhigh/freehigh; u32 mem_unit; char _f[0]. Total 112 bytes.
        const uint64_t st_va = frame[0];
        if (st_va == 0 || !ensure_user(me, st_va, 112)) {
            frame[0] = static_cast<uint64_t>(-14); // -EFAULT
            return;
        }
        uint8_t *st = reinterpret_cast<uint8_t *>(st_va);
        for (uint32_t i = 0; i < 112; ++i) st[i] = 0;
        // Uptime: LastOrder ticks (100 Hz) / 100.
        const uint64_t up_seconds = last_order_ticks() / 100;
        *reinterpret_cast<int64_t *>(st + 0) = static_cast<int64_t>(up_seconds);
        // Loads: Index doesn't compute load averages; leave the three slots 0.
        // Memory: TreeDiagram bookkeeping is in 4 KiB units; mem_unit reports
        // that so userland can convert back to bytes.
        const uint64_t total_pages = tree_diagram_total_pages();
        const uint64_t used_pages = tree_diagram_used_pages();
        const uint64_t free_pages = total_pages > used_pages ? total_pages - used_pages : 0;
        *reinterpret_cast<uint64_t *>(st + 32) = total_pages; // totalram
        *reinterpret_cast<uint64_t *>(st + 40) = free_pages;  // freeram
        // sharedram (48), bufferram (56), totalswap (64), freeswap (72) stay 0.
        // procs: non-free Esper slots.
        uint16_t procs = 0;
        for (uint32_t i = 0; i < kMaxEspers; ++i) {
            Esper *e = esper_at(i);
            if (e != nullptr && e->state != EsperState::free) ++procs;
        }
        *reinterpret_cast<uint16_t *>(st + 80) = procs;
        // pad (82), implicit pad (84-87), totalhigh (88), freehigh (96) all 0.
        *reinterpret_cast<uint32_t *>(st + 104) = static_cast<uint32_t>(kTreeDiagramPageSize);
        frame[0] = 0;
        return;
    }
    case 174 /*getuid*/:
        frame[0] = me != nullptr ? userns_map_uid(me, me->uid) : 0;
        return;
    case 175 /*geteuid*/:
        frame[0] = me != nullptr ? userns_map_uid(me, me->euid) : 0;
        return;
    case 176 /*getgid*/:
        frame[0] = me != nullptr ? userns_map_gid(me, me->gid) : 0;
        return;
    case 177 /*getegid*/:
        frame[0] = me != nullptr ? userns_map_gid(me, me->egid) : 0;
        return;
    case 146 /*setuid*/: {
        const uint32_t u = static_cast<uint32_t>(frame[0]);
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-1); return; }
        // Privileged (euid 0 = crowley with CAP_SETUID) can set all three;
        // otherwise only the effective uid, and only to the real or saved value.
        // CAP_SETUID(7) gates the privileged path -- root keeps cap_eff=~0 so
        // su/sshd still set arbitrary uids; a root process that dropped it falls
        // to the unprivileged rule (can only return to its real/saved uid).
        if (me->euid == 0 && (me->cap_eff & (1ull << 7))) {
            me->uid = me->euid = me->suid = u;
            me->fsuid = -1; // Linux resets fsuid to the new euid on set*uid; -1 = follow euid
            frame[0] = 0;
        } else if (u == me->uid || u == me->suid) {
            me->euid = u;
            me->fsuid = -1;
            frame[0] = 0;
        } else {
            frame[0] = static_cast<uint64_t>(-1); // -EPERM
        }
        return;
    }
    case 144 /*setgid*/: {
        const uint32_t g = static_cast<uint32_t>(frame[0]);
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-1); return; }
        if (me->euid == 0 && (me->cap_eff & (1ull << 6))) { // CAP_SETGID(6)
            me->gid = me->egid = me->sgid = g;
            me->fsgid = -1; // Linux resets fsgid to the new egid on set*gid; -1 = follow egid
            frame[0] = 0;
        } else if (g == me->gid || g == me->sgid) {
            me->egid = g;
            me->fsgid = -1;
            frame[0] = 0;
        } else {
            frame[0] = static_cast<uint64_t>(-1);
        }
        return;
    }
    case 147 /*setresuid*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-1); return; }
        const uint32_t r = static_cast<uint32_t>(frame[0]);
        const uint32_t e = static_cast<uint32_t>(frame[1]);
        const uint32_t s = static_cast<uint32_t>(frame[2]);
        // -1 (UINT32_MAX) preserves the current value of the corresponding id.
        const uint32_t nr = (r == 0xffffffff) ? me->uid : r;
        const uint32_t ne = (e == 0xffffffff) ? me->euid : e;
        const uint32_t ns = (s == 0xffffffff) ? me->suid : s;
        // CAP_SETUID(7) gates the privileged (set-anything) path; without it a
        // root process is held to the same real/effective/saved-only rule as
        // non-root. Default cap_eff=~0 keeps su/sshd unaffected.
        if (me->euid != 0 || !(me->cap_eff & (1ull << 7))) {
            auto allowed = [&](uint32_t v) {
                return v == me->uid || v == me->euid || v == me->suid;
            };
            if (!allowed(nr) || !allowed(ne) || !allowed(ns)) {
                frame[0] = static_cast<uint64_t>(-1);
                return;
            }
        }
        me->uid = nr; me->euid = ne; me->suid = ns;
        me->fsuid = -1; // Linux sets fsuid = new euid at the end of setresuid; -1 = follow euid
        frame[0] = 0;
        return;
    }
    case 149 /*setresgid*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-1); return; }
        const uint32_t r = static_cast<uint32_t>(frame[0]);
        const uint32_t e = static_cast<uint32_t>(frame[1]);
        const uint32_t s = static_cast<uint32_t>(frame[2]);
        const uint32_t nr = (r == 0xffffffff) ? me->gid : r;
        const uint32_t ne = (e == 0xffffffff) ? me->egid : e;
        const uint32_t ns = (s == 0xffffffff) ? me->sgid : s;
        if (me->euid != 0 || !(me->cap_eff & (1ull << 6))) { // CAP_SETGID(6) gates the privileged path
            auto allowed = [&](uint32_t v) {
                return v == me->gid || v == me->egid || v == me->sgid;
            };
            if (!allowed(nr) || !allowed(ne) || !allowed(ns)) {
                frame[0] = static_cast<uint64_t>(-1);
                return;
            }
        }
        me->gid = nr; me->egid = ne; me->sgid = ns;
        me->fsgid = -1; // Linux sets fsgid = new egid at the end of setresgid; -1 = follow egid
        frame[0] = 0;
        return;
    }
    case 148 /*getresuid*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-1); return; }
        const uint64_t r_va = frame[0];
        const uint64_t e_va = frame[1];
        const uint64_t s_va = frame[2];
        if (r_va && ensure_user(me, r_va, 4)) *reinterpret_cast<uint32_t *>(r_va) = me->uid;
        if (e_va && ensure_user(me, e_va, 4)) *reinterpret_cast<uint32_t *>(e_va) = me->euid;
        if (s_va && ensure_user(me, s_va, 4)) *reinterpret_cast<uint32_t *>(s_va) = me->suid;
        frame[0] = 0;
        return;
    }
    case 150 /*getresgid*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-1); return; }
        const uint64_t r_va = frame[0];
        const uint64_t e_va = frame[1];
        const uint64_t s_va = frame[2];
        if (r_va && ensure_user(me, r_va, 4)) *reinterpret_cast<uint32_t *>(r_va) = me->gid;
        if (e_va && ensure_user(me, e_va, 4)) *reinterpret_cast<uint32_t *>(e_va) = me->egid;
        if (s_va && ensure_user(me, s_va, 4)) *reinterpret_cast<uint32_t *>(s_va) = me->sgid;
        frame[0] = 0;
        return;
    }
    case 43 /*statfs*/:
    case 44 /*fstatfs*/: {
        // statfs(path, *buf) or fstatfs(fd, *buf). aarch64 struct statfs is
        // 120 bytes. We fill from the ext2 superblock; FAT/procfs synth.
        const uint64_t buf_va = frame[1];
        if (!ensure_user(me, buf_va, 120)) { frame[0] = static_cast<uint64_t>(-14); return; }
        Ext2FsStats st = {};
        const bool have = ext2_fs_stats(&st);
        if (!have) {
            // Synthesise: 4K block, 256 MB capacity, 80% free.
            st.block_size = 4096;
            st.total_blocks = 65536;
            st.free_blocks = 52428;
            st.total_inodes = 16384;
            st.free_inodes = 16000;
            st.namelen_max = 255;
        }
        uint8_t *b = reinterpret_cast<uint8_t *>(buf_va);
        for (uint32_t i = 0; i < 120; ++i) b[i] = 0;
        auto p64 = [&](uint32_t off, uint64_t v) {
            *reinterpret_cast<uint64_t *>(b + off) = v;
        };
        p64(0,  0xEF53);            // f_type (ext2 magic)
        p64(8,  st.block_size);     // f_bsize
        p64(16, st.total_blocks);
        p64(24, st.free_blocks);
        p64(32, st.free_blocks);    // f_bavail == f_bfree (no root reserve)
        p64(40, st.total_inodes);
        p64(48, st.free_inodes);
        p64(64, st.namelen_max);
        p64(72, st.block_size);     // f_frsize
        p64(80, 0);                 // f_flags
        frame[0] = 0;
        return;
    }
    case 166 /*umask*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-1); return; }
        const uint32_t old = me->umask;
        me->umask = static_cast<uint32_t>(frame[0]) & 0777;
        frame[0] = old;
        return;
    }
    case 40 /*mount*/: {
        // mount(source, target, fstype, flags, data). "tmpfs" creates a real
        // in-memory (Testament) mount at the resolved target. Other fstypes
        // (proc/sysfs/9p) are already visible via Lateran, so accept silently
        // (busybox `mount -a` / alpine init expect 0, not ENOSYS).
        // CAP_SYS_ADMIN(21): mounting needs the capability (cap_eff defaults ~0 so
        // the root boot path / `mount -a` / bind-mount setup is unaffected).
        if (me != nullptr && !(me->cap_eff & (1ull << 21))) { frame[0] = static_cast<uint64_t>(-1); return; } // -EPERM
        if (me != nullptr) {
            const uint64_t mflags = frame[3];
            char fstype[16] = {};
            copy_user_cstr(me, frame[2], fstype, sizeof(fstype));
            const bool is_tmpfs = fstype[0] == 't' && fstype[1] == 'm' &&
                                  fstype[2] == 'p' && fstype[3] == 'f' &&
                                  fstype[4] == 's' && fstype[5] == 0;
            char abs[kCwdCap];
            if ((mflags & 0x1000u /*MS_BIND*/) && frame[0] != 0 && frame[1] != 0) {
                // mount --bind: make `source` (frame[0]) visible at `target` (frame[1]).
                char src[kCwdCap];
                if (resolve_at(me, -100, reinterpret_cast<const char *>(frame[0]), src, kCwdCap) &&
                    resolve_at(me, -100, reinterpret_cast<const char *>(frame[1]), abs, kCwdCap)) {
                    bind_mount_add(me, abs, src);
                }
            } else if (is_tmpfs && frame[1] != 0 &&
                resolve_at(me, -100 /*AT_FDCWD*/,
                           reinterpret_cast<const char *>(frame[1]), abs, kCwdCap)) {
                lateran_tmpfs_mount(abs);
            } else if (fstype[0]=='o'&&fstype[1]=='v'&&fstype[2]=='e'&&fstype[3]=='r'&&
                       fstype[4]=='l'&&fstype[5]=='a'&&fstype[6]=='y'&&fstype[7]==0 &&
                       frame[1] != 0 && frame[4] != 0 &&
                       resolve_at(me, -100, reinterpret_cast<const char *>(frame[1]), abs, kCwdCap)) {
                // mount -t overlay -o lowerdir=/a:/b[,upperdir=/u,workdir=/w] <target>:
                // read-only merge (M1/M2) + writable copy-up top layer (M3).
                char data[512];
                if (copy_user_cstr(me, frame[4], data, sizeof data)) {
                    const char *ld = nullptr, *ud = nullptr;
                    for (uint32_t k = 0; data[k]; ++k) {
                        // Match a key only at the string start or just after a ',' so
                        // "upperdir" isn't found inside "lowerdir"'s value etc.
                        if (k != 0 && data[k - 1] != ',') continue;
                        if (str_prefix(data + k, "lowerdir=")) ld = data + k + 9;
                        else if (str_prefix(data + k, "upperdir=")) ud = data + k + 9;
                    }
                    if (ld != nullptr) overlay_add(me, abs, ld, ud);
                }
            }
        }
        frame[0] = 0;
        return;
    }
    case 39 /*umount2*/: {
        // umount2(target, flags). If `target` is a tmpfs mount, tear it down;
        // otherwise accept silently (nothing to unmount for the baked layout).
        if (me != nullptr && frame[0] != 0) {
            // Remove a bind mount at this target. Resolve WITHOUT the bind rewrite
            // (resolve_path, not resolve_at) so we match the literal target path.
            char kp[kCwdCap], raw[kCwdCap];
            if (copy_user_cstr(me, frame[0], kp, sizeof(kp)) &&
                resolve_path(me, nullptr, kp, raw, kCwdCap)) {
                bind_mount_remove(me, raw);
            }
            char abs[kCwdCap];
            if (resolve_at(me, -100 /*AT_FDCWD*/,
                           reinterpret_cast<const char *>(frame[0]), abs, kCwdCap)) {
                lateran_tmpfs_umount(abs);
            }
        }
        frame[0] = 0;
        return;
    }
    case 154 /*setpgid*/: {
        // setpgid(pid, pgid). pid=0 means self; pgid=0 means "make pgid==pid"
        // (start a new group led by self). Real POSIX requires same session,
        // not yet exec'd, etc.; we accept any caller and just store.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-1); return; }
        const uint32_t pid = static_cast<uint32_t>(frame[0]);
        const uint32_t newpgid = static_cast<uint32_t>(frame[1]);
        Esper *target = me;
        if (pid != 0 && pid != me->pid) {
            target = nullptr;
            for (uint32_t i = 0; i < kMaxEspers; ++i) {
                Esper *e = esper_at(i);
                if (e != nullptr && e->pid == pid) { target = e; break; }
            }
            if (target == nullptr) { frame[0] = static_cast<uint64_t>(-3); return; } // -ESRCH
        }
        target->pgrp = (newpgid != 0) ? newpgid : target->pid;
        frame[0] = 0;
        return;
    }
    case 155 /*getpgid*/: {
        if (me == nullptr) { frame[0] = 1; return; }
        const uint64_t pid = frame[0];
        if (pid == 0 || pid == me->pid) { frame[0] = me->pgrp; return; }
        for (uint32_t i = 0; i < kMaxEspers; ++i) {
            Esper *e = esper_at(i);
            if (e != nullptr && e->pid == pid) { frame[0] = e->pgrp; return; }
        }
        frame[0] = static_cast<uint64_t>(-3); // -ESRCH
        return;
    }
    case 157 /*setsid*/:
        // setsid: caller becomes session leader of a new session (and a new
        // pgrp). Real Linux refuses if caller is already a pgrp leader; we
        // skip that check. (aarch64 __NR_setsid = 157, NOT 156 -- 156 is
        // getsid; they were previously swapped, so apt's setsid() landed in
        // getsid and returned ESRCH = "Starting a new session for child failed".)
        if (me == nullptr) { frame[0] = 1; return; }
        me->sid = me->pid;
        me->pgrp = me->pid;
        frame[0] = me->pid;
        return;
    case 156 /*getsid*/:
        if (me != nullptr) {
            const uint64_t pid = frame[0];
            if (pid == 0 || pid == me->pid) { frame[0] = me->sid; return; }
            for (uint32_t i = 0; i < kMaxEspers; ++i) {
                Esper *e = esper_at(i);
                if (e != nullptr && e->pid == pid) { frame[0] = e->sid; return; }
            }
            frame[0] = static_cast<uint64_t>(-3); // -ESRCH
            return;
        }
        frame[0] = 1;
        return;
    case 137 /*rt_sigtimedwait*/: {
        // rt_sigtimedwait(set, info, timeout, sigsetsize): synchronously accept a
        // signal in `set` -- consume it (return its number, clear the pending bit)
        // WITHOUT running the handler; the standard sigwait/signalfd-style pattern
        // (caller blocks the signals, then drains them here). Implemented like
        // ppoll: re-checked on the 100 Hz PollWait re-kick + a poll_deadline
        // timeout, parking as PollWait in between. park_sig_mask = ~set so a
        // signal IN the set aborts the park immediately (re-check, don't sleep
        // through it); signals outside the set don't wake us.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        const uint64_t set_va  = frame[0];
        const uint64_t info_va = frame[1];
        const uint64_t tmo_va  = frame[2];
        uint64_t set = 0;
        if (set_va == 0 || !pr2_read_user(me, set_va, &set, 8)) {
            frame[0] = static_cast<uint64_t>(-22); return; // -EINVAL
        }
        set &= ~kNonmaskable; // SIGKILL/SIGSTOP can't be synchronously accepted
        const int pidx = esper_running_index();
        for (;;) {
            const uint64_t hit = me->sig_pending & set;
            if (hit != 0) {
                const int sig = __builtin_ctzll(hit) + 1;
                sig_consume_pending(me, sig); // consume; no handler runs
                if (info_va != 0 && ensure_user(me, info_va, 128)) {
                    uint8_t *si = reinterpret_cast<uint8_t *>(info_va);
                    for (uint32_t i = 0; i < 128; ++i) si[i] = 0;
                    *reinterpret_cast<int32_t *>(si + 0) = sig; // si_signo
                    // si_code at offset 8 left 0 (SI_USER).
                }
                me->poll_armed = false;
                frame[0] = static_cast<uint64_t>(sig); // returns the signal number
                return;
            }
            if (!me->poll_armed) {
                me->poll_armed = true;
                if (tmo_va == 0 || !ensure_user(me, tmo_va, 16)) {
                    me->poll_deadline = 0; // NULL timeout = block indefinitely
                } else {
                    const uint64_t sec  = *reinterpret_cast<const uint64_t *>(tmo_va);
                    const uint64_t nsec = *reinterpret_cast<const uint64_t *>(tmo_va + 8);
                    if (sec == 0 && nsec == 0) { // zero timeout = poll, don't block
                        me->poll_armed = false;
                        frame[0] = static_cast<uint64_t>(-11); return; // -EAGAIN
                    }
                    me->poll_deadline = last_order_ticks() + sec * 100 + nsec / 10000000 + 1;
                }
            }
            if (me->poll_deadline != 0 && last_order_ticks() >= me->poll_deadline) {
                me->poll_armed = false;
                frame[0] = static_cast<uint64_t>(-11); return; // -EAGAIN: timed out
            }
            if (pidx < 0) { me->poll_armed = false; frame[0] = static_cast<uint64_t>(-11); return; }
            if (ipc_park_unless_ready(pidx, Esper::IpcWaitKind::PollWait, 0, frame,
                                      nullptr, ~set)) {
                return; // parked; the svc replays rt_sigtimedwait on the next wake
            }
            // a set-signal arrived in the park window -> loop, consume it
        }
    }
    case 103 /*setitimer*/: {
        // setitimer(which, *new, *old). Only ITIMER_REAL(0) is real (wall-clock ->
        // SIGALRM, via the 100 Hz fortis931_itimer_tick + nanosleep_park delivery);
        // ITIMER_VIRTUAL/PROF accept silently (no per-process CPU clock). struct
        // itimerval = { timeval it_interval; timeval it_value; }, timeval = {i64
        // tv_sec; i64 tv_usec} -> 32 bytes, fields at 0/8/16/24.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        const uint64_t which = frame[0];
        const uint64_t new_va = frame[1];
        const uint64_t old_va = frame[2];
        if (which != 0) { frame[0] = 0; return; } // VIRTUAL/PROF: accept
        uint64_t freq = 1; asm volatile("mrs %0, cntfrq_el0" : "=r"(freq)); if (freq == 0) freq = 62500000;
        const uint64_t now = read_cntpct();
        if (old_va != 0 && ensure_user(me, old_va, 32)) {
            uint64_t *o = reinterpret_cast<uint64_t *>(old_va);
            const uint64_t iv = me->itimer_real_interval;
            const uint64_t rem = (me->itimer_real_deadline > now) ? (me->itimer_real_deadline - now) : 0;
            o[0] = iv / freq;  o[1] = (iv % freq) * 1000000ULL / freq;
            o[2] = rem / freq; o[3] = (rem % freq) * 1000000ULL / freq;
        }
        if (new_va != 0 && ensure_user(me, new_va, 32)) {
            const uint64_t *n = reinterpret_cast<const uint64_t *>(new_va);
            const uint64_t interval = n[0] * freq + n[1] * freq / 1000000ULL;
            const uint64_t value    = n[2] * freq + n[3] * freq / 1000000ULL;
            me->itimer_real_interval = interval;
            me->itimer_real_deadline = (value != 0) ? (now + value) : 0; // it_value 0 disarms
        }
        frame[0] = 0;
        return;
    }
    case 102 /*getitimer*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        const uint64_t which = frame[0];
        const uint64_t cur_va = frame[1];
        if (which != 0 || cur_va == 0 || !ensure_user(me, cur_va, 32)) { frame[0] = 0; return; }
        uint64_t freq = 1; asm volatile("mrs %0, cntfrq_el0" : "=r"(freq)); if (freq == 0) freq = 62500000;
        const uint64_t now = read_cntpct();
        uint64_t *c = reinterpret_cast<uint64_t *>(cur_va);
        const uint64_t iv = me->itimer_real_interval;
        const uint64_t rem = (me->itimer_real_deadline > now) ? (me->itimer_real_deadline - now) : 0;
        c[0] = iv / freq;  c[1] = (iv % freq) * 1000000ULL / freq;
        c[2] = rem / freq; c[3] = (rem % freq) * 1000000ULL / freq;
        frame[0] = 0;
        return;
    }
    case 142 /*reboot*/:
        // CAP_SYS_BOOT(22): rebooting/powering off needs the capability. cap_eff
        // defaults to ~0 so busybox halt/reboot (run as root) work -- only a
        // process that dropped CAP_SYS_BOOT is denied (-EPERM).
        if (me != nullptr && !(me->cap_eff & (1ull << 22))) { frame[0] = static_cast<uint64_t>(-1); return; }
        // Clean shutdown (busybox halt/poweroff/reboot): flush the ext2 clean bit
        // so the next mount sees a cleanly-unmounted FS. Index doesn't reset the
        // machine here (the VM stops); this is just the clean-unmount marker --
        // a power-off WITHOUT reboot() leaves the FS dirty (detected next boot).
        if (ext2_mounted()) ext2_mark_clean();
        frame[0] = 0;
        return;
    case 140 /*setpriority*/: {
        // setpriority(which, who, prio). PRIO_PROCESS(0) + who 0/own-pid -> self.
        // Store the nice (clamped -20..19); it is tracked + inherited but does not
        // yet weight the round-robin pick (full CFS is the deferred XL piece).
        const uint64_t which = frame[0], who = frame[1];
        int32_t prio = static_cast<int32_t>(static_cast<int64_t>(frame[2]));
        if (which != 0 /*PRIO_PROCESS*/ || me == nullptr) { frame[0] = 0; return; }
        if (who != 0 && me->pid != static_cast<uint32_t>(who)) { frame[0] = 0; return; }
        if (prio < -20) prio = -20; if (prio > 19) prio = 19;
        // CAP_SYS_NICE(23): raising priority (a negative nice) needs the capability.
        // cap_eff defaults ~0 so this only bites a process that dropped it; positive
        // nice (lowering one's own priority) is always allowed.
        if (prio < 0 && !(me->cap_eff & (1ull << 23))) { frame[0] = static_cast<uint64_t>(-1); return; } // -EPERM
        me->nice_val = static_cast<int8_t>(prio);
        frame[0] = 0;
        return;
    }
    case 141 /*getpriority*/: {
        // Returns 20 - nice so the raw value is non-negative (musl unwraps it back
        // to the signed nice). Default nice 0 -> 20 -> getpriority() == 0.
        const uint64_t which = frame[0], who = frame[1];
        if (which != 0 || me == nullptr) { frame[0] = 20; return; }
        if (who != 0 && me->pid != static_cast<uint32_t>(who)) { frame[0] = 20; return; }
        frame[0] = static_cast<uint64_t>(20 - me->nice_val);
        return;
    }
    case 120 /*sched_getscheduler*/:
        // Report SCHED_OTHER(0) -- Index runs everything at the normal policy.
        // (Was the shared stub which returned 0 too, but be explicit: a getter
        // must report the policy, not just "succeed".)
        frame[0] = 0;
        return;
    case 121 /*sched_getparam*/: {
        // sched_getparam(pid, *param): param = { int sched_priority }. SCHED_OTHER
        // has a static priority of 0. Write it so callers (thread pools querying
        // their scheduling params) read a valid struct instead of garbage.
        const uint64_t pv = frame[1];
        if (pv != 0 && ensure_user(me, pv, 4)) {
            *reinterpret_cast<int32_t *>(pv) = 0; // sched_priority = 0
        }
        frame[0] = 0;
        return;
    }
    case 118 /*sched_setparam*/:
    case 119 /*sched_setscheduler*/:
    case 122 /*sched_setaffinity*/:
    case 125 /*sched_get_priority_max*/:
    case 126 /*sched_get_priority_min*/:
        // Stubs: accept silently / return 0.  busybox getty/login probe these
        // and don't actually rely on real behaviour at our scale. setaffinity
        // is accepted (we don't pin EL0 threads to cores). SCHED_OTHER's
        // priority range is [0,0], so get_priority_max/min = 0 is also correct.
        frame[0] = 0;
        return;
    case 436 /*close_range*/: {
        // close_range(first, last, flags): close every open fd in [first,last].
        // glibc/musl closefrom() and modern runtimes use it to drop inherited
        // fds in one call. flags (CLOSE_RANGE_CLOEXEC=4) -> mark cloexec instead
        // of closing; CLOSE_RANGE_UNSHARE=2 is a no-op here (no fd-table sharing
        // semantics to unshare). Was -ENOSYS.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        uint64_t first = frame[0];
        uint64_t last = frame[1];
        const uint64_t flags = frame[2];
        if (first > last) { frame[0] = static_cast<uint64_t>(-22); return; } // -EINVAL
        if (last >= kMaxFds) last = kMaxFds - 1;
        const bool cloexec_only = (flags & 4u) != 0; // CLOSE_RANGE_CLOEXEC
        for (uint64_t fd = first; fd <= last; ++fd) {
            if (me->fds[fd].kind == FdKind::closed) continue;
            if (cloexec_only) me->fds[fd].cloexec = true;
            else linux_fd_close(me, static_cast<uint32_t>(fd));
        }
        frame[0] = 0;
        return;
    }
    case 123 /*sched_getaffinity*/: {
        // sched_getaffinity(pid, cpusetsize, mask): OpenSSL/sshd probe this for
        // the online CPU count (musl's sysconf(_SC_NPROCESSORS_ONLN) too).
        // Report the REAL booted core count -- the same source /proc/cpuinfo,
        // /proc/stat and /sys/devices/system/cpu/online use -- so every surface
        // a program can ask agrees. (Was a hardcoded 4-core mask.)
        const uint64_t cpusetsize = frame[1];
        const uint64_t mask_va = frame[2];
        const uint64_t n = cpusetsize < 8 ? cpusetsize : 8;
        if (mask_va != 0 && ensure_user(me, mask_va, n)) {
            uint8_t *m = reinterpret_cast<uint8_t *>(mask_va);
            uint32_t cores = misaka_network_online_cpus();
            if (cores == 0) cores = 1;
            if (cores > n * 8) cores = static_cast<uint32_t>(n * 8);
            for (uint64_t i = 0; i < n; ++i) m[i] = 0;
            for (uint32_t c = 0; c < cores; ++c) m[c / 8] |= static_cast<uint8_t>(1u << (c % 8));
        }
        frame[0] = static_cast<uint64_t>(n);
        return;
    }
    case 158 /*getgroups*/:
        // We don't track supplementary groups (just the primary gid). Report
        // an empty supplementary group set, which is legal.
        frame[0] = 0;
        return;
    case 159 /*setgroups*/:
        // Privileged stub: accept (no enforcement); reject for non-crowley so
        // glibc/musl don't get a false sense of having set anything.
        if (me != nullptr && me->euid != 0) {
            frame[0] = static_cast<uint64_t>(-1);
        } else {
            frame[0] = 0;
        }
        return;

    // ---- misc ---------------------------------------------------------
    case 278 /*getrandom*/: {
        const uint64_t buf = frame[0];
        const uint64_t len = frame[1];
        if (!ensure_user(me, buf, len)) { frame[0] = static_cast<uint64_t>(-14); return; }
        uint8_t *p = reinterpret_cast<uint8_t *>(buf);
        // Fill from hw RNG in <=4 GiB chunks: random_vector_read takes a uint32
        // count, so a single call with (uint32_t)len truncated a >=4 GiB request
        // (leaving most of a huge buffer to the weak PRNG). Loop on a uint64 cursor.
        uint64_t hw = 0;
        while (hw < len) {
            const uint64_t rem = len - hw;
            const uint32_t chunk = rem > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<uint32_t>(rem);
            const uint32_t got = drivers::random_vector_read(p + hw, chunk);
            hw += got;
            if (got < chunk) break; // rng absent / short read -> PRNG fills the rest
        }
        if (hw == len) { frame[0] = len; return; }
        // Fallback PRNG for the unfilled tail (virtio-rng absent or short read).
        uint64_t s = read_cntpct();
        for (uint64_t i = hw; i < len; ++i) {
            s = s * 6364136223846793005ULL + 1442695040888963407ULL;
            p[i] = static_cast<uint8_t>(s >> 33);
        }
        frame[0] = len;
        return;
    }
    case 151 /*setfsuid*/: {
        // setfsuid(uid): set the filesystem uid, return the PREVIOUS one (never
        // fails -- an impermissible change is silently ignored). dpkg/apt drop fs
        // privilege with this during install so extracted files get the right owner.
        if (me == nullptr) { frame[0] = 0; return; }
        const uint32_t old = me->fsuid_eff();
        const uint32_t nv = static_cast<uint32_t>(frame[0]);
        if (me->euid == 0 || nv == me->uid || nv == me->euid || nv == me->suid || nv == old)
            me->fsuid = static_cast<int64_t>(nv);
        frame[0] = old;
        return;
    }
    case 152 /*setfsgid*/: {
        if (me == nullptr) { frame[0] = 0; return; }
        const uint32_t old = me->fsgid_eff();
        const uint32_t nv = static_cast<uint32_t>(frame[0]);
        if (me->euid == 0 || nv == me->gid || nv == me->egid || nv == me->sgid || nv == old)
            me->fsgid = static_cast<int64_t>(nv);
        frame[0] = old;
        return;
    }
    case 90 /*capget*/: {
        // capget(hdrp, datap). header {u32 version; int pid}; data is
        // __user_cap_data_struct[2] -> {effective,permitted,inheritable} u32 each,
        // [0]=low 32 bits, [1]=high 32 bits. A NULL data is a version probe.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t hdr = frame[0], data = frame[1];
        if (hdr != 0 && ensure_user(me, hdr, 8)) {
            uint32_t *h = reinterpret_cast<uint32_t *>(hdr);
            if (h[0] == 0) h[0] = 0x20080522; // _LINUX_CAPABILITY_VERSION_3 (probe reply)
        }
        if (data != 0 && ensure_user(me, data, 24)) {
            uint32_t *d = reinterpret_cast<uint32_t *>(data);
            d[0] = static_cast<uint32_t>(me->cap_eff);  d[3] = static_cast<uint32_t>(me->cap_eff >> 32);
            d[1] = static_cast<uint32_t>(me->cap_perm); d[4] = static_cast<uint32_t>(me->cap_perm >> 32);
            d[2] = static_cast<uint32_t>(me->cap_inh);  d[5] = static_cast<uint32_t>(me->cap_inh >> 32);
        }
        frame[0] = 0;
        return;
    }
    case 91 /*capset*/: {
        // capset(hdrp, datap). Enforces Linux monotonic-narrowing so a dropped
        // capability CANNOT be re-raised -- otherwise the cap_eff gates throughout
        // this file are trivially bypassable (drop a cap -> gate denies -> capset it
        // back, since cap_bnd stays ~0). Adding any permitted bit not already held,
        // or any inheritable bit beyond old-permitted|inheritable, requires
        // CAP_SETPCAP(8). Root/apt/sshd keep cap_eff ~0 (so they hold CAP_SETPCAP and
        // are unaffected); only a process that narrowed its own set is held to it.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t data = frame[1];
        if (data != 0 && ensure_user(me, data, 24)) {
            const uint32_t *d = reinterpret_cast<const uint32_t *>(data);
            const uint64_t neff  = static_cast<uint64_t>(d[0]) | (static_cast<uint64_t>(d[3]) << 32);
            const uint64_t nperm = static_cast<uint64_t>(d[1]) | (static_cast<uint64_t>(d[4]) << 32);
            const uint64_t ninh  = static_cast<uint64_t>(d[2]) | (static_cast<uint64_t>(d[5]) << 32);
            const uint64_t old_perm = me->cap_perm;
            const bool has_setpcap = (me->cap_eff & (1ull << 8)) != 0; // CAP_SETPCAP
            if (((nperm & ~old_perm) != 0 || (ninh & ~(old_perm | me->cap_inh)) != 0) && !has_setpcap) {
                frame[0] = static_cast<uint64_t>(-1); return; // -EPERM: can't widen without CAP_SETPCAP
            }
            me->cap_perm = nperm & me->cap_bnd;
            me->cap_eff  = neff & me->cap_perm; // effective must be a subset of permitted
            me->cap_inh  = ninh & me->cap_bnd;
        }
        frame[0] = 0;
        return;
    }
    case 194 /*shmget*/: {
        // shmget(key, size, shmflg) -> a shm segment id. IPC_CREAT(0x200) makes a
        // new one; key 0 (IPC_PRIVATE) is always new. The returned id is used by
        // shmat to map the segment. Backed by the shm pool (pr2_shm_*).
        const int key = static_cast<int>(static_cast<int32_t>(frame[0]));
        const uint64_t size = frame[1];
        const uint64_t shmflg = frame[2];
        const bool create = (shmflg & 0x200 /*IPC_CREAT*/) != 0 || key == 0;
        const int seg = pr2_shm_get(key, size, create, me != nullptr ? me->ipc_ns : 0);
        frame[0] = (seg >= 0) ? static_cast<uint64_t>(seg) : static_cast<uint64_t>(-2); // -ENOENT
        return;
    }
    case 196 /*shmat*/: {
        // shmat(shmid, shmaddr, shmflg) -> map the segment into the address space
        // as a Shared VMA (writable + shared with every other attacher). Returns
        // the mapped address. SHM_RDONLY(0x1000) maps read-only.
        if (me == nullptr || me->mm == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int seg = static_cast<int>(static_cast<int32_t>(frame[0]));
        const uint64_t shmaddr = frame[1];
        const uint64_t shmflg = frame[2];
        const uint64_t base_pa = pr2_shm_base_pa(seg);
        const uint64_t size = pr2_shm_size(seg);
        if (base_pa == 0 || size == 0) { frame[0] = static_cast<uint64_t>(-22); return; } // -EINVAL
        const uint64_t at = (shmaddr != 0) ? (shmaddr & ~uint64_t(0xFFF)) : me->mm->mmap_next;
        uint8_t vprot = kVmaProtR;
        if (!(shmflg & 0x1000 /*SHM_RDONLY*/)) vprot |= kVmaProtW;
        if (!pr2_add_vma(me, at, at + size, vprot, static_cast<uint8_t>(VmaKind::Shared), nullptr, base_pa, 0, 0)) {
            frame[0] = static_cast<uint64_t>(-12); return; // -ENOMEM
        }
        pr2_shm_attach(seg);
        if (at + size > me->mm->mmap_next) me->mm->mmap_next = at + size;
        frame[0] = at;
        return;
    }
    case 197 /*shmdt*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        pr2_shm_detach_at(me, frame[0]); // detach the segment + remove the VMA at addr
        frame[0] = 0;
        return;
    }
    case 195 /*shmctl*/: {
        const int seg = static_cast<int>(static_cast<int32_t>(frame[0]));
        const uint64_t cmd = frame[1];
        const uint64_t buf = frame[2];
        if (cmd == 0 /*IPC_RMID*/) { pr2_shm_rmid(seg); frame[0] = 0; return; }
        if (cmd == 2 /*IPC_STAT*/) {
            const uint64_t size = pr2_shm_size(seg);
            if (size == 0) { frame[0] = static_cast<uint64_t>(-22); return; } // -EINVAL
            if (buf != 0 && ensure_user(me, buf, 56)) {
                uint8_t *b = reinterpret_cast<uint8_t *>(buf);
                for (uint32_t i = 0; i < 56; ++i) b[i] = 0;
                *reinterpret_cast<uint64_t *>(b + 48) = size; // shm_segsz (after ipc_perm)
            }
            frame[0] = 0; return;
        }
        frame[0] = 0; return; // IPC_SET / others: accept (no per-seg metadata tracked)
    }
    case 279 /*memfd_create*/: {
        // memfd_create(name, flags) -> an fd to an anonymous file. Index backs it
        // with a uniquely-named tmpfs file under /tmp: the program uses the fd
        // (read/write/ftruncate/mmap all work via the tmpfs path), and only
        // /proc/<pid>/fd shows the name. MFD_CLOEXEC/MFD_ALLOW_SEALING flags are
        // accepted but sealing is not enforced. (NOTE: true MAP_SHARED cross-
        // process sharing of the mapping is a separate gap; fd-passing works.)
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        char nm[48] = {};
        copy_user_cstr(me, frame[0], nm, sizeof(nm));
        static uint64_t s_memfd_ctr = 0;
        const uint64_t id = ++s_memfd_ctr;
        char path[96]; uint32_t o = 0;
        for (const char *c = "/tmp/memfd:"; *c; ++c) path[o++] = *c;
        for (const char *c = nm; *c && o < 70; ++c) path[o++] = (*c == '/') ? '_' : *c;
        path[o++] = '.';
        char dg[20]; uint32_t n = 0; uint64_t v = id;
        if (v == 0) dg[n++] = '0'; else while (v) { dg[n++] = static_cast<char>('0' + (v % 10)); v /= 10; }
        while (n--) path[o++] = dg[n];
        path[o] = 0;
        const int fd = linux_file_open_ex(me, path, /*create=*/true, /*trunc=*/true, /*writable=*/true);
        frame[0] = (fd >= 0) ? static_cast<uint64_t>(fd) : static_cast<uint64_t>(-24);
        return;
    }
    case 113 /*clock_gettime*/: {
        const uint64_t clk_id = frame[0];
        const uint64_t ts_va = frame[1];
        if (!ensure_user(me, ts_va, 16)) { frame[0] = static_cast<uint64_t>(-14); return; }
        int64_t *ts = reinterpret_cast<int64_t *>(ts_va);
        if (clk_id == 0 /*CLOCK_REALTIME*/ || clk_id == 5 /*CLOCK_REALTIME_COARSE*/) {
            uint64_t sec = 0, nsec = 0;
            idol_theory_epoch_nanos(&sec, &nsec);
            ts[0] = static_cast<int64_t>(sec) + g_wall_offset_sec; // settimeofday offset
            ts[1] = static_cast<int64_t>(nsec);
        } else {
            // CLOCK_MONOTONIC / MONOTONIC_COARSE / RAW: CNTPCT derived seconds.
            const uint64_t cnt = read_cntpct();
            uint64_t freq = 1;
            asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
            if (freq == 0) freq = 62500000;
            ts[0] = static_cast<int64_t>(cnt / freq);
            ts[1] = static_cast<int64_t>(((cnt % freq) * 1000000000ULL) / freq);
            // Time namespace (CLONE_NEWTIME): MONOTONIC(1)/BOOTTIME(7) are offset.
            if ((clk_id == 1 || clk_id == 7) && me != nullptr && me->time_ns > 0 && me->time_ns < 64)
                ts[0] += g_timens_mono_sec[me->time_ns];
        }
        frame[0] = 0;
        return;
    }
    case 114 /*clock_getres*/: {
        // Resolution probe. HotSpot's os::Linux::clock_init() calls this for
        // CLOCK_MONOTONIC; an ENOSYS made it warn "No monotonic clock available"
        // and fall back to gettimeofday. Report the real granularity: ~1 ns for
        // the RTC-derived realtime clock, the CNTPCT period (~16 ns @ 62.5 MHz)
        // for the monotonic clock.
        const uint64_t clk_id = frame[0];
        const uint64_t ts_va = frame[1];
        if (ts_va != 0) {
            if (!ensure_user(me, ts_va, 16)) { frame[0] = static_cast<uint64_t>(-14); return; }
            int64_t *ts = reinterpret_cast<int64_t *>(ts_va);
            ts[0] = 0;
            if (clk_id == 0 /*REALTIME*/ || clk_id == 5 /*REALTIME_COARSE*/) {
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
        if (tv_va != 0 && ensure_user(me, tv_va, 16)) {
            uint64_t sec = 0, nsec = 0;
            idol_theory_epoch_nanos(&sec, &nsec);
            int64_t *tv = reinterpret_cast<int64_t *>(tv_va);
            tv[0] = static_cast<int64_t>(sec) + g_wall_offset_sec; // settimeofday offset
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
        if (me != nullptr && !(me->cap_eff & (1ull << 25))) { frame[0] = static_cast<uint64_t>(-1); return; } // -EPERM
        const uint64_t tv_va = (nr == 112) ? frame[1] : frame[0]; // clock_settime(clk, ts) vs settimeofday(tv, tz)
        if (nr == 112 && frame[0] != 0 /*CLOCK_REALTIME*/) { frame[0] = 0; return; } // only REALTIME is settable
        if (tv_va != 0 && ensure_user(me, tv_va, 16)) {
            const int64_t want_sec = reinterpret_cast<const int64_t *>(tv_va)[0];
            uint64_t sec = 0, nsec = 0;
            idol_theory_epoch_nanos(&sec, &nsec);
            g_wall_offset_sec = want_sec - static_cast<int64_t>(sec); // so the clock now reads want_sec
        }
        frame[0] = 0;
        return;
    }
    case 160 /*uname*/: {
        // struct utsname has 6 fields of 65 bytes: sysname, nodename, release,
        // version, machine, domainname.
        const uint64_t va = frame[0];
        if (!ensure_user(me, va, 6 * 65)) { frame[0] = static_cast<uint64_t>(-14); return; }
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
        const char *fields[6] = {"Linux", ns->nodename, "5.0.0-Index", "#1", "aarch64", ns->domainname};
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
        uint64_t len = frame[1];
        if (len > 64) len = 64;
        if (name_va == 0 || !ensure_user(me, name_va, len)) { frame[0] = static_cast<uint64_t>(-14); return; }
        UtsNs *ns = uts_of(me);
        char *dst = (nr == 161) ? ns->nodename : ns->domainname;
        const char *src = reinterpret_cast<const char *>(name_va);
        uint32_t i = 0; for (; i < len; ++i) dst[i] = src[i]; dst[i] = 0;
        frame[0] = 0;
        return;
    }
    case 97 /*unshare*/: {
        // unshare(flags): detach the caller from shared namespaces. CLONE_NEWUTS
        // (0x04000000) -> a private hostname/domainname namespace. Other namespace
        // flags (NEWNS/NEWPID/NEWNET/...) are accepted as no-ops for now (Index has
        // no mount/pid/net namespaces yet) so callers that unshare a set don't fail.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-22); return; }
        const uint64_t flags = frame[0];
        if (flags & 0x04000000u /*CLONE_NEWUTS*/) {
            if (!uts_unshare(me)) { frame[0] = static_cast<uint64_t>(-12); return; } // -ENOMEM
        }
        if (flags & 0x10000000u /*CLONE_NEWUSER*/) {
            if (!userns_unshare(me)) { frame[0] = static_cast<uint64_t>(-12); return; } // -ENOMEM
        }
        if (flags & 0x00020000u /*CLONE_NEWNS*/) {
            // New mount namespace: a unique id. Copy the caller's current mounts
            // into it (sharing the tmpfs roots) so the new ns starts with the
            // parent's view, then diverges -- subsequent mount/umount in the new ns
            // are private to it (invisible to the parent and vice versa).
            static int g_next_mount_ns = 0;
            const int new_ns = ++g_next_mount_ns;
            testament_clone_ns(me->mount_ns, new_ns);
            me->mount_ns = new_ns;
        }
        if (flags & 0x20000000u /*CLONE_NEWPID*/) {
            // unshare(CLONE_NEWPID) doesn't move the caller; the caller's NEXT
            // fork becomes pid 1 of a fresh pid-ns (consumed in assign_pid_ns).
            me->pid_ns_pending = true;
        }
        if (flags & 0x08000000u /*CLONE_NEWIPC*/) {
            // New IPC namespace: SysV shm/sem/msg are scoped to it. The same shm
            // key in the new ns is a distinct segment (pr2_shm_get filters by ipc_ns).
            static int g_next_ipc_ns = 0;
            me->ipc_ns = ++g_next_ipc_ns;
        }
        if (flags & 0x40000000u /*CLONE_NEWNET*/) {
            // New network namespace: the caller's NEW sockets are tagged with it and
            // are isolated (external/SLIRP traffic is net_ns 0 only). A fresh netns
            // has no connectivity until veth is configured -- correct container behaviour.
            static int g_next_net_ns = 0;
            me->net_ns = ++g_next_net_ns;
        }
        if (flags & 0x00000080u /*CLONE_NEWTIME*/) {
            // New time namespace: CLOCK_MONOTONIC/BOOTTIME are offset by what the
            // caller then writes to /proc/self/timens_offsets (default 0).
            static int g_next_time_ns = 0;
            const int nn = ++g_next_time_ns;
            if (nn < 64) me->time_ns = nn;
        }
        frame[0] = 0;
        return;
    }
    case 268 /*setns*/: {
        // setns(fd, nstype): join the namespace referenced by an nsfd (from
        // open("/proc/<pid>/ns/{uts,net}")). The nsfd's pipe_idx records which kind
        // it is (0=uts, 1=net); nstype must be 0 ("any") or match that kind. This +
        // the /proc/<pid>/ns/* handle are the "enter an existing namespace" mechanism
        // (nsenter / docker exec), and the netns handle is what a veth's RTM_SETLINK
        // netns move will reference.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const uint64_t nstype = frame[1];
        if (fd >= kMaxFds || me->fds[fd].kind != FdKind::nsfd) {
            frame[0] = static_cast<uint64_t>(-22); return; // -EINVAL: not a namespace fd
        }
        const int ns_kind = me->fds[fd].pipe_idx; // 0=uts, 1=net
        if (ns_kind == 1) { // net namespace
            if (nstype != 0 && (nstype & 0x40000000u /*CLONE_NEWNET*/) == 0) {
                frame[0] = static_cast<uint64_t>(-22); return; // -EINVAL
            }
            me->net_ns = me->fds[fd].sock_idx;
        } else { // uts namespace (kind 0, and legacy nsfds)
            if (nstype != 0 && (nstype & 0x04000000u /*CLONE_NEWUTS*/) == 0) {
                frame[0] = static_cast<uint64_t>(-22); return; // -EINVAL
            }
            me->uts_ns = me->fds[fd].sock_idx;
        }
        frame[0] = 0;
        return;
    }
    case 32 /*flock*/: {
        // flock(fd, op): advisory whole-file lock. Index serializes all FS
        // access under FsGuard (single-threaded disk path), so advisory locks
        // are always uncontended -- accept as a no-op. openjdk's hsperfdata
        // (perf data file) uses it; without it -version warned + skipped perf.
        frame[0] = 0;
        return;
    }
    case 25 /*fcntl*/: {
        // F_GETFD/F_SETFD track FD_CLOEXEC (sshd marks its listener/monitor/pty
        // fds close-on-exec; execve drops them). F_GETFL/F_SETFL and the rest
        // accept silently as before (we don't model the open-flag set).
        const uint64_t fd = frame[0];
        const uint64_t cmd = frame[1];
        const uint64_t arg = frame[2];
        if (me != nullptr && fd < kMaxFds && me->fds[fd].kind != FdKind::closed) {
            if (cmd == 1 /*F_GETFD*/) {
                frame[0] = me->fds[fd].cloexec ? 1u /*FD_CLOEXEC*/ : 0u;
                return;
            }
            if (cmd == 2 /*F_SETFD*/) {
                me->fds[fd].cloexec = (arg & 1u /*FD_CLOEXEC*/) != 0;
                frame[0] = 0;
                return;
            }
            if (cmd == 3 /*F_GETFL*/) {
                // Report the access mode + O_NONBLOCK so a program that GETFLs,
                // ORs O_NONBLOCK, and SETFLs (apt's method does exactly this on
                // its pipes) round-trips correctly.
                uint64_t fl = me->fds[fd].writable ? 2u /*O_RDWR*/ : 0u /*O_RDONLY*/;
                if (me->fds[fd].nonblock) fl |= 0x800u; // O_NONBLOCK
                frame[0] = fl;
                return;
            }
            if (cmd == 4 /*F_SETFL*/) {
                // Track O_NONBLOCK (was a silent no-op). Pipe read/write honour it
                // -> -EAGAIN instead of parking, so a non-blocking select loop
                // works (apt-get update's http method was stuck parked in read()
                // on its command pipe because O_NONBLOCK was ignored).
                me->fds[fd].nonblock = (arg & 0x800u /*O_NONBLOCK*/) != 0;
                frame[0] = 0;
                return;
            }
        }
        if (cmd == 0 /*F_DUPFD*/ || cmd == 1030 /*F_DUPFD_CLOEXEC*/) {
            // Real dup to the lowest free fd >= arg. The old stub returned 0,
            // which made busybox ash (which relocates its script fd to a high
            // number via F_DUPFD, then closes the original) read its script from
            // fd 0 = the console -> interactive ppoll loop -> `sh file.sh` hung.
            const int nfd = linux_dup_fd_from(me, static_cast<int>(fd), static_cast<int>(arg));
            if (nfd >= 0) me->fds[nfd].cloexec = (cmd == 1030);
            frame[0] = static_cast<uint64_t>(nfd);
            return;
        }
        if (cmd == 5 /*F_GETLK*/ || cmd == 36 /*F_OFD_GETLK*/) {
            // Index has no multi-holder file locks (single address space; F_SETLK
            // always "succeeds"), so a GETLK query must report NO conflicting lock
            // -- i.e. set l_type = F_UNLCK. The old fall-through left the caller's
            // struct flock untouched, so a probe that passed F_WRLCK read it back
            // and wrongly concluded the region was locked. struct flock on aarch64
            // begins with a 16-bit l_type at offset 0.
            const uint64_t lk = frame[2];
            if (lk != 0 && ensure_user(me, lk, 2)) {
                *reinterpret_cast<int16_t *>(lk) = 2; // F_UNLCK
            }
            frame[0] = 0;
            return;
        }
        // NOTE: a closed/out-of-range fd here would ideally be -EBADF, but apt's
        // SetCloseExec() calls fcntl(F_SETFD) defensively and treats EBADF as
        // FATAL ("Could not set close on exec") -- so returning EBADF broke
        // `apt update`. Keep the legacy silent-success for the fd cmds too until
        // apt's fd handling is sorted (separate task). F_SETLK/F_SETLKW (6/7) and
        // the OFD set variants land here and succeed -- correct for single-holder.
        frame[0] = 0; // legacy silent success
        return;
    }
    case 261 /*prlimit64*/: {
        // prlimit64(pid, resource, new_limit, old_limit). pid 0 = self. We
        // only support self (multi-process rlimit lookup is a Phase H+ thing).
        const uint64_t pid = frame[0];
        const uint64_t res = frame[1];
        const uint64_t new_va = frame[2];
        const uint64_t old_va = frame[3];
        Esper *target = me;
        if (pid != 0 && (me == nullptr || me->pid != pid)) {
            // Resolve by pid for other processes.
            target = nullptr;
            for (uint32_t i = 0; i < kMaxEspers; ++i) {
                Esper *e = esper_at(i);
                if (e != nullptr && e->pid == pid &&
                    e->state != EsperState::free) { target = e; break; }
            }
        }
        if (target == nullptr || res >= 16) {
            frame[0] = static_cast<uint64_t>(-3); // -ESRCH / -EINVAL
            return;
        }
        if (old_va != 0 && ensure_user(me, old_va, 16)) {
            uint64_t *o = reinterpret_cast<uint64_t *>(old_va);
            o[0] = target->rlimits[res].cur;
            o[1] = target->rlimits[res].max;
        }
        if (new_va != 0 && ensure_user(me, new_va, 16)) {
            const uint64_t *n = reinterpret_cast<const uint64_t *>(new_va);
            // Soft moves freely up to hard; raising the HARD limit needs
            // CAP_SYS_RESOURCE(24) (POSIX -- an unprivileged process may only lower
            // rlim_max). cap_eff defaults ~0 so root raises work; a dropped-cap
            // process can only lower the ceiling. (The previous check here was
            // inverted: it rejected *lowering* the hard limit for non-root.)
            if (me != nullptr && n[1] > target->rlimits[res].max &&
                !(me->cap_eff & (1ull << 24))) {
                frame[0] = static_cast<uint64_t>(-1); // -EPERM
                return;
            }
            target->rlimits[res].cur = n[0];
            target->rlimits[res].max = n[1];
        }
        frame[0] = 0;
        return;
    }
    case 163 /*getrlimit*/: {
        const uint64_t res = frame[0];
        const uint64_t va = frame[1];
        if (me == nullptr || res >= 16 || !ensure_user(me, va, 16)) {
            frame[0] = static_cast<uint64_t>(-22);
            return;
        }
        uint64_t *r = reinterpret_cast<uint64_t *>(va);
        r[0] = me->rlimits[res].cur;
        r[1] = me->rlimits[res].max;
        frame[0] = 0;
        return;
    }
    case 164 /*setrlimit*/: {
        const uint64_t res = frame[0];
        const uint64_t va = frame[1];
        if (me == nullptr || res >= 16 || !ensure_user(me, va, 16)) {
            frame[0] = static_cast<uint64_t>(-22);
            return;
        }
        const uint64_t *r = reinterpret_cast<const uint64_t *>(va);
        // CAP_SYS_RESOURCE(24): raising the HARD limit above its current value needs
        // the capability (POSIX: an unprivileged process may only lower rlim_max).
        // cap_eff defaults ~0 so normal raises by root work; a process that dropped
        // CAP_SYS_RESOURCE can only lower the ceiling. cur is always settable <= max.
        if (r[1] > me->rlimits[res].max && !(me->cap_eff & (1ull << 24))) {
            frame[0] = static_cast<uint64_t>(-1); return; // -EPERM
        }
        me->rlimits[res].cur = r[0];
        me->rlimits[res].max = r[1];
        frame[0] = 0;
        return;
    }
    case 283 /*membarrier*/:
        frame[0] = 0; // memory ordering is already strong enough on our model
        return;
    case 233 /*madvise*/:
        frame[0] = 0; // advisory only; safe to ignore
        return;
    case 73 /*ppoll*/: {
        // Real poll: per-fd readiness; if nothing is ready, park until a producer
        // wakes us. We never drain the NIC here -- doing so re-enters deliver_tcp
        // on the poller's stack and races KEX byte assembly; the 100 Hz
        // network_tick is the single RX drain site. pollfd = {int fd; short ev;
        // short re}.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t ufds = frame[0];
        const uint64_t nfds = frame[1];
        const uint64_t tmo_va = frame[2];
        if (nfds > 256) { frame[0] = static_cast<uint64_t>(-22); return; }
        const int pidx = esper_running_index();
        // ppoll's 4th arg is a sigmask applied for the wait's duration (Linux
        // swaps it in atomically). A signal deliverable under THAT mask must
        // interrupt the wait with -EINTR (checked each iteration below).
        //
        // Read the sigset ONCE, on the first entry of this ppoll (poll_armed is
        // still false), and cache it; every park-replay then reuses the cache
        // instead of re-prefaulting the user pointer. This mirrors Linux's
        // set_user_sigmask (swap the mask in once for the syscall's lifetime).
        // The old code re-read frame[3] on every replay: if a single prefault of
        // the sigset pointer failed (SMP / demand-paging timing), eff_mask fell
        // back to the process mask -- which BLOCKS SIGCHLD (sshd blocks it and
        // relies on ppoll's sigset to unblock it) -- so that replay treated the
        // pending SIGCHLD as masked, the reaper never ran, and logout hung. This
        // was the Heisenbug: any extra console latency widened the window and
        // hid it. Reading once, when sshd has just written the sigset and the
        // stack page is definitely resident, removes the per-replay race.
        uint64_t eff_mask;
        if (me->poll_armed) {
            eff_mask = me->poll_eff_mask; // replay: reuse the first-entry value
        } else {
            eff_mask = me->sig_mask;
            if (frame[3] != 0 && ensure_user(me, frame[3], 8)) {
                eff_mask = *reinterpret_cast<const uint64_t *>(frame[3]);
            }
            me->poll_eff_mask = eff_mask;
        }
        for (;;) {
            // Snapshot the poll generation BEFORE scanning. Any producer that
            // makes one of our fds ready after this point bumps g_poll_gen under
            // g_esper_lock; the under-lock recheck below (poll_gen_changed) then
            // catches it and we re-scan instead of sleeping through the wake.
            // This closes the check-then-park lost-wakeup window that hung the
            // SMP pty relay -- sshd polling {pty-master, TCP} while the shell
            // wrote the prompt on another core, whose PtyMasterRead wake landed
            // in the gap before sshd parked and was lost (the 100 Hz fallback
            // only re-kicks PollWait from CPU0, so a poller parked on another
            // core could sleep until the next NIC packet). All without the
            // O(nfds) under-lock fd rescan that was tried and reverted for
            // regressing KEX timing -- the recheck here is a single counter load.
            const uint32_t gen0 = linux_poll_gen();
            // A deliverable signal (unmasked by the ppoll sigmask) interrupts the
            // wait with -EINTR and runs its handler -- this is how sshd's SIGCHLD
            // reaper fires at logout. CHECK IT BEFORE the fd scan: an fd that is
            // perpetually POLLHUP/POLLERR (e.g. the pty master once the shell's
            // slave side closed -- 0x18 is always reported) keeps count>0 and
            // would starve this check forever, so the SIGCHLD that should reap the
            // exited shell never gets delivered and the ssh client hangs after
            // `exit`. Mirrors deliver_sigint: set -EINTR, then enter the handler.
            {
                const uint64_t deliverable = me->sig_pending & ~eff_mask;
                if (deliverable != 0) {
                    const int sig = __builtin_ctzll(deliverable) + 1;
                    frame[0] = static_cast<uint64_t>(-4); // -EINTR (saved in sigframe if delivered)
                    if (linux_deliver_signal(me, sig, frame)) {
                        me->poll_armed = false;
                        return; // handler entered; ppoll yields -EINTR via sigreturn
                    }
                    // Delivery returned false. Restore the pollfd-array arg (we
                    // tentatively set frame[0]=-EINTR). Only CONSUME the pending
                    // bit for a genuine SIG_DFL/SIG_IGN; for an installed handler a
                    // false means a TRANSIENT frame-build failure (pr2_write_user
                    // could not fault in the user stack page under SMP) -- dropping
                    // it here silently lost SIGCHLD and hung the ssh logout, so we
                    // leave it pending to be redelivered on the next iteration.
                    frame[0] = ufds;
                    const uint64_t h = me->sig_handler[sig];
                    if (h == 0 /*SIG_DFL*/ || h == 1 /*SIG_IGN*/) {
                        sig_consume_pending(me, sig);
                    }
                }
            }
            uint64_t count = 0;
            // ufds must be a real user pointer. Reject a wild/kernel value (>= the
            // 39-bit user ceiling) so a corrupt arg skips the scan -- and the
            // signal check above still runs -- instead of dereferencing it (the
            // ufds=0xfffffffffffffffc EL1 data abort seen at logout).
            if (ufds != 0 && nfds > 0 && nfds <= 4096 && ufds < 0x8000000000ULL &&
                ensure_user(me, ufds, nfds * 8)) { // nfds bound: keep nfds*8 from overflowing
                for (uint64_t i = 0; i < nfds; ++i) {
                    const int fd = *reinterpret_cast<const int32_t *>(ufds + i*8);
                    const int16_t ev = *reinterpret_cast<const int16_t *>(ufds + i*8 + 4);
                    uint32_t re = linux_fd_revents(me, fd);
                    re &= static_cast<uint32_t>(static_cast<uint16_t>(ev)) | 0x18u;
                    *reinterpret_cast<int16_t *>(ufds + i*8 + 6) = static_cast<int16_t>(re);
                    if (re != 0) ++count;
                }
            }
            if (count > 0) { me->poll_armed = false; frame[0] = count; return; }
            // Arm the timeout once; it must survive park-replays (each wake re-runs
            // this syscall from the top, so a local deadline would reset every tick).
            if (!me->poll_armed) {
                me->poll_armed = true;
                if (tmo_va == 0 || !ensure_user(me, tmo_va, 16)) {
                    me->poll_deadline = 0; // infinite
                } else {
                    const uint64_t sec  = *reinterpret_cast<const uint64_t *>(tmo_va);
                    const uint64_t nsec = *reinterpret_cast<const uint64_t *>(tmo_va + 8);
                    me->poll_deadline = last_order_ticks() + sec * 100 + nsec / 10000000 + 1;
                }
            }
            if (me->poll_deadline != 0 && last_order_ticks() >= me->poll_deadline) {
                me->poll_armed = false; frame[0] = 0; return; // timed out
            }
            if (pidx < 0) { me->poll_armed = false; frame[0] = 0; return; } // no one else runnable
            // Park ONLY if no producer fired since gen0 AND no signal deliverable
            // under eff_mask is pending (both re-checked under the same
            // g_esper_lock every waker / signal sender takes -> park-vs-wake and
            // park-vs-signal are atomic). If a producer fired or a signal arrived
            // in the check-then-park window, ipc_park_unless_ready returns false
            // and we loop to re-scan / re-run the signal-check, never sleeping
            // through it. Passing eff_mask (not the process mask) is essential:
            // sshd blocks SIGCHLD in its process mask but ppoll's sigset unblocks
            // it, so only eff_mask correctly says "SIGCHLD must abort this park".
            if (ipc_park_unless_ready(pidx, Esper::IpcWaitKind::PollWait,
                                      static_cast<int>(gen0), frame,
                                      poll_gen_changed, eff_mask)) {
                return; // parked; svc replays the ppoll on wake
            }
            // gen changed in the park window -> re-scan (loop).
        }
    }
    case 72 /*pselect6*/: {
        // Real select, mirroring ppoll's per-fd readiness + park. The old stub
        // returned nfds claiming EVERY fd ready without checking or blocking;
        // apt's method IPC (apt-get <-> /usr/lib/apt/methods/http over pipes)
        // then read an empty pipe and blocked forever -> apt-get update hung
        // (deadlock). select<->poll mapping (Linux do_select): readable =
        // POLLIN|POLLHUP|POLLERR, writable = POLLOUT|POLLERR, except = POLLPRI.
        // Args: nfds, readfds, writefds, exceptfds, timeout(timespec), sigmask
        // {const sigset_t*, size_t}.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t a0_nfds = frame[0];
        const uint64_t nfds = a0_nfds;
        const uint64_t rfds_va = frame[1];
        const uint64_t wfds_va = frame[2];
        const uint64_t efds_va = frame[3];
        const uint64_t tmo_va = frame[4];
        const uint64_t sigarg_va = frame[5];
        if (nfds > 1024) { frame[0] = static_cast<uint64_t>(-22); return; } // FD_SETSIZE
        const uint64_t words = (nfds + 63) / 64; // <= 16
        const int pidx = esper_running_index();
        constexpr uint32_t kPIN = 0x1, kPRI = 0x2, kPOUT = 0x4, kPERR = 0x8, kPHUP = 0x10;
        // sigmask once on first entry (see ppoll's rationale); 6th arg is a
        // {sigset_t *ss; size_t} struct, not the sigset directly.
        uint64_t eff_mask;
        if (me->poll_armed) {
            eff_mask = me->poll_eff_mask;
        } else {
            eff_mask = me->sig_mask;
            if (sigarg_va != 0 && ensure_user(me, sigarg_va, 8)) {
                const uint64_t ss = *reinterpret_cast<const uint64_t *>(sigarg_va);
                if (ss != 0 && ensure_user(me, ss, 8)) eff_mask = *reinterpret_cast<const uint64_t *>(ss);
            }
            me->poll_eff_mask = eff_mask;
        }
        auto fdset_ok = [&](uint64_t va) -> bool {
            return va == 0 || (va < 0x8000000000ULL && ensure_user(me, va, words * 8));
        };
        const bool ptrs_ok = fdset_ok(rfds_va) && fdset_ok(wfds_va) && fdset_ok(efds_va);
        for (;;) {
            const uint32_t gen0 = linux_poll_gen();
            { // deliverable signal interrupts the wait (mirror ppoll)
                const uint64_t deliverable = me->sig_pending & ~eff_mask;
                if (deliverable != 0) {
                    const int sig = __builtin_ctzll(deliverable) + 1;
                    frame[0] = static_cast<uint64_t>(-4); // -EINTR
                    if (linux_deliver_signal(me, sig, frame)) { me->poll_armed = false; return; }
                    frame[0] = a0_nfds; // restore the arg for replay
                    const uint64_t h = me->sig_handler[sig];
                    if (h == 0 || h == 1) sig_consume_pending(me, sig);
                }
            }
            uint64_t rout[16] = {0}, wout[16] = {0}, eout[16] = {0};
            uint64_t count = 0;
            if (ptrs_ok) {
                for (uint64_t fd = 0; fd < nfds; ++fd) {
                    const uint64_t w = fd >> 6, b = 1ULL << (fd & 63);
                    const bool wr = rfds_va != 0 && (reinterpret_cast<const uint64_t *>(rfds_va)[w] & b);
                    const bool ww = wfds_va != 0 && (reinterpret_cast<const uint64_t *>(wfds_va)[w] & b);
                    const bool we = efds_va != 0 && (reinterpret_cast<const uint64_t *>(efds_va)[w] & b);
                    if (!wr && !ww && !we) continue;
                    const uint32_t re = linux_fd_revents(me, static_cast<int>(fd));
                    if (wr && (re & (kPIN | kPHUP | kPERR))) { rout[w] |= b; ++count; }
                    if (ww && (re & (kPOUT | kPERR)))        { wout[w] |= b; ++count; }
                    if (we && (re & kPRI))                   { eout[w] |= b; ++count; }
                }
            }
            if (count > 0) {
                for (uint64_t w = 0; w < words; ++w) {
                    if (rfds_va) reinterpret_cast<uint64_t *>(rfds_va)[w] = rout[w];
                    if (wfds_va) reinterpret_cast<uint64_t *>(wfds_va)[w] = wout[w];
                    if (efds_va) reinterpret_cast<uint64_t *>(efds_va)[w] = eout[w];
                }
                me->poll_armed = false; frame[0] = count; return;
            }
            if (!me->poll_armed) {
                me->poll_armed = true;
                if (tmo_va == 0 || !ensure_user(me, tmo_va, 16)) {
                    me->poll_deadline = 0; // infinite
                } else {
                    const uint64_t sec  = *reinterpret_cast<const uint64_t *>(tmo_va);
                    const uint64_t nsec = *reinterpret_cast<const uint64_t *>(tmo_va + 8);
                    me->poll_deadline = last_order_ticks() + sec * 100 + nsec / 10000000 + 1;
                }
            }
            if (me->poll_deadline != 0 && last_order_ticks() >= me->poll_deadline) {
                for (uint64_t w = 0; w < words; ++w) { // timeout: zero the sets
                    if (rfds_va) reinterpret_cast<uint64_t *>(rfds_va)[w] = 0;
                    if (wfds_va) reinterpret_cast<uint64_t *>(wfds_va)[w] = 0;
                    if (efds_va) reinterpret_cast<uint64_t *>(efds_va)[w] = 0;
                }
                me->poll_armed = false; frame[0] = 0; return;
            }
            if (pidx < 0) { me->poll_armed = false; frame[0] = 0; return; }
            if (ipc_park_unless_ready(pidx, Esper::IpcWaitKind::PollWait,
                                      static_cast<int>(gen0), frame,
                                      poll_gen_changed, eff_mask)) {
                return; // parked; svc replays pselect6 on wake
            }
        }
    }
    case 71 /*sendfile*/: {
        // No fast-path: tell the caller it's not supported so musl falls
        // through to its read/write copy. busybox cat tries sendfile first.
        frame[0] = static_cast<uint64_t>(-38); // -ENOSYS, but quiet
        return;
    }
    case 124 /*sched_yield*/:
        // Cooperative yield. The 100 Hz timer tick does the real preemption
        // (esper_preempt); a plain YIELD lets this core re-pick if another Esper
        // is ready. Always succeeds (Linux sched_yield returns 0). java's VM
        // threads call this during spin/shutdown; returning -ENOSYS spammed the
        // log -- returning 0 is both correct and quiet.
        asm volatile("yield");
        frame[0] = 0;
        return;
    case 153 /*times*/: {
        // times(struct tms*): zero the 4 clock_t fields (per-process CPU
        // accounting is a separate roadmap item), return monotonic ticks at
        // CLK_TCK=100Hz from the architected counter. shell `times`, time(1),
        // and make's timing read this; was -ENOSYS.
        const uint64_t buf_va = frame[0];
        if (buf_va != 0 && me != nullptr) {
            // tms_utime = consumed CPU ticks (tick-sampled), tms_stime/c* = 0.
            uint64_t z[4] = {me->cpu_ticks, 0, 0, 0};
            pr2_write_user(me, buf_va, z, sizeof(z));
        }
        uint64_t frq = 0;
        asm volatile("mrs %0, cntfrq_el0" : "=r"(frq));
        frame[0] = frq ? (read_cntpct() * 100ull / frq) : 0;
        return;
    }
    case 165 /*getrusage*/: {
        // getrusage(who, struct rusage*): zero the 144-byte struct and return 0.
        // ru_utime/ru_stime stay zero until per-process CPU accounting lands;
        // programs degrade gracefully. Was -ENOSYS.
        const uint64_t usage_va = frame[1];
        if (usage_va != 0 && me != nullptr) {
            uint8_t z[144];
            for (uint32_t i = 0; i < sizeof(z); ++i) z[i] = 0;
            // ru_utime = consumed CPU time (tick-sampled): tv_sec@0, tv_usec@8.
            const uint64_t t = me->cpu_ticks;
            *reinterpret_cast<uint64_t *>(&z[0]) = t / 100;            // tv_sec
            *reinterpret_cast<uint64_t *>(&z[8]) = (t % 100) * 10000;  // tv_usec
            pr2_write_user(me, usage_va, z, sizeof(z));
        }
        frame[0] = 0;
        return;
    }
        // utimensat(88) and faccessat(48) moved up to real implementations.

    case 93 /*exit*/:
    case 94 /*exit_group*/:
        // Handled by the usermode.cpp wrapper (it recognises 93/94 and calls
        // exit_and_schedule). Nothing to do here.
        return;

    // ---- cwd / chdir / getcwd -----------------------------------------
    case 17 /*getcwd*/: {
        // getcwd(buf, size): copy the Esper's cwd into a user buffer; returns
        // the buf VA on success or -ERANGE if the cwd is longer than size.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t buf_va = frame[0];
        const uint64_t size = frame[1];
        // Report cwd RELATIVE to the chroot root (strip the root_dir prefix); a
        // chrooted process must never see its real path above the jail root.
        const char *vis = me->cwd;
        if (me->root_dir[0] != 0) {
            uint32_t rl = 0; while (me->root_dir[rl] != 0) ++rl;
            vis = me->cwd + rl;        // cwd is always root_dir or below it
            if (vis[0] == 0) vis = "/";
        }
        uint32_t n = 0;
        while (vis[n] != 0 && n + 1 < kCwdCap) ++n;
        if (size < n + 1) { frame[0] = static_cast<uint64_t>(-34); return; } // -ERANGE
        if (!ensure_user(me, buf_va, n + 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        char *dst = reinterpret_cast<char *>(buf_va);
        for (uint32_t i = 0; i < n; ++i) dst[i] = vis[i];
        dst[n] = 0;
        frame[0] = buf_va;
        return;
    }
    case 49 /*chdir*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t path_va = frame[0];
        if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        char abs[kCwdCap];
        if (!resolve_path(me, nullptr, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        // Must exist and be a directory. "/" always exists.
        const bool is_root = (abs[0] == '/' && abs[1] == 0);
        if (!is_root && !lateran_is_dir(abs)) {
            frame[0] = static_cast<uint64_t>(-20); return; // -ENOTDIR / -ENOENT
        }
        uint32_t i = 0;
        for (; i + 1 < kCwdCap && abs[i] != 0; ++i) me->cwd[i] = abs[i];
        me->cwd[i] = 0;
        frame[0] = 0;
        return;
    }
    case 50 /*fchdir*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        if (fd >= kMaxFds || me->fds[fd].kind != FdKind::file) {
            frame[0] = static_cast<uint64_t>(-9); return; // -EBADF
        }
        const char *fp = me->fds[fd].path;
        if (fp[0] == 0 || !lateran_is_dir(fp)) {
            frame[0] = static_cast<uint64_t>(-20); return; // -ENOTDIR
        }
        char abs[kCwdCap];
        if (!resolve_path(me, nullptr, fp, abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        uint32_t i = 0;
        for (; i + 1 < kCwdCap && abs[i] != 0; ++i) me->cwd[i] = abs[i];
        me->cwd[i] = 0;
        frame[0] = 0;
        return;
    }

    // ---- dup / dup3 / pipe2 -------------------------------------------
    case 23 /*dup*/: {
        const int r = linux_dup_fd(me, static_cast<int>(frame[0]));
        frame[0] = (r >= 0) ? static_cast<uint64_t>(r) : static_cast<uint64_t>(static_cast<int64_t>(r));
        return;
    }
    case 24 /*dup3*/: {
        const int oldfd = static_cast<int>(frame[0]);
        const int newfd = static_cast<int>(frame[1]);
        const uint64_t flags = frame[2];
        const int r = linux_dup3_fd(me, oldfd, newfd, flags);
        frame[0] = (r >= 0) ? static_cast<uint64_t>(r) : static_cast<uint64_t>(static_cast<int64_t>(r));
        return;
    }
    case 59 /*pipe2*/: {
        const uint64_t va = frame[0];
        if (!ensure_user(me, va, 8)) { frame[0] = static_cast<uint64_t>(-14); return; }
        int fds[2] = {-1, -1};
        const int r = linux_pipe2(me, fds, frame[1]);
        if (r < 0) {
            frame[0] = static_cast<uint64_t>(static_cast<int64_t>(r));
            return;
        }
        int *out = reinterpret_cast<int *>(va);
        out[0] = fds[0];
        out[1] = fds[1];
        frame[0] = 0;
        return;
    }

    // ---- sleep --------------------------------------------------------
    case 101 /*nanosleep*/:
    case 115 /*clock_nanosleep*/: {
        // nanosleep(req, rem) / clock_nanosleep(clk, flags, req, rem). req is a
        // struct timespec {tv_sec, tv_nsec}. We park the Esper until cntpct
        // reaches the deadline; the scheduler wakes it. Doesn't honour rem
        // (always returns 0).
        const uint64_t req_va = (nr == 101) ? frame[0] : frame[2];
        if (!ensure_user(me, req_va, 16)) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int64_t *req = reinterpret_cast<const int64_t *>(req_va);
        const uint64_t sec = static_cast<uint64_t>(req[0] < 0 ? 0 : req[0]);
        const uint64_t nsec = static_cast<uint64_t>(req[1] < 0 ? 0 : req[1]);
        uint64_t freq = 1;
        asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
        if (freq == 0) freq = 62500000;
        const uint64_t now = read_cntpct();
        const uint64_t ticks = sec * freq + (nsec * freq) / 1000000000ULL;
        if (ticks == 0) { frame[0] = 0; return; }
        const int idx = esper_running_index();
        if (idx < 0) { frame[0] = 0; return; }
        linux_nanosleep_park(idx, now + ticks, frame);
        return;
    }

    // ---- execve -------------------------------------------------------
    case 221 /*execve*/: {
        // execve(path, argv, envp): replace this Esper's image with the ELF at
        // `path`, then resume at the new entry with a SysV initial stack built
        // from argv/envp. Resolves the path against cwd.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t path_va = frame[0];
        const uint64_t argv_va = frame[1];
        const uint64_t envp_va = frame[2];
        if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        char abs[kCwdCap];
        if (!resolve_path(me, nullptr, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        const char *const *user_argv = reinterpret_cast<const char *const *>(argv_va);
        uint32_t argc = 0;
        if (argv_va != 0) {
            ensure_user(me, argv_va, kExecArgvCap * 8);
            while (argc < kExecArgvCap && user_argv[argc] != nullptr) {
                ensure_user(me, reinterpret_cast<uint64_t>(user_argv[argc]), 1);
                ++argc;
            }
        }
        const char *const *user_envp = reinterpret_cast<const char *const *>(envp_va);
        uint32_t envc = 0;
        if (envp_va != 0) {
            ensure_user(me, envp_va, kExecEnvpCap * 8);
            while (envc < kExecEnvpCap && user_envp[envc] != nullptr) {
                ensure_user(me, reinterpret_cast<uint64_t>(user_envp[envc]), 1);
                ++envc;
            }
        }
        const int idx = esper_running_index();
        if (!linux_execve_replace(idx, abs, user_argv, argc, user_envp, envc, frame)) {
            frame[0] = static_cast<uint64_t>(-2); // -ENOENT (old image intact)
            return;
        }
        // linux_execve_replace already switched contexts via load_ctx; eret resumes new image.
        return;
    }

    // ---- sockets (Antenna): IPv4 UDP only for now ---------------------
    // struct sockaddr_in is 16 bytes on Linux aarch64:
    //   u16 sin_family (=2 AF_INET), u16 sin_port (big-endian),
    //   u32 sin_addr (big-endian), u8 sin_zero[8].
    case 198 /*socket*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t domain = frame[0];
        const uint64_t type = frame[1] & 0x7f; // strip SOCK_NONBLOCK/CLOEXEC
        const uint64_t proto = frame[2];
        // Raw/datagram ICMP socket (userspace ping): AF_INET + IPPROTO_ICMP +
        // SOCK_RAW(3)/SOCK_DGRAM(2). No Antenna -- the misaka ICMP backends drive
        // it. sock_idx records the type so recvfrom returns IP+ICMP (RAW) vs ICMP
        // only (DGRAM). Index runs as root, so SOCK_RAW is permitted.
        if (domain == 2 && proto == 1 /*IPPROTO_ICMP*/ && (type == 2 || type == 3)) {
            // CAP_NET_RAW(13) enforcement: a raw/ICMP socket needs the capability.
            // cap_eff defaults to ~0 (every process has it), so apt/SSH/ping are
            // unaffected -- only a process that has explicitly capset/PR_CAPBSET-
            // dropped CAP_NET_RAW is denied. Real capability semantics, no regression.
            if (!(me->cap_eff & (1ull << 13))) { frame[0] = static_cast<uint64_t>(-1); return; } // -EPERM
            const uint32_t slim = me->rlimits[7].cur < kMaxFds
                                      ? static_cast<uint32_t>(me->rlimits[7].cur) : kMaxFds;
            int ifd = -1;
            for (uint32_t i = 0; i < slim; ++i) {
                if (me->fds[i].kind == FdKind::closed) { ifd = static_cast<int>(i); break; }
            }
            if (ifd < 0) { frame[0] = static_cast<uint64_t>(-24); return; } // -EMFILE
            me->fds[ifd] = Fd{};
            me->fds[ifd].kind = FdKind::icmp_sock;
            me->fds[ifd].sock_idx = static_cast<int>(type); // 2=DGRAM, 3=RAW
            me->fds[ifd].nonblock = (frame[1] & 0x800u) != 0;
            frame[0] = static_cast<uint64_t>(ifd);
            return;
        }
        // ICMPv6 socket (ping6): AF_INET6 + IPPROTO_ICMPV6(58) + SOCK_RAW/DGRAM.
        // is_v6 marks it so sendto/recvfrom route to the ICMPv6 loopback echo.
        if (domain == 10 && proto == 58 /*IPPROTO_ICMPV6*/ && (type == 2 || type == 3)) {
            if (!(me->cap_eff & (1ull << 13))) { frame[0] = static_cast<uint64_t>(-1); return; } // CAP_NET_RAW
            int ifd = -1;
            for (uint32_t i = 0; i < kMaxFds; ++i) if (me->fds[i].kind == FdKind::closed) { ifd = static_cast<int>(i); break; }
            if (ifd < 0) { frame[0] = static_cast<uint64_t>(-24); return; }
            me->fds[ifd] = Fd{};
            me->fds[ifd].kind = FdKind::icmp_sock;
            me->fds[ifd].sock_idx = static_cast<int>(type);
            me->fds[ifd].is_v6 = true;
            me->fds[ifd].nonblock = (frame[1] & 0x800u) != 0;
            frame[0] = static_cast<uint64_t>(ifd);
            return;
        }
        const bool stream = (type == 1);
        const bool dgram  = (type == 2);
        if (domain != 16 /*AF_NETLINK uses SOCK_RAW/DGRAM*/ && !stream && !dgram) {
            frame[0] = static_cast<uint64_t>(-93); // -EPROTONOSUPPORT
            return;
        }
        int idx = -1;
        FdKind kind = FdKind::socket;
        bool v6 = false;
        if (domain == 2 /*AF_INET*/ || domain == 10 /*AF_INET6*/) {
            // AF_INET6 reuses the v4 Antenna: addresses are carried as sockaddr_in6
            // and routed over the v4 SLIRP network via IPv4-mapped (::ffff:a.b.c.d)
            // addresses (DNS stays v4-only, so dual-stack getaddrinfo still resolves
            // v4 -- no regression to the clean v4 fallback). Native fec0::/SLIRP-v6
            // is the next piece.
            idx = stream ? antenna_socket_tcp() : antenna_socket_udp();
            if (idx >= 0 && me != nullptr) antenna_set_net_ns(idx, me->net_ns); // CLONE_NEWNET isolation
            kind = FdKind::socket;
            v6 = (domain == 10);
        } else if (domain == 1 /*AF_UNIX*/) {
            idx = inc_socket(static_cast<uint8_t>(type));
            kind = FdKind::unix_sock;
        } else if (domain == 16 /*AF_NETLINK*/) {
            idx = netlink_alloc();
            kind = FdKind::netlink;
        } else {
            frame[0] = static_cast<uint64_t>(-97); // -EAFNOSUPPORT
            return;
        }
        if (idx < 0) { frame[0] = static_cast<uint64_t>(-23); return; }
        int fd = -1;
        const uint32_t slim = me->rlimits[7 /*RLIMIT_NOFILE*/].cur < kMaxFds
                                  ? static_cast<uint32_t>(me->rlimits[7].cur) : kMaxFds;
        for (uint32_t i = 0; i < slim; ++i) {
            if (me->fds[i].kind == FdKind::closed) { fd = static_cast<int>(i); break; }
        }
        if (fd < 0) {
            if (kind == FdKind::socket) antenna_close(idx);
            else if (kind == FdKind::netlink) netlink_free(idx);
            else inc_close(idx);
            frame[0] = static_cast<uint64_t>(-24); return;
        }
        me->fds[fd] = Fd{};
        me->fds[fd].kind = kind;
        me->fds[fd].sock_idx = idx;
        me->fds[fd].nonblock = (frame[1] & 0x800u) != 0;  // SOCK_NONBLOCK (musl DNS uses it)
        me->fds[fd].cloexec  = (frame[1] & 0x80000u) != 0; // SOCK_CLOEXEC
        me->fds[fd].is_v6 = v6;
        frame[0] = static_cast<uint64_t>(fd);
        return;
    }
    case 200 /*bind*/:
    case 203 /*connect*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const uint64_t sa_va = frame[1];
        const uint64_t sa_len = frame[2];
        if (fd >= kMaxFds) { frame[0] = static_cast<uint64_t>(-9); return; }
        const FdKind k = me->fds[fd].kind;
        if (k != FdKind::socket && k != FdKind::unix_sock) {
            frame[0] = static_cast<uint64_t>(-9); return;
        }
        if (sa_len < 2 || !ensure_user(me, sa_va, sa_len < 110 ? sa_len : 110)) {
            frame[0] = static_cast<uint64_t>(-22); return;
        }
        const uint8_t *sa = reinterpret_cast<const uint8_t *>(sa_va);
        const uint16_t family = static_cast<uint16_t>(sa[0] | (sa[1] << 8));
        // Only min(sa_len,110) bytes were validated above. Reject a sockaddr too
        // short for the bytes its family reads (AF_INET reads sa[2..7]=8; AF_INET6
        // reads sin6_addr through sa[23], needs 28) -- else a short address near a
        // page boundary OOB-reads past the mapped region.
        if (family == 2 /*AF_INET*/ && sa_len < 8) { frame[0] = static_cast<uint64_t>(-22); return; }
        if (family == 10 /*AF_INET6*/ && sa_len < 28) { frame[0] = static_cast<uint64_t>(-22); return; }
        const int s = me->fds[fd].sock_idx;
        if (family == 2 /*AF_INET*/) {
            if (k != FdKind::socket) { frame[0] = static_cast<uint64_t>(-97); return; }
            const uint16_t port = static_cast<uint16_t>((sa[2] << 8) | sa[3]);
            const uint8_t *ip = sa + 4;
            // CAP_NET_BIND_SERVICE(10): binding a privileged port (<1024) needs the
            // capability. cap_eff defaults to ~0, so sshd(:22)/root services are
            // unaffected -- only a process that dropped the cap is denied (-EACCES).
            if (nr == 200 && port != 0 && port < 1024 && !(me->cap_eff & (1ull << 10))) {
                frame[0] = static_cast<uint64_t>(-13); return;
            }
            const bool ok = (nr == 200) ? antenna_bind(s, port) : antenna_connect(s, ip, port);
            frame[0] = ok ? 0 : static_cast<uint64_t>(nr == 200 ? -98 : -22);
            return;
        }
        if (family == 10 /*AF_INET6*/) {
            // sockaddr_in6: port at 2..3, 16-byte sin6_addr at 8..23. Map to a v4
            // address (::1 -> 127.0.0.1, ::ffff:a.b.c.d / low-32 otherwise) and use
            // the v4 Antenna -- so AF_INET6 clients work over the v4 SLIRP net.
            if (k != FdKind::socket || sa_len < 24) { frame[0] = static_cast<uint64_t>(-22); return; }
            const uint16_t port = static_cast<uint16_t>((sa[2] << 8) | sa[3]);
            const uint8_t *a6 = sa + 8;
            // Native v6 (fe80::/fec0::/fd00::) TCP connect: if a native-v6 socket is
            // listening at this full address, splice a loopback stream pair and turn
            // this fd into a v6_stream -- keeping the full 16-byte peer address (the
            // v4-mapped path below would collapse it). No listener -> fall through to
            // the v4-mapped path (M1 behaviour). Only TCP sockets (not UDP).
            if (nr == 203 && v6_is_native(a6) && !antenna_is_udp(s)) {
                const int L = v6_find_listening(a6, port);
                if (L >= 0) {
                    uint8_t caddr[16]; uint16_t cport = 0;
                    const int ce = v6_entry_for_slot(s);      // client's bound src (if any)
                    if (ce >= 0) { for (int i = 0; i < 16; ++i) caddr[i] = g_v6socks[ce].addr[i]; cport = g_v6socks[ce].port; }
                    else { for (int i = 0; i < 16; ++i) caddr[i] = 0; caddr[15] = 1; } // ::1 default src
                    const int cs = v6stream_alloc();
                    const int ss = v6stream_alloc();
                    if (cs < 0 || ss < 0) { if (cs >= 0) g_v6streams[cs].used = false; if (ss >= 0) g_v6streams[ss].used = false; frame[0] = static_cast<uint64_t>(-105); return; }
                    g_v6streams[cs].peer = ss;
                    for (int i = 0; i < 16; ++i) g_v6streams[cs].laddr[i] = caddr[i];
                    g_v6streams[cs].lport = cport;
                    g_v6streams[ss].peer = cs;
                    for (int i = 0; i < 16; ++i) g_v6streams[ss].laddr[i] = g_v6socks[L].addr[i];
                    g_v6streams[ss].lport = g_v6socks[L].port;
                    if (g_v6socks[L].nback < 8) g_v6socks[L].backlog[g_v6socks[L].nback++] = ss;
                    antenna_close(s);       // free the v4 antenna slot; v6_stream never uses it
                    v6_release_slot(s);     // drop the UDP bind entry (src now in cs.laddr)
                    me->fds[fd].kind = FdKind::v6_stream;
                    me->fds[fd].sock_idx = cs;
                    me->fds[fd].is_v6 = true;
                    linux_ipc_wake(Esper::IpcWaitKind::AntennaAccept, g_v6socks[L].sock_slot);
                    frame[0] = 0; return;
                }
            }
            uint8_t ip[4];
            bool loop = true; for (int i = 0; i < 15; ++i) if (a6[i] != 0) { loop = false; break; }
            if (loop && a6[15] == 1) { ip[0]=127; ip[1]=0; ip[2]=0; ip[3]=1; }
            else { ip[0]=a6[12]; ip[1]=a6[13]; ip[2]=a6[14]; ip[3]=a6[15]; } // ::ffff:a.b.c.d
            const bool ok = (nr == 200) ? antenna_bind(s, port) : antenna_connect(s, ip, port);
            // Native v6 (fe80::/fec0::/fd00::) bind: also register the FULL address
            // so a native-v6 loopback send reaches this socket by its true 16-byte
            // addr (and its sends carry this as the source).
            if (ok && nr == 200 && v6_is_native(a6)) v6_bind(s, a6, port);
            frame[0] = ok ? 0 : static_cast<uint64_t>(nr == 200 ? -98 : -22);
            return;
        }
        if (family == 1 /*AF_UNIX*/) {
            if (k != FdKind::unix_sock) { frame[0] = static_cast<uint64_t>(-97); return; }
            // sun_path is the rest of the struct. Compute length: caller's
            // addrlen minus the 2-byte family. Cap at sun_path size.
            uint32_t plen = (sa_len > 2) ? sa_len - 2 : 0;
            if (plen > 108) plen = 108;
            // Many libcs pass a NUL-terminated path with addrlen = offsetof+
            // strlen(path)+1; strip a trailing NUL so the path matches the
            // bind name exactly.
            const char *raw = reinterpret_cast<const char *>(sa + 2);
            while (plen > 0 && raw[plen - 1] == 0) --plen;
            const bool ok = (nr == 200) ? inc_bind(s, raw, plen)
                                         : inc_connect(s, raw, plen, 100);
            frame[0] = ok ? 0 : static_cast<uint64_t>(nr == 200 ? -98 : -111);
            return;
        }
        frame[0] = static_cast<uint64_t>(-97); // -EAFNOSUPPORT
        return;
    }
    case 204 /*getsockname*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const uint64_t sa_va = frame[1];
        const uint64_t len_va = frame[2];
        if (fd < kMaxFds && me->fds[fd].kind == FdKind::unix_sock) {
            // AF_UNIX socketpair / unnamed socket: report an unnamed address
            // (sa_family=AF_UNIX(1), addrlen=2) + success, instead of -EBADF.
            // sshd's privsep sockets are AF_UNIX socketpairs.
            if (!ensure_user(me, sa_va, 2) || !ensure_user(me, len_va, 4)) {
                frame[0] = static_cast<uint64_t>(-14); return;
            }
            uint8_t *sa = reinterpret_cast<uint8_t *>(sa_va);
            sa[0] = 1; sa[1] = 0; // AF_UNIX
            *reinterpret_cast<uint32_t *>(len_va) = 2;
            frame[0] = 0;
            return;
        }
        if (fd >= kMaxFds || me->fds[fd].kind != FdKind::socket) {
            frame[0] = static_cast<uint64_t>(-9); return;
        }
        if (!ensure_user(me, sa_va, 16) || !ensure_user(me, len_va, 4)) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        uint8_t local_ip[4] = {};
        uint16_t local_port = 0;
        if (!antenna_get_local(me->fds[fd].sock_idx, local_ip, &local_port)) {
            frame[0] = static_cast<uint64_t>(-9); return;
        }
        uint8_t *sa = reinterpret_cast<uint8_t *>(sa_va);
        sa[0] = 2; sa[1] = 0;
        sa[2] = static_cast<uint8_t>(local_port >> 8);
        sa[3] = static_cast<uint8_t>(local_port & 0xff);
        for (uint32_t i = 0; i < 4; ++i) sa[4 + i] = local_ip[i];
        for (uint32_t i = 0; i < 8; ++i) sa[8 + i] = 0;
        *reinterpret_cast<uint32_t *>(len_va) = 16;
        frame[0] = 0;
        return;
    }
    case 205 /*getpeername*/: {
        // Remote endpoint of a connected/accepted socket. sshd calls this to
        // log "Connection from <ip> port <n>". Mirrors getsockname(204) but
        // fills the peer address from the Antenna's remote_ip/remote_port.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const uint64_t sa_va = frame[1];
        const uint64_t len_va = frame[2];
        if (fd < kMaxFds && me->fds[fd].kind == FdKind::unix_sock) {
            // AF_UNIX socketpair peer: unnamed (sa_family=AF_UNIX(1), len=2) + ok.
            if (!ensure_user(me, sa_va, 2) || !ensure_user(me, len_va, 4)) {
                frame[0] = static_cast<uint64_t>(-14); return;
            }
            uint8_t *sa = reinterpret_cast<uint8_t *>(sa_va);
            sa[0] = 1; sa[1] = 0; // AF_UNIX
            *reinterpret_cast<uint32_t *>(len_va) = 2;
            frame[0] = 0;
            return;
        }
        if (fd >= kMaxFds || me->fds[fd].kind != FdKind::socket) {
            frame[0] = static_cast<uint64_t>(-9); return; // -EBADF / -ENOTSOCK
        }
        if (!ensure_user(me, sa_va, 16) || !ensure_user(me, len_va, 4)) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        uint8_t peer_ip[4] = {};
        uint16_t peer_port = 0;
        if (!antenna_get_remote(me->fds[fd].sock_idx, peer_ip, &peer_port)) {
            frame[0] = static_cast<uint64_t>(-107); return; // -ENOTCONN
        }
        uint8_t *sa = reinterpret_cast<uint8_t *>(sa_va);
        sa[0] = 2; sa[1] = 0;                              // AF_INET
        sa[2] = static_cast<uint8_t>(peer_port >> 8);      // port (network order)
        sa[3] = static_cast<uint8_t>(peer_port & 0xff);
        for (uint32_t i = 0; i < 4; ++i) sa[4 + i] = peer_ip[i];
        for (uint32_t i = 0; i < 8; ++i) sa[8 + i] = 0;
        *reinterpret_cast<uint32_t *>(len_va) = 16;
        frame[0] = 0;
        return;
    }
    case 206 /*sendto*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const uint64_t buf = frame[1];
        const uint64_t len = frame[2];
        const uint64_t dst_va = frame[4];
        const uint64_t dst_len = frame[5];
        if (fd >= kMaxFds) { frame[0] = static_cast<uint64_t>(-9); return; }
        const FdKind k = me->fds[fd].kind;
        if (k == FdKind::netlink) { // sendto a netlink request -> generate the dump
            const uint64_t nbuf = frame[1], nlen = frame[2];
            if (!ensure_user(me, nbuf, nlen)) { frame[0] = static_cast<uint64_t>(-14); return; }
            frame[0] = static_cast<uint64_t>(netlink_send(me->fds[fd].sock_idx, reinterpret_cast<const uint8_t *>(nbuf), static_cast<uint32_t>(nlen)));
            return;
        }
        if (k != FdKind::socket && k != FdKind::unix_sock && k != FdKind::icmp_sock) {
            frame[0] = static_cast<uint64_t>(-9); return;
        }
        if (buf != 0 && !ensure_user(me, buf, len)) {
            frame[0] = static_cast<uint64_t>(-14); return;
        }
        if (k == FdKind::icmp_sock && me->fds[fd].is_v6) {
            // ping6: an ICMPv6 Echo Request to a v6 addr gets a locally-generated
            // Echo Reply (loopback ping6). dst from sockaddr_in6.
            if (len < 8) { frame[0] = static_cast<uint64_t>(-22); return; }
            uint8_t dst6[16] = {};
            if (dst_va != 0 && dst_len >= 24 && ensure_user(me, dst_va, 24)) {
                const uint8_t *sa = reinterpret_cast<const uint8_t *>(dst_va);
                if ((sa[0] | (sa[1] << 8)) == 10 /*AF_INET6*/) for (int i = 0; i < 16; ++i) dst6[i] = sa[8 + i];
            }
            const bool ok = icmp6_echo(me, static_cast<int>(fd), dst6,
                                       reinterpret_cast<const uint8_t *>(buf), static_cast<uint32_t>(len));
            frame[0] = ok ? len : static_cast<uint64_t>(-22);
            return;
        }
        if (k == FdKind::icmp_sock) {
            // Userspace ping: read dst from the sockaddr_in and the app's ICMP echo
            // header (id@4, seq@6, payload@8) and queue it via the ICMP backend.
            if (len < 8) { frame[0] = static_cast<uint64_t>(-22); return; } // -EINVAL
            uint8_t dst_ip[4] = {0, 0, 0, 0};
            if (dst_va != 0 && dst_len >= 8 && ensure_user(me, dst_va, 8)) {
                const uint8_t *sa = reinterpret_cast<const uint8_t *>(dst_va);
                if ((sa[0] | (sa[1] << 8)) == 2 /*AF_INET*/) for (int i = 0; i < 4; ++i) dst_ip[i] = sa[4 + i];
            }
            const uint8_t *p = reinterpret_cast<const uint8_t *>(buf);
            const uint16_t id  = static_cast<uint16_t>((p[4] << 8) | p[5]);
            const uint16_t seq = static_cast<uint16_t>((p[6] << 8) | p[7]);
            const bool ok = drivers::misaka_mail_send_icmp(dst_ip, id, seq, p + 8,
                                                           static_cast<uint32_t>(len - 8));
            frame[0] = ok ? len : static_cast<uint64_t>(-101); // -ENETUNREACH (ARP/NIC fail)
            return;
        }
        if (k == FdKind::socket) {
            const uint8_t *dst_ip = nullptr;
            uint16_t dst_port = 0;
            uint8_t v6map[4];
            if (dst_va != 0 && dst_len >= 8 && ensure_user(me, dst_va, dst_len < 28 ? dst_len : 28)) {
                const uint8_t *sa = reinterpret_cast<const uint8_t *>(dst_va);
                const uint16_t family = static_cast<uint16_t>(sa[0] | (sa[1] << 8));
                if (family == 2 /*AF_INET*/) {
                    dst_port = static_cast<uint16_t>((sa[2] << 8) | sa[3]);
                    dst_ip = sa + 4;
                } else if (family == 10 /*AF_INET6*/ && dst_len >= 24) {
                    dst_port = static_cast<uint16_t>((sa[2] << 8) | sa[3]);
                    const uint8_t *a6 = sa + 8; // sin6_addr -> v4-mapped / ::1
                    // Native v6 destination: deliver locally by FULL address if a
                    // socket is bound to it (source = this socket's own bound v6
                    // addr, or :: if it never bound one). Falls through to the v4
                    // path only when no native-v6 socket matches.
                    if (v6_is_native(a6)) {
                        uint8_t src[16] = {};
                        const int se = v6_entry_for_slot(me->fds[fd].sock_idx);
                        uint16_t sport = 0;
                        if (se >= 0) { for (int i = 0; i < 16; ++i) src[i] = g_v6socks[se].addr[i]; sport = g_v6socks[se].port; }
                        // M2: encode a real IPv6+UDP frame and decode it back
                        // (checksum-verified) before delivering the DECODED fields --
                        // the native v6 packet wire-format stack, exercised on every
                        // datagram. Falls back to a direct deliver only for oversized
                        // payloads (>1024) the single-frame path can't carry.
                        uint8_t dsrc[16], ddst[16], dpay[1024]; uint16_t dsport, ddport; uint32_t dplen;
                        bool ok6;
                        if (len <= 1024 &&
                            v6_udp_roundtrip(src, a6, sport, dst_port,
                                             reinterpret_cast<const uint8_t *>(buf), static_cast<uint32_t>(len),
                                             dsrc, ddst, &dsport, &ddport, dpay, &dplen)) {
                            ok6 = v6_deliver(ddst, ddport, dsrc, dsport, dpay, dplen);
                        } else {
                            ok6 = v6_deliver(a6, dst_port, src, sport,
                                             reinterpret_cast<const uint8_t *>(buf), static_cast<uint32_t>(len));
                        }
                        if (ok6) { frame[0] = static_cast<uint64_t>(len); return; }
                        frame[0] = static_cast<uint64_t>(-101); return; // -ENETUNREACH: no native v6 route
                    }
                    bool loop = true; for (int i = 0; i < 15; ++i) if (a6[i] != 0) { loop = false; break; }
                    if (loop && a6[15] == 1) { v6map[0]=127;v6map[1]=0;v6map[2]=0;v6map[3]=1; }
                    else { v6map[0]=a6[12];v6map[1]=a6[13];v6map[2]=a6[14];v6map[3]=a6[15]; }
                    dst_ip = v6map;
                } else { frame[0] = static_cast<uint64_t>(-97); return; }
            }
            frame[0] = static_cast<uint64_t>(
                antenna_sendto(me->fds[fd].sock_idx, dst_ip, dst_port,
                               reinterpret_cast<const uint8_t *>(buf),
                               static_cast<uint32_t>(len)));
            return;
        }
        // AF_UNIX dgram.
        if (dst_va == 0 || dst_len < 2 ||
            !ensure_user(me, dst_va, dst_len < 110 ? dst_len : 110)) {
            frame[0] = static_cast<uint64_t>(-22); return;
        }
        const uint8_t *sa = reinterpret_cast<const uint8_t *>(dst_va);
        const uint16_t family = static_cast<uint16_t>(sa[0] | (sa[1] << 8));
        if (family != 1) { frame[0] = static_cast<uint64_t>(-97); return; }
        uint32_t plen = (dst_len > 2) ? dst_len - 2 : 0;
        if (plen > 108) plen = 108;
        const char *path = reinterpret_cast<const char *>(sa + 2);
        while (plen > 0 && path[plen - 1] == 0) --plen;
        frame[0] = static_cast<uint64_t>(
            inc_sendto(me->fds[fd].sock_idx, path, plen,
                       reinterpret_cast<const uint8_t *>(buf),
                       static_cast<uint32_t>(len)));
        return;
    }
    case 207 /*recvfrom*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const uint64_t buf = frame[1];
        const uint64_t len = frame[2];
        const uint64_t src_va = frame[4];
        const uint64_t srclen_va = frame[5];
        if (fd >= kMaxFds) { frame[0] = static_cast<uint64_t>(-9); return; }
        const FdKind k = me->fds[fd].kind;
        if (k == FdKind::netlink) { // recvfrom the generated netlink dump
            if (!ensure_user(me, buf, len)) { frame[0] = static_cast<uint64_t>(-14); return; }
            frame[0] = static_cast<uint64_t>(netlink_recv(me->fds[fd].sock_idx, reinterpret_cast<uint8_t *>(buf), static_cast<uint32_t>(len)));
            return;
        }
        if (k != FdKind::socket && k != FdKind::unix_sock && k != FdKind::icmp_sock) {
            frame[0] = static_cast<uint64_t>(-9); return;
        }
        if (!ensure_user(me, buf, len)) { frame[0] = static_cast<uint64_t>(-14); return; }
        if (k == FdKind::icmp_sock && me->fds[fd].is_v6) {
            // ping6: return the locally-generated ICMPv6 Echo Reply, source = the
            // pinged v6 address, in a sockaddr_in6.
            uint8_t v6src[16];
            const int64_t vr = icmp6_recv(me, static_cast<int>(fd), v6src,
                                          reinterpret_cast<uint8_t *>(buf), static_cast<uint32_t>(len));
            if (vr < 0) { frame[0] = static_cast<uint64_t>(-11); return; } // -EAGAIN (no reply queued)
            if (src_va != 0 && ensure_user(me, src_va, 28)) {
                uint8_t *sa = reinterpret_cast<uint8_t *>(src_va);
                for (uint32_t i = 0; i < 28; ++i) sa[i] = 0;
                sa[0] = 10; sa[1] = 0; // AF_INET6
                for (int i = 0; i < 16; ++i) sa[8 + i] = v6src[i];
                if (srclen_va != 0 && ensure_user(me, srclen_va, 4)) *reinterpret_cast<uint32_t *>(srclen_va) = 28;
            }
            frame[0] = static_cast<uint64_t>(vr);
            return;
        }
        if (k == FdKind::icmp_sock) {
            // Userspace ping: poll for an echo reply. RAW returns IP+ICMP; DGRAM
            // returns ICMP only (strip the IP header). nonblock -> a short poll.
            uint8_t reply[1600]; uint8_t src_ip[4] = {0, 0, 0, 0};
            const uint32_t tries = me->fds[fd].nonblock ? 1 : 200;
            int32_t n = drivers::misaka_mail_recv_icmp(reply, sizeof(reply), src_ip, tries);
            if (n <= 0) { frame[0] = static_cast<uint64_t>(me->fds[fd].nonblock ? -11 : -11); return; } // -EAGAIN
            uint32_t off = 0;
            if (me->fds[fd].sock_idx == 2 /*SOCK_DGRAM*/) off = (reply[0] & 0x0f) * 4; // skip IP header
            uint32_t avail = static_cast<uint32_t>(n) - off;
            const uint32_t w = avail < len ? avail : static_cast<uint32_t>(len);
            uint8_t *ub = reinterpret_cast<uint8_t *>(buf);
            for (uint32_t i = 0; i < w; ++i) ub[i] = reply[off + i];
            if (src_va != 0 && ensure_user(me, src_va, 16)) {
                uint8_t *sa = reinterpret_cast<uint8_t *>(src_va);
                for (uint32_t i = 0; i < 16; ++i) sa[i] = 0;
                sa[0] = 2; // AF_INET
                for (uint32_t i = 0; i < 4; ++i) sa[4 + i] = src_ip[i];
                if (srclen_va != 0 && ensure_user(me, srclen_va, 4)) *reinterpret_cast<uint32_t *>(srclen_va) = 16;
            }
            frame[0] = static_cast<uint64_t>(w);
            return;
        }
        // Honour non-blocking recv: the fd's O_NONBLOCK (socket()/fcntl) OR a
        // per-call MSG_DONTWAIT (0x40). musl getaddrinfo relies on -EAGAIN here.
        const bool nb = me->fds[fd].nonblock || (frame[3] & 0x40u /*MSG_DONTWAIT*/) != 0;
        int64_t r = 0;
        if (k == FdKind::socket) {
            uint8_t src_ip[4] = {};
            uint16_t src_port = 0;
            const int s = me->fds[fd].sock_idx;
            // Native v6 loopback: a socket bound to a real v6 address serves ONLY
            // from the v6 queue (never the v4 ring), reporting the TRUE 16-byte
            // source. Blocking recv parks on AntennaRecv/sock_slot and is woken by
            // v6_deliver -- so a cross-process / blocking native-v6 recv works.
            if (me->fds[fd].is_v6 && v6_entry_for_slot(s) >= 0) {
                const int idx = esper_running_index();
                for (;;) {
                    uint8_t v6src[16]; uint16_t v6sport = 0;
                    const int64_t vr = v6_recv(s, v6src, &v6sport,
                                               reinterpret_cast<uint8_t *>(buf), static_cast<uint32_t>(len));
                    if (vr >= 0) {
                        if (src_va != 0 && ensure_user(me, src_va, 28)) {
                            uint8_t *sa = reinterpret_cast<uint8_t *>(src_va);
                            for (uint32_t i = 0; i < 28; ++i) sa[i] = 0;
                            sa[0] = 10; sa[1] = 0; // AF_INET6
                            sa[2] = static_cast<uint8_t>(v6sport >> 8);
                            sa[3] = static_cast<uint8_t>(v6sport & 0xff);
                            for (int i = 0; i < 16; ++i) sa[8 + i] = v6src[i]; // full sin6_addr
                            if (srclen_va != 0 && ensure_user(me, srclen_va, 4))
                                *reinterpret_cast<uint32_t *>(srclen_va) = 28;
                        }
                        frame[0] = static_cast<uint64_t>(vr);
                        return;
                    }
                    if (nb) { frame[0] = static_cast<uint64_t>(-11); return; } // -EAGAIN
                    if (idx >= 0 && ipc_park_unless_ready(idx, Esper::IpcWaitKind::AntennaRecv, s, frame, v6_readable))
                        return; // parked: svc replays recvfrom on wake
                    if (idx < 0) { frame[0] = static_cast<uint64_t>(-11); return; }
                    // became ready in the check-then-park window -- loop and re-pop
                }
            }
            if (antenna_is_udp(s)) {
                // ★ UDP recvfrom: gate the virtio RX drain on CPU0 and PARK
                // off-CPU0. misaka_mail_drain() (inside antenna_recvfrom's
                // blocking path) is the lock-free virtio RX consumer that
                // network_tick OWNS and drives at 100 Hz, and network_tick is
                // CPU0-gated; draining it from a non-CPU0 core races CPU0's tick
                // over the used-ring index -> ring corruption. This mirrors the
                // TCP read() path (fd_read_dispatch): CPU0 drains inline; off
                // CPU0 we park on AntennaRecv and rely on CPU0's tick to deliver
                // the datagram (antenna_deliver_udp now wakes AntennaRecv) and
                // wake us. EL1 syscalls run IRQs-masked so network_tick cannot
                // re-enter us here on our own core -- the only hazard is a
                // cross-core drain, which the CPU0 gate removes.
                const int idx = esper_running_index();
                for (;;) {
                    // CPU0 only: pull just-arrived datagrams off the NIC now
                    // (don't wait for the 100 Hz tick). Off-CPU0 this is skipped
                    // and CPU0's network_tick does the draining.
                    if (arch::this_cpu_id() == 0) drivers::misaka_mail_drain();
                    r = antenna_udp_try_recv(s, reinterpret_cast<uint8_t *>(buf),
                                             static_cast<uint32_t>(len),
                                             src_ip, &src_port);
                    if (r != -11) break; // got a datagram (>=0) or a hard error
                    // Ring empty. Honour O_NONBLOCK / MSG_DONTWAIT with -EAGAIN
                    // -- musl getaddrinfo (res_msend) drains its DNS socket with
                    // `while (recvfrom() >= 0)` on a SOCK_NONBLOCK socket and
                    // needs -EAGAIN on the empty follow-up read. r is already -11.
                    if (nb) break;
                    // Blocking: park on AntennaRecv, re-checking readiness
                    // atomically under g_esper_lock (the same lock the waker,
                    // antenna_deliver_udp -> linux_ipc_wake, takes). If a
                    // datagram was delivered in the check-then-park window we
                    // loop and re-pop instead of sleeping -- no lost wakeup.
                    if (idx >= 0 &&
                        ipc_park_unless_ready(idx, Esper::IpcWaitKind::AntennaRecv,
                                              s, frame, antenna_readable)) {
                        return; // parked: svc replays recvfrom when we're woken
                    }
                    if (idx < 0) { r = -11; break; } // no Esper -> would-block
                    // Became ready in the park window -- loop and re-pop.
                }
            } else {
                r = antenna_recvfrom(s, reinterpret_cast<uint8_t *>(buf),
                                     static_cast<uint32_t>(len),
                                     src_ip, &src_port, 1000, nb);
            }
            if (r > 0 && src_va != 0 && me->fds[fd].is_v6 && ensure_user(me, src_va, 28)) {
                // sockaddr_in6 with an IPv4-mapped (::ffff:src_ip) source address.
                uint8_t *sa = reinterpret_cast<uint8_t *>(src_va);
                for (uint32_t i = 0; i < 28; ++i) sa[i] = 0;
                sa[0] = 10; sa[1] = 0; // AF_INET6
                sa[2] = static_cast<uint8_t>(src_port >> 8);
                sa[3] = static_cast<uint8_t>(src_port & 0xff);
                sa[18] = 0xff; sa[19] = 0xff; // ::ffff: prefix in sin6_addr (offset 8..23)
                for (uint32_t i = 0; i < 4; ++i) sa[20 + i] = src_ip[i];
                if (srclen_va != 0 && ensure_user(me, srclen_va, 4)) {
                    *reinterpret_cast<uint32_t *>(srclen_va) = 28;
                }
            } else if (r > 0 && src_va != 0 && ensure_user(me, src_va, 16)) {
                uint8_t *sa = reinterpret_cast<uint8_t *>(src_va);
                sa[0] = 2; sa[1] = 0;
                sa[2] = static_cast<uint8_t>(src_port >> 8);
                sa[3] = static_cast<uint8_t>(src_port & 0xff);
                for (uint32_t i = 0; i < 4; ++i) sa[4 + i] = src_ip[i];
                for (uint32_t i = 0; i < 8; ++i) sa[8 + i] = 0;
                if (srclen_va != 0 && ensure_user(me, srclen_va, 4)) {
                    *reinterpret_cast<uint32_t *>(srclen_va) = 16;
                }
            }
        } else {
            char src_path[108] = {};
            uint32_t src_plen = 0;
            r = inc_recvfrom(me->fds[fd].sock_idx,
                             reinterpret_cast<uint8_t *>(buf),
                             static_cast<uint32_t>(len),
                             src_path, &src_plen, 1000);
            if (r >= 0 && src_va != 0 && ensure_user(me, src_va, 110)) {
                uint8_t *sa = reinterpret_cast<uint8_t *>(src_va);
                sa[0] = 1; sa[1] = 0;
                const uint32_t cap = src_plen > 108 ? 108 : src_plen;
                for (uint32_t i = 0; i < cap; ++i) sa[2 + i] = static_cast<uint8_t>(src_path[i]);
                if (cap < 108) sa[2 + cap] = 0;
                if (srclen_va != 0 && ensure_user(me, srclen_va, 4)) {
                    *reinterpret_cast<uint32_t *>(srclen_va) = 2 + cap + 1;
                }
            }
        }
        frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 201 /*listen*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const uint64_t backlog = frame[1];
        if (fd >= kMaxFds) { frame[0] = static_cast<uint64_t>(-9); return; }
        const FdKind k = me->fds[fd].kind;
        const int s = me->fds[fd].sock_idx;
        bool ok = false;
        if (k == FdKind::socket) {
            ok = antenna_tcp_listen(s, static_cast<uint32_t>(backlog));
            // Native-v6 listener: mark its full-address bind entry so a native-v6
            // connect (above) can find it and splice a loopback stream.
            if (me->fds[fd].is_v6) { const int e = v6_entry_for_slot(s); if (e >= 0) { g_v6socks[e].listening = true; ok = true; } }
        }
        else if (k == FdKind::unix_sock) ok = inc_listen(s, static_cast<uint32_t>(backlog));
        else { frame[0] = static_cast<uint64_t>(-9); return; }
        frame[0] = ok ? 0 : static_cast<uint64_t>(-22);
        return;
    }
    case 202 /*accept*/:
    case 242 /*accept4*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const uint64_t sa_va = frame[1];
        const uint64_t len_va = frame[2];
        if (fd >= kMaxFds) { frame[0] = static_cast<uint64_t>(-9); return; }
        const FdKind k = me->fds[fd].kind;
        if (k != FdKind::socket && k != FdKind::unix_sock) {
            frame[0] = static_cast<uint64_t>(-9); return;
        }
        const int s = me->fds[fd].sock_idx;
        // Native-v6 TCP loopback listener: pull a spliced stream from its backlog.
        if (k == FdKind::socket && me->fds[fd].is_v6) {
            const int e = v6_entry_for_slot(s);
            if (e >= 0 && g_v6socks[e].listening) {
                if (g_v6socks[e].nback == 0) {
                    const int idx = esper_running_index();
                    if (idx >= 0 && linux_ipc_park(idx, Esper::IpcWaitKind::AntennaAccept, s, frame) >= 0) return;
                    frame[0] = static_cast<uint64_t>(-11); return; // -EAGAIN
                }
                const int ss = g_v6socks[e].backlog[0];
                for (int q = 0; q + 1 < g_v6socks[e].nback; ++q) g_v6socks[e].backlog[q] = g_v6socks[e].backlog[q + 1];
                g_v6socks[e].nback--;
                int newfd = -1;
                for (uint32_t i = 0; i < kMaxFds; ++i) if (me->fds[i].kind == FdKind::closed) { newfd = static_cast<int>(i); break; }
                if (newfd < 0) { v6stream_close(ss); frame[0] = static_cast<uint64_t>(-24); return; }
                me->fds[newfd] = Fd{};
                me->fds[newfd].kind = FdKind::v6_stream;
                me->fds[newfd].sock_idx = ss;
                me->fds[newfd].is_v6 = true;
                // Peer sockaddr_in6 = the client endpoint's local address.
                if (sa_va != 0 && ensure_user(me, sa_va, 28) && v6stream_valid(ss)) {
                    uint8_t *sa = reinterpret_cast<uint8_t *>(sa_va);
                    const int cp = g_v6streams[ss].peer;
                    for (uint32_t i = 0; i < 28; ++i) sa[i] = 0;
                    sa[0] = 10; sa[1] = 0; // AF_INET6
                    if (cp >= 0 && g_v6streams[cp].used) {
                        sa[2] = static_cast<uint8_t>(g_v6streams[cp].lport >> 8);
                        sa[3] = static_cast<uint8_t>(g_v6streams[cp].lport & 0xff);
                        for (int i = 0; i < 16; ++i) sa[8 + i] = g_v6streams[cp].laddr[i];
                    }
                    if (len_va != 0 && ensure_user(me, len_va, 4)) *reinterpret_cast<uint32_t *>(len_va) = 28;
                }
                frame[0] = static_cast<uint64_t>(newfd);
                return;
            }
        }
        int child = -1;
        uint8_t peer_ip[4] = {};
        uint16_t peer_port = 0;
        char peer_path[108] = {};
        uint32_t peer_plen = 0;
        if (k == FdKind::socket) {
            child = antenna_tcp_try_accept(s, peer_ip, &peer_port);
        } else {
            child = inc_try_accept(s, peer_path, &peer_plen);
        }
        if (child < 0) {
            // Empty queue: park the Esper on the listen socket and let the
            // producer side (deliver_tcp / inc_connect) wake us via
            // linux_ipc_wake when a connection lands.
            const int idx = esper_running_index();
            const auto kind = (k == FdKind::socket)
                                  ? Esper::IpcWaitKind::AntennaAccept
                                  : Esper::IpcWaitKind::ChannelAccept;
            if (idx >= 0 && linux_ipc_park(idx, kind, s, frame) >= 0) {
                return; // resumed when a peer fires the wake; svc re-fires
            }
            frame[0] = static_cast<uint64_t>(-11); // -EAGAIN: nothing to switch to
            return;
        }
        int newfd = -1;
        for (uint32_t i = 0; i < kMaxFds; ++i) {
            if (me->fds[i].kind == FdKind::closed) { newfd = static_cast<int>(i); break; }
        }
        if (newfd < 0) {
            if (k == FdKind::socket) antenna_close(child); else inc_close(child);
            frame[0] = static_cast<uint64_t>(-24); return;
        }
        me->fds[newfd] = Fd{};
        me->fds[newfd].kind = k;
        me->fds[newfd].sock_idx = child;
        // Optional peer sockaddr (sockaddr_in for AF_INET, sockaddr_un for AF_UNIX).
        if (sa_va != 0 && ensure_user(me, sa_va, 110)) {
            uint8_t *sa = reinterpret_cast<uint8_t *>(sa_va);
            if (k == FdKind::socket) {
                sa[0] = 2; sa[1] = 0;
                sa[2] = static_cast<uint8_t>(peer_port >> 8);
                sa[3] = static_cast<uint8_t>(peer_port & 0xff);
                for (uint32_t i = 0; i < 4; ++i) sa[4 + i] = peer_ip[i];
                for (uint32_t i = 0; i < 8; ++i) sa[8 + i] = 0;
                if (len_va != 0 && ensure_user(me, len_va, 4)) {
                    *reinterpret_cast<uint32_t *>(len_va) = 16;
                }
            } else {
                sa[0] = 1; sa[1] = 0; // AF_UNIX
                const uint32_t cap = peer_plen > 108 ? 108 : peer_plen;
                for (uint32_t i = 0; i < cap; ++i) sa[2 + i] = static_cast<uint8_t>(peer_path[i]);
                if (cap < 108) sa[2 + cap] = 0;
                if (len_va != 0 && ensure_user(me, len_va, 4)) {
                    *reinterpret_cast<uint32_t *>(len_va) = 2 + cap + 1;
                }
            }
        }
        frame[0] = static_cast<uint64_t>(newfd);
        return;
    }
    case 19 /*eventfd2*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint32_t initval = static_cast<uint32_t>(frame[0]);
        const uint32_t flags = static_cast<uint32_t>(frame[1]);
        const bool semaphore = (flags & 0x01) != 0; // EFD_SEMAPHORE
        const bool nonblock  = (flags & 0x800) != 0; // EFD_NONBLOCK
        const int eid = eventfd_alloc(initval, semaphore, nonblock);
        if (eid < 0) { frame[0] = static_cast<uint64_t>(-23); return; }
        int newfd = -1;
        for (uint32_t i = 0; i < kMaxFds; ++i) {
            if (me->fds[i].kind == FdKind::closed) { newfd = static_cast<int>(i); break; }
        }
        if (newfd < 0) { eventfd_close(eid); frame[0] = static_cast<uint64_t>(-24); return; }
        me->fds[newfd] = Fd{};
        me->fds[newfd].kind = FdKind::eventfd;
        me->fds[newfd].sock_idx = eid;
        frame[0] = static_cast<uint64_t>(newfd);
        return;
    }
    case 85 /*timerfd_create*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint32_t flags = static_cast<uint32_t>(frame[1]); // arg0=clockid (CNTPCT-based here)
        const int tid = timerfd_alloc((flags & 0x800) != 0 /*TFD_NONBLOCK*/);
        if (tid < 0) { frame[0] = static_cast<uint64_t>(-23); return; }
        int newfd = -1;
        for (uint32_t i = 0; i < kMaxFds; ++i)
            if (me->fds[i].kind == FdKind::closed) { newfd = static_cast<int>(i); break; }
        if (newfd < 0) { timerfd_close(tid); frame[0] = static_cast<uint64_t>(-24); return; }
        me->fds[newfd] = Fd{};
        me->fds[newfd].kind = FdKind::timerfd;
        me->fds[newfd].sock_idx = tid;
        frame[0] = static_cast<uint64_t>(newfd);
        return;
    }
    case 86 /*timerfd_settime*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const uint32_t flags = static_cast<uint32_t>(frame[1]); // TFD_TIMER_ABSTIME=1
        const uint64_t newv = frame[2], oldv = frame[3];
        if (fd >= kMaxFds || me->fds[fd].kind != FdKind::timerfd) { frame[0] = static_cast<uint64_t>(-9); return; }
        TimerFd *t = timerfd_at(me->fds[fd].sock_idx);
        if (t == nullptr || !ensure_user(me, newv, 32)) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int64_t *its = reinterpret_cast<const int64_t *>(newv);
        uint64_t freq = 0; asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
        if (freq == 0) freq = 62500000;
        auto ticks = [&](int64_t s, int64_t ns) -> uint64_t {
            return static_cast<uint64_t>(s) * freq +
                   (static_cast<uint64_t>(ns) * freq) / 1000000000ull;
        };
        if (oldv != 0 && ensure_user(me, oldv, 32))
            for (uint32_t i = 0; i < 4; ++i) reinterpret_cast<int64_t *>(oldv)[i] = 0;
        if (its[2] == 0 && its[3] == 0) { t->expire_cnt = 0; t->interval_cnt = 0; } // disarm
        else {
            const uint64_t vt = ticks(its[2], its[3]);
            t->expire_cnt = (flags & 1) ? vt : (read_cntpct() + vt); // ABSTIME: monotonic CNTPCT
            t->interval_cnt = ticks(its[0], its[1]);
        }
        frame[0] = 0;
        return;
    }
    case 87 /*timerfd_gettime*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0], curv = frame[1];
        if (fd >= kMaxFds || me->fds[fd].kind != FdKind::timerfd) { frame[0] = static_cast<uint64_t>(-9); return; }
        TimerFd *t = timerfd_at(me->fds[fd].sock_idx);
        if (t == nullptr || !ensure_user(me, curv, 32)) { frame[0] = static_cast<uint64_t>(-14); return; }
        uint64_t freq = 0; asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));
        if (freq == 0) freq = 62500000;
        int64_t *its = reinterpret_cast<int64_t *>(curv);
        its[0] = static_cast<int64_t>(t->interval_cnt / freq);
        its[1] = static_cast<int64_t>((t->interval_cnt % freq) * 1000000000ull / freq);
        const uint64_t now = read_cntpct();
        const uint64_t rem = (t->expire_cnt > now) ? (t->expire_cnt - now) : 0;
        its[2] = static_cast<int64_t>(rem / freq);
        its[3] = static_cast<int64_t>((rem % freq) * 1000000000ull / freq);
        frame[0] = 0;
        return;
    }
    case 74 /*signalfd4*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int32_t fd = static_cast<int32_t>(frame[0]);
        const uint64_t mask_va = frame[1];
        const uint32_t flags = static_cast<uint32_t>(frame[3]); // SFD_NONBLOCK=0x800
        uint64_t mask = 0;
        if (mask_va != 0 && ensure_user(me, mask_va, 8))
            mask = *reinterpret_cast<const uint64_t *>(mask_va);
        if (fd >= 0) { // update an existing signalfd's mask
            if (static_cast<uint32_t>(fd) >= kMaxFds || me->fds[fd].kind != FdKind::signalfd) {
                frame[0] = static_cast<uint64_t>(-9); return;
            }
            SignalFd *s = signalfd_at(me->fds[fd].sock_idx);
            if (s == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }
            s->mask = mask;
            frame[0] = static_cast<uint64_t>(fd);
            return;
        }
        const int sid = signalfd_alloc(mask, (flags & 0x800) != 0);
        if (sid < 0) { frame[0] = static_cast<uint64_t>(-23); return; }
        int newfd = -1;
        for (uint32_t i = 0; i < kMaxFds; ++i)
            if (me->fds[i].kind == FdKind::closed) { newfd = static_cast<int>(i); break; }
        if (newfd < 0) { signalfd_close(sid); frame[0] = static_cast<uint64_t>(-24); return; }
        me->fds[newfd] = Fd{};
        me->fds[newfd].kind = FdKind::signalfd;
        me->fds[newfd].sock_idx = sid;
        frame[0] = static_cast<uint64_t>(newfd);
        return;
    }
    case 26 /*inotify_init1*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint32_t flags = static_cast<uint32_t>(frame[0]); // IN_NONBLOCK=0x800
        const int iid = inotify_alloc((flags & 0x800) != 0);
        if (iid < 0) { frame[0] = static_cast<uint64_t>(-24); return; } // -EMFILE
        int newfd = -1;
        for (uint32_t i = 0; i < kMaxFds; ++i)
            if (me->fds[i].kind == FdKind::closed) { newfd = static_cast<int>(i); break; }
        if (newfd < 0) { inotify_close(iid); frame[0] = static_cast<uint64_t>(-24); return; }
        me->fds[newfd] = Fd{};
        me->fds[newfd].kind = FdKind::inotify;
        me->fds[newfd].sock_idx = iid;
        frame[0] = static_cast<uint64_t>(newfd);
        return;
    }
    case 27 /*inotify_add_watch*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const uint64_t path_va = frame[1];
        const uint32_t mask = static_cast<uint32_t>(frame[2]);
        if (fd >= kMaxFds || me->fds[fd].kind != FdKind::inotify) { frame[0] = static_cast<uint64_t>(-9); return; }
        if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        Inotify *in = inotify_at(me->fds[fd].sock_idx);
        if (in == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }
        char abs[kCwdCap];
        if (!resolve_at(me, kAtFdCwd, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return; // -ENOENT
        }
        // The watch stores the path in kInotifyPathCap bytes; reject one that
        // would be truncated rather than silently watching the wrong path (a
        // truncated stored path never matches kazakiri_notify's full dirname, so
        // events would be lost). Mirrors Linux's NAME_MAX/-ENAMETOOLONG.
        uint32_t plen = 0; while (abs[plen] != 0) ++plen;
        if (plen >= kInotifyPathCap) { frame[0] = static_cast<uint64_t>(-36); return; } // -ENAMETOOLONG
        // Linux requires the watched path to exist (-ENOENT otherwise).
        LateranEntry st;
        if (!lateran_is_dir(abs) && !lateran_stat(abs, &st)) {
            frame[0] = static_cast<uint64_t>(-2); return;
        }
        const int wd = inotify_add(in, abs, mask);
        frame[0] = (wd >= 0) ? static_cast<uint64_t>(wd) : static_cast<uint64_t>(-28); // -ENOSPC
        return;
    }
    case 28 /*inotify_rm_watch*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const int wd = static_cast<int>(frame[1]);
        if (fd >= kMaxFds || me->fds[fd].kind != FdKind::inotify) { frame[0] = static_cast<uint64_t>(-9); return; }
        Inotify *in = inotify_at(me->fds[fd].sock_idx);
        if (in == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }
        frame[0] = (inotify_rm(in, wd) == 0) ? 0 : static_cast<uint64_t>(-22); // -EINVAL
        return;
    }
    case 20 /*epoll_create1*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const int eid = epoll_alloc();
        if (eid < 0) { frame[0] = static_cast<uint64_t>(-23); return; }
        int newfd = -1;
        for (uint32_t i = 0; i < kMaxFds; ++i) {
            if (me->fds[i].kind == FdKind::closed) { newfd = static_cast<int>(i); break; }
        }
        if (newfd < 0) { epoll_close(eid); frame[0] = static_cast<uint64_t>(-24); return; }
        me->fds[newfd] = Fd{};
        me->fds[newfd].kind = FdKind::epoll;
        me->fds[newfd].sock_idx = eid;
        frame[0] = static_cast<uint64_t>(newfd);
        return;
    }
    case 21 /*epoll_ctl*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t epfd = frame[0];
        const uint64_t op = frame[1];
        const int32_t target = static_cast<int32_t>(frame[2]);
        const uint64_t ev_va = frame[3];
        if (epfd >= kMaxFds || me->fds[epfd].kind != FdKind::epoll) {
            frame[0] = static_cast<uint64_t>(-9); return;
        }
        Epoll *ep = epoll_at(me->fds[epfd].sock_idx);
        if (ep == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }
        if (op == 1 /*EPOLL_CTL_ADD*/ || op == 3 /*EPOLL_CTL_MOD*/) {
            if (!ensure_user(me, ev_va, 12)) { frame[0] = static_cast<uint64_t>(-14); return; }
            const uint8_t *p = reinterpret_cast<const uint8_t *>(ev_va);
            const uint32_t events = *reinterpret_cast<const uint32_t *>(p);
            const uint64_t data = *reinterpret_cast<const uint64_t *>(p + 4);
            // Find existing slot for target (MOD/dup ADD) or first free.
            int slot = -1;
            for (uint32_t i = 0; i < kEpollMaxRegs; ++i) {
                if (ep->regs[i].fd == target) { slot = static_cast<int>(i); break; }
            }
            if (slot < 0) {
                for (uint32_t i = 0; i < kEpollMaxRegs; ++i) {
                    if (ep->regs[i].fd < 0) { slot = static_cast<int>(i); break; }
                }
            }
            if (slot < 0) { frame[0] = static_cast<uint64_t>(-28); return; } // -ENOSPC
            ep->regs[slot].fd = target;
            ep->regs[slot].events = events;
            ep->regs[slot].data = data;
            frame[0] = 0;
            return;
        }
        if (op == 2 /*EPOLL_CTL_DEL*/) {
            for (uint32_t i = 0; i < kEpollMaxRegs; ++i) {
                if (ep->regs[i].fd == target) { ep->regs[i] = EpollReg{}; break; }
            }
            frame[0] = 0;
            return;
        }
        frame[0] = static_cast<uint64_t>(-22);
        return;
    }
    case 22 /*epoll_pwait*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t epfd = frame[0];
        const uint64_t out_va = frame[1];
        const uint64_t maxev = frame[2];
        const int64_t timeout_ms = static_cast<int64_t>(frame[3]); // -1 = infinite
        if (epfd >= kMaxFds || me->fds[epfd].kind != FdKind::epoll) {
            frame[0] = static_cast<uint64_t>(-9); return;
        }
        Epoll *ep = epoll_at(me->fds[epfd].sock_idx);
        if (ep == nullptr) { frame[0] = static_cast<uint64_t>(-9); return; }
        const int pidx = esper_running_index();
        // epoll_pwait's 5th arg (frame[4]) is a sigmask swapped in for the wait,
        // exactly like ppoll's. Read it ONCE on first entry and cache across
        // park-replays (see the long note on ppoll: re-reading per replay raced
        // SIGCHLD delivery and hung logout).
        uint64_t eff_mask;
        if (me->poll_armed) {
            eff_mask = me->poll_eff_mask;
        } else {
            eff_mask = me->sig_mask;
            if (frame[4] != 0 && ensure_user(me, frame[4], 8))
                eff_mask = *reinterpret_cast<const uint64_t *>(frame[4]);
            me->poll_eff_mask = eff_mask;
        }
        // Cap events written: a huge maxevents would overflow maxev*12 (#3 class).
        const uint64_t evcap = (maxev < kEpollMaxRegs) ? maxev : kEpollMaxRegs;
        for (;;) {
            // Snapshot poll gen BEFORE scanning so a producer that fires in the
            // check-then-park window is caught by poll_gen_changed (lost-wakeup
            // free, mirrors ppoll). timerfd/signalfd are time-/signal-driven and
            // don't bump the gen -- the 100 Hz network_tick EpollWait re-kick is
            // what re-checks them, plus the deadline below bounds the wait.
            const uint32_t gen0 = linux_poll_gen();
            // A signal deliverable under eff_mask interrupts the wait with -EINTR
            // and runs its handler (mirrors ppoll's reaper path).
            {
                const uint64_t deliverable = me->sig_pending & ~eff_mask;
                if (deliverable != 0) {
                    const int sig = __builtin_ctzll(deliverable) + 1;
                    frame[0] = static_cast<uint64_t>(-4); // -EINTR
                    if (linux_deliver_signal(me, sig, frame)) {
                        me->poll_armed = false;
                        return; // handler entered; yields -EINTR via sigreturn
                    }
                    frame[0] = epfd; // delivery failed: restore arg0 for park-replay
                    const uint64_t h = me->sig_handler[sig];
                    if (h == 0 /*SIG_DFL*/ || h == 1 /*SIG_IGN*/)
                        sig_consume_pending(me, sig);
                }
            }
            // Scan registrations through the single readiness source of truth
            // (linux_fd_revents) so timerfd/signalfd/every fd kind are handled
            // identically to poll() -- the old hand-rolled table here silently
            // omitted timerfd, so an epoll on a timerfd never woke.
            uint64_t count = 0;
            if (out_va != 0 && out_va < 0x8000000000ULL &&
                ensure_user(me, out_va, evcap * 12)) {
                uint8_t *out = reinterpret_cast<uint8_t *>(out_va);
                for (uint32_t i = 0; i < kEpollMaxRegs && count < maxev; ++i) {
                    const EpollReg &rg = ep->regs[i];
                    if (rg.fd < 0 || static_cast<uint32_t>(rg.fd) >= kMaxFds) continue;
                    if (me->fds[rg.fd].kind == FdKind::closed) continue;
                    uint32_t re = linux_fd_revents(me, rg.fd);
                    re &= rg.events | 0x18u; // EPOLLERR|EPOLLHUP reported regardless
                    if (re != 0) {
                        *reinterpret_cast<uint32_t *>(out + count * 12) = re;
                        *reinterpret_cast<uint64_t *>(out + count * 12 + 4) = rg.data;
                        ++count;
                    }
                }
            }
            if (count > 0) { me->poll_armed = false; frame[0] = count; return; }
            if (timeout_ms == 0) { me->poll_armed = false; frame[0] = 0; return; }
            // Arm the timeout once; it must survive park-replays (each wake re-runs
            // this syscall from the top). last_order_ticks() is 100 Hz = 10 ms/tick.
            if (!me->poll_armed) {
                me->poll_armed = true;
                me->poll_deadline = (timeout_ms < 0) ? 0 /*infinite*/
                    : (last_order_ticks() + static_cast<uint64_t>(timeout_ms) / 10 + 1);
            }
            if (me->poll_deadline != 0 && last_order_ticks() >= me->poll_deadline) {
                me->poll_armed = false; frame[0] = 0; return; // timed out
            }
            if (pidx < 0) { me->poll_armed = false; frame[0] = 0; return; }
            // Park only if no producer fired since gen0 and no eff_mask-deliverable
            // signal is pending (re-checked atomically under g_esper_lock). The
            // 100 Hz network_tick wildcard EpollWait wake replays us so a timerfd
            // deadline that passes while parked is noticed on the next tick.
            if (ipc_park_unless_ready(pidx, Esper::IpcWaitKind::EpollWait,
                                      static_cast<int>(gen0), frame,
                                      poll_gen_changed, eff_mask)) {
                return; // parked; svc replays the epoll_pwait on wake
            }
            // gen changed in the park window -> re-scan (loop).
        }
    }
    case 199 /*socketpair*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t domain = frame[0];
        const uint64_t type = frame[1] & 0x7f;
        const uint64_t out_va = frame[3];
        if (domain != 1 /*AF_UNIX*/ || type != 1 /*SOCK_STREAM*/) {
            frame[0] = static_cast<uint64_t>(-93); return;
        }
        if (!ensure_user(me, out_va, 8)) { frame[0] = static_cast<uint64_t>(-14); return; }
        int pair[2] = {-1, -1};
        if (!inc_socketpair(pair)) { frame[0] = static_cast<uint64_t>(-23); return; }
        int fd_a = -1, fd_b = -1;
        for (uint32_t i = 0; i < kMaxFds; ++i) {
            if (me->fds[i].kind != FdKind::closed) continue;
            if (fd_a < 0) { fd_a = static_cast<int>(i); continue; }
            fd_b = static_cast<int>(i); break;
        }
        if (fd_a < 0 || fd_b < 0) {
            inc_close(pair[0]); inc_close(pair[1]);
            frame[0] = static_cast<uint64_t>(-24); return;
        }
        me->fds[fd_a] = Fd{}; me->fds[fd_a].kind = FdKind::unix_sock; me->fds[fd_a].sock_idx = pair[0];
        me->fds[fd_b] = Fd{}; me->fds[fd_b].kind = FdKind::unix_sock; me->fds[fd_b].sock_idx = pair[1];
        int32_t *out = reinterpret_cast<int32_t *>(out_va);
        out[0] = fd_a; out[1] = fd_b;
        frame[0] = 0;
        return;
    }
    case 208 /*setsockopt*/:
        // Accept-and-ignore: SO_REUSEADDR / TCP_NODELAY / SO_KEEPALIVE etc.
        // don't change our (single-bind, no-Nagle) behaviour, so silently
        // succeeding is correct for sshd's setup.
        frame[0] = 0;
        return;
    case 209 /*getsockopt*/: {
        // Must WRITE *optval (callers read it). Common: SO_ERROR (level
        // SOL_SOCKET=1, opt=4) after connect -> report 0. SPECIAL CASE:
        // IP_OPTIONS (level IPPROTO_IP=0, opt=4) -- sshd queries this to detect
        // IP source-routing and DISCONNECTS pre-auth if optlen != 0. A normal
        // TCP connection has no IP options, so report zero length.
        const uint64_t level = frame[1];
        const uint64_t optname = frame[2];
        const uint64_t optval_va = frame[3];
        const uint64_t optlen_va = frame[4];
        if (optlen_va == 0 || !ensure_user(me, optlen_va, 4)) { frame[0] = 0; return; }
        if (level == 0 /*IPPROTO_IP*/ && optname == 4 /*IP_OPTIONS*/) {
            *reinterpret_cast<uint32_t *>(optlen_va) = 0; // no IP options present
            frame[0] = 0;
            return;
        }
        if (level == 1 /*SOL_SOCKET*/ && optname == 3 /*SO_TYPE*/) {
            // Report the real socket type (was the 0 catch-all). Libraries that
            // inspect an inherited fd query SO_TYPE to learn if it's a stream or
            // datagram socket. UDP Antennas -> SOCK_DGRAM(2); everything else
            // (TCP + AF_UNIX, both stream) -> SOCK_STREAM(1).
            const uint32_t fd = static_cast<uint32_t>(frame[0]);
            int32_t type = 1; // SOCK_STREAM
            if (fd < kMaxFds && me->fds[fd].kind == FdKind::socket &&
                antenna_is_udp(me->fds[fd].sock_idx)) {
                type = 2; // SOCK_DGRAM
            }
            if (optval_va != 0 && ensure_user(me, optval_va, 4)) {
                *reinterpret_cast<int32_t *>(optval_va) = type;
            }
            *reinterpret_cast<uint32_t *>(optlen_va) = 4;
            frame[0] = 0;
            return;
        }
        uint32_t cap = *reinterpret_cast<uint32_t *>(optlen_va);
        if (cap > 4) cap = 4;
        if (optval_va != 0 && ensure_user(me, optval_va, cap)) {
            for (uint32_t i = 0; i < cap; ++i)
                reinterpret_cast<uint8_t *>(optval_va)[i] = 0;
        }
        *reinterpret_cast<uint32_t *>(optlen_va) = cap;
        frame[0] = 0;
        return;
    }
    case 210 /*shutdown*/:
        frame[0] = 0;
        return;

    // ---- OpenSSH bring-up: SCM_RIGHTS fd passing + sandbox/chroot stubs -----
    // sendmsg/recvmsg parse the kernel's user_msghdr ABI (msg_iovlen and
    // msg_controllen are 8-byte size_t at 0x18/0x28; cmsg_len is 8-byte at
    // off 0, level/type at 8/12, CMSG_DATA at +16). musl's user structs are
    // binary-compatible on little-endian once their pad words are zeroed,
    // which every sender (OpenSSH's mm_send_fd) does via memset. Flags
    // (MSG_NOSIGNAL/MSG_DONTWAIT) don't change our cooperative behaviour.
    case 211 /*sendmsg*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const uint64_t msg_va = frame[1];
        if (fd >= kMaxFds) { frame[0] = static_cast<uint64_t>(-9); return; }
        const FdKind k = me->fds[fd].kind;
        if (k != FdKind::socket && k != FdKind::unix_sock && k != FdKind::netlink) {
            frame[0] = static_cast<uint64_t>(-9); return;
        }
        if (!ensure_user(me, msg_va, 56)) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint8_t *mh = reinterpret_cast<const uint8_t *>(msg_va);
        const uint64_t iov_va  = *reinterpret_cast<const uint64_t *>(mh + 0x10);
        const uint64_t iovlen  = *reinterpret_cast<const uint64_t *>(mh + 0x18);
        const uint64_t ctrl_va = *reinterpret_cast<const uint64_t *>(mh + 0x20);
        const uint64_t ctrllen = *reinterpret_cast<const uint64_t *>(mh + 0x28);

        // Gather the iovec payload into a staging buffer (monitor messages are
        // small; a short write just makes the caller send the rest).
        uint8_t stage[2048];
        uint32_t total = 0;
        if (iov_va != 0 && iovlen > 0 && iovlen <= 1024 && ensure_user(me, iov_va, iovlen * 16)) {
            const uint8_t *iov = reinterpret_cast<const uint8_t *>(iov_va);
            for (uint64_t i = 0; i < iovlen && total < sizeof(stage); ++i) {
                const uint64_t base = *reinterpret_cast<const uint64_t *>(iov + i * 16);
                const uint64_t len  = *reinterpret_cast<const uint64_t *>(iov + i * 16 + 8);
                if (base == 0 || len == 0 || !ensure_user(me, base, len)) continue;
                const uint8_t *src = reinterpret_cast<const uint8_t *>(base);
                for (uint64_t j = 0; j < len && total < sizeof(stage); ++j)
                    stage[total++] = src[j];
            }
        }

        if (k == FdKind::netlink) { // sendmsg of a netlink request -> generate the dump
            frame[0] = static_cast<uint64_t>(netlink_send(me->fds[fd].sock_idx, stage, total));
            return;
        }

        // SCM_RIGHTS control message (AF_UNIX only). Snapshot each named fd,
        // take a backend ref so it survives the sender close()ing it, and queue
        // it on the peer *before* the bytes go out -- cooperative scheduling
        // keeps attach+send atomic, so a receiver that sees the bytes will
        // already find the fds parked.
        if (k == FdKind::unix_sock && ctrl_va != 0 && ctrllen >= 16 &&
            ensure_user(me, ctrl_va, ctrllen)) {
            const uint8_t *cm = reinterpret_cast<const uint8_t *>(ctrl_va);
            const uint64_t cmsg_len  = *reinterpret_cast<const uint64_t *>(cm + 0);
            const int32_t cmsg_level = *reinterpret_cast<const int32_t *>(cm + 8);
            const int32_t cmsg_type  = *reinterpret_cast<const int32_t *>(cm + 12);
            if (cmsg_level == 1 /*SOL_SOCKET*/ && cmsg_type == 1 /*SCM_RIGHTS*/ &&
                cmsg_len >= 16 && cmsg_len <= ctrllen) {
                const uint32_t nfd = static_cast<uint32_t>((cmsg_len - 16) / 4);
                const int32_t *fdarr = reinterpret_cast<const int32_t *>(cm + 16);
                Fd passed[kChannelScmMax];
                uint32_t npass = 0;
                for (uint32_t i = 0; i < nfd && npass < kChannelScmMax; ++i) {
                    const int sfd = fdarr[i];
                    if (sfd < 0 || static_cast<uint32_t>(sfd) >= kMaxFds) continue;
                    if (me->fds[sfd].kind == FdKind::closed) continue;
                    passed[npass] = me->fds[sfd];
                    linux_ref_fd_backend(passed[npass]);
                    ++npass;
                }
                const uint32_t moved = inc_attach_fds(me->fds[fd].sock_idx, passed, npass);
                for (uint32_t i = moved; i < npass; ++i)
                    linux_release_fd_backend(passed[i]); // peer queue full -> undo
            }
        }

        int64_t r = (k == FdKind::unix_sock)
                        ? inc_send(me->fds[fd].sock_idx, stage, total)
                        : antenna_tcp_send(me->fds[fd].sock_idx, stage, total);
        frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 212 /*recvmsg*/: {
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-14); return; }
        const uint64_t fd = frame[0];
        const uint64_t msg_va = frame[1];
        if (fd >= kMaxFds) { frame[0] = static_cast<uint64_t>(-9); return; }
        const FdKind k = me->fds[fd].kind;
        if (k != FdKind::socket && k != FdKind::unix_sock && k != FdKind::netlink) {
            frame[0] = static_cast<uint64_t>(-9); return;
        }
        if (!ensure_user(me, msg_va, 56)) { frame[0] = static_cast<uint64_t>(-14); return; }
        uint8_t *mh = reinterpret_cast<uint8_t *>(msg_va);
        const uint64_t iov_va  = *reinterpret_cast<const uint64_t *>(mh + 0x10);
        const uint64_t iovlen  = *reinterpret_cast<const uint64_t *>(mh + 0x18);
        const uint64_t ctrl_va = *reinterpret_cast<const uint64_t *>(mh + 0x20);
        const uint64_t ctrllen = *reinterpret_cast<const uint64_t *>(mh + 0x28);

        uint64_t cap = 0;
        if (iov_va != 0 && iovlen > 0 && iovlen <= 1024 && ensure_user(me, iov_va, iovlen * 16)) {
            const uint8_t *iov = reinterpret_cast<const uint8_t *>(iov_va);
            for (uint64_t i = 0; i < iovlen; ++i)
                cap += *reinterpret_cast<const uint64_t *>(iov + i * 16 + 8);
        }
        uint8_t stage[2048];
        const uint32_t want = cap > sizeof(stage) ? sizeof(stage)
                                                  : static_cast<uint32_t>(cap);
        if (k == FdKind::netlink) { // recvmsg the generated netlink dump, scattered into the iovec
            const int64_t nr = netlink_recv(me->fds[fd].sock_idx, stage, want);
            uint64_t done = 0;
            if (nr > 0 && iov_va != 0 && ensure_user(me, iov_va, iovlen * 16)) {
                const uint8_t *iov = reinterpret_cast<const uint8_t *>(iov_va);
                for (uint64_t i = 0; i < iovlen && done < static_cast<uint64_t>(nr); ++i) {
                    const uint64_t base = *reinterpret_cast<const uint64_t *>(iov + i * 16);
                    const uint64_t len  = *reinterpret_cast<const uint64_t *>(iov + i * 16 + 8);
                    if (base == 0 || len == 0 || !ensure_user(me, base, len)) continue;
                    uint8_t *dst = reinterpret_cast<uint8_t *>(base);
                    for (uint64_t j = 0; j < len && done < static_cast<uint64_t>(nr); ++j) dst[j] = stage[done++];
                }
            }
            // source address = sockaddr_nl{ nl_family=AF_NETLINK, nl_pid=0 (kernel) }
            const uint64_t name_va = *reinterpret_cast<const uint64_t *>(mh + 0x00);
            const uint32_t namelen = *reinterpret_cast<const uint32_t *>(mh + 0x08);
            if (name_va != 0 && namelen >= 12 && ensure_user(me, name_va, 12)) {
                uint8_t *na = reinterpret_cast<uint8_t *>(name_va);
                na[0] = 16; na[1] = 0;                    // nl_family = AF_NETLINK
                for (int b = 2; b < 12; ++b) na[b] = 0;   // pad + nl_pid + nl_groups = 0
                *reinterpret_cast<uint32_t *>(mh + 0x08) = 12; // msg_namelen
            } else {
                *reinterpret_cast<uint32_t *>(mh + 0x08) = 0;
            }
            *reinterpret_cast<uint64_t *>(mh + 0x28) = 0; // msg_controllen = 0
            *reinterpret_cast<int32_t *>(mh + 0x30) = 0;  // msg_flags = 0
            frame[0] = static_cast<uint64_t>(nr);
            return;
        }
        int64_t r = 0;
        uint8_t udp_src_ip[4] = {}; uint16_t udp_src_port = 0; bool is_udp = false;
        if (want > 0) {
            // Non-blocking recv first; if the ring is empty, PARK (yield to the
            // scheduler) rather than busy-spinning a blocking recv with IRQs
            // masked. On a uniprocessor the peer that fills the ring (e.g. the
            // OpenSSH privsep monitor<->child socketpair) cannot be scheduled
            // while we spin, and the masked timer's frozen tick makes the
            // blocking recv's deadline never expire -> a hard deadlock that
            // also freezes the 100 Hz NIC-drain tick. Mirrors read()'s path.
            const int sidx = me->fds[fd].sock_idx;
            bool peer_gone = false;
            if (k == FdKind::unix_sock) {
                r = inc_try_recv(sidx, stage, want, &peer_gone);
            } else if (antenna_is_udp(sidx)) {
                // ★ UDP: dequeue ONE datagram (non-blocking), capturing the source
                // for msg_name. The old code ran antenna_tcp_try_recv for every
                // AF_INET socket, which returns -EBADF on a UDP socket -- so musl
                // getaddrinfo (which recvmsg's its UDP DNS socket) never got the
                // reply and DNS failed (apt could only reach a raw-IP repo).
                is_udp = true;
                r = antenna_recvfrom(sidx, stage, want, udp_src_ip, &udp_src_port, 0, /*nonblock=*/true);
                if (r == -11) r = 0; // -EAGAIN -> would-block; park below like TCP
            } else {
                r = antenna_tcp_try_recv(sidx, stage, want, &peer_gone);
            }
            if (r == 0 && !peer_gone) {
                const int eidx = esper_running_index();
                const Esper::IpcWaitKind wk = (k == FdKind::unix_sock)
                    ? Esper::IpcWaitKind::ChannelRecv
                    : Esper::IpcWaitKind::AntennaRecv;
                if (eidx >= 0 && linux_ipc_park(eidx, wk, sidx, frame) >= 0) {
                    return; // svc replays recvmsg when the peer wakes us
                }
            }
        }
        if (r < 0) { frame[0] = static_cast<uint64_t>(r); return; }

        // Scatter received bytes back into the iovec.
        uint32_t off = 0;
        if (r > 0 && iov_va != 0) {
            const uint8_t *iov = reinterpret_cast<const uint8_t *>(iov_va);
            for (uint64_t i = 0; i < iovlen && off < static_cast<uint32_t>(r); ++i) {
                const uint64_t base = *reinterpret_cast<const uint64_t *>(iov + i * 16);
                const uint64_t len  = *reinterpret_cast<const uint64_t *>(iov + i * 16 + 8);
                if (base == 0 || len == 0 || !ensure_user(me, base, len)) continue;
                uint8_t *dst = reinterpret_cast<uint8_t *>(base);
                for (uint64_t j = 0; j < len && off < static_cast<uint32_t>(r); ++j)
                    dst[j] = stage[off++];
            }
        }

        // Fill msg_name with the datagram source (UDP) so a caller like musl's
        // getaddrinfo can verify the DNS reply came from the nameserver. msghdr:
        // msg_name ptr @0x00, msg_namelen (u32) @0x08.
        if (is_udp && r > 0) {
            const uint64_t name_va = *reinterpret_cast<const uint64_t *>(mh + 0x00);
            const uint32_t name_cap = *reinterpret_cast<const uint32_t *>(mh + 0x08);
            if (name_va != 0 && name_cap >= 16 && ensure_user(me, name_va, 16)) {
                uint8_t *na = reinterpret_cast<uint8_t *>(name_va);
                na[0] = 2; na[1] = 0; // AF_INET
                na[2] = static_cast<uint8_t>(udp_src_port >> 8);
                na[3] = static_cast<uint8_t>(udp_src_port & 0xff);
                for (uint32_t i = 0; i < 4; ++i) na[4 + i] = udp_src_ip[i];
                for (uint32_t i = 0; i < 8; ++i) na[8 + i] = 0;
                *reinterpret_cast<uint32_t *>(mh + 0x08) = 16; // msg_namelen
            }
        }

        // Deliver in-flight SCM_RIGHTS fds: move them out of the channel, install
        // each into our fd table (ownership transfers, no extra ref), and write
        // the new fd numbers + a SCM_RIGHTS cmsg header back to msg_control.
        uint64_t out_ctrllen = 0;
        if (k == FdKind::unix_sock && ctrl_va != 0 && ctrllen >= 16 &&
            ensure_user(me, ctrl_va, ctrllen)) {
            uint32_t room = static_cast<uint32_t>((ctrllen - 16) / 4);
            if (room > kChannelScmMax) room = kChannelScmMax;
            Fd got[kChannelScmMax];
            const uint32_t ngot = inc_take_fds(me->fds[fd].sock_idx, got, room);
            if (ngot > 0) {
                uint8_t *cm = reinterpret_cast<uint8_t *>(ctrl_va);
                int32_t *fdarr = reinterpret_cast<int32_t *>(cm + 16);
                uint32_t installed = 0;
                for (uint32_t i = 0; i < ngot; ++i) {
                    const int nfd = linux_install_fd(me, got[i]);
                    if (nfd < 0) { linux_release_fd_backend(got[i]); continue; }
                    fdarr[installed++] = nfd;
                }
                if (installed > 0) {
                    const uint64_t clen = 16 + static_cast<uint64_t>(installed) * 4;
                    *reinterpret_cast<uint64_t *>(cm + 0) = clen;  // cmsg_len = CMSG_LEN
                    *reinterpret_cast<int32_t *>(cm + 8)  = 1;     // SOL_SOCKET
                    *reinterpret_cast<int32_t *>(cm + 12) = 1;     // SCM_RIGHTS
                    // msg_controllen must be CMSG_SPACE (header + 8-aligned data),
                    // NOT CMSG_LEN. OpenSSH mm_receive_fd checks it == CMSG_SPACE
                    // exactly; returning CMSG_LEN (20 for 1 fd) made it reject the
                    // pty fd with "receive fds failed". CMSG_SPACE(n*4)=16+align8(n*4).
                    out_ctrllen = 16 + ((static_cast<uint64_t>(installed) * 4 + 7) & ~uint64_t(7));
                }
            }
        }
        *reinterpret_cast<uint64_t *>(mh + 0x28) = out_ctrllen; // msg_controllen
        *reinterpret_cast<uint32_t *>(mh + 0x30) = 0;           // msg_flags
        frame[0] = static_cast<uint64_t>(r);
        return;
    }
    case 167 /*prctl*/: {
        // No capabilities/dumpable/seccomp enforcement, but sshd sets these at
        // startup and treats failure as fatal. Honour PR_SET_NAME (so `ps`
        // reflects it); accept everything else silently. PR_SET_SECCOMP(22)
        // would arrive here too -- we have no seccomp, so OpenSSH must be built
        // with the rlimit sandbox; accepting keeps the rlimit path's prctls
        // (DUMPABLE/KEEPCAPS/NO_NEW_PRIVS) from aborting it.
        // Capability bounding/ambient ops (libcap/runc/setpriv). Stored only --
        // no privilege enforcement off these bits, so they grant nothing.
        if (me != nullptr && frame[0] == 23 /*PR_CAPBSET_READ*/) {
            const uint64_t cap = frame[1];
            frame[0] = (cap < 64 && (me->cap_bnd & (1ull << cap))) ? 1 : 0;
            return;
        }
        if (me != nullptr && frame[0] == 24 /*PR_CAPBSET_DROP*/) {
            const uint64_t cap = frame[1];
            if (cap < 64) me->cap_bnd &= ~(1ull << cap);
            frame[0] = 0;
            return;
        }
        if (me != nullptr && frame[0] == 47 /*PR_CAP_AMBIENT*/) {
            const uint64_t op = frame[1], cap = frame[2];
            if (op == 1 /*IS_SET*/) { frame[0] = (cap < 64 && (me->cap_amb & (1ull << cap))) ? 1 : 0; return; }
            if (op == 2 /*RAISE*/ && cap < 64) me->cap_amb |= (1ull << cap);
            else if (op == 3 /*LOWER*/ && cap < 64) me->cap_amb &= ~(1ull << cap);
            else if (op == 4 /*CLEAR_ALL*/) me->cap_amb = 0;
            frame[0] = 0;
            return;
        }
        if (frame[0] == 0x49445843u /*PR_INDEX_SET_CPUS ('IDXC')*/) {
            // Index-private: cap the number of cores that schedule EL0. The apt
            // wrapper drops this to 1 around a real-mirror download and restores
            // it after: a large multi-process download at smp>1 intermittently
            // trips the deep-SMP "zeroed-context ELR=0" residual (all tractable
            // code-causes are fixed; it is HVF-level / smp=1 is 100% stable), and
            // apt is download-bound not CPU-bound, so single-core costs ~nothing.
            esper_set_online_cpus(static_cast<uint32_t>(frame[1]));
            frame[0] = 0;
            return;
        }
        if (frame[0] == 0x49445856u /*PR_INDEX_VETH ('IDXV')*/ && me != nullptr) {
            // Index-private veth control primitive (the netlink RTM_NEWLINK front-
            // end is a later increment). Called by a process in a fresh CLONE_NEWNET
            // ns: create a veth pair with one end in net_ns 0 (host_ip = arg1) and
            // the other in THIS caller's ns (child_ip = arg2). IPs are packed
            // (a<<24|b<<16|c<<8|d). Enables cross-namespace connectivity between the
            // caller's container and the host netns.
            const uint32_t hu = static_cast<uint32_t>(frame[1]);
            const uint32_t cu = static_cast<uint32_t>(frame[2]);
            const uint8_t host_ip[4] = {static_cast<uint8_t>(hu >> 24), static_cast<uint8_t>(hu >> 16),
                                        static_cast<uint8_t>(hu >> 8), static_cast<uint8_t>(hu)};
            const uint8_t child_ip[4] = {static_cast<uint8_t>(cu >> 24), static_cast<uint8_t>(cu >> 16),
                                         static_cast<uint8_t>(cu >> 8), static_cast<uint8_t>(cu)};
            frame[0] = antenna_veth_connect(host_ip, me->net_ns, child_ip) ? 0
                       : static_cast<uint64_t>(-1);
            return;
        }
        if (frame[0] == 15 /*PR_SET_NAME*/ && me != nullptr) {
            const uint64_t va = frame[1];
            // PR_SET_NAME's buffer is TASK_COMM_LEN (16) bytes; we validate and
            // read at most that many. me->name is wider (24), so the loop bound
            // must be the VALIDATED 16 -- not sizeof(me->name)-1 (=23), which would
            // read up to 7 bytes past the ensure_user'd region for a name with no
            // NUL in the first 16 bytes (EL1 fault / same-process info leak).
            constexpr uint32_t kTaskCommLen = 16;
            if (ensure_user(me, va, kTaskCommLen)) {
                const char *src = reinterpret_cast<const char *>(va);
                uint32_t i = 0;
                for (; i < kTaskCommLen - 1 && i < sizeof(me->name) - 1 && src[i]; ++i)
                    me->name[i] = src[i];
                me->name[i] = 0;
            }
        }
        if (frame[0] == 16 /*PR_GET_NAME*/ && me != nullptr) {
            // Copy the comm name back (Linux writes a full TASK_COMM_LEN=16-byte,
            // NUL-padded buffer). Was unimplemented -> the caller's buffer stayed
            // whatever it was (PR_GET_NAME after PR_SET_NAME read back empty).
            const uint64_t va = frame[1];
            constexpr uint32_t kTaskCommLen = 16;
            if (ensure_user(me, va, kTaskCommLen)) {
                char *dst = reinterpret_cast<char *>(va);
                uint32_t i = 0;
                for (; i < kTaskCommLen - 1 && me->name[i]; ++i) dst[i] = me->name[i];
                for (; i < kTaskCommLen; ++i) dst[i] = 0; // NUL-pad the full 16
            }
        }
        frame[0] = 0;
        return;
    }
    case 41 /*pivot_root*/: {
        // pivot_root(new_root, put_old): make new_root the process's root. Minimal
        // mount-ns version -- equivalent to chroot(new_root); the put_old move
        // (relocating the old root under put_old) isn't modelled. runc/lxc call
        // this after assembling the container rootfs in a private mount namespace.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-1); return; }
        if (me->euid != 0) { frame[0] = static_cast<uint64_t>(-1); return; } // -EPERM
        const uint64_t path_va = frame[0]; // new_root
        if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        char abs[kCwdCap];
        if (!resolve_path(me, nullptr, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return; // -ENOENT
        }
        if (!lateran_is_dir(abs)) { frame[0] = static_cast<uint64_t>(-20); return; } // -ENOTDIR
        uint32_t i = 0;
        for (; i + 1 < kCwdCap && abs[i] != 0; ++i) me->root_dir[i] = abs[i];
        me->root_dir[i] = 0;
        uint32_t d = 0;
        for (uint32_t k = 0; abs[k] != 0; ++k)
            if (abs[k] == '/' && abs[k + 1] != 0 && abs[k + 1] != '/') ++d;
        me->root_depth = d;
        for (i = 0; i + 1 < kCwdCap && abs[i] != 0; ++i) me->cwd[i] = abs[i];
        me->cwd[i] = 0;
        frame[0] = 0;
        return;
    }
    case 51 /*chroot*/: {
        // Real chroot: confine this process (and its fork/exec descendants) to a
        // subtree. Used both by sshd's privsep child (-> /var/empty) and by the
        // isolated package environment (`chroot /apt-debian apt ...`) so apt/dpkg
        // can't touch the base system. resolve_path resolves UNDER the current
        // root (nested chroot composes), prefixes every absolute path with the
        // new root, and floors ".." at the root so the jail can't be escaped.
        if (me == nullptr) { frame[0] = static_cast<uint64_t>(-1); return; } // -EPERM
        // CAP_SYS_CHROOT(18): chroot needs root AND the capability. cap_eff defaults
        // ~0 so sshd-privsep / `chroot /apt-debian` work; a root process that dropped
        // CAP_SYS_CHROOT is now actually denied (was euid-only before).
        if (me->euid != 0 || !(me->cap_eff & (1ull << 18))) { frame[0] = static_cast<uint64_t>(-1); return; } // -EPERM
        const uint64_t path_va = frame[0];
        if (!ensure_user(me, path_va, 1)) { frame[0] = static_cast<uint64_t>(-14); return; }
        char abs[kCwdCap]; // REAL path (already includes any current root)
        if (!resolve_path(me, nullptr, reinterpret_cast<const char *>(path_va), abs, kCwdCap)) {
            frame[0] = static_cast<uint64_t>(-2); return; // -ENOENT
        }
        const bool to_root = (abs[0] == '/' && abs[1] == 0);
        if (!to_root && !lateran_is_dir(abs)) { frame[0] = static_cast<uint64_t>(-20); return; } // -ENOTDIR
        if (to_root) {
            me->root_dir[0] = 0; me->root_depth = 0;       // leave the jail
            me->cwd[0] = '/'; me->cwd[1] = 0;
        } else {
            uint32_t i = 0;
            for (; i + 1 < kCwdCap && abs[i] != 0; ++i) me->root_dir[i] = abs[i];
            me->root_dir[i] = 0;
            uint32_t d = 0; // component count of the new root (the ".." floor)
            for (uint32_t k = 0; abs[k] != 0; ++k) {
                if (abs[k] == '/' && abs[k + 1] != 0 && abs[k + 1] != '/') ++d;
            }
            me->root_depth = d;
            // New root becomes cwd (stored REAL == root_dir); getcwd reports "/".
            for (i = 0; i + 1 < kCwdCap && abs[i] != 0; ++i) me->cwd[i] = abs[i];
            me->cwd[i] = 0;
        }
        frame[0] = 0;
        return;
    }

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

} // namespace index
