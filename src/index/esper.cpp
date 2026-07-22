#include "index/esper.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/artificial_heaven.hpp"
#include "index/fortis931.hpp" // fortis931_itimer_tick_locked (setitimer -> SIGALRM)
#include "index/imaginary_number_district.hpp"
#include "index/linux_abi.hpp" // linux_deliver_signal_locked (SIGCHLD on child exit)
#include "index/last_order.hpp" // last_order_ticks (cgroup cpu.max period accounting)

namespace index {

// Scheduler-wide spinlock. Protects the per-Esper state-transition + the
// g_running array against concurrent picks on different CPUs. Equivalent to
// Linux's per-rq spinlock collapsed to a single global one (fine here --
// kMaxEspers = 16 keeps contention low and lookups O(N)). Exported via the
// header so callers that need a wider critical section (futex value-check +
// queue-insert, signal delivery + frame rewrite, address-space refcount)
// can hold it across additional writes.
AntiSkill g_esper_lock;

namespace {

Esper g_espers[kMaxEspers];
uint32_t g_next_pid = 1;
// Per-CPU "currently running" Esper, indexed by arch::this_cpu_id(). Mirrors
// Linux's per-CPU `current` (or `cpu_rq(cpu)->curr`): each CPU owns one slot
// and only writes its own. Cross-CPU reads (e.g. esper_pick_ready checking
// "is this Esper already running somewhere?") need the scheduler spinlock.
// Initialised to -1 (= no Esper running) because the slot 0 is a valid
// Esper index, not a sentinel.
int g_running[kMaxCpus] = {-1, -1, -1, -1, -1, -1, -1, -1};
// [HWEXEC] The HARDWARE truth: which Esper each CPU is *actually executing* now.
// Unlike g_running (the scheduler's claim, which group-exit/park clear EARLY --
// before the core reschedules off it), this is set when a core truly resumes an
// Esper to EL0 and cleared only when it truly leaves (leave_user). It stops
// esper_create from recycling a slot a core is still running -- the smp=8 root
// (GEV timeline: pid17's slot reused as pid18 while cpu4 still ran pid17 -> cpu4
// runs pid18's mm against pid17's loaded TTBR0 -> FAULTLOOP). gev_log proved it.
int g_cpu_active_esper[kMaxCpus] = {-1, -1, -1, -1, -1, -1, -1, -1};

// Number of online CPUs participating in EL0 scheduling (set by
// misaka_network once secondaries are up). 1 until then.
uint32_t g_online_cpus = 1;
// Reschedule-IPI hook (misaka_network_kick_cpu): wakes a secondary CPU from
// WFI so it re-checks for runnable Espers. Null until registered.
void (*g_kick_cpu)(uint32_t cpu) = nullptr;

void copy_name(char *dst, const char *src) {
    uint32_t i = 0;
    for (; src[i] && i + 1 < sizeof(Esper::name); ++i) {
        dst[i] = src[i];
    }
    dst[i] = 0;
}

const char *state_name(EsperState s) {
    switch (s) {
    case EsperState::ready:
        return "ready";
    case EsperState::running:
        return "running";
    case EsperState::waiting:
        return "waiting";
    case EsperState::exited:
        return "exited";
    case EsperState::faulted:
        return "faulted";
    case EsperState::free:
        return "free";
    }
    return "?";
}

} // namespace

// [HWEXEC] A slot is "in use" if ANY CPU still references it -- the scheduler
// claim (g_running, set at pick) OR the hardware-execution truth
// (g_cpu_active_esper, set at the actual eret, cleared only at leave_user).
// g_running can be left STALE: when a thread is group-exited/reaped on core F,
// clear_running_slot only clears core F's own slot, so a sibling still executing
// on core X keeps g_running[X] pointing at it until X reschedules. Reusing such a
// slot (free OR exited) hands the new program a new mm while core X runs the old
// one on the old TTBR0 -> the smp=8 FAULTLOOP (GEV-confirmed: pid17's slot reused
// as pid18 while a core still ran pid17). MUST gate BOTH the free-slot AND the
// recycle loop -- a reaped (state=free) slot still held by a stale g_running was
// the hole the recycle-only gate missed.
static bool slot_in_use_locked(uint32_t i) {
    for (uint32_t c = 0; c < kMaxCpus; ++c) {
        if (g_running[c] == static_cast<int>(i) ||
            g_cpu_active_esper[c] == static_cast<int>(i)) {
            return true;
        }
    }
    return false;
}

// [SkillOut] Exported form for fortis931's fatal-kill capture gate: the
// victim's mm may be stripped ONLY while no CPU references it (no scheduler
// claim, no hardware-execution truth) -- a referenced victim may be mid-EL1-
// syscall dereferencing its own e->mm, ghost-executing at EL0 until its
// core's next tick, or sitting in a claim-to-resume window; pulling the mm
// in any of those states is a UAF/null-deref. Deferred victims are reclaimed
// by the skill_out sweep once their references drain. Caller holds
// g_esper_lock.
bool esper_slot_in_use_locked(int idx) {
    return idx >= 0 && static_cast<uint32_t>(idx) < kMaxEspers &&
           slot_in_use_locked(static_cast<uint32_t>(idx));
}

// Count live (ready/running/waiting) processes owned by `uid` -- for RLIMIT_NPROC
// enforcement on fork/clone (fork-bomb containment + multi-user fairness so one
// uid can't grab the whole Esper pool).
uint32_t esper_count_uid(uint32_t uid) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    uint32_t n = 0;
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        const EsperState s = g_espers[i].state;
        if ((s == EsperState::ready || s == EsperState::running ||
             s == EsperState::waiting) && g_espers[i].uid == uid) {
            ++n;
        }
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return n;
}

// ---- cgroup v2 (pids controller) ------------------------------------------
namespace {
struct Cgroup {
    char path[128];
    int pids_max;
    int64_t memory_max;
    uint64_t memory_pages;
    // cpu controller (cpu.max): quota_ticks of CPU per period_ticks (100 Hz ticks,
    // 10 ms each). quota < 0 == "max" (unlimited). used_ticks accumulates within the
    // current period, which resets when last_order_ticks advances >= period_ticks
    // past period_start. See cgroup_cpu_throttled_locked.
    int64_t cpu_quota_ticks;
    int64_t cpu_period_ticks;
    uint64_t cpu_used_ticks;
    uint64_t cpu_period_start;
    // io controller (io.max): rbps/wbps in bytes per second (<0 == "max"). Bytes
    // read/written through a FILE fd are charged per 100 ms period (10 ticks); once
    // over budget the pick scans skip the task (same throttle as cpu.max), so an
    // over-io-budget task is descheduled and cannot issue more io -- io.max enforced
    // under contention. Distinct from cpu.max: a low-CPU / high-io task trips this
    // but not the cpu quota.
    int64_t io_rbps;
    int64_t io_wbps;
    uint64_t io_rbytes_used;
    uint64_t io_wbytes_used;
    uint64_t io_period_start;
    bool used;
};
Cgroup g_cgroups[32] = {};
constexpr uint64_t kCgPageSize = 4096;
bool cg_path_eq(const char *a, const char *b) {
    for (uint32_t i = 0; i < 128; ++i) { if (a[i] != b[i]) return false; if (a[i] == 0) return true; }
    return true;
}
} // namespace

int cgroup_find_or_create(const char *path) {
    if (path == nullptr) return -1;
    int freeslot = -1;
    for (int i = 0; i < 32; ++i) {
        if (g_cgroups[i].used) { if (cg_path_eq(g_cgroups[i].path, path)) return i; }
        else if (freeslot < 0) freeslot = i;
    }
    if (freeslot < 0) return -1;
    Cgroup &c = g_cgroups[freeslot];
    c.used = true;
    c.pids_max = -1; // "max" until set
    c.memory_max = -1;
    c.memory_pages = 0;
    c.cpu_quota_ticks = -1;   // no cpu.max -> unlimited (never throttled)
    c.cpu_period_ticks = 10;  // default 100 ms period at 100 Hz
    c.cpu_used_ticks = 0;
    c.cpu_period_start = 0;
    c.io_rbps = -1;           // no io.max -> unlimited
    c.io_wbps = -1;
    c.io_rbytes_used = 0;
    c.io_wbytes_used = 0;
    c.io_period_start = 0;
    uint32_t i = 0; for (; path[i] && i < 127; ++i) c.path[i] = path[i]; c.path[i] = 0;
    return freeslot;
}
void cgroup_set_memory_max(int idx, int64_t max) {
    if (idx >= 0 && idx < 32 && g_cgroups[idx].used) g_cgroups[idx].memory_max = max;
}
// cpu controller (cpu.max = "$QUOTA $PERIOD" in microseconds). quota < 0 == "max".
// Converts to 100 Hz ticks (10 ms each, min 1). All later reads/writes of the
// used/period fields happen under g_esper_lock (charge from the preempt path,
// throttle-check from the pick scans), so this rare config write needs no lock --
// same as cgroup_set_pids_max / _memory_max.
void cgroup_set_cpu_max(int idx, int64_t quota_us, int64_t period_us) {
    if (idx < 0 || idx >= 32 || !g_cgroups[idx].used) return;
    Cgroup &c = g_cgroups[idx];
    if (quota_us < 0) { c.cpu_quota_ticks = -1; return; } // "max" -> unlimited
    int64_t qt = quota_us / 10000; if (qt < 1) qt = 1;
    int64_t pt = period_us / 10000; if (pt < 1) pt = 1;
    c.cpu_quota_ticks = qt;
    c.cpu_period_ticks = pt;
    c.cpu_used_ticks = 0;
    c.cpu_period_start = last_order_ticks();
}
// Reset the period window if it has fully elapsed (lazy; caller holds g_esper_lock).
static void cg_cpu_reset_if_elapsed(Cgroup &c, uint64_t now) {
    if (now - c.cpu_period_start >= static_cast<uint64_t>(c.cpu_period_ticks)) {
        c.cpu_period_start = now;
        c.cpu_used_ticks = 0;
    }
}
// Charge one 100 Hz tick of CPU to e's cgroup (called for the running Esper from
// the preempt path). No-op for a process outside a cpu.max-limited cgroup, so the
// existing all-unlimited workload is byte-identical. Caller holds g_esper_lock.
void cgroup_charge_cpu_tick_locked(Esper *e) {
    if (e == nullptr || e->cgroup_id < 0 || e->cgroup_id >= 32) return;
    Cgroup &c = g_cgroups[e->cgroup_id];
    if (!c.used || c.cpu_quota_ticks < 0) return; // unlimited -> no accounting
    cg_cpu_reset_if_elapsed(c, last_order_ticks());
    c.cpu_used_ticks++;
}
// Has e's cgroup used up its cpu.max quota for the current period? The pick scans
// skip a throttled Esper, so a competing (unlimited) task gets the CPU it can't --
// i.e. cpu.max is enforced UNDER CONTENTION. Against an otherwise-idle core a sole
// throttled task still runs (no park-and-rewake yet). Returns false for any process
// outside a cpu.max cgroup, keeping the pick byte-identical for them. Caller holds
// g_esper_lock.
bool cgroup_cpu_throttled_locked(Esper *e) {
    if (e == nullptr || e->cgroup_id < 0 || e->cgroup_id >= 32) return false;
    Cgroup &c = g_cgroups[e->cgroup_id];
    if (!c.used || c.cpu_quota_ticks < 0) return false; // unlimited -> never
    cg_cpu_reset_if_elapsed(c, last_order_ticks());
    return c.cpu_used_ticks >= static_cast<uint64_t>(c.cpu_quota_ticks);
}
// io controller (io.max = rbps/wbps bytes per second; <0 == "max"). Enforced by the
// same scheduler skip as cpu.max: bytes moved through a FILE fd are charged per
// 100 ms period, and once a cgroup is over its read OR write budget the pick scans
// skip its tasks -- so an over-budget task is descheduled and cannot issue more io.
constexpr uint64_t kIoPeriodTicks = 10; // 100 ms at 100 Hz
void cgroup_set_io_max(int idx, int64_t rbps, int64_t wbps) {
    if (idx < 0 || idx >= 32 || !g_cgroups[idx].used) return;
    Cgroup &c = g_cgroups[idx];
    c.io_rbps = rbps; // <0 keeps that direction unlimited
    c.io_wbps = wbps;
    c.io_rbytes_used = 0;
    c.io_wbytes_used = 0;
    c.io_period_start = last_order_ticks();
}
static void cg_io_reset_if_elapsed(Cgroup &c, uint64_t now) {
    if (now - c.io_period_start >= kIoPeriodTicks) {
        c.io_period_start = now;
        c.io_rbytes_used = 0;
        c.io_wbytes_used = 0;
    }
}
// Charge `bytes` of file io to e's cgroup. Unconstrained cgroups take NO lock and
// return immediately (the apt / normal-file-io path is byte-identical); only an
// io.max-limited cgroup acquires g_esper_lock to update its per-period counter.
void cgroup_io_charge(Esper *e, uint64_t bytes, bool is_write) {
    if (e == nullptr || e->cgroup_id < 0 || e->cgroup_id >= 32 || bytes == 0) return;
    Cgroup &c = g_cgroups[e->cgroup_id];
    if (!c.used || (is_write ? c.io_wbps : c.io_rbps) < 0) return; // this direction unlimited
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    cg_io_reset_if_elapsed(c, last_order_ticks());
    if (is_write) c.io_wbytes_used += bytes; else c.io_rbytes_used += bytes;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}
// Is e's cgroup over its io.max read OR write budget this period? Budget = bytes/sec
// scaled to the 100 ms period. Returns false for any process outside an io.max
// cgroup (pick stays byte-identical for them). Caller holds g_esper_lock.
bool cgroup_io_throttled_locked(Esper *e) {
    if (e == nullptr || e->cgroup_id < 0 || e->cgroup_id >= 32) return false;
    Cgroup &c = g_cgroups[e->cgroup_id];
    if (!c.used || (c.io_rbps < 0 && c.io_wbps < 0)) return false; // both unlimited
    cg_io_reset_if_elapsed(c, last_order_ticks());
    // Per-period budget = bytes/sec / (periods per second). 100 Hz / kIoPeriodTicks
    // ticks-per-period = 10 periods/sec, so budget = bytes/sec / 10.
    const uint64_t periods_per_sec = 100 / kIoPeriodTicks;
    if (c.io_rbps >= 0 && c.io_rbytes_used >= static_cast<uint64_t>(c.io_rbps) / periods_per_sec)
        return true;
    if (c.io_wbps >= 0 && c.io_wbytes_used >= static_cast<uint64_t>(c.io_wbps) / periods_per_sec)
        return true;
    return false;
}
// HARD cap (against an idle core): if e is over its cpu.max OR io.max budget this
// period, return the cntpct at which it should be re-admitted (now + one full
// controller period, so the period is guaranteed reset by then); else 0. The IRQ
// tick uses this to PARK an over-budget task -- like a nanosleep -- so the core
// idles even with no competitor, turning the contention-only throttle into a real
// ceiling. Takes g_esper_lock itself (only ever reached for a task in a cpu.max/
// io.max cgroup; every other task returns 0 before the lock, staying byte-identical).
uint64_t cgroup_hardcap_park_deadline(Esper *e, uint64_t now_cntpct, uint64_t cntfrq) {
    if (e == nullptr || e->cgroup_id < 0 || e->cgroup_id >= 32 || cntfrq == 0) return 0;
    {
        // Cheap unlocked pre-check: skip the lock entirely for the common case of a
        // task with neither controller limited (the whole normal workload).
        Cgroup &c = g_cgroups[e->cgroup_id];
        if (!c.used || (c.cpu_quota_ticks < 0 && c.io_rbps < 0 && c.io_wbps < 0)) return 0;
    }
    uint64_t period_ticks = 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Cgroup &c = g_cgroups[e->cgroup_id];
    if (c.used) {
        if (cgroup_cpu_throttled_locked(e)) period_ticks = static_cast<uint64_t>(c.cpu_period_ticks);
        if (cgroup_io_throttled_locked(e)) {
            if (period_ticks == 0 || kIoPeriodTicks < period_ticks) period_ticks = kIoPeriodTicks;
        }
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (period_ticks == 0) return 0; // within budget -> no park
    const uint64_t deadline = now_cntpct + period_ticks * (cntfrq / 100);
    return deadline == 0 ? 1 : deadline; // 0 is the "no park" sentinel; never collide
}
// The sysfs path of a cgroup by index ("/sys/fs/cgroup/..."); "/" for none.
// Backs /proc/<pid>/cgroup.
const char *cgroup_path_for(int idx) {
    if (idx < 0 || idx >= 32 || !g_cgroups[idx].used) return "/";
    return g_cgroups[idx].path;
}
// Charge one page to e's cgroup. Returns false (deny the fault) if it would exceed
// memory.max. No-op + allow for processes outside a memory-limited cgroup.
bool cgroup_charge_page(Esper *e) {
    if (e == nullptr || e->cgroup_id < 0 || e->cgroup_id >= 32) return true;
    Cgroup &c = g_cgroups[e->cgroup_id];
    if (!c.used || c.memory_max < 0) return true; // unlimited
    if ((c.memory_pages + 1) * kCgPageSize > static_cast<uint64_t>(c.memory_max)) return false;
    c.memory_pages++;
    e->cg_charged_pages++;
    return true;
}
// True if e's cgroup is at/over memory.max (the next page charge would be denied).
// The fault handler uses this to distinguish a memory.max OOM from a real fault.
bool cgroup_at_limit(Esper *e) {
    if (e == nullptr || e->cgroup_id < 0 || e->cgroup_id >= 32) return false;
    Cgroup &c = g_cgroups[e->cgroup_id];
    if (!c.used || c.memory_max < 0) return false;
    return (c.memory_pages + 1) * kCgPageSize > static_cast<uint64_t>(c.memory_max);
}
// Release e's memory charge (on exit). Subtracts only what e actually charged.
void cgroup_uncharge(Esper *e) {
    if (e == nullptr || e->cgroup_id < 0 || e->cgroup_id >= 32 || e->cg_charged_pages == 0) return;
    Cgroup &c = g_cgroups[e->cgroup_id];
    if (c.used) c.memory_pages = (c.memory_pages >= e->cg_charged_pages) ? c.memory_pages - e->cg_charged_pages : 0;
    e->cg_charged_pages = 0;
}
void cgroup_set_pids_max(int idx, int max) {
    if (idx >= 0 && idx < 32 && g_cgroups[idx].used) g_cgroups[idx].pids_max = max;
}
void cgroup_assign_pid(uint32_t pid, int idx) {
    if (idx < 0 || idx >= 32) return;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        if (g_espers[i].pid == pid && g_espers[i].state != EsperState::free) {
            g_espers[i].cgroup_id = idx; break;
        }
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}
uint32_t cgroup_count(int idx) {
    if (idx < 0 || idx >= 32) return 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    uint32_t n = 0;
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        const EsperState s = g_espers[i].state;
        if (g_espers[i].cgroup_id == idx &&
            (s == EsperState::ready || s == EsperState::running || s == EsperState::waiting)) ++n;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return n;
}
bool cgroup_can_fork(const Esper *p) {
    if (p == nullptr || p->cgroup_id < 0 || p->cgroup_id >= 32) return true;
    const int max = g_cgroups[p->cgroup_id].pids_max;
    if (max < 0) return true; // unlimited
    return static_cast<int>(cgroup_count(p->cgroup_id)) < max;
}

int esper_create(const char *name) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    // [SkillOut] Both scans also skip a dead slot that still OWNS its address
    // space (mm != nullptr): that is a signal-killed corpse whose strip was
    // deferred (it was still referenced by a core at kill time) and which the
    // sweep has not yet reclaimed. Recycling it here would `e = Esper{}` the
    // mm pointer away before the sweep captures it -- leaking the whole
    // PersonalReality forever. The sweep nulls mm within a few ticks, after
    // which the slot is allocatable as before. (Voluntary exits null mm in
    // their own exit path, so ordinary zombies/free slots are unaffected.)
    int slot = -1;
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        if (g_espers[i].state == EsperState::free && !slot_in_use_locked(i) &&
            g_espers[i].mm == nullptr) {
            slot = static_cast<int>(i);
            break;
        }
    }
    if (slot < 0) {
        // Recycle the lowest-pid finished process (gated the same way).
        for (uint32_t i = 0; i < kMaxEspers; ++i) {
            if (g_espers[i].state == EsperState::exited ||
                g_espers[i].state == EsperState::faulted) {
                if (slot_in_use_locked(i) || g_espers[i].mm != nullptr) continue;
                if (slot < 0 || g_espers[i].pid < g_espers[slot].pid) {
                    slot = static_cast<int>(i);
                }
            }
        }
    }
    if (slot < 0) {
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        return -1;
    }

    Esper &e = g_espers[slot];
    e = Esper{};
    e.pid = g_next_pid++;
    copy_name(e.name, name);
    e.pgrp = e.pid; // sole member of its own group by default; setpgid moves it
    e.sid = e.pid;  // own session leader by default; setsid bumps it explicitly
    // Leave the slot in waiting (with no wait predicate set so wake_sleepers
    // skips it): this hides the half-initialised Esper from concurrent
    // schedulers on other CPUs until the caller calls esper_make_ready.
    // On a single-core build the user-visible behaviour is unchanged.
    e.state = EsperState::waiting;
    e.fds[0].kind = FdKind::console; // stdin
    e.fds[1].kind = FdKind::console; // stdout
    e.fds[2].kind = FdKind::console; // stderr
    e.cwd[0] = '/';
    e.cwd[1] = 0;
    // Default rlimits (matches Linux glibc baseline). Indexes follow Linux's
    // RLIMIT_* enum:  0 CPU / 1 FSIZE / 2 DATA / 3 STACK / 4 CORE / 5 RSS /
    // 6 NPROC / 7 NOFILE / 8 MEMLOCK / 9 AS / 10 LOCKS / 11 SIGPENDING /
    // 12 MSGQUEUE / 13 NICE / 14 RTPRIO / 15 RTTIME.
    constexpr uint64_t kInf = ~uint64_t(0);
    e.rlimits[0]  = { kInf, kInf };          // CPU seconds: unlimited
    e.rlimits[1]  = { kInf, kInf };          // FSIZE
    e.rlimits[2]  = { kInf, kInf };          // DATA
    e.rlimits[3]  = { 8 * 1024 * 1024, kInf }; // STACK 8 MiB soft
    e.rlimits[4]  = { 0, kInf };             // CORE: 0 (no dumps by default)
    e.rlimits[5]  = { kInf, kInf };
    e.rlimits[6]  = { 64, 64 };              // NPROC -- matches kMaxEspers pool
    e.rlimits[7]  = { kMaxFds, kMaxFds };    // NOFILE matches our fd table
    e.rlimits[8]  = { 64 * 1024, kInf };
    e.rlimits[9]  = { kInf, kInf };          // AS
    e.rlimits[10] = { kInf, kInf };
    e.rlimits[11] = { 64, 64 };
    e.rlimits[12] = { 819200, 819200 };
    e.rlimits[13] = { 0, 0 };
    e.rlimits[14] = { 0, 0 };
    e.rlimits[15] = { kInf, kInf };
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return slot;
}

void esper_make_ready(int idx) {
    if (idx < 0 || static_cast<uint32_t>(idx) >= kMaxEspers) {
        return;
    }
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Esper &e = g_espers[idx];
    if (e.state == EsperState::waiting) {
        e.state = EsperState::ready;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    // A freshly-runnable Esper (clone child, spawned program): wake the
    // secondaries so one of them can pick it up in parallel with this core.
    esper_kick_secondaries();
}

Esper *esper_at(uint32_t index) {
    return index < kMaxEspers ? &g_espers[index] : nullptr;
}

int esper_running_index() {
    const uint32_t cpu = arch::this_cpu_id();
    return cpu < kMaxCpus ? g_running[cpu] : -1;
}

void esper_set_online_cpus(uint32_t n) {
    g_online_cpus = (n == 0) ? 1 : (n > kMaxCpus ? kMaxCpus : n);
}

void esper_set_kick(void (*fn)(uint32_t cpu)) { g_kick_cpu = fn; }

int esper_running_on(uint32_t cpu) {
    return cpu < kMaxCpus ? g_running[cpu] : -1;
}

// [HWEXEC] Set/clear the hardware-execution truth (see g_cpu_active_esper). A
// core calls set right before it eret's into an Esper, and clear when it leaves
// user mode (no lock needed: each CPU only writes its own slot, reads are racy-
// safe single words; esper_create reads them under g_esper_lock).
void esper_set_active_esper(int idx) {
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu < kMaxCpus) g_cpu_active_esper[cpu] = idx;
}
void esper_clear_active_esper() {
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu < kMaxCpus) g_cpu_active_esper[cpu] = -1;
}
// Index of an Esper in the table (for callers holding only the pointer).
int esper_index(const Esper *e) {
    if (e == nullptr) return -1;
    const long d = e - g_espers;
    return (d >= 0 && d < static_cast<long>(kMaxEspers)) ? static_cast<int>(d) : -1;
}

// Wake the secondary CPUs (reschedule IPI) so they re-scan for runnable
// Espers. Called after an Esper becomes ready (clone, IPC wake, child-exit
// parent wake, ...) so a parked secondary picks it up promptly instead of
// only at its next 100 Hz timer wake. Boot core (cpu 0) is always running
// the scheduler so it needs no kick. Safe to call with or without
// g_esper_lock held -- it only issues SGIs (no Esper-state access).
void esper_kick_secondaries() {
    if (g_kick_cpu == nullptr || g_online_cpus <= 1) return;
    // Kick ONE secondary, round-robin -- NOT all of them. Each wake makes one
    // Esper runnable, so waking one idle core to pick it is enough. Kicking
    // every core on every wake was a thundering herd: mt_cxx's mutex
    // contention fires futex_wake ~1000x, and 7 cores storming awake to pick
    // a single runnable (6 finding nothing, re-WFI) pinned ~6 cores (~600%).
    // If several Espers become runnable, successive wake calls round-robin to
    // different cores. (Linux likewise targets the IPI at one CPU.)
    static volatile uint32_t rr = 0;
    const uint32_t span = g_online_cpus - 1; // secondaries are cpu 1..online-1
    const uint32_t cpu = 1 + (__atomic_fetch_add(&rr, 1, __ATOMIC_RELAXED) % span);
    g_kick_cpu(cpu);
}

// --- Internal helpers (require g_esper_lock held) -------------------------

namespace {

// Walk waiting Espers and wake any whose nanosleep deadline has passed.
// Called from any pick-side primitive so a parked nanosleeper rejoins the
// runqueue at the moment its absolute wake time arrives.
void wake_sleepers_locked() {
    uint64_t now = 0;
    asm volatile("mrs %0, cntpct_el0" : "=r"(now));
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        Esper &e = g_espers[i];
        if (e.state == EsperState::waiting && e.wake_cntpct != 0 &&
            now >= e.wake_cntpct) {
            e.wake_cntpct = 0;
            e.state = EsperState::ready;
        }
    }
    // Same cpu-0 100 Hz cadence: fire any expired setitimer(ITIMER_REAL) -> SIGALRM.
    fortis931_itimer_tick_locked();
}

// Atomically pick + claim a ready Esper for THIS CPU. Caller holds
// g_esper_lock.
//
// SMP nanosleep policy: wake_sleepers is CENTRALISED on the boot core only.
// If every idle secondary woke nanosleepers in its own pick, the busybox
// prompt-poll nanosleeper would be resurrected ~constantly and all cores
// would race to run it -> it immediately re-sleeps -> thundering-herd
// livelock (measured ~98% idle when secondaries did this). Confining
// wake_sleepers to cpu 0 means a secondary's pick only ever sees Espers
// some other path made ready (clone, IPC wake, ...) -- never a sleeper it
// resurrects itself -- so an idle secondary finds nothing and WFIs. Boot
// core handles all timer-based wakeups centrally (its 100 Hz preempt +
// run_espers loop both run wake_sleepers).
// True if Esper `idx` already occupies some CPU's run slot. A scheduler pick must
// never claim such an Esper even if its state reads `ready`: a stale/duplicate
// wake can mark a still-running Esper ready, and claiming it on a second CPU
// double-schedules it -- two cores then execute the same context/stack/mm and
// corrupt each other (the apt smp=8 "wild jump", confirmed via [RUNSLOTS]: one
// Esper idx on two CPUs at once). The owning CPU keeps it; it becomes truly
// claimable only once that CPU preempts/blocks it (which clears its run slot).
bool running_somewhere_locked(int idx) {
    for (uint32_t c = 0; c < kMaxCpus; ++c) {
        if (g_running[c] == idx) return true;
    }
    return false;
}

int pick_and_claim_locked(int after) {
    // EL0 core cap: a core whose id is at/above g_online_cpus picks nothing and
    // idles (cpu 0 always passes -- the cap is >= 1). The apt wrapper drops the
    // cap to 1 (PR_INDEX_SET_CPUS) around a real-mirror download so the whole job
    // runs single-core -- smp=1 is 100% stable, dodging the deep-SMP large-
    // download "zeroed-context" crash -- then restores it. Active cores drain
    // here on their next pick (preempt/park/exit all route through this); the -1
    // return is the well-worn "nothing runnable -> idle" path.
    (void)after; // CFS picks by least vruntime, not by round-robin position.
    if (arch::this_cpu_id() >= g_online_cpus) return -1;
    if (arch::this_cpu_id() == 0) wake_sleepers_locked();
    // Scan every slot for the runnable Esper that has accrued the LEAST vruntime
    // (run the least, weighted by nice). The CLAIM (state flip + g_running write)
    // is identical to the round-robin version -- only the selection criterion
    // changed -- so every SMP-safety invariant it relied on is unchanged.
    int best = -1;
    uint64_t best_vrt = 0;
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        if (g_espers[i].state == EsperState::ready && !running_somewhere_locked(i)) {
            if (cgroup_cpu_throttled_locked(&g_espers[i])) continue; // over cpu.max this period
            if (cgroup_io_throttled_locked(&g_espers[i])) continue;  // over io.max this period
            const uint64_t v = g_espers[i].vruntime;
            if (best < 0 || v < best_vrt) { best_vrt = v; best = static_cast<int>(i); }
        }
    }
    if (best >= 0) {
        g_espers[best].state = EsperState::running;
        const uint32_t cpu = arch::this_cpu_id();
        if (cpu < kMaxCpus) g_running[cpu] = best;
    }
    return best;
}

// Legacy parent-wake predicate. Existing single-core code uses
// wait_pipe_idx < 0 as a proxy for "in wait4()". A nanosleeper or
// IPC/futex blocker has wait_pipe_idx == -1 too, so we tighten the check
// here to "no wait predicate set at all" -- otherwise a child exiting
// could erroneously inject its exit code into an unrelated blocker's
// regs[0]. (This is also what makes safe a future caller that wakes
// parents from cross-CPU contexts.)
bool parent_is_in_wait4_locked(const Esper &p) {
    // A parent parked in rt_sigsuspend (wait_sigsuspend) is NOT a wait4 waiter,
    // even though sigsuspend's park leaves ipc_wait_kind==None and wake_cntpct==0
    // (it only sets wait_sigsuspend). Without excluding it, a child's exit takes
    // the REAP branch and overwrites the sigsuspend's regs[0]=-EINTR with the
    // child's pid -- so sigsuspend returns a pid instead of -EINTR, the awaited
    // SIGCHLD handler never runs, and ash's `wait` (which polls dowait(WNOHANG)
    // then sigsuspends for SIGCHLD) loops forever without reaping. This was the
    // real `cmd & wait` hang: not the WNOHANG path, but a sigsuspend mis-reaped
    // as a wait4. Exclude sigsuspend so the child takes the SIGCHLD branch, which
    // wakes the sigsuspend with -EINTR + runs the handler (correct POSIX order).
    return p.state == EsperState::waiting && p.wait_pipe_idx < 0 &&
           p.ipc_wait_kind == Esper::IpcWaitKind::None && !p.wait_futex &&
           p.wake_cntpct == 0 && !p.wait_sigsuspend;
}

void maybe_wake_parent_locked(Esper &me) {
    const int parent_idx = me.parent;
    if (parent_idx < 0 || static_cast<uint32_t>(parent_idx) >= kMaxEspers) {
        return;
    }
    Esper &p = g_espers[parent_idx];
    // An orphan adopted by init (reparented when its original parent died) is
    // auto-reaped silently: init didn't spawn it and never wait4s for it
    // specifically, so waking init's wait4 -- which serves init's OWN children
    // (respawned getty/sshd/the boot shell) -- with a stranger's pid corrupts
    // init's bookkeeping (it tore down the boot shell). Just free the slot (the
    // heavy resources were freed at exit): no zombie, no leak, init undisturbed.
    if (me.reparented) { me.state = EsperState::free; return; }
    if (parent_is_in_wait4_locked(p)) {
        // Honor wait4's pid argument: a parent blocked in waitpid(PID) must only
        // be woken+reaped by THAT child. A non-matching child just stays a zombie
        // (a later wait collects it); waking the parent with the wrong pid makes
        // dpkg-deb's `r != pid` check abort the unpack. target<=0 = any child.
        if (p.wait4_target_pid <= 0 ||
            me.pid == static_cast<uint32_t>(p.wait4_target_pid)) {
            p.regs[0] = me.pid;
            p.pending_status = me.exit_code;
            p.pending_term_signal = me.term_signal; // 0 = normal exit; >0 = signalled
            p.has_pending_status = (p.wait_status_ptr != 0);
            p.state = EsperState::ready;
            me.state = EsperState::free; // reaped by the just-woken wait()
        }
        return;
    }
    // Parent isn't blocked in wait4. Deliver SIGCHLD so a parent that installed
    // a handler (e.g. sshd, otherwise parked in ppoll) learns the child exited,
    // reaps it via wait4, and tears the session down. Without this the child
    // lingers as a zombie and sshd never sends exit-status/CHANNEL_CLOSE -- the
    // ssh client then hangs after every command/logout. Mirrors Linux's "child
    // exit -> SIGCHLD to parent". `me` stays exited (a zombie) for the parent's
    // wait4 to collect (linux_wait4 scans for exited children). If the parent
    // uses the default/ignored SIGCHLD disposition, do nothing (correct: the
    // default action for SIGCHLD is to ignore it).
    const uint64_t chld = p.sig_handler[17 /*SIGCHLD*/];
    if (chld == 0 /*SIG_DFL*/ || chld == 1 /*SIG_IGN*/) {
        // SIG_IGN -> POSIX auto-reaps (no zombie); free the slot (heavy resources
        // were freed at exit). SIG_DFL keeps the zombie for the parent's wait4.
        if (chld == 1 /*SIG_IGN*/) me.state = EsperState::free;
        return;
    }
    if (p.state == EsperState::waiting &&
        p.ipc_wait_kind != Esper::IpcWaitKind::PtraceStop) {
        // ptrace "Mental Out": never wake a ptrace-stopped parent here -- only the
        // tracer's PTRACE_CONT/etc. may resume it. The SIGCHLD is still recorded
        // by linux_deliver_signal_locked below (the Mental Out intercept turns it
        // into a pending signal-stop the tracer collects on the next resume).
        // Interrupt the parked syscall: it returns -EINTR so the handler runs
        // (this is what makes sshd's parked ppoll wake, run its SIGCHLD reaper,
        // and tear the session down -- without it the child stays a zombie and
        // the ssh client hangs after `exit`). NB: ppoll REPLAYS on wake and
        // re-reads frame[0] as its `ufds` pollfd pointer, so this -4 can surface
        // there as ufds=0xfffffffffffffffc; the ppoll handler guards against a
        // non-user ufds (ufds < user-ceiling) and skips the fd scan instead of
        // dereferencing it. Mirrors fortis931's prep_interrupt_wait_locked.
        // The svc REPLAYS on resume (ipc_park did elr-=4) and re-reads regs[0] as
        // the syscall's FIRST ARG. For read/recv-family waits (ConsoleRead,
        // Pty*Read, *Recv, EventfdRead, InotifyRead, Epoll/Accept...) that arg is
        // the fd/id -- clobbering it with -EINTR makes the replayed read see
        // fd=0xfffffffffffffffc (-EBADF). An interactive shell whose prompt
        // read() is interrupted by a *background* job's SIGCHLD then exits on the
        // spurious read error: that is the `cmd &` / `cmd & wait` hang (sh dies,
        // login reaps it, getty respawns -- looks like the shell "hung"). Only
        // ppoll/pselect (PollWait) actually consumes regs[0]=-4, and it already
        // GUARDS that value as a non-user ufds (skips the fd scan). So set the
        // -EINTR sentinel ONLY for PollWait; every other wait keeps its real args
        // and the signal is delivered from sig_pending on the resume drain, after
        // which the read/recv replays cleanly (SA_RESTART-style). Mirrors Linux,
        // where a SA_RESTART-handled signal restarts a slow read transparently.
        // [Fuse=KAZAKIRI] No regs[0] poke at all any more -- not even for
        // PollWait. The replayed ppoll re-enters with its ufds intact (the old
        // -EINTR poke blinded that whole ppoll invocation's fd array on a
        // spurious wake) and its own top-of-loop signal check delivers the
        // SIGCHLD under the cached ppoll sigset; every other replay-style park
        // is handled by the syscall-entry signal gate on replay.
        p.ipc_wait_kind = Esper::IpcWaitKind::None;
        p.ipc_wait_id = -1;
        p.wait_pipe_idx = -1;
        p.wake_cntpct = 0;
        p.state = EsperState::ready;
    }
    linux_deliver_signal_locked(&p, 17 /*SIGCHLD*/, nullptr);
}

void clear_running_slot_locked(int idx) {
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu < kMaxCpus && g_running[cpu] == idx) {
        g_running[cpu] = -1;
    }
}

} // namespace

// --- Public SMP-safe scheduler primitives ---------------------------------

int esper_pick_and_claim(int after) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const int next = pick_and_claim_locked(after);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return next;
}

int esper_park_and_pick(int cur_idx) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (cur_idx >= 0 && static_cast<uint32_t>(cur_idx) < kMaxEspers &&
        g_espers[cur_idx].state == EsperState::running) {
        // Only park if still running: a concurrent fortis931_kill on
        // another CPU may have transitioned cur to exited/faulted just
        // before this svc-side park. In that case don't revive the
        // dying Esper -- just pick next.
        g_espers[cur_idx].state = EsperState::waiting;
        clear_running_slot_locked(cur_idx);
    }
    const int next = pick_and_claim_locked(cur_idx);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return next;
}

int esper_preempt_and_pick(int cur_idx) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (arch::this_cpu_id() == 0) wake_sleepers_locked(); // central nanosleep wake
    // [SkillOut] Ghost-resume cure (the cross-kill mm-free root): cur may have
    // been marked exited/faulted by ANOTHER CPU (fortis931 kill, group-exit) --
    // or even auto-reaped to free -- while this core was still executing it at
    // EL0; the hardware only stops at this very tick. The resurrect guard below
    // never flips a dead cur back to ready, but the old code also KEPT RUNNING
    // it whenever nothing else was ready (next<0 -> the caller erets straight
    // back into the corpse). That pinned g_running[cpu] + g_cpu_active_mm[cpu]
    // at the victim forever, so reality_unref's release barrier could only end
    // via its 400M-spin safety valve -- freeing the page tables under a still-
    // executing core (the cpustop smp=8 FAULTLOOP of the first fix attempt).
    // Detect the dead cur HERE, release this CPU's claim, and pick a successor
    // unconditionally (no vruntime comparison -- a corpse cannot "keep" the
    // CPU). With nothing runnable return kEsperCurDead so esper_preempt
    // abandons the frame via leave_user() (kernel TTBR0 + active-mm clear);
    // the release barrier then always terminates within one tick.
    if (cur_idx >= 0 && static_cast<uint32_t>(cur_idx) < kMaxEspers) {
        const EsperState cs = g_espers[cur_idx].state;
        if (cs == EsperState::exited || cs == EsperState::faulted ||
            cs == EsperState::free) {
            clear_running_slot_locked(cur_idx);
            const int next = pick_and_claim_locked(cur_idx);
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            return next >= 0 ? next : kEsperCurDead;
        }
    }
    // cgroup cpu.max: charge this core's running task one tick before re-picking.
    // No-op unless cur is in a cpu.max-limited cgroup (existing workload unchanged).
    if (cur_idx >= 0 && static_cast<uint32_t>(cur_idx) < kMaxEspers)
        cgroup_charge_cpu_tick_locked(&g_espers[cur_idx]);
    int next = -1;
    // Honor the EL0 core cap here too: pick_and_claim_locked's header promises
    // "preempt/park/exit all route through [the cap]", but preempt has its own
    // loop -- so without this guard the 100Hz network_tick preempt let a capped
    // core grab a ready Esper and run it at EL0, silently defeating the cap (apt's
    // single-core wrapper still ran multi-core -> still hit the deep-SMP hang).
    // A capped core skips the scan (next stays -1 -> keep cur, i.e. stay idle if
    // it was idle; any Esper it is mid-running drains out via the capped park/exit
    // pick). cpu 0 always passes (cap is >= 1); uncapped g_online_cpus == ncores
    // so every core scans as before -- normal SMP is unchanged.
    if (arch::this_cpu_id() < g_online_cpus) {
        // CFS preempt: switch to a ready Esper only if one has accrued a LOWER
        // vruntime than cur (has run less). cur charged this tick's vruntime before
        // calling us, so a low-nice cur (slow-growing vruntime) keeps the CPU until
        // others catch up. If cur is still the least-vruntime runnable task, keep it
        // (next stays -1). The CLAIM below is byte-identical to the round-robin
        // version -- only the selection changed, so SMP safety is unchanged.
        const uint64_t cur_vrt = (cur_idx >= 0 && static_cast<uint32_t>(cur_idx) < kMaxEspers)
                                     ? g_espers[cur_idx].vruntime : ~0ull;
        uint64_t best_vrt = 0;
        for (uint32_t i = 0; i < kMaxEspers; ++i) {
            if (static_cast<int>(i) == cur_idx) continue;
            if (g_espers[i].state == EsperState::ready && !running_somewhere_locked(i)) {
                if (cgroup_cpu_throttled_locked(&g_espers[i])) continue; // over cpu.max this period
                if (cgroup_io_throttled_locked(&g_espers[i])) continue;  // over io.max this period
                const uint64_t v = g_espers[i].vruntime;
                if (next < 0 || v < best_vrt) { best_vrt = v; next = static_cast<int>(i); }
            }
        }
        // Keep cur unless the best ready task has strictly lower vruntime.
        if (next >= 0 && best_vrt >= cur_vrt) next = -1;
    }
    if (next < 0) {
        // cur is still the least-vruntime runnable task (or none other ready) --
        // keep cur running; no state flip.
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        return -1;
    }
    if (cur_idx >= 0 && static_cast<uint32_t>(cur_idx) < kMaxEspers &&
        g_espers[cur_idx].state == EsperState::running) {
        // Only flip to ready if still running -- a concurrent kill may
        // have transitioned us to exited/faulted; don't resurrect that.
        g_espers[cur_idx].state = EsperState::ready;
    }
    g_espers[next].state = EsperState::running;
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu < kMaxCpus) g_running[cpu] = next;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return next;
}

// ptrace "Mental Out": detach every tracee of a dying tracer (slot dead_tracer)
// so none is left orphaned -- a tracee parked in a ptrace-stop would otherwise
// never resume (nothing but its tracer wakes PtraceStop). Mirrors Linux's
// exit_ptrace(): untrace each tracee and wake any that is stopped so it
// continues running (its pending stop is simply dropped). Caller holds
// g_esper_lock; resumed tracees are picked up by the exit path's kick / the
// 100 Hz tick.
void esper_detach_tracees_locked(int dead_tracer) {
    if (dead_tracer < 0) return;
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        Esper &t = g_espers[i];
        if (t.ptrace_tracer != dead_tracer) continue;
        t.ptrace_tracer = -1;
        t.ptrace_pending_stop = 0;
        t.ptrace_syscall = false;
        t.ptrace_singlestep = false;
        if (t.state == EsperState::waiting &&
            t.ipc_wait_kind == Esper::IpcWaitKind::PtraceStop) {
            t.ptrace_stopped = false;
            t.ptrace_report = false;
            t.ipc_wait_kind = Esper::IpcWaitKind::None;
            t.ipc_wait_id = -1;
            t.state = EsperState::ready;
        }
    }
}

// On a process's death, reparent its surviving children so none keeps a dangling
// `parent` slot (which gets recycled into an unrelated process -> misdirected
// SIGCHLD / wait4 wakeups). POSIX hands orphans to init (pid 1). A child that is
// already an unreaped zombie is reaped here -- its original parent is gone and
// init won't collect arbitrary orphans -- which is safe because a zombie's heavy
// resources (mm/fds/images) were freed at its exit; this just frees the slot,
// preventing exhaustion of the kMaxEspers=64 pool. Caller holds g_esper_lock.
// [SkillOut] External linkage (was static): fortis931's fatal signal-kill is a
// death path too and must reparent exactly like the voluntary/fault exits --
// it previously didn't, so killing a forking parent left its children with a
// dangling parent index (misdirected wait4/SIGCHLD after slot recycle) and
// its unreaped zombie children leaked their slots forever.
void esper_reparent_children_locked(int dying_idx) {
    if (dying_idx < 0) return;
    int init_slot = -1;
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        if (g_espers[i].pid == 1 &&
            (g_espers[i].state == EsperState::ready ||
             g_espers[i].state == EsperState::running ||
             g_espers[i].state == EsperState::waiting)) { init_slot = static_cast<int>(i); break; }
    }
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        if (static_cast<int>(i) == dying_idx) continue;
        Esper &c = g_espers[i];
        if (c.parent != dying_idx) continue;
        if (c.state == EsperState::exited || c.state == EsperState::faulted) {
            c.state = EsperState::free; // unreaped zombie of a dying parent -> reap
        } else {
            c.parent = init_slot;       // live orphan -> init (or -1 if init is gone)
            c.reparented = true;        // auto-reap silently on its exit
        }
    }
}

// Exported so fortis931's signal-kill (Fatal) path reuses the ONE canonical
// parent-notification instead of duplicating a subset of it (wait4 wake with
// pid-match, SIGCHLD delivery, SIG_IGN auto-reap, reparent/ptrace/PollWait
// guards). Caller holds g_esper_lock and has already set child.state=exited plus
// exit_code/term_signal. Mirrors the notify half of esper_exit_and_pick.
void esper_notify_parent_of_exit_locked(Esper &child) {
    maybe_wake_parent_locked(child);
}

int esper_exit_and_pick(int me_idx, int64_t code) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (me_idx >= 0 && static_cast<uint32_t>(me_idx) < kMaxEspers) {
        Esper &me = g_espers[me_idx];
        me.state = EsperState::exited;
        me.exit_code = code;
        clear_running_slot_locked(me_idx);
        maybe_wake_parent_locked(me);
        esper_detach_tracees_locked(me_idx); // don't orphan a dying tracer's tracees
        esper_reparent_children_locked(me_idx); // orphans -> init (no dangling parent)
        cgroup_uncharge(&me);                  // release the cgroup memory charge
    }
    const int next = pick_and_claim_locked(me_idx);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    // Parent may have become runnable (wait4 wakeup): let a secondary grab it.
    esper_kick_secondaries();
    return next;
}

// A thread dying by signal (SIGSEGV) takes the WHOLE thread group with it on
// Linux. Mark every Esper sharing `mm` exited with `code` (so the scheduler
// never resumes them -- the address space is being torn down) and wake each
// one's wait4-blocked parent (so the shell's wait returns), then pick the next
// ready Esper once. Used by the EL0 fault path for CLONE_VM groups: java's VM
// thread faulting on shutdown must take down the whole JVM process, not leave
// the main thread blocked in join or resumable into a freed mm (vma_count=0).
int esper_group_exit_and_pick(int fault_idx, const void *mm, int64_t code, int term_sig) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        Esper &o = g_espers[i];
        if (o.state == EsperState::free || o.state == EsperState::exited ||
            o.state == EsperState::faulted) {
            continue;
        }
        if (static_cast<const void *>(o.mm) != mm) continue;
        o.state = EsperState::exited;
        o.exit_code = code;
        // term_sig>0 (a fatal signal: SIGSEGV/SIGBUS/SIGKILL) makes the parent's
        // wait4 report WIFSIGNALED(term_sig) instead of WIFEXITED(128+sig). Must be
        // set BEFORE maybe_wake_parent_locked, which copies it into the woken
        // parent's pending_term_signal. term_sig==0 for a voluntary exit_group.
        o.term_signal = term_sig;
        clear_running_slot_locked(static_cast<int>(i));
        maybe_wake_parent_locked(o);
        esper_detach_tracees_locked(static_cast<int>(i));
        esper_reparent_children_locked(static_cast<int>(i)); // orphans -> init
    }
    const int next = pick_and_claim_locked(fault_idx);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    esper_kick_secondaries();
    return next;
}

int esper_fault_and_pick(int me_idx) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (me_idx >= 0 && static_cast<uint32_t>(me_idx) < kMaxEspers) {
        g_espers[me_idx].state = EsperState::faulted;
        clear_running_slot_locked(me_idx);
        // Faulted children do not wake wait4 -- matches the legacy
        // single-core behaviour where esper_fault never touched the parent.
        esper_detach_tracees_locked(me_idx); // a crashing tracer must not orphan its tracees
        esper_reparent_children_locked(me_idx); // orphans -> init (no dangling parent)
    }
    const int next = pick_and_claim_locked(me_idx);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    esper_kick_secondaries(); // a resumed tracee may now be runnable
    return next;
}

void esper_fault_current(int me_idx) {
    // Mark the running Esper faulted + release this CPU's run slot, WITHOUT
    // picking a successor (unlike esper_fault_and_pick). The scheduler-loop
    // caller (run_one_esper's resume guard) just returns; el0_try_run_one /
    // run_espers then re-pick from a clean g_running. Used when a corrupt
    // saved context is detected before resume (can't safely eret into it).
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (me_idx >= 0 && static_cast<uint32_t>(me_idx) < kMaxEspers) {
        g_espers[me_idx].state = EsperState::faulted;
        clear_running_slot_locked(me_idx);
        // Same teardown as esper_fault_and_pick: a faulted Esper's slot is later
        // recycled, so its tracees must detach and its children reparent to init
        // now -- otherwise they keep a dangling parent/tracer index that a freshly
        // allocated process inherits (mis-routed wait4/reap, orphaned tracees).
        esper_detach_tracees_locked(me_idx);
        esper_reparent_children_locked(me_idx);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

int esper_vfork_handoff(int parent_idx, int child_idx) {
    // vfork hand-off, done atomically under one lock so the child never runs
    // while the parent is still running on another CPU -- they share the same
    // SP_EL0 (vfork passes child_stack=0), so concurrent execution would
    // corrupt the stack. Sequence: make child ready, park parent (caller has
    // already written the parent's wait predicate + saved regs), then pick on
    // THIS cpu (which claims the child it just readied). NO secondary kick:
    // vfork is strictly serial (parent suspended until child exec/exit), so we
    // want the child to run here, not be stolen by another core.
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (child_idx >= 0 && static_cast<uint32_t>(child_idx) < kMaxEspers &&
        g_espers[child_idx].state == EsperState::waiting) {
        g_espers[child_idx].state = EsperState::ready;
    }
    if (parent_idx >= 0 && static_cast<uint32_t>(parent_idx) < kMaxEspers &&
        g_espers[parent_idx].state == EsperState::running) {
        g_espers[parent_idx].state = EsperState::waiting;
        clear_running_slot_locked(parent_idx);
    }
    const int next = pick_and_claim_locked(parent_idx);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return next;
}

int esper_pick_and_claim_locked(int after) {
    return pick_and_claim_locked(after);
}

int esper_park_and_pick_locked(int cur_idx) {
    if (cur_idx >= 0 && static_cast<uint32_t>(cur_idx) < kMaxEspers) {
        // [SkillOut] Same dead guard as the public esper_park_and_pick: a
        // cross-CPU kill can mark cur exited while it is mid-syscall about to
        // park; unconditionally flipping it to waiting resurrected the corpse
        // into an unwakeable, unreapable ghost (parent's wait4 scans only
        // exited/faulted -> hangs forever). A dead cur is not parked -- but
        // this CPU still releases its claim (both caller branches switch away
        // and never resume cur), so the corpse's references drain and the
        // sweep can reclaim its space.
        if (g_espers[cur_idx].state == EsperState::running) {
            g_espers[cur_idx].state = EsperState::waiting;
        }
        clear_running_slot_locked(cur_idx);
    }
    return pick_and_claim_locked(cur_idx);
}

// --- Legacy primitives ----------------------------------------------------

void esper_set_running(int index) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu < kMaxCpus) g_running[cpu] = index;
    if (index >= 0) {
        g_espers[index].state = EsperState::running;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

// Park cur and pick a successor, but if there is NO successor, atomically un-park
// cur and keep it running on THIS cpu -- all under one g_esper_lock acquisition.
// The caller (blocking wait4) used to do esper_park_and_pick() then, on next<0,
// esper_set_running() in a SECOND lock acquisition; in the released-lock gap a
// child-exit wake could ready cur and another core could claim it, then this core
// would also eret back into cur -> the same Esper running on two cores (the apt
// smp=8 double-schedule, confirmed via [RUNSLOTS]). Doing the un-park inside the
// same critical section closes that window.
int esper_park_and_pick_keep(int cur_idx) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (cur_idx >= 0 && static_cast<uint32_t>(cur_idx) < kMaxEspers) {
        g_espers[cur_idx].state = EsperState::waiting;
        clear_running_slot_locked(cur_idx);
    }
    const int next = pick_and_claim_locked(cur_idx);
    if (next < 0 && cur_idx >= 0 && static_cast<uint32_t>(cur_idx) < kMaxEspers) {
        g_espers[cur_idx].state = EsperState::running; // un-park: keep cur running
        const uint32_t cpu = arch::this_cpu_id();
        if (cpu < kMaxCpus) g_running[cpu] = cur_idx;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return next;
}

int esper_pick_ready(int after) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    wake_sleepers_locked();
    for (uint32_t step = 1; step <= kMaxEspers; ++step) {
        const int idx = static_cast<int>((after + step) % kMaxEspers);
        if (g_espers[idx].state == EsperState::ready && !running_somewhere_locked(idx)) {
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            return idx;
        }
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return -1;
}

uint32_t esper_current_pid() {
    const int idx = esper_running_index();
    return idx >= 0 ? g_espers[idx].pid : 0;
}

void esper_exit(int64_t code) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu < kMaxCpus && g_running[cpu] >= 0) {
        const int idx = g_running[cpu];
        g_espers[idx].state = EsperState::exited;
        g_espers[idx].exit_code = code;
        g_running[cpu] = -1;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

void esper_fault() {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu < kMaxCpus && g_running[cpu] >= 0) {
        const int idx = g_running[cpu];
        g_espers[idx].state = EsperState::faulted;
        g_running[cpu] = -1;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

int esper_find_exited_child(int parent_index) {
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        if (g_espers[i].parent == parent_index &&
            (g_espers[i].state == EsperState::exited ||
             g_espers[i].state == EsperState::faulted)) {
            return static_cast<int>(i);
        }
    }
    return -1;
}

int esper_child_count(int parent_index) {
    int n = 0;
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        if (g_espers[i].parent == parent_index &&
            g_espers[i].state != EsperState::free) {
            ++n;
        }
    }
    return n;
}

void esper_report() {
    namespace district = imaginary_number_district;

    district::writeln("Espers (user processes):");
    bool any = false;
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        const Esper &e = g_espers[i];
        if (e.state == EsperState::free) {
            continue;
        }
        any = true;
        district::write("  [pid ");
        district::dec(e.pid);
        district::write("] ");
        district::write(e.name);
        district::write(" state=");
        district::write(state_name(e.state));
        if (e.state == EsperState::exited) {
            district::write(" code=");
            district::dec(static_cast<uint64_t>(e.exit_code));
        }
        district::write("\n");
    }
    if (!any) {
        district::writeln("  (none yet; run 'user', 'exec <name>' or 'coexec ...')");
    }
}

// [WD] Compact one-line-per-Esper dump for the SMP hang watchdog: who is parked
// on what (ipc_wait_kind/id, pipe idx) and the resume PC. Pair with
// antenna_report()/inc_report() to see whether the data a poller is waiting for
// is actually sitting in a socket/channel ring (-> wakeup/poll bug) or absent
// (-> delivery bug).
void esper_watchdog_dump() {
    namespace district = imaginary_number_district;
    district::writeln("[WD] ==== esper states ====");
    for (uint32_t i = 0; i < kMaxEspers; ++i) {
        const Esper &e = g_espers[i];
        if (e.state == EsperState::free) continue;
        district::write("[WD] i="); district::dec(i);
        district::write(" pid="); district::dec(e.pid);
        district::write(" st="); district::write(state_name(e.state));
        district::write(" wk="); district::dec(static_cast<uint64_t>(static_cast<uint32_t>(e.ipc_wait_kind)));
        district::write(" wid="); district::dec(static_cast<uint64_t>(static_cast<uint32_t>(e.ipc_wait_id)));
        district::write(" pipe="); district::dec(static_cast<uint64_t>(static_cast<uint32_t>(e.wait_pipe_idx)));
        district::write(e.wait_pipe_is_write ? "(w)" : "(r)");
        district::write(" sys="); district::dec(static_cast<uint64_t>(e.last_syscall));
        district::write(" futx="); district::dec(static_cast<uint64_t>(e.wait_futex ? 1 : 0));
        district::write("@"); district::hex(e.wait_futex_phys);
        district::write(" sigP="); district::hex(e.sig_pending);
        district::write(" sigM="); district::hex(e.sig_mask);
        district::write(" elr="); district::hex(e.elr);
        district::write(" "); district::write(e.name);
        district::write("\n");
    }
}

} // namespace index
