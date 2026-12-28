#include "index/esper.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/cabinet.hpp"
#include "index/capacity_down.hpp"
#include "index/cgroup.hpp"
#include "index/dark_matter.hpp"
#include "index/event_queue.hpp"
#include "index/fortis931.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/jikanwari.hpp"
#include "index/last_order.hpp"
#include "index/ledger.hpp"
#include "index/linux_abi.hpp"
#include "index/mental_out.hpp"
#include "index/mokuroku.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/railgun.hpp"
#include "index/tree_diagram.hpp"

namespace index {

// One lock for all that has to do with tasks and processes: who there is, who runs, who waits for
// what, who gets which signal. Whoever has to look and then act on what they saw (a futex and its
// word, a signal and who takes it) holds it for as long as that takes.
AntiSkill g_esper_lock;

namespace {

SighandTable g_usual;  // of those that have none: what every process begins with
FsState g_nowhere;
FsState *g_fs_all = nullptr; // the file system's lock

template <typename T> T *one_more(T *t) {
    if (t != nullptr) __atomic_fetch_add(&t->users, 1, __ATOMIC_RELAXED);
    return t;
}
template <typename T> bool was_the_last(T *t) { return t != nullptr && __atomic_sub_fetch(&t->users, 1, __ATOMIC_ACQ_REL) == 0; }

SighandTable *actions_copy(const SighandTable &from) { // (under the lock: another thread may be changing it)
    auto *const t = static_cast<SighandTable *>(dark_matter_alloc(sizeof(SighandTable)));
    if (t == nullptr) return nullptr;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    *t = from;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    t->users = 1;
    return t;
}
void actions_put(SighandTable *t) {
    if (was_the_last(t)) dark_matter_free(t);
}

FsState *fs_new(const Place &root, const Place &cwd, uint32_t umask) {
    auto *const fs = static_cast<FsState *>(dark_matter_alloc(sizeof(FsState)));
    if (fs == nullptr) return nullptr;
    *fs = FsState{};
    fs->umask = umask;
    LateranSection section;
    fs->root = root;
    fs->cwd = cwd;
    if (!place_hold(fs->root)) fs->root = Place();
    if (!place_hold(fs->cwd)) fs->cwd = Place();
    fs->next = g_fs_all;
    fs->link = &g_fs_all;
    if (g_fs_all != nullptr) g_fs_all->link = &fs->next;
    g_fs_all = fs;
    return fs;
}
FsState *fs_copy(const FsState &from) { // (places are looked at with that lock, which may be taken twice)
    LateranSection section;
    return fs_new(from.root, from.cwd, __atomic_load_n(&from.umask, __ATOMIC_RELAXED));
}

} // namespace

SighandTable *esper_sigh(Esper *e) { return e != nullptr && e->actions != nullptr ? e->actions : &g_usual; }
FsState &esper_fs(const Esper *e) { return e != nullptr && e->fs != nullptr ? *e->fs : g_nowhere; }

FsState *esper_fs_get_locked(const Esper *e) { return e != nullptr ? one_more(e->fs) : nullptr; }
void esper_fs_put(FsState *fs) {
    if (!was_the_last(fs)) return;
    {
        LateranSection section;
        *fs->link = fs->next;
        if (fs->next != nullptr) fs->next->link = fs->link;
        place_drop(&fs->cwd);
        place_drop(&fs->root);
    }
    dark_matter_free(fs);
}
void esper_fs_replace(const Place &was, const Place &now) {
    for (FsState *fs = g_fs_all; fs != nullptr; fs = fs->next) {
        Place *const both[] = {&fs->root, &fs->cwd};
        for (Place *p : both) {
            if (p->mount == 0 || !(*p == was) || !place_hold(now)) continue;
            place_drop(p);
            *p = now;
        }
    }
}

EsperTables esper_tables_take_locked(Esper *e) {
    const EsperTables had = {e->files, e->actions, e->fs};
    e->files = nullptr;
    e->actions = nullptr;
    e->fs = nullptr;
    return had;
}
void esper_tables_put(const EsperTables &had) {
    mokuroku_drop(had.files);
    actions_put(had.actions);
    esper_fs_put(had.fs);
}

// The task has these from now on. False: who makes it has been killed in the meantime, and they are gone.
static bool tables_give(const Esper *by, Esper *to, const EsperTables &what) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const bool alive = by->state != EsperState::dead;
    if (alive) {
        to->files = what.files;
        to->actions = what.actions;
        to->fs = what.fs;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (!alive) esper_tables_put(what);
    return alive;
}
bool esper_tables_begin(Esper *e) {
    EsperTables own = {mokuroku_new(), static_cast<SighandTable *>(dark_matter_alloc(sizeof(SighandTable))), nullptr};
    if (own.actions != nullptr) *own.actions = SighandTable{};
    {
        LateranSection section;
        const Place root = mounts_root(e->mount_ns);
        own.fs = fs_new(root, root, 0022);
    }
    Genten console; // one, and three names for it (Linux console_on_rootfs())
    console.kind = FdKind::pty_slave;
    console.sock_idx = kConsoleRelay;
    int64_t no = 0;
    Genten *const line = own.files != nullptr ? genten_open(console, &no) : nullptr;
    for (uint32_t fd = 0; fd < 3 && line != nullptr; ++fd) {
        (void)mokuroku_reserve(*own.files, fd, 3);
        mokuroku_lead(*own.files, fd, genten_hold(line), false);
    }
    genten_drop(line);
    if (line == nullptr || own.actions == nullptr || own.fs == nullptr) {
        esper_tables_put(own);
        return false;
    }
    return tables_give(e, e, own);
}
int esper_tables_clone(Esper *parent, Esper *child, bool share_files, bool share_actions, bool share_fs) {
    // (The parent is the one who makes this call: nobody takes away what it has.)
    if (parent->files == nullptr || parent->actions == nullptr || parent->fs == nullptr) return -3;
    EsperTables own;
    if (share_files) mokuroku_hold(own.files = parent->files);
    else own.files = mokuroku_copy(*parent->files);
    own.actions = share_actions ? one_more(parent->actions) : actions_copy(*parent->actions);
    own.fs = share_fs ? one_more(parent->fs) : fs_copy(*parent->fs);
    if (own.files == nullptr || own.actions == nullptr || own.fs == nullptr) {
        esper_tables_put(own);
        return -12;
    }
    return tables_give(parent, child, own) ? 0 : -3;
}
int esper_fs_unshare(Esper *e) {
    if (e->fs == nullptr || __atomic_load_n(&e->fs->users, __ATOMIC_ACQUIRE) == 1) return 0;
    FsState *other = fs_copy(*e->fs);
    if (other == nullptr) return -12;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    FsState *const own = other;
    other = e->fs;
    e->fs = own;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    esper_fs_put(other);
    return 0;
}
int esper_files_unshare(Esper *e) {
    if (e->files == nullptr || !mokuroku_shared(*e->files)) return 0;
    Mokuroku *other = mokuroku_copy(*e->files);
    if (other == nullptr) return -12;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Mokuroku *const own = other;
    other = e->files;
    e->files = own;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    mokuroku_drop(other);
    return 0;
}

bool ExecTables::prepare(const Esper *e) {
    if (e->files == nullptr || e->actions == nullptr) return false;
    if (mokuroku_shared(*e->files)) {
        files = mokuroku_copy(*e->files);
        if (files == nullptr) return false;
    }
    if (__atomic_load_n(&e->actions->users, __ATOMIC_ACQUIRE) > 1) {
        actions = actions_copy(*e->actions);
        if (actions == nullptr) return false;
    }
    return true;
}
void ExecTables::commit(Esper *e) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (files != nullptr) {
        Mokuroku *const was = e->files;
        e->files = files;
        files = was;
    }
    if (actions != nullptr) {
        SighandTable *const was = e->actions;
        e->actions = actions;
        actions = was;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}
ExecTables::~ExecTables() {
    mokuroku_drop(files);
    actions_put(actions);
}

namespace {

constexpr uint32_t kCpus = kMaxCpus;
constexpr uint32_t kNoSlot = ~0u;

// ---- all there are -------------------------------------------------------------------------
// Each has a page to itself, and a slot that leads there. All of them are counted, from when
// somebody begins to make one until nobody can ask about it any more.
Cabinet<Esper *, 1u << 19> g_slots;
uint32_t g_most = 0; // 0: nobody has said, nor asked yet

// ---- the CPUs ------------------------------------------------------------------------------
// Whom each of them has in its hands: from the moment it picks a task up until it has another
// one, or none. (A task that is ended meanwhile stays there until the CPU leaves it.) Only the CPU
// itself changes that, under the lock, and may look at its own without.
Esper *g_running[kCpus];
// [HWEXEC] And whom it executes: from just before the way to EL0 until it has truly left. This one
// outlasts the claim: whoever goes to sleep is nobody's task any more while the CPU still has its
// page tables.
Esper *g_executing[kCpus];
Esper *g_looked_at[kCpus]; // esper_look_locked()
uint64_t g_shifts[kCpus];
uint32_t g_online_cpus = 1; // so many take part
void (*g_kick_cpu)(uint32_t cpu) = nullptr;
// One bit for each. resting: it has nothing to do, and lies down after one last look, or lies
// already. called: it has been told since then to look, and has not yet.
uint32_t g_resting = 0, g_called = 0;
// What each has to see to when it goes on (esper_goes_on()).
struct alignas(64) Owes {
    bool woken;   // it has made somebody ready since it last looked who is next
    bool earlier; // that was a while ago, in the same system call
    bool left;    // it looked, and left somebody behind who could run
    bool asks;    // for somebody no CPU has been found that had nothing to do
    bool looks;   // it has to look itself (esper_calls())
} g_owes[kCpus];

// ---- whose turn it is [MeasureHeart] -------------------------------------------------------
// Everybody who is ready and on no CPU stands in one of its lines.
constinit MeasureHeart g_ruler = {};
uint32_t g_waiting = 0; // so many are in there (read without the lock)
uint64_t g_levelled = 0; // MeasureHeart::levels()
constexpr auto g_runs = [](uint32_t cpu) -> Turn * { return g_running[cpu] != nullptr ? &g_running[cpu]->turn : nullptr; };

// ---- who sleeps until when -----------------------------------------------------------------
Calendar g_sleepers;

// ---- [Lethe] -------------------------------------------------------------------------------
Row<Esper> g_owing;    // the dead that still have something
Row<Esper> g_departed; // and those that are gone while a CPU looks at them (the same places in them)
uint32_t g_remains = 0; // how many are in either (read without the lock),
uint32_t g_leaving = 0; // and from how many a CPU is taking what they have just now

Esper &whose(Turn &t) { return *reinterpret_cast<Esper *>(reinterpret_cast<uint8_t *>(&t) - __builtin_offsetof(Esper, turn)); }
Esper &whose(Date &sleep) { return *reinterpret_cast<Esper *>(reinterpret_cast<uint8_t *>(&sleep) - __builtin_offsetof(Esper, sleep)); }

// (Who changes any of this does MeasureHeart::wants() when all is done.) `woken`: it could not run
// before; else it has only been sent from its CPU.
void lines_up_locked(Esper &e, bool woken, uint64_t now) {
    if (woken) {
        g_ruler.looks(g_runs, now);
        e.up_since = e.paid;
    }
    g_ruler.add(e.turn, woken);
    __atomic_store_n(&g_waiting, g_waiting + 1, __ATOMIC_RELEASE);
}
void leaves_line_locked(Esper &e) {
    g_ruler.drop(e.turn);
    __atomic_store_n(&g_waiting, g_waiting - 1, __ATOMIC_RELEASE);
}

// What it has used by now counts: at every beat of the timer for the task that runs, and when it
// leaves its CPU. For its cgroup, too; but cpu.max is for those who share (as on Linux). (Who is on no CPU has paid.)
void pays_locked(Esper &e, uint32_t cpu, uint64_t now) {
    const uint64_t used = __atomic_load_n(&e.used.user, __ATOMIC_RELAXED) + __atomic_load_n(&e.used.system, __ATOMIC_RELAXED);
    if (e.turn.urgency == 0) cgroup_has_run_locked(e.group->cgroup, used - e.paid);
    e.paid = used;
    g_ruler.pays(e.turn, cpu, now);
}

// This CPU has another task in its hands from now on, or none.
void run_here_locked(Esper *e, uint64_t now) {
    const uint32_t cpu = arch::this_cpu_id();
    Esper *const was = g_running[cpu];
    pr2_call_over(); // (it sleeps, or has run long enough: either way it is in no call that would go on)
    if (was == e) return;
    scan_switch_locked(e, now);
    __atomic_store_n(&g_running[cpu], nullptr, __ATOMIC_RELAXED);
    if (was != nullptr) {
        was->on_cpu = false;
        pays_locked(*was, cpu, now);
        if (was->state == EsperState::ready) lines_up_locked(*was, false, now);
        else g_ruler.lies_down(was->turn, g_runs, now);
    }
    if (e != nullptr) {
        leaves_line_locked(*e);
        g_ruler.takes(e->turn, cpu, now);
        __atomic_store_n(&g_running[cpu], e, __ATOMIC_RELAXED);
        ++g_shifts[cpu];
        e->state = EsperState::running;
        e->on_cpu = true;
        e->last_cpu = static_cast<uint8_t>(cpu);
        esper_rests(false);
    }
    g_ruler.wants(g_runs, now);
}

// It has had what its cgroup may have (cpu.max, io.max), and lies down until there is more: the CPU
// has nothing to do rather than that.
uint64_t has_to_rest_locked(const Esper &e, uint64_t now) {
    return e.group->cgroup >= 0 ? cgroup_rests_until_locked(e.group->cgroup, now, e.turn.urgency == 0) : 0;
}
void rest_locked(Esper &e, uint64_t until) {
    e.hardcap_park = true;
    e.wake_cntpct = until;
    esper_publish_waiting_locked(e);
    esper_deadline_armed_locked(until);
}

// Who is next on this CPU, which `has` has until now, or nobody; or simply who has come first (sched_yield()). It
// stays in its line. nullptr: nobody waits who could be here.
uint32_t resting() { return __atomic_load_n(&g_resting, __ATOMIC_RELAXED) & g_ruler.open; }
Esper *next_locked(const Esper *has, uint64_t now, bool longest_waiting = false) {
    const uint32_t cpu = arch::this_cpu_id();
    // PR_INDEX_SET_CPUS: a CPU that does not take part takes up nobody (CPU 0 always does).
    if ((g_ruler.open >> cpu & 1) == 0) return nullptr;
    const uint32_t rest = resting() & ~(1u << cpu);
    for (;;) {
        Turn *const t = g_ruler.next(cpu, now, has != nullptr ? &has->turn : nullptr, g_runs, rest, longest_waiting);
        if (t == nullptr) return nullptr;
        Esper &e = whose(*t);
        const uint64_t until = has_to_rest_locked(e, now);
        if (until == 0) return &e;
        rest_locked(e, until);
    }
}

// CPU `c` is to look: this one does so on its way back to EL0. (Done with the lock or without.)
void tells(uint32_t c) {
    if (c == arch::this_cpu_id()) {
        g_owes[c].looks = true;
        return;
    }
    if (g_kick_cpu == nullptr) return;
    const uint32_t bit = 1u << c;
    if ((__atomic_load_n(&g_resting, __ATOMIC_SEQ_CST) & bit) != 0 && (__atomic_fetch_or(&g_called, bit, __ATOMIC_SEQ_CST) & bit) != 0) return; // (it comes)
    g_kick_cpu(c);
}
// CPU 0 last: it has the clock and the network to look after.
uint32_t one_of(uint32_t cpus) {
    const uint32_t from = (cpus & ~1u) != 0 ? cpus & ~1u : cpus;
    return from & (0u - from);
}

const char *state_name(EsperState s) {
    switch (s) {
    case EsperState::making:  return "making";
    case EsperState::ready:   return "ready";
    case EsperState::running: return "running";
    case EsperState::waiting: return "waiting";
    case EsperState::dead:    return "exited";
    }
    return "?";
}

} // namespace

// ---- the two transitions ---------------------------------------------------------------------
static uint32_t g_deep = 0;
static void wakes_from_deep_locked(Esper &e) {
    if (e.deep) --g_deep;
    e.deep = false;
}
uint32_t esper_deep_locked() { return g_deep; }

void esper_publish_ready_locked(Esper &e) {
    wakes_from_deep_locked(e);
    // Awake, it waits for nothing any more, and has no deadline. (That of a poll() which something
    // to read had ended early used to stay, and woke the task out of its next standstill: the
    // parent of a vfork() ran on its child's stack, a traced program left its stop by itself.)
    g_sleepers.drop(e.sleep);
    e.wake_cntpct = 0;
    e.ipc_wait_kind = Esper::IpcWaitKind::None;
    e.lock_wait.holder = 0;
    item_take_down_locked(e.ear);
    e.state = EsperState::ready;
    // (On a CPU it is still if that one is about to take up somebody else: then it goes into the
    // line when it has left.)
    if (!e.on_cpu && !e.turn.waits) {
        const uint64_t now = scan_cycles();
        lines_up_locked(e, true, now);
        g_ruler.wants(g_runs, now);
    }
    g_owes[arch::this_cpu_id()].woken = true;
}
void esper_publish_waiting_locked(Esper &e) {
    e.state = EsperState::waiting;
    if (e.turn.waits) { // (it could have run)
        const uint64_t now = scan_cycles();
        leaves_line_locked(e);
        g_ruler.lies_down(e.turn, g_runs, now);
        g_ruler.wants(g_runs, now);
    }
    if (!e.deep && esper_sleeps_deep(e)) {
        e.deep = true;
        ++g_deep;
    }
    esper_sleep_until_locked(e, e.wake_cntpct);
    item_pass_on_locked(e); // (called for something, and it has not come to look: somebody else, then)
}
void esper_sleep_until_locked(Esper &e, uint64_t deadline) {
    e.wake_cntpct = deadline;
    g_sleepers.drop(e.sleep);
    if (deadline != 0 && e.state == EsperState::waiting) g_sleepers.add(e.sleep, deadline);
}

bool esper_no_ready_observed() { return !g_ruler.anybody(arch::this_cpu_id()); }
uint32_t esper_able_locked() {
    uint32_t n = g_waiting;
    for (const Esper *const r : g_running) n += r != nullptr && (r->state == EsperState::running || r->state == EsperState::ready);
    return n;
}

// ---- all there are ---------------------------------------------------------------------------
Esper *esper_at(uint32_t slot) {
    Esper **const at = slot < 1u << 19 ? g_slots.at(static_cast<int>(slot)) : nullptr;
    return at != nullptr ? __atomic_load_n(at, __ATOMIC_ACQUIRE) : nullptr;
}
Esper *esper_next_locked(uint32_t slot) {
    const int n = slot < 1u << 19 ? g_slots.next(static_cast<int>(slot)) : -1;
    return n >= 0 ? *g_slots.at(n) : nullptr;
}
uint32_t esper_seen(uint32_t pid, const Esper *who) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const uint32_t n = number_seen(number_find_locked(number_root(), pid), who);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return n;
}
uint32_t esper_count() { return g_slots.count(); }
// As Linux has it (fork_init()): the kernel stacks of all of them, 16 KiB each there, could take an
// eighth of the memory. (Here a task has none of its own, but a page for itself, and what
// else it takes.)
uint32_t esper_most() {
    if (g_most == 0) {
        const uint64_t n = tree_diagram_total_pages() / 32;
        g_most = n < 20 ? 20 : static_cast<uint32_t>(n);
    }
    return g_most;
}
bool esper_set_most(uint32_t most) {
    if (most == 0 || most > 0x3fffffff) return false;
    __atomic_store_n(&g_most, most, __ATOMIC_RELAXED);
    return true;
}
static uint64_t g_births = 0;
uint64_t esper_births() { return __atomic_load_n(&g_births, __ATOMIC_RELAXED); }

bool esper_owned_by(Esper &me, uint32_t uid) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    bool is = me.counts_for == uid;
    if (!is) {
        // (Linux flag_nproc_exceeded(): those that they have already, this one not counted.)
        const bool many = uid != 0 && ledger_has(uid, Good::tasks) > me.group->rlimits[6 /*RLIMIT_NPROC*/].cur;
        is = ledger_take(uid, Good::tasks, 1, ~0ull);
        if (is) {
            ledger_give(static_cast<uint32_t>(me.counts_for), Good::tasks, 1);
            me.counts_for = uid;
            me.too_many = many;
        }
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return is;
}

// (Nobody runs it any more, or looks at it: what is a task's own it finds without any lock until then.)
static void gone_locked(Esper &e) {
    number_drop(e.number);
    number_space_drop(e.births);
    e.~Esper();
    dark_matter_free(&e);
}
// Its slot and its numbers are free for others. (If the first one of a new pid namespace is not to
// be, there never will be one: Linux free_pid().)
void esper_vanish_locked(Esper &e) {
    if (e.slot != kNoSlot) g_slots.leave(static_cast<int>(e.slot));
    if (e.counts_for >= 0) ledger_give(static_cast<uint32_t>(e.counts_for), Good::tasks, 1);
    cgroup_task_goes_locked(e);
    if (e.tracer != nullptr) group_trace_locked(e, nullptr);
    if (e.number != nullptr) {
        // (A namespace whose first one is not to be, for want of memory, begins anew with the next.)
        if (NumberSpace &space = esper_space(e); !e.born && space.level != 0 && number_in(e.number, space) == 1) space.last = 0;
        if (e.number->task == &e) e.number->task = nullptr;
        number_left_locked(*e.number);
    }
    if (esper_in_use_locked(e)) {
        row_add<&Esper::owing>(g_departed, e);
        __atomic_store_n(&g_remains, g_remains + 1, __ATOMIC_RELEASE);
    } else {
        gone_locked(e);
    }
}
void esper_sweep_locked() {
    for (Esper *e = g_departed.first, *next; e != nullptr; e = next) {
        next = e->owing.after;
        if (esper_in_use_locked(*e)) continue;
        row_drop<&Esper::owing>(g_departed, *e);
        __atomic_store_n(&g_remains, g_remains - 1, __ATOMIC_RELEASE);
        gone_locked(*e);
    }
}

// ---- the beginning of a task -----------------------------------------------------------------
static_assert(sizeof(Esper) <= 4096); // (it has a page: dark_matter.hpp)

// What the kernel's own begin with (Linux: INIT_RLIMITS, fork_init()); all others have what
// their parent has.
static void usual_limits(Rlim (&all)[kRlimits]) {
    constexpr uint64_t kInf = ~uint64_t(0);
    for (Rlim &r : all) r = {kInf, kInf}; // CPU, FSIZE, DATA, RSS, AS, LOCKS, RTTIME
    all[3] = {8 * 1024 * 1024, kInf};     // STACK
    all[4] = {0, kInf};                   // CORE
    all[6] = {esper_most() / 2, esper_most() / 2}; // NPROC
    all[7] = {1024, 4096};                // NOFILE
    all[8] = {64 * 1024, kInf};           // MEMLOCK
    all[11] = all[6];                     // SIGPENDING
    all[12] = {819200, 819200};           // MSGQUEUE
    all[13] = {0, 0};                     // NICE
    all[14] = {0, 0};                     // RTPRIO
}

int esper_create(const char *name, Esper *parent, uint64_t flags) {
    const bool thread = (flags & kCloneThread) != 0;
    auto *const e = static_cast<Esper *>(dark_matter_alloc(sizeof(Esper)));
    Group *const g = thread ? nullptr : static_cast<Group *>(dark_matter_alloc(sizeof(Group)));
    if (e == nullptr || (!thread && g == nullptr)) {
        dark_matter_free(e);
        dark_matter_free(g);
        return -12;
    }
    __builtin_memset(static_cast<void *>(e), 0, sizeof(Esper)); // (it holds nothing yet: NumberRef)
    *e = Esper{};
    e->slot = kNoSlot;
    e->ear.who = e;
    for (uint32_t i = 0; name[i] != 0 && i + 1 < sizeof(e->name); ++i) e->name[i] = name[i];
    e->start_tick = linux_timerfd_now_ns(false) / 10000000;
    if (g != nullptr) *g = Group{};
    int no = 0, deep = 0;
    NumberSpace &in = parent != nullptr ? *parent->births : number_root(); // (only the task itself changes that)
    if ((flags & kCloneNewPid) != 0) e->births = number_space_new(in, &deep);
    else number_space_hold(*(e->births = &in));

    const uint64_t irq = anti_skill_lock_irqsave(g_esper_lock);
    if (g_ruler.beat == 0) {
        g_ruler.begin(scan_frequency());
        g_ruler.opens((1u << g_online_cpus) - 1);
    }
    if (!thread) {
        static uint64_t last = 0;
        g->identity = ++last;
        if (parent != nullptr) for (uint32_t i = 0; i < kRlimits; ++i) g->rlimits[i] = parent->group->rlimits[i];
        else usual_limits(g->rlimits);
    } else {
        ++parent->group->left; // (the process is not over before this has come to an end, one way or the other)
    }
    e->group = thread ? parent->group : g;
    // Now all that others may have to go without if this one gets it. Who has a right to more (as
    // Linux has it) is not refused because of what the user has.
    const uint32_t uid = parent != nullptr ? parent->uid : 0;
    const bool may = parent == nullptr || uid == 0 || (parent->cap_eff & (1ull << 24 | 1ull << 21)) != 0; // SYS_RESOURCE, SYS_ADMIN
    const int cgroup = parent != nullptr ? parent->group->cgroup : -1;
    if (parent != nullptr && !esper_task_alive(*parent))
        no = -4; // (another CPU has ended it meanwhile: whatever waits for it, it sees to nothing any more)
    else if (parent != nullptr && parent->abi == Abi::Linux &&
        ((signals_waiting(parent) & ~parent->sig_mask) != 0 || parent->job_pending_stop != 0 || parent->puppet.given != 0 ||
         (parent->tracer != nullptr && (parent->puppet.trap || parent->puppet.news))))
        no = kSignalFirst; // (what called_away_locked() looks for)
    if (no == 0) {
        if (ledger_take(uid, Good::tasks, 1, may ? ~0ull : parent->group->rlimits[6].cur)) {
            e->counts_for = uid;
            if (parent != nullptr) parent->too_many = false; // (there is room)
        } else {
            no = -11;
        }
    }
    if (no == 0) no = esper_count() >= esper_most() ? -11 : deep;
    if (no == 0) {
        if (Number *const n = number_new_locked(*e->births, &no); n != nullptr) e->number = number_hold(n);
    }
    if (no == 0 && !cgroup_task_comes_locked(*e, cgroup, parent == nullptr)) {
        no = -11;
        // (There is nobody after a first one that its cgroup has no room for. Linux free_pid(): PIDNS_ADDING)
        if (e->births->level != 0 && number_in(e->number, *e->births) == 1) e->births->closed = true;
    }
    if (no == 0) {
        const int slot = g_slots.take();
        if (slot >= 0) {
            e->slot = static_cast<uint32_t>(slot);
            __atomic_store_n(g_slots.at(slot), e, __ATOMIC_RELEASE);
            e->pid = e->number->at[0].n;
            e->tgid = thread ? parent->tgid : e->pid;
        } else {
            no = slot == -12 ? -12 : -11;
        }
    }
    if (no != 0) {
        if (thread) --parent->group->left;
        esper_vanish_locked(*e);
        dark_matter_free(g);
    } else if (parent != nullptr && !thread) {
        // What is sent to its process group from now on the child shall have, too.
        e->maker = parent;
        parent->making_process = true;
        parent->for_child = 0;
        ++parent->group->making;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, irq);
    return no != 0 ? no : static_cast<int>(e->slot);
}

static void made_locked(Esper &e) {
    if (e.maker == nullptr) return;
    e.maker->making_process = false;
    --e.maker->group->making;
    e.maker = nullptr;
}

int esper_born_locked(Esper &e, Esper *parent, uint64_t flags) {
    const bool thread = (flags & kCloneThread) != 0;
    const uint64_t sent = parent != nullptr ? parent->for_child : 0;
    made_locked(e);
    if (parent != nullptr && !esper_task_alive(*parent)) return -4; // (nobody will see that)
    if (esper_space(e).closed) return -12;
    e.born = true;
    e.number->task = &e;
    __atomic_store_n(&g_births, g_births + 1, __ATOMIC_RELAXED);
    if (parent != nullptr) {
        // It has not used anything yet, but its parent has. It is as nice and as urgent as that, and may be on the same CPUs;
        // but if the parent has asked for it (SCHED_RESET_ON_FORK) it is not more than anybody.
        const Turn &its = parent->turn;
        e.turn.cpus = its.cpus;
        const bool more = its.alone && (its.urgency != 0 || its.nice < 0);
        e.turn.policy = more && its.urgency != 0 ? 0 : its.policy;
        e.turn.urgency = more ? 0 : its.urgency;
        e.turn.nice = more ? 0 : its.nice;
        pays_locked(*parent, arch::this_cpu_id(), scan_cycles());
        g_ruler.begins(e.turn, parent->turn);
    }
    group_joins_locked(e, parent, flags);
    for (int sig = 1; sig <= static_cast<int>(kSignals); ++sig)
        if (!thread && (sent >> (sig - 1) & 1u) != 0) {
            const SigOrigin nobody; // (as on Linux: of these the child is not told who has sent them)
            (void)signal_post_locked(&e, true, sig, &nobody);
        }
    esper_publish_ready_locked(e);
    return 0;
}
int esper_born(int slot, Esper *parent, uint64_t flags) {
    const uint64_t irq = anti_skill_lock_irqsave(g_esper_lock);
    const int no = esper_born_locked(*esper_at(static_cast<uint32_t>(slot)), parent, flags);
    anti_skill_unlock_irqrestore(g_esper_lock, irq);
    esper_kick_secondaries(); // one of them can take it up while this CPU goes on
    return no;
}
void esper_abort_create(int slot) {
    const uint64_t irq = anti_skill_lock_irqsave(g_esper_lock);
    Esper &e = *esper_at(static_cast<uint32_t>(slot));
    made_locked(e);
    esper_bury_locked(e);
    anti_skill_unlock_irqrestore(g_esper_lock, irq);
}

// ---- the CPUs --------------------------------------------------------------------------------
Esper *esper_running() { return g_running[arch::this_cpu_id()]; }
Esper *esper_running_on_locked(uint32_t cpu) { return cpu < kCpus ? g_running[cpu] : nullptr; }
int esper_running_index() { return esper_index(g_running[arch::this_cpu_id()]); }
uint64_t esper_shifts() { return g_shifts[arch::this_cpu_id()]; }

void esper_set_active_esper(Esper *e) { __atomic_store_n(&g_executing[arch::this_cpu_id()], e, __ATOMIC_RELEASE); }
void esper_clear_active_esper() { esper_set_active_esper(nullptr); }
void esper_look_locked(Esper &e) { __atomic_store_n(&g_looked_at[arch::this_cpu_id()], &e, __ATOMIC_RELEASE); }
void esper_look_away() { __atomic_store_n(&g_looked_at[arch::this_cpu_id()], nullptr, __ATOMIC_RELEASE); }

bool esper_in_use_locked(const Esper &e) {
    for (uint32_t c = 0; c < kCpus; ++c)
        if (g_running[c] == &e || __atomic_load_n(&g_executing[c], __ATOMIC_ACQUIRE) == &e ||
            __atomic_load_n(&g_looked_at[c], __ATOMIC_ACQUIRE) == &e) return true;
    return false;
}
template <typename Is> static uint32_t cpus_locked(Is is) {
    uint32_t cpus = 0;
    for (uint32_t c = 0; c < kCpus; ++c) {
        const Esper *const claimed = g_running[c], *const executed = __atomic_load_n(&g_executing[c], __ATOMIC_ACQUIRE);
        if ((claimed != nullptr && is(*claimed)) || (executed != nullptr && is(*executed))) cpus |= 1u << c;
    }
    return cpus;
}
uint32_t esper_cpus_of_locked(const Esper &e) {
    return cpus_locked([&e](const Esper &t) { return &t == &e; });
}
uint32_t esper_cpus_of_locked(const Group &g) {
    return cpus_locked([&g](const Esper &t) { return t.group == &g; });
}
uint32_t esper_cpus_with_locked(const PersonalReality *mm, uint32_t barriers) {
    return cpus_locked([=](const Esper &t) { return t.mm != nullptr && (mm != nullptr ? t.mm == mm : barriers == 0 || (__atomic_load_n(&t.mm->barriers, __ATOMIC_RELAXED) & barriers) != 0); });
}
void esper_kick_cpus(uint32_t cpus) {
    if (g_kick_cpu == nullptr) return;
    for (; cpus != 0; cpus &= cpus - 1) g_kick_cpu(static_cast<uint32_t>(__builtin_ctz(cpus))); // (nothing for the caller's own)
}

// Other CPUs take part from now on: everybody stands in another line, as far from the others there as he was. (For a moment how far that
// is stands where else is how far he has come.)
void esper_set_online_cpus(uint32_t n) {
    n = n == 0 ? 1 : n > kCpus ? kCpus : n;
    constexpr uint64_t kMiddle = 1ull << 62;
    const auto counts = [](const Esper &e) { return e.born && (e.state != EsperState::dead || e.remains != Esper::Remains::none); };
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const uint64_t now = scan_cycles();
    __atomic_store_n(&g_online_cpus, n, __ATOMIC_RELAXED);
    for (uint32_t cpu = 0; cpu < kCpus; ++cpu)
        if (g_running[cpu] != nullptr) pays_locked(*g_running[cpu], cpu, now);
    g_ruler.looks(g_runs, now);
    for (Esper *e = esper_next_locked(0); e != nullptr; e = esper_next_locked(e->slot + 1)) {
        if (!counts(*e)) continue;
        const uint64_t off = kMiddle + static_cast<uint64_t>(g_ruler.off(e->turn));
        if (e->turn.waits) leaves_line_locked(*e);
        e->turn.share.at = off;
    }
    g_ruler.opens((1u << n) - 1);
    for (Esper *e = esper_next_locked(0); e != nullptr; e = esper_next_locked(e->slot + 1)) {
        if (!counts(*e)) continue;
        g_ruler.stands_anew(e->turn, static_cast<int64_t>(e->turn.share.at - kMiddle));
        if (e->state == EsperState::ready && !e->on_cpu) lines_up_locked(*e, false, now);
    }
    g_ruler.wants(g_runs, now);
    for (uint32_t cpu = 0; cpu < kCpus; ++cpu)
        if (g_running[cpu] != nullptr || cpu < n) tells(cpu); // (whom it has may have to go; and somebody may wait for it)
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}
void esper_set_kick(void (*fn)(uint32_t cpu)) { g_kick_cpu = fn; }

// ---- as long as a CPU has nothing to do, nobody who could run waits --------------------------
//
// A CPU without a task says that it rests, looks once more, and lies down. Whoever makes somebody
// ready calls as many of those as there are tasks without a CPU: when it goes on with its own
// program. If it looks for a task itself before, it takes one of them, and calls for the others.
//
// (One used to be called for each occasion, however many had become ready. Of three threads that a
// broadcast had woken on four CPUs one ran after 15 us, the second after 4.5 ms and the third
// after 9: at the next beats of the CPUs that nobody had called.)
void esper_rests(bool on) {
    const uint32_t bit = 1u << arch::this_cpu_id();
    if (on) {
        __atomic_fetch_or(&g_resting, bit, __ATOMIC_SEQ_CST);
        __atomic_fetch_and(&g_called, ~bit, __ATOMIC_SEQ_CST);
        // Either it sees now who is ready, or whoever is made so later sees that it rests.
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
    } else if ((__atomic_load_n(&g_resting, __ATOMIC_RELAXED) & bit) != 0) {
        __atomic_fetch_and(&g_resting, ~bit, __ATOMIC_SEQ_CST);
    }
}

void esper_goes_on() {
    const uint32_t here = arch::this_cpu_id(), bit_here = 1u << here;
    Owes &owes = g_owes[here];
    const bool woken = owes.woken || owes.earlier;
    const bool called = (__atomic_load_n(&g_called, __ATOMIC_RELAXED) & bit_here) != 0;
    if (!woken && !owes.left && !called) return;
    owes.woken = owes.earlier = owes.left = false;
    if (called) __atomic_fetch_and(&g_called, ~bit_here, __ATOMIC_SEQ_CST); // (it does not come: somebody else shall)
    // So many could run and have no CPU. (None: they have been taken up already.)
    const uint32_t n = __atomic_load_n(&g_waiting, __ATOMIC_ACQUIRE);
    if (n == 0 || g_kick_cpu == nullptr) return;
    __atomic_thread_fence(__ATOMIC_SEQ_CST); // (see esper_rests())
    const uint32_t others = __atomic_load_n(&g_ruler.open, __ATOMIC_RELAXED) & ~bit_here;
    uint32_t told = __atomic_load_n(&g_called, __ATOMIC_RELAXED) & others;
    uint32_t rest = __atomic_load_n(&g_resting, __ATOMIC_RELAXED) & others & ~told;
    if (__atomic_load_n(&g_ruler.bound, __ATOMIC_RELAXED) == 0 && __atomic_load_n(&g_ruler.hurry, __ATOMIC_RELAXED) == 0) {
        // Everybody can be anywhere: as many CPUs come as there are tasks. Those that have been called before, and have not
        // looked yet, are among them.
        uint32_t coming = 0;
        for (; told != 0; told &= told - 1) ++coming;
        while (coming < n && rest != 0) {
            const uint32_t bit = one_of(rest);
            rest &= ~bit;
            if ((__atomic_fetch_or(&g_called, bit, __ATOMIC_SEQ_CST) & bit) != 0) { ++coming; continue; }
            if ((__atomic_load_n(&g_resting, __ATOMIC_SEQ_CST) & bit) == 0) { // (it has found something in this moment)
                __atomic_fetch_and(&g_called, ~bit, __ATOMIC_SEQ_CST);
                continue;
            }
            ++coming;
            g_kick_cpu(static_cast<uint32_t>(__builtin_ctz(bit)));
        }
        if (coming == 0 && woken && others != 0) owes.asks = true;
        return;
    }
    // Each is called for whom it can take; those who can be in few places have the first choice.
    g_ruler.each([&](const MeasureHeart::Line &l, uint32_t set) {
        uint32_t left = __atomic_load_n(&l.many, __ATOMIC_RELAXED);
        for (uint32_t c = told & set; c != 0 && left != 0; c &= c - 1, --left) told &= ~(c & (0u - c));
        for (; (rest & set) != 0 && left != 0; --left) {
            const uint32_t bit = one_of(rest & set);
            rest &= ~bit;
            tells(static_cast<uint32_t>(__builtin_ctz(bit)));
        }
        if (left != 0 && woken) owes.asks = true;
        return true;
    });
}
bool esper_calls() {
    esper_goes_on();
    const uint32_t here = arch::this_cpu_id();
    Owes &owes = g_owes[here];
    if (owes.asks) {
        owes.asks = false;
        // Whoever is urgent has this CPU, too, if it is the one. For the others it goes on as it is for now: who has written an
        // answer often waits for the next question, and then nobody has to get up.
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock), now = scan_cycles();
        g_ruler.each([&](const MeasureHeart::Line &l, uint32_t) {
            if (l.urgent.first != nullptr)
                if (const int c = g_ruler.calls(*l.urgent.first, now, g_runs, resting()); c >= 0) tells(static_cast<uint32_t>(c));
            if (l.sharing.first != nullptr)
                if (const int c = g_ruler.calls(*l.sharing.first, now, g_runs, resting(), 1u << here); c >= 0) tells(static_cast<uint32_t>(c));
            return true;
        });
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
    return owes.looks;
}

void esper_leaves_to_others() {
    const Owes &owes = g_owes[arch::this_cpu_id()];
    if (owes.woken || owes.earlier || owes.left || owes.asks) (void)esper_calls();
}

void esper_kick_secondaries() {
    Owes &owes = g_owes[arch::this_cpu_id()];
    if (!owes.woken) return;
    if (owes.earlier) return esper_goes_on();
    owes.woken = false;
    owes.earlier = true;
}

// ---- who sleeps until when -------------------------------------------------------------------
namespace {
// Scheduler lock protects the next check promised by CPU 0, and any
// earlier remote deadline not yet installed in CPU 0's banked timer.
uint64_t g_cpu0_check = 0;
uint64_t g_cpu0_request = 0;
// Before this time CPU 0 has nothing to look for: no deadline comes earlier, and the next beat
// does not either (at a beat it also finds timers whose process is gone, and limits of CPU
// time). 0 while it idles: the timer is then set for the idle scan, and the first task it
// picks up needs its beat back.
uint64_t g_cpu0_due = 0;
} // namespace

void esper_cpu0_sleeps_until_locked(uint64_t cntpct) {
    g_cpu0_check = cntpct;
    g_cpu0_request = 0; // the idle scan included all armed deadlines
    g_cpu0_due = 0;
}
void esper_deadline_armed_locked(uint64_t deadline) {
    if (!deadline) return;
    if (deadline < g_cpu0_due) g_cpu0_due = deadline;
    if (arch::this_cpu_id() == 0) {
        // A local timer can be armed without a pick before returning to EL0.
        g_cpu0_check = last_order_busy_deadline(deadline);
        return;
    }
    if (!g_kick_cpu || deadline >= g_cpu0_check) return;
    if (g_cpu0_request) {
        if (deadline < g_cpu0_request) g_cpu0_request = deadline;
        return;
    }
    g_cpu0_request = deadline;
    g_kick_cpu(0);
}
void esper_deadline_armed(uint64_t deadline) {
    if (deadline == 0) return;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    esper_deadline_armed_locked(deadline);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}
uint64_t esper_next_due_locked() {
    const uint64_t net = net_next_due(); // (UINT64_MAX: nothing)
    const uint64_t all[] = {g_sleepers.first_at(), group_alarm_due_locked(), jikanwari_next_due_locked(),
                            timerfd_next_due(), net != UINT64_MAX ? net : 0, pen_next_due()};
    uint64_t due = 0;
    for (const uint64_t t : all)
        if (t != 0 && (due == 0 || t < due)) due = t;
    return due;
}

// Whose time has come: they are ready. Only CPU 0 looks (if every idle CPU did, each of them would
// wake for the others' sleepers), whenever it picks or could give up its task, and at once if
// nothing can be due yet.
static bool wake_sleepers_locked(uint64_t now) {
    if (arch::this_cpu_id() != 0 || (now < g_cpu0_due && g_cpu0_request == 0)) return false;
    for (Date *d; (d = g_sleepers.first()) != nullptr && d->at <= now;) {
        Esper &e = whose(*d);
        e.hardcap_park = false; // its cgroup may go on
        // Two calls are over with that; any other is made again, and finds it out.
        if (e.ipc_wait_kind == Esper::IpcWaitKind::Futex) call_answers_locked(e, static_cast<uint64_t>(-110)); // -ETIMEDOUT
        else if (e.ipc_wait_kind == Esper::IpcWaitKind::Sleep) call_answers_locked(e, 0);
        else esper_publish_ready_locked(e);
    }
    (void)timerfd_beat_locked(now);
    // Timers after the sleepers. A periodic one may get its next date in there.
    fortis931_itimer_tick_locked();
    // When it has to look again. What is due already (the interval of a timer may be shorter than
    // the way through here) waits for the next interrupt: nobody goes round in circles in here.
    const uint64_t after = arch::counter();
    uint64_t next = esper_next_due_locked();
    if (next != 0 && next <= after) next = after + 1;
    // An interrupt can itself wake a poller before its deadline. The request is kept even if that one
    // has not managed to lie down again yet.
    if (g_cpu0_request > now && (next == 0 || g_cpu0_request < next)) next = g_cpu0_request;
    g_cpu0_request = 0;
    g_cpu0_due = g_cpu0_check = last_order_busy_deadline(next); // (no later than the beat)
    return true;
}

// ---- whose turn it is ------------------------------------------------------------------------
namespace {
// A look at who is next, from its beginning to its end.
struct Look {
    bool woken, looked = false; // somebody has become ready before it; it was really made
    uint64_t now;
    explicit Look(uint64_t at) : now(at) {
        const uint32_t cpu = arch::this_cpu_id(), bit = 1u << cpu;
        if ((__atomic_load_n(&g_called, __ATOMIC_RELAXED) & bit) != 0) // (here it is)
            __atomic_fetch_and(&g_called, ~bit, __ATOMIC_SEQ_CST);
        g_owes[cpu].looks = false;
        if (wake_sleepers_locked(now)) now = scan_cycles();
        woken = g_owes[cpu].woken || g_owes[cpu].earlier;
        if (cpu == 0 && g_ruler.bound != 0 && now - g_levelled >= g_ruler.beat) {
            g_levelled = now;
            g_ruler.levels(g_runs, now);
        }
    }
    Esper *next(const Esper *has, bool longest_waiting = false) {
        looked = true;
        return next_locked(has, now, longest_waiting);
    }
    // For those that it leaves behind others are called when this CPU goes on. But if somebody has been sent away whom only certain CPUs can
    // take, one of these may have a task with less right to it; and if somebody urgent waits still, another CPU has to look: this one
    // may have been called for him, and has taken somebody else.
    void sent(const Esper &e) {
        if (!e.turn.waits || e.turn.urgency != 0 || g_ruler.bound == 0) return;
        const uint32_t rest = resting() & g_ruler.where(e.turn);
        const int c = rest != 0 ? __builtin_ctz(one_of(rest)) : g_ruler.calls(e.turn, now, g_runs, 0);
        if (c >= 0) tells(static_cast<uint32_t>(c));
    }
    ~Look() {
        if (!looked) return;
        if (g_ruler.hurry != 0)
            if (const int c = g_ruler.still(now, g_runs, resting()); c >= 0) tells(static_cast<uint32_t>(c));
        const bool left = g_waiting != 0;
        Owes &owes = g_owes[arch::this_cpu_id()];
        owes.woken = woken && left;
        owes.earlier = false;
        owes.left = left;
    }
    Look(const Look &) = delete;
    Look &operator=(const Look &) = delete;
};

int pick_locked(uint64_t now) {
    Look look(now);
    Esper *const next = look.next(nullptr);
    if (next != nullptr) run_here_locked(next, look.now);
    return esper_index(next);
}

int preempt_locked(Esper *cur, bool charge) {
    Look look(scan_cycles());
    // Another CPU may have ended it while this one was executing it at EL0, until this very
    // interrupt. It must never be resumed. (It used to go on running for as long as nothing else
    // was ready, and whoever wanted to free its page tables waited for that in vain.)
    if (cur != nullptr && !esper_task_alive(*cur)) return kEsperCurDead;
    const uint32_t cpu = arch::this_cpu_id();
    // At a beat of the timer what cur has used counts. (Between two of them somebody else has a turn
    // only who has just been woken, and is further back than cur was when its own began.)
    uint64_t rests = 0;
    if (charge && cur != nullptr) {
        pays_locked(*cur, cpu, look.now);
        rests = has_to_rest_locked(*cur, look.now);
        g_ruler.looks(g_runs, look.now);
        // At every beat CPU 0 looks for what has no date: limits of CPU time, timers that go by it, who has fallen behind. But if it has
        // looked in a moment when nobody could run, it sleeps for longer.
        if (cpu != 0) esper_deadline_armed_locked(look.now + g_ruler.beat);
    }
    const bool stays = cur != nullptr && rests == 0 && (g_ruler.where(cur->turn) >> cpu & 1) != 0;
    Esper *const next = look.next(stays ? cur : nullptr);
    if (rests != 0) {
        rest_locked(*cur, rests);
    } else if (cur != nullptr) {
        // It may be here still, and nobody has more right to be: it goes on.
        const bool goes = !stays || (next != nullptr && g_ruler.gives_way(cur->turn, next->turn, cpu, look.now, g_runs, charge));
        g_ruler.answered(cur->turn, next != nullptr ? &next->turn : nullptr, goes, charge);
        if (!goes) return -1;
        if (cur->state == EsperState::running) esper_publish_ready_locked(*cur);
    }
    if (next == nullptr) {
        if (cur == nullptr) return -1;
        run_here_locked(nullptr, look.now);
        if (rests == 0) look.sent(*cur);
        return kEsperCurRests;
    }
    run_here_locked(next, look.now);
    if (cur != nullptr) look.sent(*cur);
    return esper_index(next);
}

// The one above switches only to a task that has had less than cur; a yield is the caller saying
// "run someone else", so it switches to another one however far that is -- to the one that has waited
// longest (POSIX: the caller goes to the end of the queue). Going by who is furthest back would not
// do: two that yield all the time could hand the CPU back and forth between them, and pass over the
// one both of them wait for. Who is urgent yields only to whoever is so, too.
int yield_locked(Esper *cur) {
    Look look(scan_cycles());
    if (cur != nullptr && !esper_task_alive(*cur)) return kEsperCurDead;
    if (cur != nullptr) pays_locked(*cur, arch::this_cpu_id(), look.now);
    Esper *const next = look.next(cur, /*longest_waiting=*/true);
    if (next == nullptr || (cur != nullptr && next->turn.urgency < cur->turn.urgency)) return -1;
    if (cur != nullptr && cur->state == EsperState::running) {
        cur->turn.since = 0;
        esper_publish_ready_locked(*cur);
    }
    run_here_locked(next, look.now);
    return esper_index(next);
}

Esper *at_or_none(int slot) { return slot >= 0 ? esper_at(static_cast<uint32_t>(slot)) : nullptr; }
} // namespace

int esper_pick_and_claim() {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const int next = pick_locked(scan_cycles());
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return next;
}
int esper_park_and_pick_locked(int cur_idx) {
    const uint64_t now = scan_cycles();
    if (Esper *const cur = at_or_none(cur_idx); cur != nullptr) {
        // (Another CPU may have ended it while it was on its way here. It does not lie down then, or
        // nobody would ever find it dead. This CPU leaves it all the same.)
        if (cur->state == EsperState::running) esper_publish_waiting_locked(*cur);
        if (g_running[arch::this_cpu_id()] == cur) run_here_locked(nullptr, now);
    }
    return pick_locked(now);
}
int esper_preempt_and_pick(int cur_idx, bool charge) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const int answer = preempt_locked(at_or_none(cur_idx), charge);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return answer;
}
int esper_yield_and_pick(int cur_idx) {
    if (esper_no_ready_observed()) return -1; // (nobody waits who could be here: it goes on, and nobody else has to stand still for that)
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const int answer = yield_locked(at_or_none(cur_idx));
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return answer;
}

// (Whoever stands in a line has their place by that: they leave it for a moment, and a CPU that looks just then sees nobody.)
void esper_wishes_locked(Esper &e, const TurnWish &wish) {
    const auto is_to_be = [&] {
        e.turn.cpus = wish.cpus;
        e.turn.policy = wish.policy;
        e.turn.urgency = wish.urgency;
        e.turn.nice = wish.nice;
    };
    if (!esper_task_alive(e)) return is_to_be(); // (it has ended, and only says so: it stands nowhere any more)
    const uint64_t now = scan_cycles();
    const bool waits = e.turn.waits;
    if (waits) leaves_line_locked(e);
    if (e.on_cpu) pays_locked(e, e.last_cpu, now);
    g_ruler.changes(e.turn, g_runs, now, is_to_be);
    if (waits) lines_up_locked(e, false, now);
    g_ruler.wants(g_runs, now);
    if (e.on_cpu) tells(e.last_cpu);
    else if (waits) g_owes[arch::this_cpu_id()].woken = true;
}
void esper_inherits_locked(Esper &heir, const Esper &gone) {
    const uint64_t now = scan_cycles();
    const bool waits = heir.turn.waits;
    g_ruler.looks(g_runs, now);
    if (waits) leaves_line_locked(heir);
    g_ruler.inherits(heir.turn, gone.turn);
    if (waits) {
        lines_up_locked(heir, false, now);
        g_ruler.wants(g_runs, now);
        g_owes[arch::this_cpu_id()].woken = true;
    }
}
// (g_ruler has them in cycles of the counter, whose frequency need not be a multiple of 1 MHz.)
static constinit TurnRules g_rules = {100000, 1000000, 950000};
static uint64_t cycles_of(uint64_t us) {
    const uint64_t f = scan_frequency();
    return us / 1000000 * f + us % 1000000 * f / 1000000;
}
TurnRules esper_turn_rules() {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const TurnRules r = g_rules;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return r;
}
bool esper_set_turn_rule(uint64_t TurnRules::*which, uint64_t us) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    TurnRules r = g_rules;
    r.*which = us;
    const bool fits = r.round != 0 && r.period != 0 && (r.most == ~0ull || r.most <= r.period);
    if (fits) {
        g_rules = r;
        g_ruler.round = cycles_of(r.round);
        g_ruler.period = cycles_of(r.period);
        g_ruler.most = r.most == ~0ull ? ~0ull : cycles_of(r.most);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return fits;
}

// ---- [Lethe] the end of a task ---------------------------------------------------------------
void esper_bury_locked(Esper &e) {
    // (It may be in the middle of a call on another CPU. What it holds without a lock -- the writer of what
    // it is reading -- it lets go of itself, or goes with it.)
    e.awaits = 0;
    number_drop(e.childwait_for);
    number_drop(e.vfork_number);
    e.childwait_for = e.vfork_number = nullptr;
    // It stops for nobody any more, and does not lie there for its tracer either.
    e.job_pending_stop = 0;
    e.puppet.stopped = e.puppet.listens = false;
    e.puppet.given = 0;
    mental_out_has_come_locked(e);
    if (e.turn.waits) {
        leaves_line_locked(e);
        g_ruler.wants(g_runs, scan_cycles());
    }
    esper_sleep_until_locked(e, 0);
    wakes_from_deep_locked(e);
    e.state = EsperState::dead;
    item_deaf_locked(e);
    e.remains = Esper::Remains::owing;
    row_add<&Esper::owing>(g_owing, e);
    __atomic_store_n(&g_remains, g_remains + 1, __ATOMIC_RELEASE);
}
bool esper_remains() { return __atomic_load_n(&g_remains, __ATOMIC_ACQUIRE) != 0; }
bool esper_leaving() { return esper_remains() || __atomic_load_n(&g_leaving, __ATOMIC_ACQUIRE) != 0; }

// A dead task may still be in the middle of a system call on another CPU, or at EL0 there until that
// CPU's next interrupt, or between claim and resume: what it had is not taken from it as long as
// anybody refers to it.
Esper *esper_take_remains_locked() {
    for (Esper *e = g_owing.first; e != nullptr; e = e->owing.after) {
        if (esper_in_use_locked(*e)) continue;
        row_drop<&Esper::owing>(g_owing, *e);
        __atomic_store_n(&g_leaving, g_leaving + 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_remains, g_remains - 1, __ATOMIC_RELEASE);
        e->remains = Esper::Remains::leaving;
        return e;
    }
    return nullptr;
}

void esper_vfork_over_locked(Esper &child) {
    Esper *const parent = child.vfork_parent;
    if (parent == nullptr) return;
    child.vfork_parent = parent->vfork_child = nullptr;
    if (parent->state == EsperState::waiting && parent->ipc_wait_kind == Esper::IpcWaitKind::VforkDone) esper_publish_ready_locked(*parent);
}

void esper_settle_locked(Esper &e) {
    __atomic_store_n(&g_leaving, g_leaving - 1, __ATOMIC_RELEASE);
    e.remains = Esper::Remains::none;
    g_ruler.ends(e.turn);
    signals_clear_locked(e.own);
    esper_vfork_over_locked(e);
    if (e.vfork_child != nullptr) e.vfork_child = e.vfork_child->vfork_parent = nullptr; // (it was ended while it waited)
    while (e.tracees.first != nullptr) group_tracer_has_asked_locked(*e.tracees.first); // (as good as)
    group_loses_locked(e);
}

void esper_left(Esper &e) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const uint32_t cpu = arch::this_cpu_id();
    if (g_running[cpu] == &e) run_here_locked(nullptr, scan_cycles());
    if (g_executing[cpu] == &e) esper_clear_active_esper();
    // What it still has this CPU lets go of next, before that of others.
    if (e.remains == Esper::Remains::owing) {
        row_drop<&Esper::owing>(g_owing, e);
        row_add_first<&Esper::owing>(g_owing, e);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

void esper_report() {
    namespace district = imaginary_number_district;

    district::writeln("Espers (user processes):");
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (esper_next_locked(0) == nullptr) district::writeln("  (none yet; run 'user', 'exec <name>' or 'coexec ...')");
    for (const Esper *e = esper_next_locked(0); e != nullptr; e = esper_next_locked(e->slot + 1)) {
        district::write("  [pid ");
        district::dec(e->pid);
        district::write("] ");
        district::write(e->name);
        district::write(" state=");
        district::write(state_name(e->state));
        if (e->state == EsperState::dead && e->group->over) {
            district::write(" code=");
            district::dec(static_cast<uint64_t>(e->group->exit_code));
        }
        district::write("\n");
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

} // namespace index
