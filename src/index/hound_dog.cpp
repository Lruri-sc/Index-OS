#include "index/hound_dog.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/cgroup.hpp"
#include "index/esper.hpp"
#include "index/group.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/johanns_pen.hpp"
#include "index/perfect_memory.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/procfs.hpp"
#include "index/shahon.hpp"
#include "index/tree_diagram.hpp"
#include "index/usermode.hpp"

namespace index {

bool g_hound_trial = false;

namespace {

// Nobody is ended for more than this many pages next to one another: with most of the memory free there may be no such
// run (Linux PAGE_ALLOC_COSTLY_ORDER).
constexpr uint32_t kShort = 8;
// How much of the files is given back at a time. (Linux SWAP_CLUSTER_MAX is 32.)
constexpr uint32_t kAtOnce = 64;
// How often one who asks waits for somebody who is ending anyway, before he looks for somebody else.
constexpr uint32_t kPatience = 1000;
// So often mapped files are asked at once: others may bring back as much as is given.
constexpr uint32_t kRounds = 100;

struct Refused {
    uint32_t pages = 0; // next to one another; 0: nobody has been refused any
    int cgroup = -1;
    uint32_t waited = 0;
    uint64_t before = 0; // tree_diagram_given_back() at the beginning of the call
};
Refused g_refused[kMaxCpus];

uint64_t g_killed = 0, g_stalls = 0;
uint32_t g_preys = 0;       // memories of those who have been ended for them, and that are not back yet
uint64_t g_ended_last = 0;  // when that was
bool g_the_caller = false;

struct Trial {
    const Esper *who = nullptr;
    uint32_t at = 0, asked = 0;
} g_trial;

// Something that takes a moment on another CPU.
void pause() {
    for (const uint64_t until = arch::counter() + scan_frequency() / 100000; arch::counter() < until;) asm volatile("yield" ::: "memory");
}

// Is there enough for a call that has given back `again` pages when it had to give up? It will need those once more.
bool there_is(const Refused &r, uint64_t again) {
    return r.cgroup >= 0 ? cgroup_has_room(r.cgroup, again + r.pages) : tree_diagram_has(r.pages, again + r.pages);
}

// Has it borrowed the memory of its father, who waits for it (vfork())? That is not gained by ending it.
bool has_borrowed(const Group &g) { return g.leader->vfork_parent != nullptr; }

PersonalReality *memory_of(const Group &g) {
    for (const Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after)
        if (t->mm != nullptr) return t->mm;
    return nullptr;
}

// Who has been ended, for the log.
struct Prey {
    uint32_t pid = 0, uid = 0;
    int adj = 0;
    char name[sizeof(Esper::name)] = {};
    PersonalReality *mm = nullptr; // held
};

void tell(const Prey &prey, bool of_a_cgroup) {
    uint64_t kb[5]; // all that is mapped, and what is in memory of it: its own, of files, shared without a file; its tables
    bank_memory_of(prey.mm, kb);
    namespace district = imaginary_number_district;
    const district::Turn turn;
    const auto say = [](const char *before, uint64_t n, const char *after) {
        district::write(before);
        district::dec(n);
        district::write(after);
    };
    say(of_a_cgroup ? "Memory cgroup out of memory: Killed process " : "Out of memory: Killed process ", prey.pid, " (");
    district::write(prey.name);
    say(") total-vm:", kb[0], "kB");
    say(", anon-rss:", kb[1], "kB");
    say(", file-rss:", kb[2], "kB");
    say(", shmem-rss:", kb[3], "kB");
    say(", UID:", prey.uid, "");
    say(" pgtables:", kb[4], "kB oom_score_adj:");
    if (prey.adj < 0) district::write("-");
    district::dec(static_cast<uint64_t>(prey.adj < 0 ? -prey.adj : prey.adj));
    district::writeln("");
}

enum class Hunt : uint8_t { ended, on_the_way, nobody };

// Is the memory of somebody who was ended for it still on its way? (After a second nobody waits for it any longer: whoever
// waits may be the one who holds it. Linux: ten times 100 ms, oom_reap_task().)
bool prey_goes() {
    return __atomic_load_n(&g_preys, __ATOMIC_ACQUIRE) != 0 && arch::counter() - __atomic_load_n(&g_ended_last, __ATOMIC_RELAXED) < scan_frequency();
}

// The process that has most is ended, and with it all others that have the same memory.
Hunt end_somebody(int cgroup, bool patient) {
    Prey prey;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (prey_goes() || (patient && esper_leaving())) {
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        return Hunt::on_the_way;
    }
    Group *worst = nullptr;
    int64_t most = kHoundNever;
    const Esper *const me = esper_running();
    if (__atomic_load_n(&g_the_caller, __ATOMIC_RELAXED) && me != nullptr && hound_points_locked(*me->group) != kHoundNever) {
        worst = me->group;
    } else {
        for (Group *g = group_first_locked(); g != nullptr; g = g->all.after) {
            if (cgroup >= 0 && g->cgroup != cgroup) continue;
            const int64_t points = hound_points_locked(*g);
            if (points == kHoundNever || points < most) continue;
            most = points;
            worst = g;
        }
    }
    if (worst == nullptr) {
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        return Hunt::nobody;
    }
    const Esper &leader = *worst->leader;
    prey.pid = leader.tgid;
    prey.uid = leader.uid;
    prey.adj = worst->oom_adj;
    for (uint32_t i = 0; i + 1 < sizeof(prey.name) && leader.name[i] != 0; ++i) prey.name[i] = leader.name[i];
    prey.mm = memory_of(*worst);
    ++prey.mm->refs;
    prey.mm->prey = true;
    __atomic_store_n(&g_ended_last, arch::counter(), __ATOMIC_RELAXED);
    __atomic_add_fetch(&g_preys, 1, __ATOMIC_RELEASE);
    ++g_killed;
    for (Group *g = group_first_locked(), *next; g != nullptr; g = next) {
        next = g->all.after; // (whoever is ended stays for now: nobody has let go of anything yet)
        if (g == worst || (group_alive(*g) && g != number_root().first && memory_of(*g) == prey.mm)) group_die_locked(*g, 128 + 9, 9 /*SIGKILL*/);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    tell(prey, cgroup >= 0);
    reality_unref_mm(prey.mm);
    return Hunt::ended;
}

void nobody_is_left() { // (said once in a while, whoever asks how often)
    static uint64_t next = 0;
    const uint64_t now = arch::counter();
    if (uint64_t was = __atomic_load_n(&next, __ATOMIC_RELAXED); now < was || !__atomic_compare_exchange_n(&next, &was, now + 10 * scan_frequency(), false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return;
    imaginary_number_district::writeln("Out of memory, and no process that could be killed for it");
}

} // namespace

void hound_refused(uint32_t pages, int cgroup) {
    Refused &r = g_refused[arch::this_cpu_id()];
    r.pages = pages;
    r.cgroup = cgroup;
}
void hound_begins() {
    Refused &r = g_refused[arch::this_cpu_id()];
    r.pages = r.waited = 0;
    r.before = tree_diagram_given_back();
}
bool hound_asked(int64_t result) {
    if (g_refused[arch::this_cpu_id()].pages == 0) return false;
    switch (result) { // (none of them says that anything has been done)
    case -11:  // EAGAIN: sigqueue()
    case -12:  // ENOMEM
    case -14:  // EFAULT: a page of the program's
    case -23:  // ENFILE: pipe()
    case -37:  // ENOLCK: fcntl(), flock()
    case -105: // ENOBUFS: a socket
        return true;
    default: return false;
    }
}
void hound_has_it() { __atomic_sub_fetch(&g_preys, 1, __ATOMIC_RELEASE); }

int64_t hound_points_locked(const Group &g) {
    if (!group_alive(g) || &g == number_root().first || g.oom_adj == -1000 || has_borrowed(g)) return kHoundNever;
    const PersonalReality *const mm = memory_of(g);
    if (mm == nullptr) return kHoundNever; // (a program of the native ABI: it has eleven pages)
    return static_cast<int64_t>(__atomic_load_n(&mm->rss_pages, __ATOMIC_RELAXED) + __atomic_load_n(&mm->tables, __ATOMIC_RELAXED)) +
           g.oom_adj * static_cast<int64_t>(tree_diagram_total_pages() / 1000);
}

bool hound_hunts() {
    Refused &note = g_refused[arch::this_cpu_id()];
    const Refused r = note;
    note.pages = 0;
    // (Who has been ended himself does not go on for long: whatever he wanted it for.)
    const Esper *const me = esper_running();
    const auto alive = [me] { return me == nullptr || esper_task_alive(*me); };
    if (r.pages == 0 || !alive()) return false;
    if (r.cgroup < 0 && r.pages > kShort) return false;
    const FoliosOnTheSpot here; // (what is written back, and who is ended, is not the caller's attempt)
    const uint64_t again = tree_diagram_given_back() - r.before;
    if (there_is(r, again)) return true;
    __atomic_fetch_add(&g_stalls, 1, __ATOMIC_RELAXED);
    esper_goes_on(); // (this may take a while)
    for (uint32_t round = 0;; ++round) {
        if (skill_out_reap() && there_is(r, again)) return alive();
        if (prey_goes()) {
            pause();
            return alive();
        }
        if (round < kRounds && shahon_spare(r.cgroup, kAtOnce) != 0) {
            if (there_is(r, again)) return alive();
            continue;
        }
        if (r.cgroup < 0 && pen_relieves() && there_is(r, again)) return alive();
        switch (end_somebody(r.cgroup, ++note.waited < kPatience)) {
        case Hunt::on_the_way: pause(); return alive();
        case Hunt::ended: note.waited = 0; return alive();
        case Hunt::nobody: nobody_is_left(); return false;
        }
    }
}

HoundState hound_state() { return {__atomic_load_n(&g_killed, __ATOMIC_RELAXED), __atomic_load_n(&g_stalls, __ATOMIC_RELAXED)}; }
bool hound_takes_the_caller(const bool *set) {
    if (set != nullptr) __atomic_store_n(&g_the_caller, *set, __ATOMIC_RELAXED);
    return __atomic_load_n(&g_the_caller, __ATOMIC_RELAXED);
}

// ---- for the tests ------------------------------------------------------------------------------------

int64_t hound_trial(uint32_t n) {
    const uint32_t asked = g_trial.asked;
    g_trial = {n != 0 ? esper_running() : nullptr, n, 0};
    __atomic_store_n(&g_hound_trial, n != 0, __ATOMIC_RELEASE);
    return asked;
}
bool hound_tries() {
    if (g_trial.who == nullptr || g_trial.who != esper_running()) return false;
    if (++g_trial.asked != g_trial.at) return false;
    hound_refused(1);
    return true;
}

} // namespace index
