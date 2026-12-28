#include "index/cgroup.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/esper.hpp"

namespace index {

namespace {

// So much in every period. Nobody stops a task in the middle, and what it has taken too much of
// it has less of in the periods that follow.
struct Budget {
    uint64_t most = ~0ull;                    // ~0: there is no limit
    uint64_t period = 0, begun = 0, used = 0; // on the counter: how long one is, and since when this one lasts

    void set(uint64_t to, uint64_t length) {
        *this = {to != 0 ? to : 1, length != 0 ? length : 1, arch::counter(), 0};
    }
    void lift() { *this = {}; }
    bool limits() const { return most != ~0ull; }
    void goes_on(uint64_t now) {
        if (now < begun + period) return;
        const uint64_t over = (now - begun) / period;
        begun += over * period;
        used = used / most >= over ? used - over * most : 0;
    }
    void takes(uint64_t what, uint64_t now) {
        if (!limits()) return;
        goes_on(now);
        used += what;
    }
    uint64_t rests_until(uint64_t now) { // 0: it need not
        if (!limits()) return 0;
        goes_on(now);
        return used < most ? 0 : begun + used / most * period;
    }
};

struct Cgroup {
    char path[128] = {};
    bool used = false;
    int64_t pids_max = -1, memory_max = -1;
    uint32_t pids = 0;
    uint64_t memory_pages = 0; // (atomic)
    Budget cpu, read, written;
};
constexpr int kMostCgroups = 32;
constexpr uint64_t kPage = 4096;
Cgroup g_cgroups[kMostCgroups];

Cgroup *cgroup(int idx) { return idx >= 0 && idx < kMostCgroups && g_cgroups[idx].used ? &g_cgroups[idx] : nullptr; }

bool same(const char *a, const char *b) {
    for (uint32_t i = 0; i < sizeof(Cgroup::path); ++i) {
        if (a[i] != b[i]) return false;
        if (a[i] == 0) break;
    }
    return true;
}

uint64_t cycles_of(uint64_t us) { return us * (scan_frequency() / 1000000) + us * (scan_frequency() % 1000000) / 1000000; }

// Whoever rests goes on: the limits are others now, or it has gone where there are others.
void go_on_locked(const Group &g) {
    for (Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after)
        if (t->hardcap_park && t->state == EsperState::waiting) {
            t->hardcap_park = false;
            esper_publish_ready_locked(*t);
        }
}
void go_on_locked(int idx) {
    for (const Group *g = group_first_locked(); g != nullptr; g = g->all.after)
        if (g->cgroup == idx) go_on_locked(*g);
}

} // namespace

int cgroup_find_or_create(const char *path) {
    if (path == nullptr) return -1;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    int found = -1;
    for (int i = kMostCgroups - 1; i >= 0; --i)
        if (!g_cgroups[i].used) found = i;
    for (int i = 0; i < kMostCgroups; ++i)
        if (g_cgroups[i].used && same(g_cgroups[i].path, path)) found = i;
    if (Cgroup *const c = found >= 0 ? &g_cgroups[found] : nullptr; c != nullptr && !c->used) {
        *c = Cgroup{};
        for (uint32_t i = 0; path[i] != 0 && i + 1 < sizeof(c->path); ++i) c->path[i] = path[i];
        c->used = true;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return found;
}
const char *cgroup_path_for(int idx) {
    const Cgroup *const c = cgroup(idx);
    return c != nullptr ? c->path : "/";
}

void cgroup_set_pids_max(int idx, int64_t max) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (Cgroup *const c = cgroup(idx); c != nullptr) c->pids_max = max;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}
bool cgroup_task_comes_locked(Esper &e, int idx, bool must) {
    Cgroup *const c = cgroup(idx);
    if (c == nullptr) return true;
    if (!must && c->pids_max >= 0 && static_cast<int64_t>(c->pids) >= c->pids_max) return false;
    ++c->pids;
    e.counts_in = idx;
    return true;
}
void cgroup_task_goes_locked(Esper &e) {
    if (Cgroup *const c = cgroup(e.counts_in); c != nullptr) --c->pids;
    e.counts_in = -1;
}
void cgroup_moves_locked(Group &g, int idx) {
    if (cgroup(idx) == nullptr || g.cgroup == idx) return;
    g.cgroup = idx;
    for (Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after) {
        cgroup_task_goes_locked(*t);
        (void)cgroup_task_comes_locked(*t, idx, true);
    }
    go_on_locked(g);
}

void cgroup_set_cpu_max(int idx, int64_t quota_us, int64_t period_us) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (Cgroup *const c = cgroup(idx); c != nullptr) {
        if (quota_us < 0) c->cpu.lift();
        else c->cpu.set(cycles_of(static_cast<uint64_t>(quota_us)), cycles_of(static_cast<uint64_t>(period_us > 0 ? period_us : 100000)));
        go_on_locked(idx);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    esper_kick_secondaries();
}
void cgroup_has_run_locked(int idx, uint64_t cycles) {
    if (Cgroup *const c = cgroup(idx); c != nullptr) c->cpu.takes(cycles, arch::counter());
}

void cgroup_set_io_max(int idx, int64_t rbps, int64_t wbps) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (Cgroup *const c = cgroup(idx); c != nullptr) {
        const auto limit = [](Budget &b, int64_t bps) { // (a tenth of a second at a time)
            if (bps < 0) b.lift();
            else b.set(static_cast<uint64_t>(bps) / 10, scan_frequency() / 10);
        };
        limit(c->read, rbps);
        limit(c->written, wbps);
        go_on_locked(idx);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    esper_kick_secondaries();
}
void cgroup_io_charge(const Esper *e, uint64_t bytes, bool is_write) {
    Cgroup *const c = cgroup(e->group->cgroup); // (looked at without the lock: most are in none, or have no limit)
    if (c == nullptr) return;
    Budget &b = is_write ? c->written : c->read;
    if (__atomic_load_n(&b.most, __ATOMIC_RELAXED) == ~0ull) return;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    b.takes(bytes, arch::counter());
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

uint64_t cgroup_rests_until_locked(int idx, uint64_t now, bool shares) {
    Cgroup *const c = cgroup(idx);
    if (c == nullptr) return 0;
    uint64_t until = 0;
    Budget *const all[] = {&c->read, &c->written, shares ? &c->cpu : &c->read};
    for (Budget *const b : all)
        if (const uint64_t t = b->rests_until(now); t > until) until = t;
    return until;
}

void cgroup_set_memory_max(int idx, int64_t max) {
    if (Cgroup *const c = cgroup(idx); c != nullptr) __atomic_store_n(&c->memory_max, max, __ATOMIC_RELAXED);
}
// (Counted without a limit as well: one may be set later. A page of a file is charged under the
// file system's lock, all others under the VM lock.)
bool cgroup_charge_page(int idx) {
    Cgroup *const c = cgroup(idx);
    if (c == nullptr) return true;
    const uint64_t pages = __atomic_add_fetch(&c->memory_pages, 1, __ATOMIC_RELAXED);
    const int64_t max = __atomic_load_n(&c->memory_max, __ATOMIC_RELAXED);
    if (max < 0 || pages * kPage <= static_cast<uint64_t>(max)) return true;
    __atomic_sub_fetch(&c->memory_pages, 1, __ATOMIC_RELAXED);
    return false;
}
void cgroup_uncharge_page(int idx) {
    if (Cgroup *const c = cgroup(idx); c != nullptr) __atomic_sub_fetch(&c->memory_pages, 1, __ATOMIC_RELAXED);
}
bool cgroup_has_room(int idx, uint64_t pages) {
    const Cgroup *const c = cgroup(idx);
    const int64_t max = c != nullptr ? __atomic_load_n(&c->memory_max, __ATOMIC_RELAXED) : -1;
    return max < 0 || (__atomic_load_n(&c->memory_pages, __ATOMIC_RELAXED) + pages) * kPage <= static_cast<uint64_t>(max);
}

} // namespace index
