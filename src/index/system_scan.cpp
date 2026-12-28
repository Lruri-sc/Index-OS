#include "index/system_scan.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/artificial_heaven.hpp" // kMaxCpus
#include "index/esper.hpp"
#include "index/fortis931.hpp"
#include "index/group.hpp"

// [SystemScan] See system_scan.hpp.

namespace index {

namespace {

// What a CPU is at. `turn` is odd while its owner changes the rest: a reader that has seen it
// odd, or not the same afterwards, looks again.
struct alignas(64) Meter {
    uint32_t turn;
    Doing doing;
    Esper *whose; // nullptr: nobody's
    uint64_t since; // 0: this CPU has not begun yet
    uint64_t user, nice, system, idle, switches, placed, major;
    Doing at() const {
        Doing d;
        __atomic_load(&doing, &d, __ATOMIC_RELAXED);
        return d;
    }
    void now(Doing d) { __atomic_store(&doing, &d, __ATOMIC_RELAXED); }
};
Meter g_meter[kMaxCpus];

uint64_t g_load[3], g_load_next, g_limits_next;
DiskUse g_disk[2];

uint64_t load(const uint64_t &x) { return __atomic_load_n(&x, __ATOMIC_RELAXED); }
void plus(uint64_t &x, uint64_t n) { __atomic_store_n(&x, x + n, __ATOMIC_RELAXED); }

// This CPU's meter is being changed for as long as this lives. Interrupts are off.
struct Changing {
    Meter &m;
    explicit Changing(Meter &meter) : m(meter) {
        __atomic_store_n(&m.turn, m.turn + 1, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
    }
    ~Changing() { __atomic_store_n(&m.turn, m.turn + 1, __ATOMIC_RELEASE); }
};

// The time that ends at `now` goes to whom it belongs.
void settle(Meter &m, uint64_t now) {
    const uint64_t t = m.since != 0 && now > m.since ? now - m.since : 0;
    __atomic_store_n(&m.since, now, __ATOMIC_RELAXED);
    Esper *const e = m.whose;
    if (m.doing == Doing::idle) {
        plus(m.idle, t);
    } else if (m.doing == Doing::user && e != nullptr) {
        plus(e->used.user, t);
        plus(e->turn.nice > 0 ? m.nice : m.user, t);
    } else {
        if (e != nullptr) plus(e->used.system, t);
        plus(m.system, t);
    }
}

// Calls f(the time that is running on the CPU of `m`, for whom) until nothing changed meanwhile.
template <typename F>
void look_at(const Meter &m, F f) {
    for (;;) {
        const uint32_t turn = __atomic_load_n(&m.turn, __ATOMIC_ACQUIRE);
        if ((turn & 1u) == 0) {
            const uint64_t since = load(m.since), now = scan_cycles();
            f(since != 0 && now > since ? now - since : 0, __atomic_load_n(&m.whose, __ATOMIC_RELAXED),
              m.at());
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__atomic_load_n(&m.turn, __ATOMIC_RELAXED) == turn) return;
        }
        asm volatile("yield");
    }
}

} // namespace

void Usage::add(const Usage &u) {
    user += u.user;
    system += u.system;
    placed += u.placed;
    major += u.major;
    read += u.read;
    written += u.written;
    voluntary += u.voluntary;
    involuntary += u.involuntary;
    if (max_rss < u.max_rss) max_rss = u.max_rss;
    bytes_in += u.bytes_in;
    bytes_out += u.bytes_out;
    calls_in += u.calls_in;
    calls_out += u.calls_out;
    taken_back += u.taken_back;
}

uint64_t scan_cycles() {
    uint64_t v = arch::counter();
    return v;
}
uint64_t scan_frequency() {
    uint64_t f;
    asm volatile("mrs %0, cntfrq_el0" : "=r"(f));
    return f != 0 ? f : 62500000;
}
uint64_t scan_ns(uint64_t cycles) {
    const uint64_t f = scan_frequency();
    return cycles / f * 1000000000u + cycles % f * 1000000000u / f;
}
uint64_t scan_ticks(uint64_t cycles) {
    const uint64_t f = scan_frequency();
    return cycles / f * 100u + cycles % f * 100u / f;
}

Doing scan_now(Doing what) {
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu >= kMaxCpus) return what;
    Meter &m = g_meter[cpu];
    const Doing before = m.doing;
    if (before == what && m.since != 0) return before;
    const Changing change(m);
    settle(m, arch::counter_loosely());
    m.now(what);
    return before;
}

void scan_rest(bool resting) {
    const uint64_t daif = arch::read_daif();
    arch::disable_irq();
    (void)scan_now(resting ? Doing::idle : Doing::kernel);
    arch::write_daif(daif);
}

void scan_switch_locked(Esper *next, uint64_t now) {
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu >= kMaxCpus || g_meter[cpu].whose == next) return;
    Meter &m = g_meter[cpu];
    if (Esper *const e = m.whose; e != nullptr) { // whoever could go on has been made ready before this
        const bool willing = e->state != EsperState::ready && e->state != EsperState::running;
        plus(willing ? e->used.voluntary : e->used.involuntary, 1);
    }
    const Changing change(m);
    settle(m, now);
    __atomic_store_n(&m.whose, next, __ATOMIC_RELAXED);
    m.now(Doing::kernel);
    plus(m.switches, 1); // (one to nobody at all counts as well, as Linux counts the one to its idle task)
}

// The account of the task running here. No other CPU writes to it.
static Usage *mine() {
    Esper *const e = esper_running();
    return e != nullptr ? &e->used : nullptr;
}
void scan_page_placed() {
    if (Usage *u = mine(); u != nullptr) plus(u->placed, 1);
    if (const uint32_t cpu = arch::this_cpu_id(); cpu < kMaxCpus) plus(g_meter[cpu].placed, 1);
}
void scan_page_read() {
    if (Usage *u = mine(); u != nullptr) plus(u->major, 1);
    if (const uint32_t cpu = arch::this_cpu_id(); cpu < kMaxCpus) plus(g_meter[cpu].major, 1);
}
void scan_io(bool out, uint64_t bytes) {
    Usage *u = mine();
    if (u == nullptr) return;
    plus(out ? u->bytes_out : u->bytes_in, bytes);
    plus(out ? u->calls_out : u->calls_in, 1);
}
uint64_t scan_has_read() {
    const Usage *u = mine();
    return u != nullptr ? u->read : 0;
}
void scan_disk(bool written, uint64_t sectors, uint64_t cycles) {
    DiskUse &d = g_disk[written ? 1 : 0];
    plus(d.requests, 1);
    plus(d.sectors, sectors);
    plus(d.cycles, cycles);
}
void scan_asks(uint64_t sectors) {
    if (Usage *u = mine(); u != nullptr) plus(u->read, sectors);
}
void scan_wrote(uint32_t sectors) {
    if (Usage *u = mine(); u != nullptr) plus(u->written, sectors);
}
void scan_took_back(uint32_t sectors) {
    if (Usage *u = mine(); u != nullptr) plus(u->taken_back, sectors);
}
DiskUse scan_disk_use(bool written) {
    const DiskUse &d = g_disk[written ? 1 : 0];
    return {load(d.requests), load(d.sectors), load(d.cycles)};
}

Usage scan_thread_locked(const Esper &e) {
    Usage u;
    const auto account = [&] {
        u = Usage{load(e.used.user), load(e.used.system), load(e.used.placed), load(e.used.major), load(e.used.read),
                  load(e.used.written), load(e.used.voluntary), load(e.used.involuntary), 0,
                  load(e.used.bytes_in), load(e.used.bytes_out), load(e.used.calls_in), load(e.used.calls_out), load(e.used.taken_back)};
    };
    if (!e.on_cpu) { // (that changes under the lock, like the meter's owner)
        account();
        return u;
    }
    look_at(g_meter[e.last_cpu], [&](uint64_t running, const Esper *whose, Doing doing) {
        account();
        if (whose == &e) (doing == Doing::user ? u.user : u.system) += running;
    });
    return u;
}

Usage scan_process_locked(const Group &g) {
    Usage u = g.gone;
    for (const Esper *t = g.tasks.first; t != nullptr; t = t->in_group.after) {
        u.add(scan_thread_locked(*t));
        if (t->mm != nullptr && u.max_rss < t->mm->rss_peak) u.max_rss = t->mm->rss_peak;
    }
    return u;
}

void scan_thread_over_locked(Esper &e) {
    if (esper_is_group_leader(e)) return; // (a leader's stays where it is until somebody asks for it)
    e.group->gone.add(e.used);
    e.used = {};
}

void scan_memory_gone_locked(const Esper &e, const PersonalReality *mm) {
    Usage &gone = e.group->gone;
    if (mm != nullptr && gone.max_rss < mm->rss_peak) gone.max_rss = mm->rss_peak;
}

void scan_rusage(const Usage &u, uint64_t record[18]) {
    for (uint32_t i = 0; i < 18; ++i) record[i] = 0;
    const uint64_t user = scan_ns(u.user), system = scan_ns(u.system);
    record[0] = user / 1000000000u; // ru_utime
    record[1] = user % 1000000000u / 1000u;
    record[2] = system / 1000000000u; // ru_stime
    record[3] = system % 1000000000u / 1000u;
    record[4] = u.max_rss * 4; // KiB
    record[8] = u.minor();
    record[9] = u.major;
    record[11] = u.read;
    record[12] = u.written;
    record[16] = u.voluntary;
    record[17] = u.involuntary;
}

bool scan_clock_locked(const CpuClock &clock, uint64_t *cycles) {
    if (!clock.who || (clock.thread ? clock.who->task == nullptr : clock.who->process == nullptr)) return false;
    const Usage u = clock.thread ? scan_thread_locked(*clock.who->task) : scan_process_locked(*clock.who->process);
    *cycles = clock.user_only ? u.user : u.time();
    return true;
}

CpuTime scan_cpu(uint32_t cpu) {
    CpuTime t;
    if (cpu >= kMaxCpus) return t;
    const Meter &m = g_meter[cpu];
    look_at(m, [&](uint64_t running, const Esper *whose, Doing doing) {
        t = CpuTime{load(m.user), load(m.nice), load(m.system), load(m.idle), load(m.switches), load(m.placed), load(m.major)};
        if (doing == Doing::idle) t.idle += running;
        else if (doing == Doing::user && whose != nullptr) t.user += running;
        else t.system += running;
    });
    return t;
}

void scan_load_tick() {
    const uint64_t now = scan_cycles(), five = 5 * scan_frequency();
    if (now < g_load_next) return;
    if (g_load_next == 0) { // the first look
        g_load_next = now + five;
        return;
    }
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const uint64_t able = 2048ull * (esper_able_locked() + esper_deep_locked());
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    static constexpr uint64_t kKeeps[3] = {1884, 2014, 2037}; // 2048 / exp(5 s / 1, 5, 15 min)
    for (; g_load_next <= now; g_load_next += five)
        for (uint32_t i = 0; i < 3; ++i) {
            const uint64_t was = g_load[i];
            const uint64_t sum = was * kKeeps[i] + able * (2048 - kKeeps[i]) + (able >= was ? 2047 : 0);
            __atomic_store_n(&g_load[i], sum / 2048, __ATOMIC_RELAXED);
        }
}
void scan_load(uint64_t average[3]) {
    for (uint32_t i = 0; i < 3; ++i) average[i] = load(g_load[i]);
}

void scan_limits_locked() {
    const uint64_t now = scan_cycles(), f = scan_frequency();
    if (now < g_limits_next) return;
    g_limits_next = now + f / 100;
    const SigOrigin kernel = {0x80 /*SI_KERNEL*/, 0, 0, 0};
    for (Group *g = group_first_measured_locked(), *next; g != nullptr; g = next) {
        next = g->measured.after;
        const Rlim limit = g->rlimits[0 /*RLIMIT_CPU*/];
        const Usage u = scan_process_locked(*g);
        const auto send = [&](int sig) { (void)fortis931_kill_process_locked(*g, sig, nullptr, &kernel); };
        const auto out = [&](IntervalTimer &t, uint64_t time, int sig) {
            if (t.at == 0 || time < t.at) return;
            t.at = t.every != 0 ? t.at + ((time - t.at) / t.every + 1) * t.every : 0;
            send(sig);
        };
        out(g->itimers[1], u.user, 26 /*SIGVTALRM*/);
        out(g->itimers[2], u.time(), 27 /*SIGPROF*/);
        group_measured_locked(*g);
        const uint64_t seconds = u.time() / f;
        if (limit.cur == ~0ULL || seconds < limit.cur) continue;
        if (limit.max != ~0ULL && seconds >= limit.max) {
            send(9);
            continue;
        }
        g->rlimits[0].cur = limit.cur + 1; // it is told again after every further second
        send(24 /*SIGXCPU*/);
    }
    // Whoever is urgent has to sleep now and then (RLIMIT_RTTIME, in microseconds; Linux check_thread_timers()).
    for (uint32_t cpu = 0; cpu < kMaxCpus; ++cpu) {
        const Esper *const e = esper_running_on_locked(cpu);
        if (e == nullptr || e->turn.urgency == 0 || !esper_task_alive(*e)) continue;
        Rlim &limit = e->group->rlimits[15 /*RLIMIT_RTTIME*/];
        if (limit.cur == ~0ull) continue;
        const uint64_t us = scan_ns(scan_thread_locked(*e).time() - e->up_since) / 1000;
        if (us < limit.cur) continue;
        const bool over = limit.max != ~0ull && us >= limit.max;
        if (!over) limit.cur += 1000000; // it is told again after every further second
        (void)fortis931_kill_process_locked(*e->group, over ? 9 : 24 /*SIGXCPU*/, nullptr, &kernel);
    }
}

} // namespace index
