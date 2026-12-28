#include "index/jikanwari.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/calendar.hpp"
#include "index/capacity_down.hpp"
#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/fortis931.hpp"
#include "index/group.hpp"
#include "index/ledger.hpp"

// [Jikanwari] See jikanwari.hpp.

namespace index {

struct Jikanwari {
    JikanwariBook *book = nullptr; // its process's; none: it has been deleted, and only its signal is still there
    Jikanwari *next = nullptr, **place = nullptr; // in that book
    int32_t id = 0;
    uint8_t clock = 1;
    JikanwariNotify notify = JikanwariNotify::Signal;
    bool by_cpu = false;      // it counts what `cpu` shows, not the time that passes
    bool asked = false;       // it has run out, and goes on when its signal is taken
    CpuClock cpu;
    NumberRef target;         // Thread: the one to signal
    int32_t signo = 0;
    int32_t overrun = 0;      // of the signal that was taken last: timer_getoverrun()
    int64_t value = 0;
    uint64_t deadline = 0;    // when it runs out next, or has (`asked`): on the counter or on `cpu`; 0: never
    uint64_t interval = 0;    // 0 = one shot
    uint32_t payer = 0;       // the user whose limit it counts for
    // Where it is found when its time has come: among the dates, or with those that count CPU time.
    Date due;
    Jikanwari *next_cpu = nullptr, **place_cpu = nullptr;
    SignalEntry signal;
};

// The timers of one process, and how it goes on counting them.
struct JikanwariBook {
    Group *process = nullptr;
    int32_t next_id = 0;
    Jikanwari *first = nullptr;
};

namespace {

Calendar g_dues;
Jikanwari *g_by_cpu;
uint32_t g_live;

Jikanwari *find_locked(const Group &g, int id) {
    Jikanwari *t = g.timers != nullptr ? g.timers->first : nullptr;
    while (t != nullptr && t->id != id) t = t->next;
    return t;
}

// What the clock shows this timer goes by. Nobody there any more to measure: it stands still.
uint64_t time_locked(const Jikanwari &t, uint64_t now) {
    if (!t.by_cpu) return now;
    uint64_t used = 0;
    (void)scan_clock_locked(t.cpu, &used);
    return used;
}

uint64_t later(uint64_t at, uint64_t by) { return at + by < at ? ~0ull : at + by; }
// The whole intervals that lie between the time it has run out and `time`.
uint64_t behind(const Jikanwari &t, uint64_t time) {
    return t.interval != 0 && time > t.deadline ? (time - t.deadline) / t.interval : 0;
}

// Its time will be noticed from now on, or not any more.
void arm_locked(Jikanwari &t) {
    if (t.deadline == 0 || t.notify == JikanwariNotify::None) return; // (that one is only looked at)
    if (!t.by_cpu) {
        g_dues.add(t.due, t.deadline);
        esper_deadline_armed_locked(t.deadline); // (set on a CPU that is not the one that will notice)
        return;
    }
    t.next_cpu = g_by_cpu;
    t.place_cpu = &g_by_cpu;
    if (t.next_cpu != nullptr) t.next_cpu->place_cpu = &t.next_cpu;
    g_by_cpu = &t;
}
void disarm_locked(Jikanwari &t) {
    g_dues.drop(t.due);
    if (t.place_cpu == nullptr) return;
    *t.place_cpu = t.next_cpu;
    if (t.next_cpu != nullptr) t.next_cpu->place_cpu = t.place_cpu;
    t.next_cpu = nullptr;
    t.place_cpu = nullptr;
}

// What had to be done when it ran out has been done, `missed` times too late: on to the time
// after that, which is not before `least`.
void go_on_locked(Jikanwari &t, uint64_t missed, uint64_t least) {
    t.asked = false;
    if (t.interval == 0) {
        t.deadline = 0;
        return;
    }
    t.deadline = later(t.deadline + missed * t.interval, t.interval);
    if (t.deadline < least) t.deadline = later(t.deadline + (least - t.deadline) / t.interval * t.interval, t.interval);
    arm_locked(t);
}
// Nobody has taken its signal and nobody will: it is not to run out all the time for nothing.
void in_vain_locked(Jikanwari &t, uint64_t time) { go_on_locked(t, behind(t, time), later(time, scan_frequency() / 100)); }

// Whom the signal is for: that thread, or the process, as whoever of it is still there.
// nullptr: nobody any more.
Esper *target_locked(const Jikanwari &t) {
    const Group &g = *t.book->process;
    if (t.notify != JikanwariNotify::Thread) return group_member_locked(g);
    Esper *const e = t.target->task;
    return e != nullptr && e->group == &g && esper_task_alive(*e) ? e : nullptr;
}

// It has run out: `time` is what its clock shows.
void run_out_locked(Jikanwari &t, uint64_t time) {
    disarm_locked(t);
    // (It may have been set anew while the signal it sent before still waited: that will do.)
    if (Esper *const to = t.signal.signo == 0 ? target_locked(t) : nullptr; to != nullptr) {
        // SI_TIMER: the timer's number where a sender's pid goes, the overrun count where its uid
        // goes (siginfo's _timer member), then the value.
        const SigOrigin from = {-2 /*SI_TIMER*/, t.id, 0, t.value};
        if (t.notify == JikanwariNotify::Thread) (void)fortis931_send_thread_locked(*to, t.signo, &from, &t.signal);
        else (void)fortis931_send_process_locked(*t.book->process, t.signo, nullptr, &from, &t.signal);
    }
    if (t.signal.signo != 0) t.asked = true;
    else in_vain_locked(t, time);
}

void end_locked(Jikanwari *t) {
    ledger_give(t->payer, Good::signals, 1);
    t->~Jikanwari();
    dark_matter_free(t);
    --g_live;
}
// The process has it no longer. Its signal, if it waits, is taken all the same.
void delete_locked(Jikanwari *t) {
    disarm_locked(*t);
    *t->place = t->next;
    if (t->next != nullptr) t->next->place = t->place;
    t->book = nullptr;
    if (t->signal.signo == 0) end_locked(t);
}

// What timer_gettime() says.
void tell_locked(const Jikanwari &t, uint64_t now, uint64_t *left, uint64_t *interval) {
    uint64_t rest = 0;
    if (t.deadline != 0) {
        const uint64_t time = time_locked(t, now);
        if (time < t.deadline) rest = t.deadline - time;
        else if (t.interval != 0) rest = t.interval - (time - t.deadline) % t.interval;
        else rest = t.notify == JikanwariNotify::None || t.asked ? 0 : 1; // (it is about to go off)
    }
    if (left != nullptr) *left = rest;
    if (interval != nullptr) *interval = t.deadline != 0 ? t.interval : 0;
}

} // namespace

int64_t jikanwari_create(const Esper *me, uint8_t clock, JikanwariNotify notify, int signo, int32_t target,
                         int64_t value, bool value_is_id, const CpuClock *cpu) {
    Group &g = *me->group;
    if (!ledger_take(me->uid, Good::signals, 1, g.rlimits[11 /*RLIMIT_SIGPENDING*/].cur)) return -11;
    auto *const t = static_cast<Jikanwari *>(dark_matter_alloc(sizeof(Jikanwari)));
    int64_t id = -11;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    JikanwariBook *&b = g.timers;
    if (t != nullptr && b == nullptr) {
        b = static_cast<JikanwariBook *>(dark_matter_alloc(sizeof(JikanwariBook)));
        if (b != nullptr) *b = JikanwariBook{.process = &g};
    }
    Number *const whom = notify == JikanwariNotify::Thread ? number_meant_locked(me, target) : nullptr;
    if (notify == JikanwariNotify::Thread && (whom == nullptr || whom->task == nullptr || whom->task->group != &g)) {
        id = -22;
    } else if (t != nullptr && b != nullptr) {
        // (After two thousand million the numbers begin again: not with one that is still there.)
        while (find_locked(g, b->next_id) != nullptr) b->next_id = (b->next_id + 1) & INT32_MAX;
        id = b->next_id;
        b->next_id = (b->next_id + 1) & INT32_MAX;
        __builtin_memset(static_cast<void *>(t), 0, sizeof(Jikanwari)); // (it holds nothing yet)
        *t = Jikanwari{};
        t->book = b;
        t->next = b->first;
        t->place = &b->first;
        if (t->next != nullptr) t->next->place = &t->next;
        b->first = t;
        t->id = static_cast<int32_t>(id);
        t->clock = clock;
        t->notify = notify;
        t->signo = signo;
        t->target = NumberRef(whom);
        t->value = value_is_id ? id : value;
        t->by_cpu = cpu != nullptr;
        if (cpu != nullptr) t->cpu = *cpu;
        t->payer = me->uid;
        t->signal.timer = t;
        ++g_live;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (id >= 0) return id;
    dark_matter_free(t);
    ledger_give(me->uid, Good::signals, 1);
    return id;
}

int64_t jikanwari_clock(const Group &g, int id) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Jikanwari *const t = find_locked(g, id);
    const int64_t r = t != nullptr ? t->clock : -22;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return r;
}

int64_t jikanwari_settime(Group &g, int id, uint64_t now, uint64_t deadline, uint64_t interval,
                          uint64_t *old_left, uint64_t *old_interval, bool ahead) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Jikanwari *const t = find_locked(g, id);
    if (t != nullptr) {
        tell_locked(*t, now, old_left, old_interval);
        disarm_locked(*t);
        t->asked = false;
        t->deadline = t->by_cpu && ahead && deadline != 0 ? later(deadline, time_locked(*t, now)) : deadline;
        t->interval = deadline != 0 ? interval : 0;
        t->overrun = 0; // (Linux: a new setting starts the count again)
        arm_locked(*t);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return t != nullptr ? 0 : -22;
}

int64_t jikanwari_gettime(const Group &g, int id, uint64_t now, uint64_t *left, uint64_t *interval) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Jikanwari *const t = find_locked(g, id);
    if (t != nullptr) tell_locked(*t, now, left, interval);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return t != nullptr ? 0 : -22;
}

int64_t jikanwari_overrun(const Group &g, int id) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Jikanwari *const t = find_locked(g, id);
    const int64_t r = t != nullptr ? t->overrun : -22;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return r;
}

int64_t jikanwari_delete(Group &g, int id) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Jikanwari *const t = find_locked(g, id);
    if (t != nullptr) delete_locked(t);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return t != nullptr ? 0 : -22;
}

uint32_t jikanwari_missed_locked(const SignalEntry &q) {
    const Jikanwari &t = *q.timer;
    if (t.book == nullptr || !t.asked) return 0; // (it is from an earlier setting, or from one that has been deleted)
    const uint64_t n = behind(t, time_locked(t, arch::counter()));
    return n < INT32_MAX ? static_cast<uint32_t>(n) : INT32_MAX;
}

void jikanwari_back_locked(SignalEntry &q, int64_t missed) {
    Jikanwari &t = *q.timer;
    if (t.book == nullptr) return end_locked(&t);
    if (missed >= 0) t.overrun = static_cast<int32_t>(missed);
    if (!t.asked) return;
    if (missed >= 0) go_on_locked(t, static_cast<uint64_t>(missed), 0);
    else in_vain_locked(t, time_locked(t, arch::counter()));
}

void jikanwari_drop_process_locked(Group &g) {
    JikanwariBook *const b = g.timers;
    if (b == nullptr) return;
    while (b->first != nullptr) delete_locked(b->first);
    g.timers = nullptr;
    dark_matter_free(b);
}

void jikanwari_tick_locked(uint64_t now) {
    // (One that has run out leaves its place, and is not back there before `now` has gone by.)
    while (g_dues.first() != nullptr && g_dues.first()->at <= now)
        run_out_locked(*reinterpret_cast<Jikanwari *>(reinterpret_cast<uint8_t *>(g_dues.first()) - __builtin_offsetof(Jikanwari, due)), now);
    for (Jikanwari *t = g_by_cpu, *next; t != nullptr; t = next) {
        next = t->next_cpu;
        if (const uint64_t time = time_locked(*t, now); time >= t->deadline) run_out_locked(*t, time);
    }
}

uint64_t jikanwari_next_due_locked() { return g_dues.first_at(); }

uint32_t jikanwari_live() { return __atomic_load_n(&g_live, __ATOMIC_RELAXED); }

} // namespace index
