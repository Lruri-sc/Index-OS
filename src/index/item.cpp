#include "index/item.hpp"

#include "index/anti_skill.hpp"
#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/frenda.hpp"
#include "index/voice.hpp"

namespace index {

namespace {

// The bells that somebody hears, by a hash. Of those who hear one the first stands here for all.
constexpr uint32_t kLineBits = 12;
Ear *g_lines[1u << kLineBits];
Ear *&line_of(uint64_t bell) { return g_lines[(bell * 0x9E3779B97F4A7C15ull) >> (64 - kLineBits)]; }

// Whoever is woken takes ears down, and that may be the next one in the circle. So first all who
// hear it are called together, and then they are woken.
struct Called {
    uint64_t pass;
    Esper *first = nullptr;
    Esper **last = &first;
    uint32_t count = 0;
    Voice *voices = nullptr; // (and those that have to send a signal)

    void add(Esper &e) {
        e.rung_next = nullptr;
        *last = &e;
        last = &e.rung_next;
        ++count;
    }
};
void call(uint64_t bell, uint32_t what, Called &all) {
    bool one = false; // somebody has been called who comes alone
    for (Ear *ear = item_first_locked(bell); ear != nullptr; ear = item_next_locked(*ear)) {
        if ((ear->what & what) == 0 || (ear->alone && one)) continue;
        if (ear->wire != nullptr) {
            // For the epoll that has laid it there is something to look at, and so there is for those who wait for
            // that. (Epolls that watch each other do so no deeper than five, and never in a circle.)
            const uint32_t before = all.count;
            if (const uint64_t above = frenda_trip_locked(*ear->wire, all.pass); above != 0) call(above, kHearIn, all);
            if (ear->alone && all.count != before) one = true;
            continue;
        }
        if (Voice *const v = ear->voice; v != nullptr) {
            v->heard = what;
            if (v->called) continue;
            v->called = true;
            v->next = all.voices;
            all.voices = v;
            continue;
        }
        Esper &e = *ear->who;
        if (ear == &e.ear) { // it sleeps, and for this
            if (e.state != EsperState::waiting) continue; // (there are none: the ear comes down before anything else)
            if (ear->alone) {
                one = true;
                e.owes_bell = bell;
            }
            all.add(e);
        } else if (!e.rung) { // it is in a poll. If it does not sleep yet, or no more, it will see that it has to look again
            e.rung = true;
            if (e.state == EsperState::waiting && e.ipc_wait_kind == Esper::IpcWaitKind::Poll) all.add(e);
        }
    }
}

} // namespace

Ear *item_first_locked(uint64_t bell) {
    Ear *ear = line_of(bell);
    while (ear != nullptr && ear->bell != bell) ear = ear->down;
    return ear;
}
Ear *item_next_locked(const Ear &ear) { return ear.next->first ? nullptr : ear.next; }

// Of those who wait for a futex as many are woken as the call says, and whoever is urgent comes first (as Linux has it; what counts is how
// urgent each was when he began to wait): in front of whom does he stand? nullptr: behind all of them.
static Ear *less_urgent(const Ear &ear, Ear &first) {
    if (ear.urgency == 0 || thing_of(ear.bell) != Thing::futex) return nullptr;
    for (Ear *e = &first; e != nullptr; e = item_next_locked(*e))
        if (e->urgency < ear.urgency) return e;
    return nullptr;
}

bool item_hang_locked(Ear &ear, uint64_t bell, uint32_t what) {
    if (ear.who != nullptr && !esper_task_alive(*ear.who)) return false; // nobody would take it down any more
    if (ear.bell != 0) item_take_down_locked(ear); // (FUTEX_REQUEUE)
    else ear.urgency = ear.who != nullptr ? ear.who->turn.urgency : 0;
    ear.bell = bell;
    ear.what = what;
    if (Ear *const first = item_first_locked(bell); first != nullptr) { // (ear.bell is set, but it is on no line)
        if (Ear *const later = less_urgent(ear, *first); later != nullptr) {
            ear.next = later;
            ear.prev = later->prev;
            ear.prev->next = later->prev = &ear;
            ear.first = later == first;
            if (!ear.first) return true;
            first->first = false;
            ear.up = first->up;
            ear.down = first->down;
            first->up = first->down = nullptr;
            if (ear.down != nullptr) ear.down->up = &ear;
            __atomic_store_n(ear.up != nullptr ? &ear.up->down : &line_of(bell), &ear, __ATOMIC_RELAXED);
            return true;
        }
        ear.first = false;
        ear.next = first;
        ear.prev = first->prev;
        ear.prev->next = first->prev = &ear;
        return true;
    }
    Ear *&line = line_of(bell);
    ear.first = true;
    ear.next = ear.prev = &ear;
    ear.up = nullptr;
    ear.down = line;
    if (line != nullptr) line->up = &ear;
    __atomic_store_n(&line, &ear, __ATOMIC_RELAXED);
    return true;
}

void item_take_down_locked(Ear &ear) {
    if (ear.bell == 0) return;
    if (ear.first) {
        Ear *const heir = ear.next != &ear ? ear.next : nullptr;
        if (heir != nullptr) {
            heir->first = true;
            heir->up = ear.up;
            heir->down = ear.down;
        }
        if (ear.down != nullptr) ear.down->up = heir != nullptr ? heir : ear.up;
        Ear *&above = ear.up != nullptr ? ear.up->down : line_of(ear.bell);
        __atomic_store_n(&above, heir != nullptr ? heir : ear.down, __ATOMIC_RELAXED);
        ear.first = false;
    }
    ear.prev->next = ear.next;
    ear.next->prev = ear.prev;
    ear.next = ear.prev = ear.up = ear.down = nullptr;
    ear.bell = 0;
}

void item_pass_on_locked(Esper &e) {
    const uint64_t bell = e.owes_bell;
    if (bell == 0) return;
    e.owes_bell = 0;
    (void)item_ring_locked(bell, kHearLeft);
}

void item_deaf_locked(Esper &e) {
    item_take_down_locked(e.ear);
    while (e.ears_used != 0) item_take_down_locked(e.ears[--e.ears_used]);
    item_pass_on_locked(e);
}

int item_ring_locked(uint64_t bell, uint32_t what) {
    static uint64_t passes = 0;
    Called all{++passes};
    call(bell, what, all);
    for (Esper *e = all.first; e != nullptr;) {
        Esper *const next = e->rung_next;
        esper_publish_ready_locked(*e); // (and its ear is down)
        e = next;
    }
    for (Voice *v = all.voices; v != nullptr;) {
        Voice *const next = v->next;
        voice_tells_locked(*v);
        v = next;
    }
    return static_cast<int>(all.count);
}

bool item_heard(uint64_t bell) { return __atomic_load_n(&line_of(bell), __ATOMIC_RELAXED) != nullptr; }

int item_ring(uint64_t bell, uint32_t what) {
    item_barrier();
    if (!item_heard(bell)) return 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const int woken = item_ring_locked(bell, what);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (woken > 0) esper_kick_secondaries();
    return woken;
}

// ---- waiting for several things at once ------------------------------------------------
// The ears of a poll stay where they are until the call is over or begins to look again: who
// rings does not have to take down a hundred of them.

bool item_begin(Esper *me, uint32_t most) {
    item_quiet(me);
    if (most <= me->ears_room) return true;
    uint32_t room = 16;
    while (room < most) room *= 2;
    auto *const ears = static_cast<Ear *>(dark_matter_alloc(uint64_t(room) * sizeof(Ear)));
    if (ears == nullptr) return false;
    for (uint32_t i = 0; i < room; ++i) {
        ears[i] = Ear{};
        ears[i].who = me;
    }
    dark_matter_free(me->ears);
    me->ears = ears;
    me->ears_room = room;
    return true;
}

void item_hear_locked(Esper *me, uint64_t bell, uint32_t what) {
    if (bell != 0 && item_hang_locked(me->ears[me->ears_used], bell, what)) ++me->ears_used;
}

bool item_rung(int slot) { return esper_at(static_cast<uint32_t>(slot))->rung; }

void item_quiet(Esper *me) {
    constexpr uint32_t kAtOnce = 64;
    if (me->ears_used == 0 && !me->rung) return;
    for (bool more = true; more;) {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        for (uint32_t i = 0; i < kAtOnce && me->ears_used != 0; ++i) item_take_down_locked(me->ears[--me->ears_used]);
        more = me->ears_used != 0;
        if (!more) me->rung = false;
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
    // (More than a page of them is given back: nobody polls a hundred things all the time.)
    constexpr uint32_t kKept = 4096 / sizeof(Ear);
    if (me->ears_room > kKept) {
        dark_matter_free(me->ears);
        me->ears = nullptr;
        me->ears_room = 0;
    }
}

} // namespace index
