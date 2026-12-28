#pragma once

#include <stdint.h>

#include "index/calendar.hpp" // Pile

// [MeasureHeart] 心理定規: the girl with the ruler knows how far any two people are from each
// other, and sets that distance as she likes. Here she says whose turn on a CPU it is.
//
// Most share: of all those who could run the one is next that is furthest back. How far a task has
// come is the time it has had -- its account, which is exact (system_scan.hpp) -- and that weighed: a
// second takes one of nice 0 a second further, and with each step of nice it is a quarter more, as on
// Linux (sched_prio_to_weight). Of two that do nothing but compute, one at nice 0 and one at nice 5,
// the first gets three quarters.
//
// That alone would pay debts that nobody has made. Who slept for an hour, or has only just
// begun, would be an hour behind the others, and have a CPU to itself until it had caught up.
// (So it was. On a machine with one CPU a program that had computed for a while got nothing at
// all any more as soon as another one began to.) Hence the `floor`: that is where the last one is
// of those who can run. It never goes back, and
//   - whoever could not run for a while is at most `credit` behind it, enough to be the next; or as far
//     as it was behind the others when it lay down (`behind`);
//   - a new task begins where its parent is, and when it ends the parent goes on from where it
//     was. (Else a script would never have used anything: each of its commands is over before
//     what it has used costs it its turn.)
//   - who has a CPU and does not lose it, because he weighs so much that he should have more than one,
//     is at most a few turns behind the next one: he cannot have what is left over, and it is not owed to him.
//
// And whoever has a CPU for which nobody else waits takes nothing from anybody. That time counts the same for all, whatever they
// weigh: they keep their distances, and those who sleep meanwhile fall behind them. So each CPU has a clock that goes only as long
// as somebody waits for it.
//
// A task may have been told on which CPUs it is to be (sched_setaffinity()). Then some CPUs are
// more crowded than others, and those who wait there come forward more slowly. So each CPU has a floor
// of its own. Who comes, comes to the highest one of those that are open to him: there it is least
// crowded. Those who may be on the same CPUs stand in one line, which is moved as a whole when it falls
// behind the others: they keep their distances from one another, and if it is less crowded there one day the others do
// not have to wait until they have caught up. And whoever could be elsewhere, too, makes room for one who cannot, if there he comes
// before somebody else.
//
// And some do not share (SCHED_FIFO, SCHED_RR): they come before all the others, the most urgent
// one first, and of those that are equally urgent whoever has come first. They leave a twentieth
// of each second to the others if any of them waits (sched(7), "limiting the CPU usage of real-time
// and deadline processes").

namespace index {

struct Share {
    uint64_t at = 0;   // how far it has come, in weighed cycles
    uint64_t behind = 0; // so far it was behind those who stayed when it lay down
    uint64_t when = 0;   // whoever has a CPU: the time until then is in that,
    uint64_t seen = 0;   // and the clock of its CPU said this (MeasureHeart::wanted_for())
};

// Somebody who wants a turn.
struct Turn {
    Share share;
    uint64_t since = 0; // by when it has begun to wait (0: it goes to the end the next time)
    uint64_t slice = 0; // SCHED_RR: it has had so much of its round (that goes on after a sleep, as on Linux)
    Turn *below = nullptr, *beside = nullptr, *back = nullptr; // (Pile)
    Turn *earlier = nullptr, *later = nullptr;                 // in the order in which they have come
    uint8_t cpus = 0xff;    // where it may be: a bit for each CPU
    uint8_t line = 0xff;    // the one it stands in when it waits: MeasureHeart::stands_in()
    bool waits = false;     // it could run, and has no CPU
    uint8_t urgency = 0;    // 1 to 99: SCHED_FIFO, SCHED_RR; 0: it shares
    uint8_t policy = 0;     // SCHED_*: OTHER 0, FIFO 1, RR 2, BATCH 3, IDLE 5
    int8_t nice = 0;        // -20 to 19
    bool alone = false;     // what it makes begins like anybody (SCHED_RESET_ON_FORK)

    static bool before(const Turn &a, const Turn &b) {
        if (a.urgency != b.urgency) return a.urgency > b.urgency;
        return a.urgency == 0 && a.share.at != b.share.at ? a.share.at < b.share.at : a.since < b.since;
    }
};

// The sets of CPUs, numbered in such a way that those come first in which there are few: whoever has less
// choice chooses first.
struct TurnOrder {
    uint8_t number[256] = {}, set[256] = {};
    uint64_t with[8][4] = {}; // which of them a CPU is in
    constexpr TurnOrder() {
        uint32_t n = 0;
        for (int many = 0; many <= 8; ++many)
            for (uint32_t s = 0; s < 256; ++s) {
                if (__builtin_popcount(s) != many) continue;
                number[s] = static_cast<uint8_t>(n);
                set[n] = static_cast<uint8_t>(s);
                for (uint32_t c = 0; c < 8; ++c)
                    if ((s >> c & 1) != 0) with[c][n / 64] |= 1ull << n % 64;
                ++n;
            }
    }
};
inline constexpr TurnOrder kTurnOrder{};

struct MeasureHeart {
    static constexpr uint32_t kCpus = 8;
    static constexpr uint8_t kAll = 0xff;

    uint64_t credit = 0, beat = 0;           // 3 ms (as half of Linux's sched_latency for one CPU), 10 ms
    uint64_t round = 0;                      // SCHED_RR: 100 ms (sched_rr_timeslice_ms)
    uint64_t period = 0, most = 0;           // the urgent ones may have so much of each period: 0.95 s of 1 s (~0: all of it)

    void begin(uint64_t frequency) {
        credit = frequency / 1000 * 3;
        beat = frequency / 100;
        period = frequency;
        round = frequency / 10;
        most = frequency / 100 * 95;
        came = front = 1ull << 62;
        open = kAll;
    }

    static uint32_t weight(const Turn &t) {
        static constexpr uint32_t kWeights[40] = {
            88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916, // -20 ...
            9548,  7620,  6100,  4904,  3906,  3121,  2501,  1991,  1586,  1277,  // -10 ...
            1024,  820,   655,   526,   423,   335,   272,   215,   172,   137,   // 0 ...
            110,   87,    70,    56,    45,    36,    29,    23,    18,    15,    // 10 ... 19
        };
        if (t.policy == 5 /*SCHED_IDLE*/) return 3;
        return kWeights[(t.nice < -20 ? -20 : t.nice > 19 ? 19 : t.nice) + 20];
    }
    static uint64_t weighed(uint64_t cycles, uint32_t weight) { return weight == 1024 ? cycles : cycles * 1024 / weight; }

    // ---- the lines ---------------------------------------------------------------------------
    // One for each set of CPUs that somebody waits for (kTurnOrder).
    static constexpr const TurnOrder &kOrder = kTurnOrder;
    struct Line {
        Pile<Turn> urgent, sharing;
        Turn *first = nullptr, *last = nullptr; // of those who share, by when they have come
        uint32_t many = 0;
    };
    Line lines[256];
    uint64_t came = 0, front = 0; // who comes stands behind all the others, or in front of them (begin())
    // (What follows is looked at without a lock, too.)
    uint64_t used[4] = {}; // the lines in which somebody stands
    uint32_t hurry = 0;    // so many wait who are urgent
    uint32_t bound = 0;    // so many there are, waiting or not, who may not be on every CPU
    uint32_t open = 0;     // the CPUs that take part (opens())
    static void becomes(uint32_t &what, uint32_t value) { __atomic_store_n(&what, value, __ATOMIC_RELAXED); }

    // Does anybody wait that this CPU could take?
    bool anybody(uint32_t cpu) const {
        uint64_t any = 0;
        for (uint32_t w = 0; w < 4; ++w) any |= __atomic_load_n(&used[w], __ATOMIC_ACQUIRE) & kOrder.with[cpu][w];
        return any != 0;
    }
    // Every line in which somebody stands, those with little choice first: f(line, its set). Goes on as long as that says so.
    template <typename F> void each(F f) const {
        for (uint32_t w = 0; w < 4; ++w)
            for (uint64_t left = __atomic_load_n(&used[w], __ATOMIC_ACQUIRE); left != 0; left &= left - 1) {
                const uint32_t n = w * 64 + static_cast<uint32_t>(__builtin_ctzll(left));
                if (!f(lines[n], kOrder.set[n])) return;
            }
    }

    // ---- does anybody want a CPU? ------------------------------------------------------------
    // Somebody waits who shares, and could have it; or whoever has a CPU that is wanted could go there.
    uint32_t wanted = 0;
    struct Clock { uint64_t gone = 0, since = 0; } clocks[kCpus];
    uint64_t wanted_for(uint32_t cpu, uint64_t now) const {
        const Clock &c = clocks[cpu];
        return c.gone + ((wanted >> cpu & 1) != 0 && now > c.since ? now - c.since : 0);
    }
    // After every change of who waits, who has a CPU, and who may be where. `runs(c)` is who has CPU c, or nullptr.
    template <typename Runs> void wants(Runs runs, uint64_t now) {
        uint32_t set = 0;
        if (bound == 0) {
            if ((lines[kAll].first != nullptr) == (wanted == kAll)) return;
            set = lines[kAll].first != nullptr ? kAll : 0;
        } else {
            each([&](const Line &l, uint32_t its) { if (l.first != nullptr) set |= its; return true; });
            for (uint32_t left = set, seen = 0; left != 0; left = set & ~seen) {
                const uint32_t c = static_cast<uint32_t>(__builtin_ctz(left));
                seen |= 1u << c;
                if (const Turn *const r = runs(c); r != nullptr && r->urgency == 0) set |= where(*r);
            }
        }
        for (uint32_t left = (set ^ wanted) & open; left != 0; left &= left - 1) {
            const uint32_t c = static_cast<uint32_t>(__builtin_ctz(left));
            if ((set >> c & 1) != 0) clocks[c].since = now;
            else clocks[c].gone = wanted_for(c, now);
        }
        wanted = set;
    }

    // ---- how far somebody is -----------------------------------------------------------------
    // In a line only the distances count: this has to be added.
    uint64_t moved[256] = {};
    uint64_t place(const Turn &t) const { return t.share.at + moved[t.line]; }
    // And whoever has CPU `cpu`, by now. What he has had of it since he last paid counts already as far as nobody else wanted it; what he
    // has taken from others counts when he pays, at the beat or when he leaves. (No CPU writes in a task that another one runs.)
    uint64_t by_now(const Turn &t, uint32_t cpu, uint64_t now) const {
        const uint64_t more = now > t.share.when ? now - t.share.when : 0, others = wanted_for(cpu, now) - t.share.seen;
        return place(t) + (others < more ? more - others : 0);
    }
    void set_place(Turn &t, uint64_t place) const { t.share.at = place - moved[t.line]; }
    // Where it may be, of the CPUs that take part. (Nowhere: anywhere, then.)
    uint32_t where(const Turn &t) const { return (t.cpus & open) != 0 ? t.cpus & open : open; }
    // It is new, or may be on other CPUs from now on.
    void stands_in(Turn &t) {
        const uint32_t set = where(t);
        const uint8_t now = kOrder.number[set == open ? kAll : set];
        if ((t.line != kAll) != (now != kAll)) binds(now != kAll ? 1 : -1);
        t.line = now;
    }
    // It has ended: it does not count any more. (How far it has come is known still: somebody goes on from there.)
    void ends(Turn &t) {
        if (t.line == kAll) return;
        const uint64_t at = place(t);
        binds(-1);
        t.line = kAll;
        set_place(t, at);
    }

    // The next one of those who wait for this CPU and share.
    const Turn *waits_for(uint32_t cpu) const {
        if (bound == 0) return lines[kAll].sharing.first;
        const Turn *best = nullptr;
        for (uint32_t w = 0; w < 4; ++w)
            for (uint64_t left = used[w] & kOrder.with[cpu][w]; left != 0; left &= left - 1)
                if (const Turn *const t = lines[w * 64 + static_cast<uint32_t>(__builtin_ctzll(left))].sharing.first; t != nullptr && (best == nullptr || place(*t) < place(*best))) best = t;
        return best;
    }

    // ---- the floors --------------------------------------------------------------------------
    // Where somebody comes to. On one CPU that is where the first one is who waits for it, or whoever has it, if that one is further
    // back; and of several CPUs it is the one where that is furthest ahead, there it is least crowded. (Whoever weighs so much that he
    // never loses his CPU stays behind all the others. It is not from him that the next one takes it.)
    // But a floor goes no faster than time. If the others lie down for a moment, and only somebody is left who has just had a turn and
    // weighs little, then he is far ahead, and has to be when they come back. Nor does it go back when somebody comes to whom something is
    // owed: the next one comes to where he would have come without him.
    // As long as nobody is bound to certain CPUs there is only one line, and one floor.
    uint64_t floor_of_all = 0;
    uint64_t floors[kCpus] = {};
    uint64_t looked = 0; // when that was
    uint32_t taken = 0;  // the CPUs that somebody has, or waits for
    struct Last { uint64_t at, slack; };
    Last last(const Turn &t) const { return {place(t), slack(t)}; }
    void goes_on(uint64_t &floor, Last last, const Turn *next, uint64_t passed) const {
        if (floor + passed < last.at) floor += passed; else if (floor < last.at) floor = last.at;
        // (Two turns of him are the most that it may be behind somebody: the last one, and the next one who waits.)
        const auto near = [&](Last his) {
            const uint64_t least = his.at < his.slack ? 0 : his.at - his.slack < last.at ? his.at - his.slack : last.at;
            if (floor < least) floor = least;
        };
        near(last);
        if (next != nullptr) near(this->last(*next));
    }
    // When somebody comes or lies down, and at every beat.
    template <typename Runs> void looks(Runs runs, uint64_t now) {
        const uint64_t passed = now > looked ? now - looked : 0;
        looked += passed;
        if (bound == 0) {
            const Turn *const n = lines[kAll].sharing.first, *who = nullptr;
            uint64_t at = 0;
            for (uint32_t left = open; left != 0; left &= left - 1) {
                const uint32_t c = static_cast<uint32_t>(__builtin_ctz(left));
                const Turn *const r = runs(c);
                if (r == nullptr || r->urgency != 0) continue;
                if (const uint64_t his = by_now(*r, c, now); who == nullptr || his > at) who = r, at = his;
            }
            if (n != nullptr && (who == nullptr || place(*n) < at)) who = n, at = place(*n);
            if (who != nullptr) goes_on(floor_of_all, {at, slack(*who)}, n, passed);
            return;
        }
        const uint32_t before = taken;
        taken = 0;
        for (uint32_t c = 0; c < kCpus; ++c) {
            const Turn *const w = waits_for(c), *r = runs(c);
            if (r != nullptr && r->urgency != 0) r = nullptr;
            if (w == nullptr && r == nullptr) continue;
            taken |= 1u << c;
            const uint64_t at = r != nullptr ? by_now(*r, c, now) : 0;
            const Last who = r == nullptr || (w != nullptr && place(*w) < at) ? last(*w) : Last{at, slack(*r)};
            // (Where nobody was the floor is that of those who have gone. Whoever comes there from elsewhere is not measured by it.)
            if (const uint64_t most = who.at + who.slack; (before >> c & 1) == 0 && floors[c] > most) floors[c] = most;
            goes_on(floors[c], who, w, passed);
        }
    }
    // Who comes next for each CPU: somebody who waits for it, or for one whose owner could go to this one instead.
    template <typename Runs> void firsts(Runs runs, const Turn *(&first)[kCpus]) const {
        for (uint32_t c = 0; c < kCpus; ++c) first[c] = waits_for(c);
        for (bool more = true; more;) {
            more = false;
            for (uint32_t c = 0; c < kCpus; ++c) {
                const Turn *const r = runs(c), *const w = first[c];
                if (r == nullptr || r->urgency != 0 || w == nullptr) continue;
                for (uint32_t set = where(*r); set != 0; set &= set - 1)
                    if (const Turn *&f = first[__builtin_ctz(set)]; f == nullptr || place(*w) < place(*f)) f = w, more = true;
            }
        }
    }
    // Once in a beat. Those who are where it is crowded stay behind the others, further and further, and that is right as long as it
    // lasts. But nobody shall have to wait for them when it is over. So wherever there is a gap between two lines that is wider than some
    // turns of theirs (one of somebody with a nice of 19 is a long way) all that is behind it is moved up. A line is where the next
    // one is of those who wait in it; if nobody does, where the furthest is of those who have a CPU that nobody else wants. Whoever has
    // one that is wanted goes along with those who wait for it, and is not further behind them than that, either. And a line of which
    // there are only such goes as far as whoever of them goes least far: those of it who sleep shall not have fallen behind him.
    struct Stands { uint64_t at, slack; uint32_t line; } stands[256];
    template <typename Runs> void levels(Runs runs, uint64_t now) {
        looks(runs, now);
        if (bound == 0) return;
        uint32_t n = 0;
        for (uint32_t w = 0; w < 4; ++w)
            for (uint64_t left = used[w]; left != 0; left &= left - 1) {
                const uint32_t l = w * 64 + static_cast<uint32_t>(__builtin_ctzll(left));
                if (const Turn *const t = lines[l].sharing.first; t != nullptr) stands[n++] = {place(*t), slack(*t), l};
            }
        const uint32_t waiting = n;
        struct { Turn *who; uint32_t with; uint64_t at, unpaid, was, to; } ran[kCpus] = {};
        const Turn *first[kCpus];
        firsts(runs, first);
        for (uint32_t c = 0; c < kCpus; ++c) {
            Turn *const r = runs(c);
            if (r == nullptr || r->urgency != 0) continue;
            const Turn *const w = first[c];
            const uint32_t with = w != nullptr ? w->line : r->line;
            const uint64_t at = by_now(*r, c, now);
            ran[c] = {r, with, at, at - place(*r), moved[with], 0};
            if (w != nullptr) continue;
            uint32_t i = waiting;
            while (i < n && stands[i].line != with) ++i;
            if (i == n) stands[n++] = {ran[c].at, slack(*r), with};
            else if (ran[c].at > stands[i].at) stands[i].at = ran[c].at, stands[i].slack = slack(*r);
        }
        for (uint32_t step = n / 2; step != 0; step /= 2) // the first is who is furthest ahead
            for (uint32_t i = step; i < n; ++i) {
                const Stands s = stands[i];
                uint32_t k = i;
                for (; k >= step && stands[k - step].at < s.at; k -= step) stands[k] = stands[k - step];
                stands[k] = s;
            }
        uint64_t more = 0;
        for (uint32_t i = 1; i < n; ++i) {
            const uint64_t gap = stands[i - 1].at - stands[i].at, turns = stands[i - 1].slack + stands[i].slack;
            if (gap > turns) more += gap - turns;
            moved[stands[i].line] += more;
        }
        for (uint32_t c = 0; c < kCpus; ++c) {
            if (ran[c].who == nullptr) continue;
            const uint64_t all = moved[ran[c].with] - ran[c].was; // so far have all gone who are there, and the floor goes with them;
            ran[c].to = ran[c].at + all;                          // but not with somebody who was too far behind the others
            floors[c] += all;
            if (const Turn *const w = first[c]; w != nullptr)
                if (const uint64_t at = place(*w), behind = slack(*ran[c].who) + slack(*w); ran[c].to + behind < at) ran[c].to = at - behind;
        }
        for (uint32_t c = 0; c < kCpus; ++c) {
            if (ran[c].who == nullptr) continue;
            const uint32_t line = ran[c].who->line;
            uint64_t least = ran[c].to - ran[c].at;
            bool done = false;
            for (uint32_t i = 0; i < n; ++i) done = done || stands[i].line == line;
            for (uint32_t o = 0; o < kCpus; ++o) {
                if (o == c || ran[o].who == nullptr || ran[o].who->line != line) continue;
                done = done || o < c;
                if (ran[o].to - ran[o].at < least) least = ran[o].to - ran[o].at;
            }
            if (!done) moved[line] += least;
        }
        for (uint32_t c = 0; c < kCpus; ++c) {
            if (ran[c].who == nullptr) continue;
            set_place(*ran[c].who, ran[c].to - ran[c].unpaid);
        }
    }
    uint64_t floor(uint32_t set) const {
        if (bound == 0) return floor_of_all;
        if ((set & taken) != 0) set &= taken;
        uint64_t highest = 0;
        for (; set != 0; set &= set - 1)
            if (const uint64_t f = floors[__builtin_ctz(set)]; f > highest) highest = f;
        return highest;
    }
    // So many more or fewer are bound.
    void binds(int more) {
        const uint32_t was = bound;
        becomes(bound, bound + static_cast<uint32_t>(more));
        if (was == 0 && bound != 0)
            for (uint64_t &f : floors) f = floor_of_all;
        if (was != 0 && bound == 0) {
            for (const uint64_t f : floors)
                if (f > floor_of_all) floor_of_all = f;
        }
    }

    // So far may somebody be behind the others, or ahead of them: two of his turns.
    uint64_t slack(const Turn &t) const { return 2 * weighed(beat, weight(t)); }
    // It can run again, or for the first time.
    void comes(Turn &t) const {
        const uint64_t some = weighed(credit, weight(t)), lent = some < credit ? some : credit; // (3 ms are a long time for one who weighs much)
        const uint64_t f = floor(where(t)), back = t.share.behind > lent ? t.share.behind : lent;
        if (f > back && place(t) < f - back) set_place(t, f - back);
        if (place(t) > f + slack(t)) set_place(t, f + slack(t));
        t.share.behind = 0;
    }
    // It cannot go on (it has paid, and `runs` does not name it any more).
    template <typename Runs> void lies_down(Turn &t, Runs runs, uint64_t now) {
        looks(runs, now);
        t.share.behind = owed(t);
    }
    // It begins where its parent is, who runs.
    void begins(Turn &t, const Turn &parent) {
        stands_in(t);
        set_place(t, place(parent));
        t.share.behind = owed(t);
    }
    uint64_t owed(const Turn &t) const {
        const uint64_t f = floor(where(t)), at = place(t), s = slack(t);
        return f <= at ? 0 : f - at < s ? f - at : s;
    }
    // So much was owed to somebody of another weight, or he was so far ahead: for `t` the same time is as much as this.
    uint64_t same_for(const Turn &t, uint64_t behind, uint32_t weighed_then) const {
        const uint64_t now = behind * weighed_then / weight(t), s = slack(t);
        return now < s ? now : s;
    }
    // It has CPU `cpu` from now on.
    void takes(Turn &t, uint32_t cpu, uint64_t now) const {
        t.share.when = now;
        t.share.seen = wanted_for(cpu, now);
    }
    // It has had it until now.
    void pays(Turn &t, uint32_t cpu, uint64_t now) {
        if (now <= t.share.when) return;
        const uint64_t more = now - t.share.when, clock = wanted_for(cpu, now), others = clock - t.share.seen, counts = others < more ? others : more;
        t.share.when = now;
        t.share.seen = clock;
        t.slice += more;
        if (t.urgency != 0) return urgent_had(cpu, more, now);
        t.share.at += weighed(counts, weight(t)) + (more - counts);
        // (It is far behind somebody who has just had a turn and weighs little, too: so much is owed to it.)
        if (const Turn *const n = bound == 0 ? lines[kAll].sharing.first : nullptr; n != nullptr) // (else levels() sees to that)
            if (const uint64_t behind = slack(t) + slack(*n), at = place(*n); place(t) + behind < at) set_place(t, at - behind);
    }
    // One has ended, and its parent goes on from there; if that is ahead of the others, as far as the same time is for the parent. (A shell
    // shall not wait because its last command had a nice of 19.)
    void inherits(Turn &heir, const Turn &gone) const {
        const uint64_t f = floor(where(heir));
        uint64_t at = place(gone);
        if (at > f) at = f + same_for(heir, at - f, weight(gone));
        if (place(heir) >= at) return;
        set_place(heir, at);
        heir.share.behind = same_for(heir, gone.share.behind, weight(gone));
    }
    // It has another weight, other CPUs, or has become one who shares (it has paid, and stands in no line): what it had too much of
    // it waits for at its new weight, and it is where the others are to whom it comes.
    template <typename Runs, typename Change> void changes(Turn &t, Runs runs, uint64_t now, Change change) {
        const auto others = [&](uint32_t c) -> Turn * { Turn *const r = runs(c); return r == &t ? nullptr : r; };
        looks(others, now);
        const uint64_t was = floor(where(t)), at = place(t);
        const uint32_t weighs = weight(t);
        const uint8_t urgent = t.urgency;
        const bool shared = urgent == 0;
        const uint64_t ahead = shared && at > was ? at - was : 0, back = shared && at < was ? was - at : 0;
        change();
        if (t.urgency != urgent) { // more urgent: behind those who are so already; less: in front of them (sched(7))
            t.slice = 0;
            t.since = t.urgency > urgent || t.urgency == 0 ? 0 : --front;
        }
        stands_in(t);
        looks(others, now);
        const uint64_t is = floor(where(t)), behind = same_for(t, back, weighs), more = same_for(t, ahead, weighs);
        t.share.behind = shared ? same_for(t, t.share.behind, weighs) : 0;
        set_place(t, is + more > behind ? is + more - behind : 0);
    }

    // Other CPUs take part from now on. Everybody stands in another line, and nobody shall be ahead of those among whom he comes by what the
    // CPUs were apart: he is as far from the floor as he was from his. First off() of everybody (all have paid, nobody waits, looks()),
    // then opens(), then stands_anew() for each.
    int64_t off(const Turn &t) const {
        const uint64_t f = floor(where(t)), at = place(t), s = slack(t), much = at > f ? at - f : f - at;
        return at > f ? static_cast<int64_t>(much < s ? much : s) : -static_cast<int64_t>(much < s ? much : s);
    }
    void opens(uint32_t set) {
        for (const uint64_t f : floors)
            if (f > floor_of_all) floor_of_all = f;
        for (uint64_t &f : floors) f = floor_of_all;
        becomes(open, set);
    }
    void stands_anew(Turn &t, int64_t off) {
        stands_in(t);
        const uint64_t f = floor_of_all + slack(t); // (never below 0)
        set_place(t, f + static_cast<uint64_t>(off) - slack(t));
    }

    // ---- to come and to go -------------------------------------------------------------------
    // It waits from now on. `woken`: it could not run before; else it has only been sent from its CPU, and whoever is urgent
    // has its old place again.
    void add(Turn &t, bool woken) {
        if (woken && t.urgency == 0) comes(t);
        if (woken || t.urgency == 0 || t.since == 0) t.since = ++came;
        Line &l = lines[t.line];
        t.waits = true;
        if (t.urgency != 0) {
            becomes(hurry, hurry + 1);
            l.urgent.add(t);
        } else {
            l.sharing.add(t);
            t.earlier = l.last;
            t.later = nullptr;
            (l.last != nullptr ? l.last->later : l.first) = &t;
            l.last = &t;
        }
        if (l.many++ == 0) __atomic_store_n(&used[t.line / 64], used[t.line / 64] | 1ull << t.line % 64, __ATOMIC_RELEASE);
    }
    void drop(Turn &t) {
        Line &l = lines[t.line];
        t.waits = false;
        if (t.urgency != 0) {
            becomes(hurry, hurry - 1);
            l.urgent.drop(t);
        } else {
            l.sharing.drop(t);
            (t.earlier != nullptr ? t.earlier->later : l.first) = t.later;
            (t.later != nullptr ? t.later->earlier : l.last) = t.earlier;
            t.earlier = t.later = nullptr;
        }
        if (--l.many == 0) __atomic_store_n(&used[t.line / 64], used[t.line / 64] & ~(1ull << t.line % 64), __ATOMIC_RELEASE);
    }

    // ---- who is next -------------------------------------------------------------------------
    struct Had { // what the urgent ones have had of a CPU, in the present period
        uint64_t since = 0, of_it = 0;
    } had[kCpus];
    void urgent_had(uint32_t cpu, uint64_t more, uint64_t now) {
        Had &h = had[cpu];
        if (now - h.since >= period) h = {now, 0};
        h.of_it += more;
    }
    bool others_turn(uint32_t cpu, uint64_t now) const {
        return most != ~0ull && had[cpu].of_it >= most && now - had[cpu].since < period;
    }

    // The next one for this CPU, which `has` has now, or nobody. It stays in its line. nullptr: nobody waits that could be here.
    // Whoever would have to make room for `has` at once is not for this CPU: another one is told to take him (rather_here()).
    // `longest`: of those who share whoever has waited longest (sched_yield()). `rests`: the CPUs that have nothing to do; they
    // come for what they can take, and this one takes rather somebody whom they cannot.
    template <typename Runs> Turn *next(uint32_t cpu, uint64_t now, const Turn *has, Runs runs, uint32_t rests = 0, bool longest = false) const {
        if (bound == 0 && hurry == 0) return longest ? lines[kAll].first : lines[kAll].sharing.first;
        Turn *urgent = nullptr, *best = nullptr, *other = nullptr;
        const auto here = [&](const Turn &t) { return has == nullptr || bound == 0 || longest || rather_here(t, *has, cpu, now, runs); };
        for (uint32_t w = 0; w < 4; ++w)
            for (uint64_t left = used[w] & kOrder.with[cpu][w]; left != 0; left &= left - 1) {
                const uint32_t n = w * 64 + static_cast<uint32_t>(__builtin_ctzll(left));
                const Line &l = lines[n];
                if (Turn *const u = l.urgent.first; u != nullptr && (urgent == nullptr || Turn::before(*u, *urgent)) && here(*u)) urgent = u;
                Turn *const s = longest ? l.first : l.sharing.first;
                if (s == nullptr || !here(*s)) continue;
                const auto earlier = [&](const Turn *than) {
                    if (than == nullptr) return true;
                    return longest || place(*s) == place(*than) ? s->since < than->since : place(*s) < place(*than);
                };
                if (earlier(best)) best = s;
                if ((kOrder.set[n] & rests) == 0 && earlier(other)) other = s;
            }
        const bool shares = best != nullptr || (has != nullptr && has->urgency == 0);
        if (urgent != nullptr && !(shares && others_turn(cpu, now))) return urgent;
        return other != nullptr ? other : best;
    }

    // What the right to a CPU goes by: how urgent somebody is, and of those who share how far he has come.
    struct Right { uint8_t urgency = 0; uint64_t at = 0; };
    Right right(const Turn &t) const { return {t.urgency, place(t)}; }                                             // (he waits,
    Right right(const Turn &t, uint32_t cpu, uint64_t now) const { return {t.urgency, by_now(t, cpu, now)}; } // or has that CPU)
    static bool comes_before(Right a, Right b) { return a.urgency != b.urgency ? a.urgency > b.urgency : a.urgency == 0 && a.at < b.at; }

    // Of those who run on one of these CPUs: who has least right to it? Whoever does what is least urgent, and of those who share
    // whoever is furthest ahead. Or one of the CPUs has nothing to do: then it is that one.
    struct Least { int cpu = -1; bool rests = false; Right right; };
    template <typename Runs> Least least(uint32_t set, uint64_t now, Runs runs) const {
        Least found;
        for (; set != 0; set &= set - 1) {
            const uint32_t c = static_cast<uint32_t>(__builtin_ctz(set));
            const Turn *const r = runs(c);
            if (r == nullptr) return {static_cast<int>(c), true, {}};
            const Right his = right(*r, c, now);
            if (found.cpu < 0 || his.urgency < found.right.urgency || (his.urgency == 0 && found.right.urgency == 0 && his.at > found.right.at)) found = {static_cast<int>(c), false, his};
        }
        return found;
    }

    // SCHED_RR: is its round over? That is asked at a beat, when its time has been paid for.
    bool round_is_over(const Turn &t) const { return t.urgency != 0 && t.policy == 2 && t.slice >= round; }
    // `t` has CPU `cpu`, and `next` waits for it: does it have to go? Also if it could be where `next` cannot be, and there is somebody
    // there who has less right to his CPU than `next` has to this one: `t` goes there.
    template <typename Runs> bool gives_way(const Turn &t, const Turn &next, uint32_t cpu, uint64_t now, Runs runs, bool beat = false) const {
        if (t.urgency != 0 && next.urgency == 0) return others_turn(cpu, now);
        if (comes_before(right(next), right(t, cpu, now))) return true;
        if (beat && next.urgency == t.urgency && round_is_over(t)) return true;
        return bound != 0 && makes_room(t, next, now, runs);
    }
    template <typename Runs> bool makes_room(const Turn &t, const Turn &next, uint64_t now, Runs runs) const {
        Least l;
        return elsewhere(t, next, now, runs, &l) && (l.rests || comes_before(right(next), l.right));
    }
    // `t` could be on CPUs where `other` cannot be. Who of those who are there has least right to his?
    template <typename Runs> bool elsewhere(const Turn &t, const Turn &other, uint64_t now, Runs runs, Least *who) const {
        uint32_t set = where(t) & ~where(other);
        for (uint32_t c = 0; t.urgency != 0 && c < kCpus; ++c)
            if (others_turn(c, now)) set &= ~(1u << c); // (it would not get a turn there)
        if (set == 0) return false;
        *who = least(set, now, runs);
        return true;
    }
    // `t` waits for the CPU that `has` has. Is it better off there? Not if it would have to make room for `has` as soon as it is there. But
    // if either of them could go elsewhere, that one goes for whom somebody else loses his CPU who has less right to it.
    template <typename Runs> bool rather_here(const Turn &t, const Turn &has, uint32_t cpu, uint64_t now, Runs runs) const {
        Least his, its;
        if (!elsewhere(t, has, now, runs, &his) || (!his.rests && !comes_before(right(has, cpu, now), his.right))) return true;
        if (his.rests || !elsewhere(has, t, now, runs, &its)) return false;
        return its.rests || comes_before(his.right, its.right);
    }

    // It has been asked whether `t` has to go, and it does (`next`: for whom) or does not. When its round is over another one begins, and
    // it is behind all who are as urgent (Linux's task_tick_rt()); it is, too, if it has made room for one of them.
    void answered(Turn &t, const Turn *next, bool goes, bool beat) const {
        const bool over = beat && round_is_over(t);
        if (over) t.slice = 0;
        if (goes && t.urgency != 0 && (over || (next != nullptr && next->urgency == t.urgency))) t.since = 0;
    }

    // Would this CPU take somebody else if it looked? (Perhaps not the one for whom it is asked: whoever comes before him comes first.)
    // `rests`: as for next().
    template <typename Runs> bool acts(int c, uint64_t now, Runs runs, uint32_t rests) const {
        const uint32_t cpu = static_cast<uint32_t>(c);
        const Turn *const has = runs(cpu), *const n = next(cpu, now, has, runs, rests & ~(1u << cpu));
        return n != nullptr && (has == nullptr || gives_way(*has, *n, cpu, now, runs));
    }
    // Somebody waits, and no CPU rests that he could have. Which one is to look? -1: none, all of them do what comes before him, or
    // would not take him, nor anybody else. (`but`: not these.)
    template <typename Runs> int calls(const Turn &t, uint64_t now, Runs runs, uint32_t rests, uint32_t but = 0) const {
        uint32_t set = where(t) & ~but;
        if (t.urgency != 0)
            for (uint32_t c = 0, free = set; c < kCpus; ++c)
                if (others_turn(c, now) && (free &= ~(1u << c)) != 0) set = free; // (not where it would not get a turn, if there is another one)
        if (set == 0) return -1;
        const Least l = least(set, now, runs);
        if (l.rests || comes_before(right(t), l.right)) return acts(l.cpu, now, runs, rests) ? l.cpu : -1;
        for (; bound != 0 && set != 0; set &= set - 1) {
            const int c = __builtin_ctz(set);
            if (const Turn *const r = runs(static_cast<uint32_t>(c)); r != nullptr && makes_room(*r, t, now, runs) && acts(c, now, runs, rests)) return c;
        }
        return -1;
    }
    // A CPU has taken somebody, and that may have been another one than the one for whom it was called. Does anybody urgent still wait
    // who has a right to a CPU? Which one is to look? -1: no.
    template <typename Runs> int still(uint64_t now, Runs runs, uint32_t rests) const {
        for (uint32_t w = 0; w < 4; ++w)
            for (uint64_t left = used[w]; left != 0; left &= left - 1) {
                const Turn *const u = lines[w * 64 + static_cast<uint32_t>(__builtin_ctzll(left))].urgent.first;
                if (const int c = u != nullptr ? calls(*u, now, runs, rests) : -1; c >= 0) return c;
            }
        return -1;
    }
};

} // namespace index
