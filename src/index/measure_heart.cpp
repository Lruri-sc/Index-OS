#include "index/measure_heart.hpp"

#include "index/anti_skill.hpp"
#include "index/esper.hpp"
#include "index/group.hpp"
#include "index/misaka_network.hpp"
#include "index/personal_reality_v2.hpp"

// [MeasureHeart] What programs may ask for: on which CPUs somebody is to be, how urgent he is, and what he does to those that he
// makes (Linux v6.12 kernel/sched/syscalls.c).

namespace index {

namespace {

// (SCHED_OTHER is 0. There is no SCHED_DEADLINE, as on Linux before 3.14.)
constexpr int32_t kFifo = 1, kRoundRobin = 2, kBatch = 3, kIdle = 5;
constexpr uint32_t kAlone = 0x40000000; // SCHED_RESET_ON_FORK, beside the policy
// SCHED_FLAG_*
constexpr uint64_t kFlagAlone = 1, kKeepPolicy = 8, kKeepParams = 0x10, kClamps = 0x60, kFlags = 0x7f;

bool known(int32_t policy) { return policy == 0 || policy == kFifo || policy == kRoundRobin || policy == kBatch || policy == kIdle; }
bool urgent(int32_t policy) { return policy == kFifo || policy == kRoundRobin; }

struct Attributes { // struct sched_attr
    uint32_t size, policy;
    uint64_t flags;
    int32_t nice;
    uint32_t urgency;
    uint64_t runtime, deadline, period;
    uint32_t least, most; // (how fast its CPU is to go: SCHED_FLAG_UTIL_CLAMP)
};
constexpr uint32_t kFirstSize = 48; // (as it was at first, without the last two)
static_assert(sizeof(Attributes) == 56);

bool powerful(const Esper &me) { return (me.cap_eff >> 23 /*CAP_SYS_NICE*/ & 1u) != 0; }
bool his(const Esper &me, const Esper &t) { return me.euid == t.euid || me.euid == t.uid; }
Esper *meant_locked(Esper *me, int32_t pid) { return pid == 0 ? me : esper_meant_locked(me, pid); }

struct Locked {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    ~Locked() { anti_skill_unlock_irqrestore(g_esper_lock, flags); }
};

// Linux __sched_setscheduler(). `policy` below 0: the one that it has.
int64_t becomes(Esper *me, int32_t pid, int32_t policy, Attributes a) {
    const Locked locked;
    Esper *const t = meant_locked(me, pid);
    if (t == nullptr) return -3; // -ESRCH
    const Turn &is = t->turn;
    if ((a.flags & kKeepParams) != 0) {
        if (is.urgency != 0) a.urgency = is.urgency;
        else a.nice = is.nice;
    }
    bool alone = (a.flags & kFlagAlone) != 0;
    if (policy < 0) {
        policy = is.policy;
        alone = is.alone;
    } else if (!known(policy)) {
        return -22;
    }
    if ((a.flags & ~kFlags) != 0 || a.urgency > 99 || urgent(policy) != (a.urgency != 0)) return -22;
    // Who may do that without being powerful: to one of his own, and within what its process may have.
    const uint64_t most_urgent = t->group->rlimits[14 /*RLIMIT_RTPRIO*/].cur;
    const auto allowed = [&](int32_t nice) { return static_cast<uint64_t>(20 - nice) <= t->group->rlimits[13 /*RLIMIT_NICE*/].cur; };
    bool more = !his(*me, *t) || (is.alone && !alone);
    if (urgent(policy)) more = more || (policy != is.policy && most_urgent == 0) || (a.urgency > is.urgency && a.urgency > most_urgent);
    else more = more || (a.nice < is.nice && !allowed(a.nice));
    if (is.policy == kIdle && policy != kIdle) more = more || !allowed(is.nice);
    if (more && !powerful(*me)) return -1; // -EPERM
    if ((a.flags & kClamps) != 0) return -95; // -EOPNOTSUPP
    t->turn.alone = alone;
    if ((a.flags & kKeepParams) != 0) return 0; // (nothing else changes then, not the policy either)
    TurnWish wish(is);
    wish.policy = static_cast<uint8_t>(policy);
    wish.urgency = static_cast<uint8_t>(a.urgency);
    if (!urgent(policy)) wish.nice = static_cast<int8_t>(a.nice);
    if (wish.policy != is.policy || wish.urgency != is.urgency || wish.nice != is.nice) esper_wishes_locked(*t, wish);
    return 0;
}

// sched_setscheduler(), and sched_setparam() with `policy` below 0.
int64_t set_policy(Esper *me, int32_t pid, int32_t policy, uint64_t param) {
    if (param == 0 || pid < 0) return -22;
    Attributes a = {};
    if (!pr2_copy_from_user(me, param, &a.urgency, 4)) return -14;
    if (policy >= 0 && (static_cast<uint32_t>(policy) & kAlone) != 0) {
        policy = static_cast<int32_t>(static_cast<uint32_t>(policy) & ~kAlone);
        a.flags = kFlagAlone;
    }
    {
        const Locked locked;
        if (const Esper *const t = meant_locked(me, pid); t != nullptr) a.nice = t->turn.nice;
    }
    return becomes(me, pid, policy, a);
}

int64_t set_attributes(Esper *me, int32_t pid, uint64_t from, uint32_t flags) {
    if (from == 0 || pid < 0 || flags != 0) return -22;
    Attributes a = {};
    uint32_t size = 0;
    if (!pr2_copy_from_user(me, from, &size, 4)) return -14;
    if (size == 0) size = kFirstSize;
    // Of a longer one that somebody will know some day all must be zero that is not known here.
    bool fits = size >= kFirstSize && size <= 4096;
    for (uint32_t at = sizeof a; fits && at < size;) {
        uint64_t rest = 0;
        const uint32_t n = size - at < 8 ? size - at : 8;
        if (!pr2_copy_from_user(me, from + at, &rest, n)) return -14;
        fits = rest == 0;
        at += n;
    }
    if (!fits) {
        size = sizeof a;
        (void)pr2_copy_to_user(me, from, &size, 4);
        return -7; // -E2BIG
    }
    if (!pr2_copy_from_user(me, from, &a, size < sizeof a ? size : sizeof a)) return -14;
    if ((a.flags & kClamps) != 0 && size < sizeof a) return -22;
    a.nice = a.nice < -20 ? -20 : a.nice > 19 ? 19 : a.nice;
    if (static_cast<int32_t>(a.policy) < 0) return -22;
    return becomes(me, pid, (a.flags & kKeepPolicy) != 0 ? -1 : static_cast<int32_t>(a.policy), a);
}

// How somebody is now. False: there is nobody of that number.
bool look(Esper *me, int32_t pid, Turn *turn) {
    const Locked locked;
    const Esper *const t = meant_locked(me, pid);
    if (t != nullptr) *turn = t->turn;
    return t != nullptr;
}

int64_t get_attributes(Esper *me, int32_t pid, uint64_t to, uint32_t size, uint32_t flags) {
    if (to == 0 || pid < 0 || size > 4096 || size < kFirstSize || flags != 0) return -22;
    Turn t;
    if (!look(me, pid, &t)) return -3;
    Attributes a = {};
    a.size = size < sizeof a ? size : static_cast<uint32_t>(sizeof a);
    a.policy = t.policy;
    a.flags = t.alone ? kFlagAlone : 0;
    if (t.urgency != 0) a.urgency = t.urgency;
    else a.nice = t.nice;
    return pr2_copy_to_user(me, to, &a, a.size) ? 0 : -14;
}

// The CPUs that there are.
uint32_t all_cpus() {
    const uint32_t n = misaka_network_online_cpus();
    return (1u << (n == 0 ? 1 : n)) - 1;
}

int64_t set_cpus(Esper *me, int32_t pid, uint32_t length, uint64_t from) {
    uint64_t set = 0;
    if (length != 0 && !pr2_copy_from_user(me, from, &set, length < sizeof set ? length : sizeof set)) return -14;
    const uint32_t cpus = static_cast<uint32_t>(set) & all_cpus();
    uint32_t leaves = 0;
    {
        const Locked locked;
        Esper *const t = meant_locked(me, pid);
        if (t == nullptr) return -3;
        if (!his(*me, *t) && !powerful(*me)) return -1;
        if (cpus == 0) return -22;
        TurnWish wish(t->turn);
        wish.cpus = cpus == all_cpus() ? 0xff : static_cast<uint8_t>(cpus);
        if (wish.cpus == t->turn.cpus) return 0;
        esper_wishes_locked(*t, wish);
        if (t != me) leaves = esper_cpus_of_locked(*t) & ~cpus;
    }
    // When this returns it is on none of the others any more. (The interrupt that tells its CPU so sends it away; and this one goes on
    // when that has come. The caller itself goes elsewhere before it is back in its program.)
    if (leaves != 0) misaka_network_barrier(leaves);
    return 0;
}

int64_t get_cpus(Esper *me, int32_t pid, uint32_t length, uint64_t to) {
    if (uint64_t{length} * 8 < misaka_network_online_cpus() || (length & 7u) != 0) return -22;
    Turn t;
    if (!look(me, pid, &t)) return -3;
    const uint64_t set = t.cpus & all_cpus();
    return pr2_copy_to_user(me, to, &set, sizeof set) ? int64_t{sizeof set} : -14;
}

// How long it runs until it is the next one's turn. SCHED_FIFO: no limit, and that is 0.
int64_t get_round(Esper *me, int32_t pid, uint64_t to) {
    if (pid < 0) return -22;
    Turn t;
    if (!look(me, pid, &t)) return -3;
    const uint64_t us = t.policy == kFifo ? 0 : t.policy == kRoundRobin ? esper_turn_rules().round : 10000;
    const int64_t time[2] = {static_cast<int64_t>(us / 1000000), static_cast<int64_t>(us % 1000000 * 1000)};
    return pr2_copy_to_user(me, to, time, sizeof time) ? 0 : -14;
}

} // namespace

int64_t esper_turn_call(Esper *me, uint64_t nr, const uint64_t *args) {
    const auto pid = static_cast<int32_t>(args[0]);
    Turn t;
    switch (nr) {
    case 118 /*sched_setparam*/: return set_policy(me, pid, -1, args[1]);
    case 119 /*sched_setscheduler*/: return static_cast<int32_t>(args[1]) < 0 ? -22 : set_policy(me, pid, static_cast<int32_t>(args[1]), args[2]);
    case 120 /*sched_getscheduler*/: return pid < 0 ? -22 : !look(me, pid, &t) ? -3 : int64_t{t.policy | (t.alone ? kAlone : 0)};
    case 121 /*sched_getparam*/: {
        if (args[1] == 0 || pid < 0) return -22;
        if (!look(me, pid, &t)) return -3;
        const int32_t urgency = t.urgency;
        return pr2_copy_to_user(me, args[1], &urgency, 4) ? 0 : -14;
    }
    case 122 /*sched_setaffinity*/: return set_cpus(me, pid, static_cast<uint32_t>(args[1]), args[2]);
    case 123 /*sched_getaffinity*/: return get_cpus(me, pid, static_cast<uint32_t>(args[1]), args[2]);
    case 125 /*sched_get_priority_max*/: return !known(pid) ? -22 : urgent(pid) ? 99 : 0;
    case 126 /*sched_get_priority_min*/: return !known(pid) ? -22 : urgent(pid) ? 1 : 0;
    case 127 /*sched_rr_get_interval*/: return get_round(me, pid, args[1]);
    case 274 /*sched_setattr*/: return set_attributes(me, pid, args[1], static_cast<uint32_t>(args[2]));
    default /*275: sched_getattr*/: return get_attributes(me, pid, args[1], static_cast<uint32_t>(args[2]), static_cast<uint32_t>(args[3]));
    }
}

} // namespace index
