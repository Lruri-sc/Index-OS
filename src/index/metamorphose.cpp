#include "index/metamorphose.hpp"

#include "index/anti_skill.hpp"
#include "index/linux_abi.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/procfs.hpp"
#include "index/walking_church.hpp"

namespace index {

namespace {

// ---- user namespaces ------------------------------------------------------------------------
// Who is who in there: ranges of ids, each of them from `first` on in the namespace and from
// `host` on in the first one. A map is written once and complete when `used` says there is
// something in it, so nobody needs a lock to read it.
struct Range { uint32_t first, host, count; };
struct Map {
    static constexpr uint32_t kMost = 5; // (Linux had room for as many until 4.15, and has it for 340 now)
    Range range[kMost];
    uint32_t used;
};
struct UserNs {
    Map map[2];     // of the users, of the groups
    bool used;
    bool no_groups; // /proc/<pid>/setgroups says "deny"
    int parent;     // the namespace it was made in,
    uint32_t owner; // and by whom (euid)
};
constexpr uint32_t kMaxUserNs = 32;
UserNs g_user_ns[kMaxUserNs] = {}; // number 0 is the first one, where everybody is who they are
AntiSkill g_user_ns_lock;          // making one, writing its maps

struct Making { // (holds the lock)
    uint64_t flags = anti_skill_lock_irqsave(g_user_ns_lock);
    Making() = default;
    Making(const Making &) = delete;
    ~Making() { anti_skill_unlock_irqrestore(g_user_ns_lock, flags); }
};

UserNs *space_at(int n) {
    return n > 0 && static_cast<uint32_t>(n) < kMaxUserNs && g_user_ns[n].used ? &g_user_ns[n] : nullptr;
}
uint32_t ranges(const Map &m) { return __atomic_load_n(&m.used, __ATOMIC_ACQUIRE); }

// How `id` of the first namespace is called in there. false: nobody has it there.
bool inside(const Map &m, uint32_t id, uint32_t *out) {
    for (uint32_t i = 0, n = ranges(m); i < n; ++i) {
        const Range &r = m.range[i];
        if (id < r.host || id - r.host >= r.count) continue;
        *out = r.first + (id - r.host);
        return true;
    }
    return false;
}
// The other way round, for `count` ids in a row.
bool outside(const Map &m, uint32_t id, uint32_t count, uint32_t *out) {
    for (uint32_t i = 0, n = ranges(m); i < n; ++i) {
        const Range &r = m.range[i];
        if (id < r.first || id - r.first >= r.count || count > r.count - (id - r.first)) continue;
        *out = r.host + (id - r.first);
        return true;
    }
    return false;
}

bool known(int user_ns, uint32_t id, bool group) {
    const UserNs *ns = space_at(user_ns);
    uint32_t there = 0;
    return ns == nullptr || inside(ns->map[group], id, &there);
}
bool is_root(const Esper *e, uint32_t id) { return linux_id_seen(e, id, false) == 0; }
bool can(const Esper *e, uint32_t cap) { return (e->cap_eff >> cap & 1u) != 0; }

// May `by` say how it is with a namespace? Whoever made it, from inside or from where they
// made it, or root.
bool settles(const Esper *by, const UserNs &ns, int number) {
    return (by->user_ns == number || by->user_ns == ns.parent) && (by->euid == ns.owner || can(by, kCapSysAdmin));
}

// The next number of a line; false: there is none, or it is none.
bool number(const char *text, uint32_t n, uint32_t *at, uint64_t *out) {
    while (*at < n && (text[*at] == ' ' || text[*at] == '\t')) ++*at;
    const uint32_t from = *at;
    *out = 0;
    for (; *at < n && text[*at] >= '0' && text[*at] <= '9'; ++*at) {
        *out = *out * 10 + static_cast<uint32_t>(text[*at] - '0');
        if (*out > 0xffffffffu) return false;
    }
    return *at != from && (*at == n || text[*at] == ' ' || text[*at] == '\t' || text[*at] == '\n' || text[*at] == 0);
}

// ---- becoming somebody else -------------------------------------------------------------
// Around every change of the ids. What a process has read as somebody else is still in its
// memory: once it acts as another it is not to be looked into by just anybody who is that
// (Linux commit_creds(), "not dumpable").
struct Change {
    Esper *e;
    uint32_t euid, egid, fsuid, fsgid;
    explicit Change(Esper *task)
        : e(task), euid(task->euid), egid(task->egid), fsuid(task->fsuid_eff()), fsgid(task->fsgid_eff()) {}
    Change(const Change &) = delete;
    ~Change() {
        if (e->euid == euid && e->egid == egid && e->fsuid_eff() == fsuid && e->fsgid_eff() == fsgid) return;
        e->pdeath_signal = 0;
        if (e->mm != nullptr) e->mm->sealed = true;
    }
};

struct Ids { uint32_t real, effective, saved; };

// The capabilities follow the user ids (cap_emulate_setxuid()). Who has no root id left has
// lost them, unless they asked to keep what is permitted; whoever only acts as somebody else
// has none in effect until they act as root again.
void follow(Esper *e, const Ids &was) {
    if ((e->securebits & kNoSetuidFixup) != 0) return;
    const bool had = is_root(e, was.real) || is_root(e, was.effective) || is_root(e, was.saved);
    if (had && !is_root(e, e->uid) && !is_root(e, e->euid) && !is_root(e, e->suid)) {
        if ((e->securebits & kKeepCaps) == 0) e->cap_perm = e->cap_eff = 0;
        e->cap_amb = 0;
    }
    if (is_root(e, was.effective) && !is_root(e, e->euid)) e->cap_eff = 0;
    if (!is_root(e, was.effective) && is_root(e, e->euid)) e->cap_eff = e->cap_perm;
}

// setuid() and setgid(), set re, set res. An id of -1 stays as it is.
int64_t become(Esper *me, uint64_t nr, const uint64_t *arg) {
    const bool group = nr == 143 || nr == 144 || nr == 149;
    const uint32_t count = nr == 144 || nr == 146 ? 1 : nr == 143 || nr == 145 ? 2 : 3;
    const Ids was = group ? Ids{me->gid, me->egid, me->sgid} : Ids{me->uid, me->euid, me->suid};
    const uint32_t acts = group ? me->fsgid_eff() : me->fsuid_eff();
    uint32_t want[3] = {};
    bool given[3] = {};
    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t id = static_cast<uint32_t>(arg[i]);
        given[i] = count == 1 || id != ~0u;
        if (given[i] && !linux_id_meant(me, id, group, &want[i])) return -22; // -EINVAL: nobody
    }
    const bool anybody = can(me, group ? kCapSetgid : kCapSetuid);
    Ids now = was;
    if (count == 1) {
        if (anybody) now = {want[0], want[0], want[0]};
        else if (want[0] == was.real || want[0] == was.saved) now.effective = want[0];
        else return -1; // -EPERM
    } else {
        if (count == 3 && (!given[0] || want[0] == was.real) && (!given[2] || want[2] == was.saved) &&
            (!given[1] || (want[1] == was.effective && want[1] == acts))) return 0;
        for (uint32_t i = 0; i < count; ++i) {
            if (!given[i] || anybody || want[i] == was.real || want[i] == was.effective) continue;
            if (want[i] != was.saved || (count == 2 && i == 0)) return -1;
        }
        if (given[0]) now.real = want[0];
        if (given[1]) now.effective = want[1];
        if (count == 3) {
            if (given[2]) now.saved = want[2];
        } else if (given[0] || (given[1] && want[1] != was.real)) {
            now.saved = now.effective;
        }
    }
    // (Who has how many tasks goes by the real id: Linux set_cred_ucounts().)
    if (!group && now.real != was.real && !esper_owned_by(*me, now.real)) return -11; // -EAGAIN
    const Change change(me);
    if (group) {
        me->gid = now.real;
        me->egid = now.effective;
        me->sgid = now.saved;
        me->fsgid = -1; // (the one for files goes with the effective one)
    } else {
        me->uid = now.real;
        me->euid = now.effective;
        me->suid = now.saved;
        me->fsuid = -1;
        follow(me, was);
    }
    return 0;
}

// setfsuid(), setfsgid(): the id that files go by, for a server that acts for a user. They
// tell the one before, and never that they did nothing. For root the capabilities for files
// go with the id and come back with it (LSM_SETID_FS).
int64_t act_for(Esper *me, uint32_t id, bool group) {
    const uint32_t old = group ? me->fsgid_eff() : me->fsuid_eff();
    const Ids is = group ? Ids{me->gid, me->egid, me->sgid} : Ids{me->uid, me->euid, me->suid};
    uint32_t want = 0;
    if (linux_id_meant(me, id, group, &want) && want != old &&
        (want == is.real || want == is.effective || want == is.saved || can(me, group ? kCapSetgid : kCapSetuid))) {
        const Change change(me);
        (group ? me->fsgid : me->fsuid) = static_cast<int64_t>(want);
        constexpr uint64_t kForFiles = 0x1full | 1ull << 9 | 1ull << 27 | 1ull << 32; // CAP_FS_SET
        if (!group && (me->securebits & kNoSetuidFixup) == 0) {
            if (is_root(me, old) && !is_root(me, want)) me->cap_eff &= ~kForFiles;
            if (!is_root(me, old) && is_root(me, want)) me->cap_eff |= kForFiles & me->cap_perm;
        }
    }
    return linux_id_seen(me, old, group);
}

int64_t tell_three(Esper *me, const uint64_t *arg, const Ids &is, bool group) {
    const uint32_t ids[3] = {is.real, is.effective, is.saved};
    for (uint32_t i = 0; i < 3; ++i) {
        const uint32_t id = linux_id_seen(me, ids[i], group);
        if (!pr2_copy_to_user(me, arg[i], &id, sizeof(id))) return -14;
    }
    return 0;
}

// getgroups(size, list): how many there are besides one's own, and which.
int64_t tell_groups(Esper *me, int32_t size, uint64_t to) {
    const uint32_t n = me->group_count;
    if (size < 0 || (size != 0 && static_cast<uint32_t>(size) < n)) return -22;
    uint32_t list[Esper::kMaxGroups];
    for (uint32_t i = 0; i < n; ++i) list[i] = linux_id_seen(me, me->groups[i], true);
    if (size != 0 && n != 0 && !pr2_copy_to_user(me, to, list, n * sizeof(list[0]))) return -14;
    return n;
}
// setgroups(): kept sorted, as Linux keeps them.
int64_t set_groups(Esper *me, uint32_t n, uint64_t from) {
    if (!can(me, kCapSetgid) || !linux_may_setgroups(me->user_ns)) return -1;
    if (n > Esper::kMaxGroups) return -22;
    uint32_t list[Esper::kMaxGroups];
    if (n != 0 && !pr2_copy_from_user(me, from, list, n * sizeof(list[0]))) return -14;
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t id = 0, k = i;
        if (!linux_id_meant(me, list[i], true, &id)) return -22;
        for (; k > 0 && list[k - 1] > id; --k) list[k] = list[k - 1];
        list[k] = id;
    }
    me->group_count = 0; // (never a count of what is not there yet)
    for (uint32_t i = 0; i < n; ++i) me->groups[i] = list[i];
    me->group_count = n;
    return 0;
}

// ---- capabilities ---------------------------------------------------------------------------

// The header of capget() and capset() names a version: how many words of each set follow.
// One nobody knows is answered with the one there is.
int64_t words_of(Esper *me, uint64_t header, uint32_t *words) {
    constexpr uint32_t kOne = 0x19980330, kTwo = 0x20071026, kThree = 0x20080522;
    uint32_t version = 0;
    if (!pr2_copy_from_user(me, header, &version, sizeof(version))) return -14;
    if (version != kOne && version != kTwo && version != kThree)
        return pr2_copy_to_user(me, header, &kThree, sizeof(kThree)) ? -22 : -14;
    *words = version == kOne ? 1 : 2;
    return 0;
}

// {effective, permitted, inheritable}, 32 of each at a time.
int64_t tell_caps(Esper *me, uint64_t header, uint64_t to) {
    uint32_t words = 0;
    int32_t pid = 0;
    const int64_t no = words_of(me, header, &words);
    if (to == 0) return no == -22 ? 0 : no; // (which version there is was all they wanted to know)
    if (no != 0) return no;
    if (!pr2_copy_from_user(me, header + 4, &pid, sizeof(pid))) return -14;
    if (pid < 0) return -22;
    uint64_t set[3] = {};
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *of = procfs_task_locked(static_cast<uint32_t>(pid));
    if (of != nullptr) {
        set[0] = of->cap_eff & kCapsKnown;
        set[1] = of->cap_perm & kCapsKnown;
        set[2] = of->cap_inh & kCapsKnown;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (of == nullptr) return -3; // -ESRCH
    uint32_t data[6];
    for (uint32_t i = 0; i < 6; ++i) data[i] = static_cast<uint32_t>(set[i % 3] >> (i < 3 ? 0 : 32));
    return pr2_copy_to_user(me, to, data, words * 12) ? 0 : -14;
}

// One's own, and never more than there is: what has been given up is gone (cap_capset()).
int64_t set_caps(Esper *me, uint64_t header, uint64_t from) {
    uint32_t words = 0;
    int32_t pid = 0;
    if (const int64_t no = words_of(me, header, &words); no != 0) return no;
    if (!pr2_copy_from_user(me, header + 4, &pid, sizeof(pid))) return -14;
    if (pid != 0 && static_cast<uint32_t>(pid) != number_seen(me->number, me)) return -1;
    uint32_t data[6] = {};
    if (!pr2_copy_from_user(me, from, data, words * 12)) return -14;
    const auto set = [&data](uint32_t i) {
        return (static_cast<uint64_t>(data[i + 3]) << 32 | data[i]) & kCapsKnown;
    };
    const uint64_t effective = set(0), permitted = set(1), inheritable = set(2);
    if (!can(me, kCapSetpcap) && (inheritable & ~(me->cap_inh | me->cap_perm)) != 0) return -1;
    if ((inheritable & ~(me->cap_inh | me->cap_bnd)) != 0) return -1;
    if ((permitted & ~me->cap_perm) != 0 || (effective & ~permitted) != 0) return -1;
    me->cap_eff = effective;
    me->cap_perm = permitted;
    me->cap_inh = inheritable;
    me->cap_amb &= permitted & inheritable;
    return 0;
}

// Those that stay over an exec by somebody who is not root: only what is permitted and
// inheritable, or it would be a way to keep what was given up.
int64_t ambient(Esper *me, const uint64_t *arg) {
    const uint64_t what = arg[1], cap = arg[2];
    if ((arg[3] | arg[4]) != 0) return -22;
    if (what == 4 /*CLEAR_ALL*/) {
        if (cap != 0) return -22;
        me->cap_amb = 0;
        return 0;
    }
    if (cap > kCapLast || what < 1 || what > 3) return -22;
    const uint64_t bit = 1ull << cap;
    if (what == 1 /*IS_SET*/) return (me->cap_amb & bit) != 0;
    if (what == 3 /*LOWER*/) {
        me->cap_amb &= ~bit;
        return 0;
    }
    if ((me->cap_perm & me->cap_inh & bit) == 0 || (me->securebits & kNoAmbientRaise) != 0) return -1;
    me->cap_amb |= bit;
    return 0;
}

int64_t set_securebits(Esper *me, uint64_t want) {
    constexpr uint64_t kBits = kNoRoot | kNoSetuidFixup | kKeepCaps | kNoAmbientRaise, kLocks = kBits << 1;
    const uint64_t is = me->securebits;
    if ((((is & kLocks) >> 1) & (is ^ want)) != 0 || (is & kLocks & ~want) != 0 || (want & ~(kBits | kLocks)) != 0 ||
        !can(me, kCapSetpcap)) return -1;
    me->securebits = static_cast<uint8_t>(want);
    return 0;
}

// ---- prctl -----------------------------------------------------------------------------------

constexpr uint32_t kCommLen = 16; // TASK_COMM_LEN

// The name in ps: 15 characters at most, and nothing behind its end is looked at.
int64_t set_name(Esper *me, uint64_t from) {
    char name[kCommLen] = {};
    for (uint32_t i = 0; i + 1 < kCommLen; ++i) {
        if (!pr2_copy_from_user(me, from + i, &name[i], 1)) return -14;
        if (name[i] == 0) break;
    }
    for (uint32_t i = 0; i < kCommLen; ++i) me->name[i] = name[i];
    return 0;
}
int64_t tell_name(Esper *me, uint64_t to) {
    char name[kCommLen] = {};
    for (uint32_t i = 0; i + 1 < kCommLen && me->name[i] != 0; ++i) name[i] = me->name[i];
    return pr2_copy_to_user(me, to, name, sizeof(name)) ? 0 : -14;
}

// What the process has said once for all its threads.
bool subreaper(const Esper *me, const bool *set) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (set != nullptr) me->group->reaper = *set;
    const bool is = me->group->reaper;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return is;
}

int64_t tell_int(Esper *me, uint64_t to, int32_t value) { return pr2_copy_to_user(me, to, &value, sizeof(value)) ? 0 : -14; }

int64_t control(Esper *me, const uint64_t *arg) {
    const uint64_t one = arg[1];
    const bool more = (arg[2] | arg[3] | arg[4]) != 0;
    switch (static_cast<int32_t>(arg[0])) {
    case 1 /*PR_SET_PDEATHSIG*/:
        if (one > 64) return -22;
        me->pdeath_signal = static_cast<uint8_t>(one);
        return 0;
    case 2 /*PR_GET_PDEATHSIG*/: return tell_int(me, one, me->pdeath_signal);
    case 3 /*PR_GET_DUMPABLE*/: return me->mm != nullptr && me->mm->sealed ? 0 : 1;
    case 4 /*PR_SET_DUMPABLE*/:
        if (one > 1) return -22;
        if (me->mm != nullptr) me->mm->sealed = one == 0;
        return 0;
    case 7 /*PR_GET_KEEPCAPS*/: return (me->securebits & kKeepCaps) != 0;
    case 8 /*PR_SET_KEEPCAPS*/:
        if (one > 1) return -22;
        if ((me->securebits & kKeepCaps << 1) != 0) return -1; // (locked)
        me->securebits = static_cast<uint8_t>((me->securebits & ~kKeepCaps) | (one != 0 ? kKeepCaps : 0));
        return 0;
    case 13 /*PR_GET_TIMING*/: return 0; // PR_TIMING_STATISTICAL, and there is no other
    case 14 /*PR_SET_TIMING*/: return one == 0 ? 0 : -22;
    case 15 /*PR_SET_NAME*/: return set_name(me, one);
    case 16 /*PR_GET_NAME*/: return tell_name(me, one);
    case 21 /*PR_GET_SECCOMP*/: return 0;
    case 23 /*PR_CAPBSET_READ*/: // (which there are, a program finds out by asking until it hears EINVAL)
        return one > kCapLast ? -22 : static_cast<int64_t>(me->cap_bnd >> one & 1u);
    case 24 /*PR_CAPBSET_DROP*/:
        if (!can(me, kCapSetpcap)) return -1;
        if (one > kCapLast) return -22;
        me->cap_bnd &= ~(1ull << one);
        return 0;
    case 27 /*PR_GET_SECUREBITS*/: return me->securebits;
    case 28 /*PR_SET_SECUREBITS*/: return set_securebits(me, one);
    // How late a timer may be, for the sake of the others. They are all on time here, so it is
    // a number that is kept and no more.
    case 29 /*PR_SET_TIMERSLACK*/:
        me->timer_slack = static_cast<int64_t>(one) <= 0 ? me->timer_slack_usual : one;
        return 0;
    case 30 /*PR_GET_TIMERSLACK*/: return static_cast<int64_t>(me->timer_slack);
    case 31: case 32 /*PR_TASK_PERF_EVENTS_DISABLE, _ENABLE*/: return 0; // (all of the caller's: none)
    case 36 /*PR_SET_CHILD_SUBREAPER*/: {
        const bool set = one != 0;
        (void)subreaper(me, &set);
        return 0;
    }
    case 37 /*PR_GET_CHILD_SUBREAPER*/: return tell_int(me, one, subreaper(me, nullptr));
    case 38 /*PR_SET_NO_NEW_PRIVS*/:
        if (one != 1 || more) return -22;
        me->no_new_privs = true; // for good
        return 0;
    case 39 /*PR_GET_NO_NEW_PRIVS*/: return one != 0 || more ? -22 : me->no_new_privs;
    case 40 /*PR_GET_TID_ADDRESS*/:
        return pr2_copy_to_user(me, one, &me->clear_child_tid, sizeof(me->clear_child_tid)) ? 0 : -14;
    case 47 /*PR_CAP_AMBIENT*/: return ambient(me, arg);
    // All else there is not here, and a kernel that was built without it says so, too.
    // PR_SET_SECCOMP (22) above all: whoever asks for that relies on it.
    default: return -22;
    }
}

} // namespace

// ---- who is who --------------------------------------------------------------------------------

uint32_t linux_id_seen(const Esper *reader, uint32_t id, bool group) {
    const UserNs *ns = reader != nullptr ? space_at(reader->user_ns) : nullptr;
    uint32_t there = 65534; // the overflow id
    return ns == nullptr ? id : inside(ns->map[group], id, &there) ? there : 65534;
}
bool linux_id_meant(const Esper *by, uint32_t id, bool group, uint32_t *out) {
    *out = id;
    if (id == ~0u) return false;
    const UserNs *ns = space_at(by->user_ns);
    return ns == nullptr || outside(ns->map[group], id, 1, out);
}
bool linux_ids_known(const Esper *e, uint32_t uid, uint32_t gid) {
    return known(e->user_ns, uid, false) && known(e->user_ns, gid, true);
}
// Is `e`, acting as uid `as`, root of a user namespace that `owner` belongs to? There it
// has root's rights over what is mapped into the namespace, and nowhere else.
bool userns_root_over(const Esper *e, uint32_t as, uint32_t owner) {
    return e != nullptr && space_at(e->user_ns) != nullptr && is_root(e, as) && known(e->user_ns, owner, false);
}

bool metamorphose_apart(Esper *e) {
    const Making making;
    for (uint32_t i = 1; i < kMaxUserNs; ++i) {
        UserNs &n = g_user_ns[i];
        if (n.used) continue;
        const int parent = space_at(e->user_ns) != nullptr ? e->user_ns : 0;
        n = {};
        n.parent = parent;
        n.owner = e->euid;
        n.no_groups = g_user_ns[parent].no_groups;
        n.used = true;
        e->user_ns = static_cast<int>(i);
        return true;
    }
    return false;
}

// The i-th range of a map, the ids outside as `reader` calls them: somebody who is in there
// sees those of the namespace it was made in (uid_m_show()).
bool linux_id_map(const Esper *reader, int user_ns, bool group, uint32_t i, uint32_t *first, uint32_t *host, uint32_t *count) {
    const UserNs *ns = space_at(user_ns);
    if (ns == nullptr || i >= ranges(ns->map[group])) return false;
    const Range &r = ns->map[group].range[i];
    const UserNs *from = space_at(reader != nullptr && reader->user_ns != user_ns ? reader->user_ns : ns->parent);
    *first = r.first;
    *count = r.count;
    *host = r.host;
    if (from != nullptr && !inside(from->map[group], r.host, host)) *host = ~0u;
    return true;
}

// "<first in there> <first out here> <how many>", a line for each range, all of them in one
// write() and once. Whoever may not become any user (CAP_SETUID, CAP_SETGID) maps their own
// id and nothing else (new_idmap_permitted()): "4294966296 0 65536" once made uid 1000 root
// of a namespace to which all of the machine's users belong, and a namespace's root may do
// anything with its users' files.
int64_t linux_set_id_map(const Esper *by, int user_ns, bool group, const char *text, uint32_t n) {
    UserNs *ns = space_at(user_ns);
    if (by == nullptr || ns == nullptr || !settles(by, *ns, user_ns)) return -1; // (in the first one everybody is who they are)
    if (ranges(ns->map[group]) != 0) return -1;
    Range list[Map::kMost];
    uint32_t used = 0;
    while (n > 0 && text[n - 1] == 0) --n;
    for (uint32_t at = 0; at < n; ++at) { // (the end of a line)
        uint64_t v[3] = {};
        if (used == Map::kMost) return -22;
        for (uint64_t &x : v) if (!number(text, n, &at, &x)) return -22;
        while (at < n && (text[at] == ' ' || text[at] == '\t')) ++at;
        if ((at < n && text[at] != '\n') || v[2] == 0 || v[0] + v[2] > 0xffffffffu || v[1] + v[2] > 0xffffffffu) return -22;
        for (uint32_t i = 0; i < used; ++i) { // nobody twice, neither in there nor out here
            const Range &r = list[i];
            if ((v[0] < uint64_t{r.first} + r.count && r.first < v[0] + v[2]) ||
                (v[1] < uint64_t{r.host} + r.count && r.host < v[1] + v[2])) return -22;
        }
        list[used++] = {static_cast<uint32_t>(v[0]), static_cast<uint32_t>(v[1]), static_cast<uint32_t>(v[2])};
    }
    if (used == 0) return -22;
    // Out here is where it was made, which may be a namespace itself.
    const UserNs *up = space_at(ns->parent);
    for (uint32_t i = 0; up != nullptr && i < used; ++i)
        if (!outside(up->map[group], list[i].host, list[i].count, &list[i].host)) return -1;
    const Making making;
    Map &map = ns->map[group];
    if (map.used != 0) return -1;
    if (!can(by, group ? kCapSetgid : kCapSetuid) &&
        (used != 1 || list[0].count != 1 || by->euid != ns->owner || list[0].host != (group ? by->egid : by->euid) ||
         (group && !ns->no_groups))) return -1;
    for (uint32_t i = 0; i < used; ++i) map.range[i] = list[i];
    __atomic_store_n(&map.used, used, __ATOMIC_RELEASE);
    return 0;
}

// A group can also be what keeps somebody out: before they map their own, they give up
// setgroups(), and there is no way back.
bool linux_setgroups_allowed(int user_ns) {
    const UserNs *ns = space_at(user_ns);
    return ns == nullptr || !ns->no_groups;
}
bool linux_may_setgroups(int user_ns) { // (nor before there is any group)
    const UserNs *ns = space_at(user_ns);
    return ns == nullptr || (!ns->no_groups && ranges(ns->map[1]) != 0);
}
int64_t linux_set_may_setgroups(const Esper *by, int user_ns, bool allow) {
    UserNs *ns = space_at(user_ns);
    if (by == nullptr || (ns == nullptr ? !allow || !can(by, kCapSysAdmin) : !settles(by, *ns, user_ns))) return -1;
    if (ns == nullptr) return 0;
    const Making making;
    if (allow ? ns->no_groups : ns->map[1].used != 0) return -1;
    ns->no_groups = !allow;
    return 0;
}

// (cap_bprm_creds_from_file(); no file has capabilities of its own here.) Root gets all that
// the bounding set leaves, in effect if it is the effective id; anybody else what is ambient.
void metamorphose_exec(Esper *e, bool other) {
    e->securebits &= static_cast<uint8_t>(~kKeepCaps);
    if (e->user_ns > 0) return;
    const bool root = (e->securebits & kNoRoot) == 0;
    if (other) e->cap_amb = 0;
    e->cap_perm = e->cap_amb;
    if (root && (e->euid == 0 || e->uid == 0)) e->cap_perm |= (e->cap_bnd | e->cap_inh) & kCapsKnown;
    e->cap_eff = root && e->euid == 0 ? e->cap_perm : e->cap_amb;
}

int64_t metamorphose_call(uint64_t nr, const uint64_t *arg, Esper *me) {
    if (me == nullptr) return nr >= 174 && nr <= 177 ? 0 : -1;
    switch (nr) {
    case 90 /*capget*/: return tell_caps(me, arg[0], arg[1]);
    case 91 /*capset*/: return set_caps(me, arg[0], arg[1]);
    case 92 /*personality*/: {
        const uint32_t was = me->persona, now = static_cast<uint32_t>(arg[0]);
        if ((now & 0xff) == 8 /*PER_LINUX32*/) return -22; // this CPU runs no program of 32 bits
        if (now != ~0u) me->persona = now;                 // (that is only the question)
        return was;
    }
    case 143: case 144: case 145: case 146: case 147: case 149: return become(me, nr, arg);
    case 148 /*getresuid*/: return tell_three(me, arg, {me->uid, me->euid, me->suid}, false);
    case 150 /*getresgid*/: return tell_three(me, arg, {me->gid, me->egid, me->sgid}, true);
    case 151: case 152: return act_for(me, static_cast<uint32_t>(arg[0]), nr == 152);
    case 158: return tell_groups(me, static_cast<int32_t>(arg[0]), arg[1]);
    case 159: return set_groups(me, static_cast<uint32_t>(arg[0]), arg[1]);
    case 167: return control(me, arg);
    case 174: return linux_id_seen(me, me->uid, false);
    case 175: return linux_id_seen(me, me->euid, false);
    case 176: return linux_id_seen(me, me->gid, true);
    case 177: return linux_id_seen(me, me->egid, true);
    default: return -38;
    }
}

} // namespace index
