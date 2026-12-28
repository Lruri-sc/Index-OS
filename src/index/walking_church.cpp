#include "index/walking_church.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/artificial_heaven.hpp"
#include "index/linux_abi.hpp"
#include "index/pilgrimage.hpp"
#include "index/procfs.hpp"
#include "index/usermode.hpp"

namespace index {
namespace {

constexpr uint32_t kType = 0170000u, kDirectory = 0040000u, kLink = 0120000u;

uint32_t length(const char *s) {
    uint32_t n = 0;
    while (s[n] != 0) ++n;
    return n;
}

void copy(char *to, const char *from) {
    while ((*to++ = *from++) != 0) {}
}

bool is_link(const LateranEntry &st) { return (st.mode & kType) == kLink; }

bool same(const char *a, const char *b) {
    for (; *a != 0 && *a == *b; ++a, ++b) {}
    return *a == *b;
}

// `*p` goes behind `name`, or behind a number, if that is the next part of the path.
bool part(const char **p, const char *name) {
    const char *q = *p;
    for (; *name != 0; ++name, ++q) if (*q != *name) return false;
    if (*q != 0 && *q != '/') return false;
    *p = q;
    return true;
}
bool number(const char **p, uint32_t *n) {
    if (**p != '/') return false;
    const char *q = *p + 1;
    uint32_t value = 0;
    for (; *q >= '0' && *q <= '9' && value < 100000000u; ++q) value = value * 10 + static_cast<uint32_t>(*q - '0');
    if (q == *p + 1 || (*q != 0 && *q != '/')) return false;
    *p = q;
    *n = value;
    return true;
}

} // namespace

const char *const kNsNames[kNsKinds] = {"uts", "net", "user", "mnt", "pid", "ipc", "time", "cgroup", "pid_for_children", "time_for_children"};

ProcLink proc_link(const char *abs) {
    ProcLink link;
    const char *p = abs;
    if (!part(&p, "/proc")) return link;
    if (!part(&p, "/self") && !part(&p, "/thread-self") && !number(&p, &link.pid)) return link;
    if (part(&p, "/task")) {
        link.of = link.pid;
        if (!number(&p, &link.pid)) return link;
    }
    if (const char *q = p; part(&q, "/ns") && *q == '/') {
        for (uint32_t i = 0; i < kNsKinds; ++i)
            if (const char *name = q + 1; same(name, kNsNames[i])) {
                link.what = ProcLink::ns;
                link.n = i;
            }
        return link;
    }
    const ProcLink::What what = part(&p, "/exe") ? ProcLink::exe : part(&p, "/cwd") ? ProcLink::cwd
                              : part(&p, "/root") ? ProcLink::root
                              : part(&p, "/fd") && number(&p, &link.n) ? ProcLink::fd : ProcLink::none;
    if (*p == 0) link.what = what;
    return link;
}

Visitor visitor(const Esper *e) {
    if (e == nullptr) return {nullptr, 0, 0, ~0ull};
    return {e, e->fsuid_eff(), e->fsgid_eff(), e->cap_eff};
}

Visitor visitor_real(const Esper *e) {
    if (e == nullptr) return {nullptr, 0, 0, ~0ull};
    return {e, e->uid, e->gid, e->uid == 0 ? e->cap_perm : 0};
}

bool church_group(const Visitor &v, uint32_t gid) {
    if (v.gid == gid) return true;
    if (v.who == nullptr) return false;
    for (uint32_t i = 0; i < v.who->group_count && i < Esper::kMaxGroups; ++i)
        if (v.who->groups[i] == gid) return true;
    return false;
}

bool church_may(const Visitor &v, const LateranEntry &st, uint32_t want) {
    // (Mode 0: a file system that knows no permissions. Root's, as mount would have it.)
    const uint32_t mode = st.mode != 0 ? st.mode : st.is_dir ? kDirectory | 0755u : 0644u;
    const uint32_t bits = v.uid == st.uid ? mode >> 6 : church_group(v, st.gid) ? mode >> 3 : mode;
    if ((bits & want) == want) return true;
    const bool dir = (mode & kType) == kDirectory;
    // Even root does not run what has no x bit at all.
    if ((v.can(kCapDacOverride) || userns_root_over(v.who, v.uid, st.uid)) &&
        (dir || (want & kMayExec) == 0 || (mode & 0111u) != 0)) return true;
    return v.can(kCapDacReadSearch) && (want == kMayRead || (dir && (want & kMayWrite) == 0));
}

bool church_owns(const Visitor &v, const LateranEntry &st) {
    return v.uid == st.uid || v.can(kCapFowner) || userns_root_over(v.who, v.uid, st.uid);
}

bool church_may_chown(const Visitor &v, const LateranEntry &st, uint32_t uid, uint32_t gid) {
    if (v.can(kCapChown)) return true;
    if (v.uid != st.uid) return uid == ~0u && gid == ~0u;
    return (uid == ~0u || uid == st.uid) && (gid == ~0u || gid == st.gid || church_group(v, gid));
}

uint32_t church_mode(const Visitor &v, const LateranEntry &st, uint32_t mode) {
    mode &= 07777u;
    if (!st.is_dir && (mode & 02000u) != 0 && !church_group(v, st.gid) && !v.can(kCapFsetid)) mode &= ~02000u;
    return mode;
}

uint32_t church_mode_touched(const LateranEntry &st) {
    if (st.is_dir) return st.mode & 07777u;
    // (Set-group-ID without the group's x bit used to mean mandatory locking; it stays.)
    return st.mode & 07777u & ~(04000u | ((st.mode & 010u) != 0 ? 02000u : 0u));
}

// ---- the way -------------------------------------------------------------------
namespace {
constexpr uint32_t kWayBytes = 8192; // twice PATH_MAX: a path, and a link's text in front of it
char g_ways[kMaxCpus][2][kWayBytes];

constexpr char kOwnFds[] = "/proc/self/fd";
struct MadeUp { const char *name, *text; }; // nullptr: a directory
constexpr MadeUp kMadeUp[] = {{"fd", kOwnFds}, {"stdin", "/proc/self/fd/0"}, {"stdout", "/proc/self/fd/1"},
                              {"stderr", "/proc/self/fd/2"}, {"pts", nullptr}, {"input", nullptr}};
} // namespace

// (By the directory itself: it is a /dev also where it is bound to, and so is the one that
// everything began with, for whoever has a root of their own and that /dev in it.)
bool church_dev(const Place &root, const Place &dir) {
    const Place first = mounts_root(0);
    const Place *const roots[] = {&root, &first};
    for (const Place *r : roots) {
        Place dev;
        if (place_dev(*r, &dev) && (dev.at.fs != 0 ? dev.at == dir.at && dir.up.fs == 0 : dev == dir)) return true;
    }
    return false;
}

void Route::take(const char *text, uint32_t slot) {
    room = g_ways[arch::this_cpu_id()][slot];
    const uint32_t n = length(text);
    if (n >= kWayBytes / 2) { no = -36; return; }
    rest = room + kWayBytes - 1 - n;
    for (uint32_t i = n + 1; i-- != 0;) rest[i] = text[i]; // (it may be further up in there already)
    empty = n == 0;
    if (empty) no = -2;
}

Route::Route(Esper *e, const char *text, uint32_t slot) : me(e) { take(text, slot); }

Route::Route(Esper *e, int64_t dirfd, uint64_t text_va, uint32_t slot) : me(e) {
    char *const buffer = g_ways[arch::this_cpu_id()][slot];
    const int64_t n = linux_copy_text(e, text_va, buffer, kWayBytes / 2);
    if (n < 0) { no = n; return; }
    take(buffer, slot);
    if (no != 0 || rest[0] == '/' || dirfd == kAtFdCwd) return;
    behind.file = dirfd >= 0 && dirfd <= UINT32_MAX && e->files != nullptr ? mokuroku_get(*e->files, static_cast<uint32_t>(dirfd)) : nullptr;
    if (behind.file == nullptr) { no = -9; return; }
    if (!behind.file->is_dir) { no = -20; return; }
    from = behind.file->place;
    placed = true;
}

void Route::drop() { behind.drop(); }

void Route::go_on(Behind &what) {
    behind.take(what);
    const Genten &f = behind.f();
    from = f.place;
    if (f.file.fs != 0) { // a file: it is that one, whatever is called like this by now
        from.at = f.file;
        from.layered = false;
    }
    placed = true;
}

int64_t church_walk(const Visitor &v, Route &way, Last how, Found *to) {
    if (way.no != 0) return way.no;
    const Place first = way.me == nullptr ? mounts_root(0) : Place();
    const Place &root = way.me == nullptr ? first : esper_fs(way.me).root;
    Place &here = to->place;
    LateranEntry &st = to->st;
    char *const abs = to->abs;
    here = way.placed ? way.from : way.me == nullptr || way.rest[0] == '/' ? root : esper_fs(way.me).cwd;
    way.placed = false;
    to->leaf = Leaf::root;
    to->slash = to->covered = to->there = false;
    to->made = nullptr;
    if (!place_look(here, &st, abs, &to->overlay)) return -2;
    char *p = way.rest;
    for (;;) {
        while (*p == '/') ++p;
        if (*p == 0) break;
        uint32_t n = 0;
        while (p[n] != 0 && p[n] != '/') ++n;
        uint32_t after = n;
        while (p[after] == '/') ++after;
        const bool last = p[after] == 0;
        to->slash = after != n;
        to->leaf = p[0] != '.' || n > 2 ? Leaf::name : n == 1 ? Leaf::dot : p[1] == '.' ? Leaf::dotdot : Leaf::name;
        if (!st.is_dir) return -20;
        if (!church_may(v, st, kMayExec)) return -13;
        if (to->leaf == Leaf::dot) { p += n; continue; }
        if (to->leaf == Leaf::dotdot) {
            // (From one's own descriptors, which are there without a /proc, there is no way up.)
            if (const int64_t no = here.mount == 0 ? 0 : place_up(&here, root); no != 0) return no;
            if (!place_look(here, &st, abs, &to->overlay)) return -2;
            p += n;
            continue;
        }
        char name[256];
        if (n >= sizeof(name)) return -36;
        for (uint32_t i = 0; i < n; ++i) name[i] = p[i];
        name[n] = 0;
        Place next;
        LateranEntry is = {};
        int64_t no = place_child(here, name, &next, &is, abs, &to->overlay);
        const char *made = nullptr;
        for (const MadeUp &m : kMadeUp) {
            if (!same(name, m.name) || (m.text == nullptr && no != -2) || !church_dev(root, here)) continue;
            next = Place();
            next.mount = here.mount;
            copy(next.text, "/dev/");
            copy(next.text + 5, name);
            copy(abs, next.text);
            made = m.text;
            is = LateranEntry{};
            is.is_dir = made == nullptr;
            is.mode = made != nullptr ? kLink | 0777u : kDirectory | 0755u;
            is.size = made != nullptr ? length(made) : 0;
            to->overlay = -1;
            no = 0;
        }
        const bool named = last && how == Last::name;
        if (no != 0 && (no != -2 || !last || (to->slash && !named))) return no;
        if (last) to->dir = st;
        if (named) {
            to->covered = no == 0 && mount_on(v.who != nullptr ? v.who->mount_ns : 0, next);
        } else if (no == 0 && mount_over(next) != 0) {
            place_enter(&next);
            if (!place_look(next, &is, abs, &to->overlay)) return -2;
        }
        const bool through = no == 0 && !named && (how == Last::follow || !last || to->slash);
        if (through && made == nullptr && procfs_path(abs) && proc_link(abs).what != ProcLink::none) {
            way.rest = p + n;
            return 1;
        }
        if (through && is_link(is)) {
            if (++way.links > 40 || (mount_of(here.mount).flags & kMountNoLinks) != 0) return -40;
            p += n;
            const uint32_t space = static_cast<uint32_t>(p - way.room);
            if (made == nullptr && is.size + 1 >= space) return -36;
            const char *text = way.room;
            int64_t got = 0;
            if (made != nullptr) {
                text = made + sizeof(kOwnFds) - 1; // (of /dev/fd itself nothing is left)
                got = length(text);
            } else {
                if (space > 1) got = lateran_readlink(abs, way.room, space);
                if (got <= 0) return got < 0 ? -5 : -2; // -EIO; a link to nothing
            }
            if (got + 1 >= space) return -36;
            p -= got;
            for (uint32_t i = static_cast<uint32_t>(got); i-- != 0;) p[i] = text[i];
            if (made != nullptr) {
                here = Place();
                copy(here.text, kOwnFds);
            } else if (*p == '/') {
                here = root;
            } else {
                continue; // (it goes on where the link is)
            }
            if (!place_look(here, &st, abs, &to->overlay)) return -2;
            continue;
        }
        here = next;
        st = is;
        to->made = made;
        p += n;
        if (no != 0) {
            way.rest = p;
            return 0;
        }
        if (last && to->slash && !named && !st.is_dir) return -20;
    }
    way.rest = p;
    to->there = true;
    return 0;
}

int64_t church_names(const Visitor &v, const LateranEntry &dir, const char *abs, bool removing) {
    if (!church_may(v, dir, kMayWrite | kMayExec)) return -13;
    if (removing && (dir.mode & 01000u) != 0 && !church_owns(v, dir)) {
        LateranEntry victim = {};
        if (lateran_stat_nofollow(abs, &victim) && !church_owns(v, victim)) return -1;
    }
    return 0;
}

int64_t church_names(const Visitor &v, const char *abs, bool removing) {
    if (abs == nullptr || abs[0] != '/' || (v.can(kCapDacOverride) && v.can(kCapFowner))) return 0;
    char parent[kLateranPath];
    uint32_t last = 0, n = 0;
    for (; abs[n] != 0 && n + 1 < sizeof(parent); ++n) {
        parent[n] = abs[n];
        if (abs[n] == '/') last = n;
    }
    parent[last == 0 ? 1 : last] = 0;
    LateranEntry dir = {};
    return lateran_stat(parent, &dir) ? church_names(v, dir, abs, removing) : 0;
}

bool church_may_look(const Esper *by, const Esper *whom, bool attach) {
    if (by == nullptr || whom == nullptr) return false;
    if (by->tgid == whom->tgid || ((by->cap_eff >> kCapSysPtrace) & 1u) != 0) return true;
    // The same user through and through: one that has run a set-user-ID program is not.
    const uint32_t uid = attach ? by->uid : by->fsuid_eff(), gid = attach ? by->gid : by->fsgid_eff();
    if (uid != whom->uid || uid != whom->euid || uid != whom->suid || gid != whom->gid || gid != whom->egid ||
        gid != whom->sgid) return false;
    if (whom->mm != nullptr && whom->mm->sealed) return false;
    return (whom->cap_perm & ~(attach ? by->cap_perm : by->cap_eff)) == 0;
}

} // namespace index
