#include "index/pilgrimage.hpp"

#include "drivers/stiyl_magnus.hpp"
#include "index/anti_skill.hpp"
#include "index/esper.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/perfect_memory.hpp"
#include "index/procfs.hpp"
#include "index/report.hpp"
#include "index/testament.hpp"

namespace index {
namespace {

constexpr uint32_t kOverlays = 8;
Mount g_mounts[kMaxMounts];         // [0] is never used
OverlayLayers g_layers[kOverlays];
uint16_t g_top = 1;                 // one past the last mount there is
uint32_t g_newest = 0;              // the last mount's number
int g_newest_ns = 0;                // the last mount namespace's; everybody begins in 0
uint32_t g_nameless = 0;            // the root of a tmpfs that is mounted nowhere

uint32_t length(const char *s) {
    uint32_t n = 0;
    while (s[n] != 0) ++n;
    return n;
}

void copy(char *to, const char *from) {
    while ((*to++ = *from++) != 0) {}
}

bool same(const char *a, const char *b) {
    while (*a != 0 && *a == *b) { ++a; ++b; }
    return *a == *b;
}

// `dir` and what is below it, "" or "/...". False: too long.
bool join(char *to, const char *dir, const char *rest, uint32_t cap = kLateranPath) {
    if (dir[0] == '/' && dir[1] == 0 && rest[0] != 0) dir = "";
    const uint32_t n = length(dir), m = length(rest);
    if (n + m >= cap) return false;
    copy(to, dir);
    copy(to + n, rest);
    return true;
}

// Is `path` at `place` or below? path[*rest...) is what is behind that.
bool below(const char *place, const char *path, uint32_t *rest = nullptr) {
    uint32_t n = 0;
    while (place[n] != 0 && place[n] == path[n]) ++n;
    if (place[n] != 0) return false;
    if (n == 1 && path[1] != 0) n = 0; // below the root is everything
    if (path[n] != 0 && path[n] != '/') return false;
    if (rest != nullptr) *rest = n;
    return true;
}

// A path that is written from its end on.
struct FromTheEnd {
    char *const text;
    uint32_t at;
    const uint32_t cap;
    bool full = false;
    FromTheEnd(char *to, uint32_t room) : text(to), at(room - 1), cap(room) { text[at] = 0; }
    void put(const char *name) {
        const uint32_t n = length(name);
        if (n + 1 > at) { full = true; return; }
        at -= n;
        for (uint32_t i = 0; i < n; ++i) text[at + i] = name[i];
        text[--at] = '/';
    }
    int64_t done() {
        if (text[at] == 0) put("");
        if (full) return -36;
        const uint32_t n = cap - 1 - at;
        for (uint32_t i = 0; i <= n; ++i) text[i] = text[at + i];
        return n;
    }
};

// What has no numbers. (procfs's is made up from what other locks guard: all that can be said
// about it here is what a link is there. A name that is not there says so when it is asked
// for.) /dev/pts and /dev/input are there without a directory on the disk, too.
bool text_look(const char *abs, LateranEntry *st) {
    const bool proc = procfs_path(abs);
    if (!proc && lateran_stat_nofollow(abs, st)) return true;
    if (!proc && !same(abs, "/dev/pts") && !same(abs, "/dev/input")) return false;
    *st = LateranEntry{};
    st->is_dir = !proc || procfs_text_link(abs, nullptr, 0) == 0;
    st->mode = !proc ? kTypeDir | 0755u : st->is_dir ? kTypeDir | 0555u : kTypeLink | 0777u;
    return true;
}

bool exists(const char *abs) {
    LateranEntry st;
    return procfs_path(abs) || lateran_stat_nofollow(abs, &st);
}

// What was removed through an overlay leaves a mark in the upper layer, ".wh." and the
// name: the lower ones are not looked at for it. A directory that was removed and made
// anew has one in it for everything that was there: ".wh..wh..opq".
constexpr char kGone[] = ".wh.", kAllGone[] = ".wh..wh..opq";
bool is_mark(const char *name) { return name[0] == '.' && name[1] == 'w' && name[2] == 'h' && name[3] == '.'; }
bool mark_for(char *mark, const OverlayLayers &d, const char *rest) {
    uint32_t name = 0;
    for (uint32_t i = 0; rest[i] != 0; ++i) if (rest[i] == '/') name = i + 1;
    if (!join(mark, d.upper, rest, kLateranPath - (sizeof(kGone) - 1))) return false;
    const uint32_t end = length(mark), at = end - (length(rest) - name);
    for (uint32_t i = end + 1; i-- != at;) mark[i + sizeof(kGone) - 1] = mark[i];
    for (uint32_t i = 0; i < sizeof(kGone) - 1; ++i) mark[at + i] = kGone[i];
    return true;
}
bool mark_in(char *mark, const OverlayLayers &d, const char *rest) {
    if (!join(mark, d.upper, rest, kLateranPath - sizeof(kAllGone))) return false;
    uint32_t n = length(mark);
    if (mark[n - 1] != '/') mark[n++] = '/';
    copy(mark + n, kAllGone);
    return true;
}
bool marked(const char *mark) {
    LateranEntry st;
    return !procfs_path(mark) && lateran_stat_nofollow(mark, &st);
}

// Do the lower layers have nothing to say about `rest`?
bool cut_off(const OverlayLayers &d, char *rest) {
    char mark[kLateranPath];
    if (!d.has_upper || rest[0] == 0) return false;
    if (mark_for(mark, d, rest) && marked(mark)) return true;
    uint32_t parent = 0;
    for (uint32_t i = 0; rest[i] != 0; ++i) if (rest[i] == '/') parent = i;
    rest[parent] = 0;
    const bool anew = mark_in(mark, d, rest) && marked(mark);
    rest[parent] = '/';
    return anew;
}

// The first lower layer that has `rest`, or -1.
int lower_with(const OverlayLayers &d, const char *rest, char *abs) {
    for (int i = 0; i < d.n_lower; ++i)
        if (join(abs, d.lower[i], rest) && exists(abs)) return i;
    return -1;
}

// Where is `rest` of an overlay? In the upper layer, or else in the first lower one that
// has it. If none has: where it would be made.
int64_t layer_of(const OverlayLayers &d, const char *path, char *abs) {
    char rest[kLateranPath], low[kLateranPath];
    copy(rest, path);
    if (d.has_upper) {
        if (!join(abs, d.upper, rest)) return -36;
        if (rest[0] == 0 || exists(abs) || cut_off(d, rest)) return 0;
    }
    if (lower_with(d, rest, low) >= 0) copy(abs, low);
    else if (!d.has_upper && !join(abs, d.lower[0], rest)) return -36;
    return 0;
}

// The path in the overlay that is `abs` in one of its layers: `rest` (kLateranPath). -1: the
// upper one, else which of the lower ones.
int layer_in(const OverlayLayers &d, const char *abs, char *rest) {
    uint32_t at = 0;
    int in = -1;
    if (!d.has_upper || !below(d.upper, abs, &at))
        while (++in < d.n_lower && !below(d.lower[in], abs, &at)) {}
    copy(rest, abs + at);
    return in;
}

// (Under the file system's lock, as everything here is.)
char g_copy[8192];
constexpr uint32_t kNames = 32; // at once
alignas(LateranEntry) uint8_t g_names[kNames * sizeof(LateranEntry)];

// The upper layer gets what a lower one has at `rest`.
int64_t bring_up(const OverlayLayers &d, const char *rest) {
    char up[kLateranPath], low[kLateranPath];
    if (!join(up, d.upper, rest)) return -36;
    if (exists(up)) return 0;
    LateranEntry st = {};
    if (lower_with(d, rest, low) < 0 || procfs_path(low) || !lateran_stat_nofollow(low, &st)) return -2;
    const uint32_t type = st.mode & kTypeMask;
    int64_t no = 0;
    // (Its owner's, and no more open than it was: the copies used to be root's and 0644,
    // of a secret, too.)
    lateran_set_create(st.uid, st.gid, st.mode & 07777u);
    if (st.is_dir) {
        no = lateran_mkdir(up).no;
    } else if (type == kTypeLink) {
        no = lateran_readlink(low, g_copy, sizeof(g_copy)) > 0 ? lateran_symlink(g_copy, up).no : -5;
    } else if (type == kTypeFifo || type == kTypeSock) {
        no = lateran_mknod(up, type).no;
    } else {
        if (const int64_t made = lateran_write_file(up, "", 0); made < 0) no = made;
        for (uint64_t off = 0; no == 0 && off < st.size;) {
            const int64_t got = lateran_pread(low, off, g_copy, sizeof(g_copy));
            if (got <= 0) { no = got == 0 ? 0 : -5; break; }
            const int64_t put = lateran_pwrite(up, off, g_copy, static_cast<uint32_t>(got));
            if (put != got) no = put < 0 ? put : -28;
            off += static_cast<uint64_t>(got);
        }
        if (no != 0) (void)lateran_unlink(up);
    }
    lateran_reset_create();
    if (no == 0) (void)lateran_utime(up, st.atime, st.mtime);
    return no;
}

int64_t leave_mark(const char *mark) {
    const int64_t made = lateran_write_file(mark, "", 0);
    return made < 0 ? made : 0;
}

// ---- the table -----------------------------------------------------------------

// Is it a tree of Testament's?
bool in_tree(const Mount &m) { return m.type == MountType::tmpfs || m.type == MountType::groups; }

// A layer of an overlay is held like something that is mounted.
void hold_layer(const char *layer, bool on) {
    LateranHandle h;
    if (lateran_anchored(layer, &h) == nullptr) return;
    if (on) (void)lateran_handle_dup(h);
    if (h.fs == kLateranHandleTmpfs) testament_mounted(h.id, on);
    if (!on) lateran_handle_close(h);
}
void hold_layers(const OverlayLayers &d, bool on) {
    for (int i = 0; i < d.n_lower; ++i) hold_layer(d.lower[i], on);
    if (d.has_upper) hold_layer(d.upper, on);
}

// A mount that shows `root`, nowhere yet. 0: no room.
uint16_t make(MountType type, int ns, const Place &root, uint32_t flags, const char *source, uint8_t layers = 0) {
    uint16_t i = 1;
    while (i < kMaxMounts && g_mounts[i].used) ++i;
    if (i == kMaxMounts || (root.at.fs != 0 && !lateran_handle_dup(root.at))) return 0;
    Mount &m = g_mounts[i];
    m = Mount{};
    m.used = true;
    m.type = type;
    m.ns = ns;
    m.id = ++g_newest;
    m.flags = flags & (kMountKeeps | kMountSuper);
    m.root = root;
    m.root.mount = i;
    m.layers = layers;
    for (uint32_t k = 0; source[k] != 0 && k + 1 < sizeof(m.source); ++k) m.source[k] = source[k];
    if (in_tree(m)) testament_mounted(root.at.id, true);
    if (layers != 0) ++g_layers[layers - 1].mounts;
    if (i >= g_top) g_top = static_cast<uint16_t>(i + 1);
    return i;
}

// In no namespace, and nobody is in it any more: it goes.
void settle(uint16_t i) {
    Mount &m = g_mounts[i];
    if (!m.used || !m.detached || m.users != 0) return;
    const LateranHandle root = m.root.at;
    const uint8_t layers = m.layers;
    const bool tree = in_tree(m);
    m = Mount{};
    while (g_top > 1 && !g_mounts[g_top - 1].used) --g_top;
    if (layers != 0 && --g_layers[layers - 1].mounts == 0) hold_layers(g_layers[layers - 1], false);
    if (tree) testament_mounted(root.id, false); // (while the tree can still be found by it)
    if (root.fs != 0) lateran_handle_close(root);
}

bool put_on(uint16_t i, const Place &at) {
    if (at.at.fs != 0 && !lateran_handle_dup(at.at)) return false;
    g_mounts[i].at = at;
    g_mounts[i].parent = at.mount;
    ++g_mounts[at.mount].children;
    return true;
}

void take_off(uint16_t i) {
    Mount &m = g_mounts[i];
    const LateranHandle at = m.at.at;
    if (m.parent != 0) --g_mounts[m.parent].children;
    m.parent = 0;
    m.at = Place();
    if (at.fs != 0) lateran_handle_close(at);
}

// It, and what is mounted in it, leaves its namespace. Each one stays for as long as
// somebody is in it, by itself.
void detach(uint16_t top) {
    bool in[kMaxMounts] = {};
    in[top] = true;
    for (bool more = true; more;) {
        more = false;
        for (uint16_t i = 1; i < g_top; ++i)
            if (g_mounts[i].used && !in[i] && g_mounts[i].parent != 0 && in[g_mounts[i].parent]) in[i] = more = true;
    }
    for (uint16_t i = 1; i < kMaxMounts; ++i) {
        if (!in[i]) continue;
        take_off(i);
        g_mounts[i].detached = true;
    }
    for (uint16_t i = 1; i < kMaxMounts; ++i) if (in[i]) settle(i);
}

// Is `p` at `top` or below, both in the same mount?
bool under(const Place &p, const Place &top) {
    if (p == top) return true;
    if (!p.numbered()) return !top.numbered() && p.layered == top.layered && below(top.text, p.text);
    if (top.at.fs == 0) return false;
    LateranHandle at = p.up.fs != 0 ? p.up : p.at;
    while (!(at == top.at)) if (!lateran_above(at, &at)) return false;
    return true;
}

// Does the way up from `p` come by `top`? (is_path_reachable())
bool reachable(const Place &from, const Place &top) {
    Place p = from;
    while (p.mount != top.mount) {
        if (g_mounts[p.mount].parent == 0) return false;
        p = Place(g_mounts[p.mount].at);
    }
    return under(p, top);
}

bool ours(const Place &p, int ns) { return p.mount != 0 && !g_mounts[p.mount].detached && g_mounts[p.mount].ns == ns; }

// On with it: a directory on a directory, a file on a file. If that does not go, it is gone.
int64_t graft(uint16_t i, const Place &at) {
    LateranEntry there, shown;
    char on[kLateranPath], what[kLateranPath];
    int overlay = -1;
    int64_t no = 0;
    if (!ours(at, g_mounts[i].ns)) no = -22;
    else if (!place_look(at, &there, on, &overlay) || !place_look(g_mounts[i].root, &shown, what, &overlay)) no = -2;
    else if (there.is_dir != shown.is_dir && !procfs_path(on) && !procfs_path(what)) no = -20;
    else if (!put_on(i, at)) no = -12;
    if (no != 0) detach(i);
    return no;
}

// Do these show the same file system?
bool one_system(const Mount &a, const Mount &b) {
    if (a.type != b.type || a.layers != b.layers) return false;
    LateranEntry x, y;
    return !in_tree(a) || (lateran_handle_stat(a.root.at, &x) && lateran_handle_stat(b.root.at, &y) && x.dev == y.dev);
}

// The same thing, whatever mount it is seen in?
bool same_thing(const Place &a, const Place &b) {
    Place p = a;
    p.mount = b.mount;
    return p == b;
}

// (/dev/pts and /dev/input where there is no such directory: they are the caller's /dev's.)
bool made_up(const Place &p) { return !p.numbered() && !p.layered && g_mounts[p.mount].root.at.fs != 0; }

// Of a text, without its last part. False: nothing is left.
bool cut(Place *p, char *name = nullptr) {
    uint32_t n = length(p->text);
    while (n != 0 && p->text[n - 1] != '/') --n;
    if (n == 0) return false;
    if (name != nullptr) copy(name, p->text + n);
    if (n == 1 && !p->layered) p->text[1] = 0;
    else p->text[n - 1] = 0;
    return true;
}

} // namespace

// ---- places --------------------------------------------------------------------

bool Place::operator==(const Place &other) const {
    if (mount != other.mount || !(at == other.at) || !(up == other.up)) return false;
    return (at.fs != 0 && up.fs == 0) || (layered == other.layered && same(text, other.text));
}

const Mount &mount_of(uint16_t m) { return g_mounts[m]; }

Place mounts_root(int ns) {
    for (uint16_t i = 1; i < g_top; ++i)
        if (g_mounts[i].used && !g_mounts[i].detached && g_mounts[i].ns == ns && g_mounts[i].parent == 0) return g_mounts[i].root;
    return Place();
}

LateranHandle mounts_nameless() { return {kLateranHandleTmpfs, g_nameless}; }

bool place_dev(const Place &root, Place *dev) {
    LateranEntry st;
    char abs[kLateranPath];
    int overlay = -1;
    if (place_child(root, "dev", dev, &st, abs, &overlay) != 0) return false;
    place_enter(dev);
    return true;
}

uint16_t mount_over(const Place &p) {
    if (g_mounts[p.mount].children == 0) return 0;
    for (uint16_t i = 1; i < g_top; ++i)
        if (g_mounts[i].used && g_mounts[i].parent == p.mount && g_mounts[i].at == p) return i;
    return 0;
}

void place_enter(Place *p) {
    while (const uint16_t m = mount_over(*p)) *p = g_mounts[m].root;
}

int64_t place_up(Place *p, const Place &root) {
    if (*p == root) return 0;
    Place from = *p;
    while (from == g_mounts[from.mount].root) {
        // (Nothing above it, or it is mounted on the caller's root: it stays where it is.)
        if (g_mounts[from.mount].parent == 0) return 0;
        from = Place(g_mounts[from.mount].at);
        if (from == root) return 0;
    }
    if (from.at.fs != 0) {
        const LateranHandle top = g_mounts[from.mount].root.at;
        LateranHandle up, h;
        if (!lateran_above(from.at, &up)) return -2;
        // Of a part of a file system: is it still in that part (path_connected())?
        if (lateran_above(top, &h))
            for (h = up; !(h == top);) if (!lateran_above(h, &h)) return -2;
        from.at = up;
        from.text[0] = 0;
    } else if (!cut(&from)) {
        return -2;
    } else if (made_up(from) && !place_dev(root, &from)) {
        return -2;
    }
    place_enter(&from);
    *p = from;
    return 0;
}

int64_t place_child(const Place &dir, const char *name, Place *to, LateranEntry *st, char *abs, int *overlay) {
    *to = Place();
    *overlay = -1;
    to->mount = dir.mount;
    if (dir.at.fs != 0) {
        const uint32_t n = lateran_anchor(abs, dir.at);
        abs[n] = '/';
        copy(abs + n + 1, name);
        copy(to->text, name);
        const bool there = lateran_lookup(dir.at, name, st);
        if (there) to->at = st->handle;
        if (!there || !st->is_dir) to->up = dir.at;
        return there ? 0 : -2;
    }
    to->layered = dir.layered;
    const uint32_t n = dir.layered || dir.text[1] != 0 ? length(dir.text) : 0;
    if (n + 1 + length(name) >= kPlaceText) return -36;
    copy(to->text, dir.text);
    to->text[n] = '/';
    copy(to->text + n + 1, name);
    if (dir.layered) {
        *overlay = g_mounts[dir.mount].layers - 1;
        if (const int64_t no = layer_of(g_layers[*overlay], to->text, abs); no != 0) return no;
        return lateran_stat_nofollow(abs, st) ? 0 : -2;
    }
    copy(abs, to->text);
    return text_look(abs, st) ? 0 : -2;
}

bool place_look(const Place &p, LateranEntry *st, char *abs, int *overlay) {
    *overlay = -1;
    if (p.at.fs != 0) {
        (void)lateran_anchor(abs, p.at);
        return lateran_handle_stat(p.at, st);
    }
    if (p.up.fs != 0 || (p.mount == 0 && p.text[0] == 0)) return false;
    if (!p.layered) {
        copy(abs, p.text);
        return text_look(abs, st);
    }
    *overlay = g_mounts[p.mount].layers - 1;
    return layer_of(g_layers[*overlay], p.text, abs) == 0 && lateran_stat_nofollow(abs, st);
}

int64_t place_name(const Place &place, const Place &root, char *out, uint32_t cap, bool *is_below, bool *gone) {
    FromTheEnd name(out, cap);
    Place p = place;
    *is_below = *gone = false;
    while (!name.full) {
        if (p == root) {
            *is_below = true;
            break;
        }
        const Mount &m = g_mounts[p.mount];
        if (p == m.root) {
            if (m.parent == 0) break;
            p = Place(m.at);
            continue;
        }
        char called[256];
        LateranHandle dir;
        if (p.up.fs != 0) {
            // A file is where it was found, unless somebody has renamed it since.
            LateranEntry st;
            if (!lateran_lookup(p.up, p.text, &st) || !(st.handle == p.at)) {
                if (lateran_moved_to(p.at, &dir) && lateran_called(dir, p.at, called)) {
                    p.up = dir;
                    copy(p.text, called);
                } else {
                    *gone = true;
                }
            }
            name.put(p.text);
            p.at = p.up;
            p.up = LateranHandle();
            p.text[0] = 0;
        } else if (p.at.fs != 0) {
            if (!lateran_above(p.at, &dir)) break;
            if (!lateran_called(dir, p.at, called)) {
                *gone = true;
                copy(called, p.text[0] != 0 ? p.text : "?");
            }
            name.put(called);
            p.at = dir;
            p.text[0] = 0;
        } else {
            if (!cut(&p, called)) break;
            name.put(called);
            if (made_up(p) && same(p.text, "/dev") && !place_dev(root, &p)) break;
        }
    }
    return name.done();
}

bool place_hold(const Place &p) {
    if (p.mount == 0) return true;
    if (p.at.fs != 0 && !lateran_handle_dup(p.at)) return false;
    ++g_mounts[p.mount].users;
    g_mounts[p.mount].expiring = false;
    return true;
}

void place_drop(Place *p) {
    if (p->mount == 0) return;
    const LateranHandle at = p->at;
    const uint16_t m = p->mount;
    *p = Place();
    if (at.fs != 0) lateran_handle_close(at);
    --g_mounts[m].users;
    settle(m);
}

void mount_use(uint16_t i, bool writes, bool on) {
    if (i == 0) return;
    Mount &m = g_mounts[i];
    if (on) {
        ++m.users;
        if (writes) ++m.writers;
        m.expiring = false;
        return;
    }
    if (writes) --m.writers;
    --m.users;
    settle(i);
}

// ---- mount(2) and umount(2) ----------------------------------------------------

int64_t mount_tmpfs(int ns, const Place &at, uint32_t mode, uint32_t uid, uint32_t gid, const TestamentMost &most, uint32_t flags,
                    const char *source) {
    const uint32_t node = testament_new(mode, uid, gid, most);
    if (node == 0) return -12;
    Place root;
    root.at = {kLateranHandleTmpfs, node};
    const uint16_t m = make(MountType::tmpfs, ns, root, flags, source);
    testament_mounted(node, false); // (it was born with one)
    return m != 0 ? graft(m, at) : -28;
}

int64_t mount_overlay(int ns, const Place &at, const OverlayLayers &layers, uint32_t flags, const char *source) {
    for (uint8_t i = 0; i < kOverlays; ++i) {
        if (g_layers[i].mounts != 0) continue;
        g_layers[i] = layers;
        g_layers[i].mounts = 0;
        Place root;
        root.layered = true;
        hold_layers(layers, true);
        const uint16_t m = make(MountType::overlay, ns, root, flags, source, static_cast<uint8_t>(i + 1));
        if (m != 0) return graft(m, at);
        hold_layers(layers, false);
        return -28;
    }
    return -28;
}

int64_t mount_again(int ns, const Place &at, MountType type, uint32_t flags, const char *source, const Place *what) {
    if (what != nullptr) {
        const uint16_t one = make(type, ns, *what, flags, source);
        return one != 0 ? graft(one, at) : -28;
    }
    // There is one of each, and there from the start: this shows it once more.
    for (uint16_t i = 1; i < g_top; ++i) {
        const Mount &m = g_mounts[i];
        if (!m.used || m.type != type) continue;
        // (The very same on top of itself is of no use to anybody.)
        if (type != MountType::proc && type != MountType::pts && m.root == at) return -16;
        Place root = m.root;
        if (type == MountType::groups) {
            while (lateran_above(root.at, &root.at)) {}
        } else {
            copy(root.text, type == MountType::proc ? "/proc" : type == MountType::sys ? "/sys" : type == MountType::pts ? "/dev/pts" : "/host");
        }
        const uint16_t one = make(type, ns, root, flags | (m.flags & kMountSuper), source);
        return one != 0 ? graft(one, at) : -28;
    }
    return -19; // -ENODEV
}

int64_t mount_bind(int ns, const Place &at, const Place &what, bool all) {
    if (!ours(what, ns)) return -22;
    const uint32_t before = g_newest;
    const Mount &from = g_mounts[what.mount];
    uint16_t twin[kMaxMounts] = {};
    const uint16_t top = make(from.type, ns, what, from.flags, from.source, from.layers);
    if (top == 0) return -28;
    twin[what.mount] = top;
    for (bool more = all; more;) {
        more = false;
        for (uint16_t i = 1; i < g_top; ++i) {
            const Mount &m = g_mounts[i];
            if (!m.used || m.id > before || twin[i] != 0 || m.parent == 0 || twin[m.parent] == 0) continue;
            if (m.parent == what.mount && !under(m.at, what)) continue;
            Place on = m.at;
            on.mount = twin[m.parent];
            twin[i] = make(m.type, ns, m.root, m.flags, m.source, m.layers);
            if (twin[i] == 0 || !put_on(twin[i], on)) {
                if (twin[i] != 0) detach(twin[i]);
                detach(top);
                return -28;
            }
            more = true;
        }
    }
    return graft(top, at);
}

int64_t mount_move(const Place &at, const Place &what) {
    const uint16_t m = what.mount;
    const int ns = g_mounts[m].ns;
    if (!ours(what, ns) || !ours(at, ns) || !(what == g_mounts[m].root) || g_mounts[m].parent == 0) return -22;
    LateranEntry there, shown;
    char on[kLateranPath], is[kLateranPath];
    int overlay = -1;
    if (!place_look(at, &there, on, &overlay) || !place_look(what, &shown, is, &overlay)) return -2;
    if (there.is_dir != shown.is_dir) return -22;
    for (uint16_t i = at.mount; i != 0; i = g_mounts[i].parent) if (i == m) return -40; // into itself
    const LateranHandle was = g_mounts[m].at.at;
    if (was.fs != 0 && !lateran_handle_dup(was)) return -12;
    take_off(m);
    const bool ok = put_on(m, at);
    if (!ok) detach(m);
    if (was.fs != 0) lateran_handle_close(was);
    return ok ? 0 : -12;
}

int64_t mount_change(const Place &at, uint32_t flags, bool only_here) {
    Mount &m = g_mounts[at.mount];
    if (!(at == m.root) || m.detached) return -22;
    const bool no_more = (flags & kMountReadOnly) != 0;
    if (only_here) {
        if (no_more && (m.flags & kMountReadOnly) == 0 && m.writers != 0) return -16;
    } else {
        for (uint16_t i = 1; no_more && i < g_top; ++i)
            if (g_mounts[i].used && g_mounts[i].writers != 0 && one_system(g_mounts[i], m)) return -16;
        for (uint16_t i = 1; i < g_top; ++i)
            if (g_mounts[i].used && one_system(g_mounts[i], m))
                g_mounts[i].flags = no_more ? g_mounts[i].flags | kMountSuper : g_mounts[i].flags & ~kMountSuper;
    }
    m.flags = (m.flags & kMountSuper) | (flags & kMountKeeps);
    return 0;
}

int64_t mount_leave(Esper *e, const Place &at, uint32_t how) {
    constexpr uint32_t kForce = 1, kDetach = 2, kExpire = 4;
    Mount &m = g_mounts[at.mount];
    if (!ours(at, e->mount_ns) || !(at == m.root)) return -22; // nothing is mounted right there
    const bool root = at.mount == esper_fs(e).root.mount;
    if ((how & kExpire) != 0) {
        if (root || (how & (kForce | kDetach)) != 0) return -22;
        if (m.children != 0 || m.users != 0) return -16;
        if (!m.expiring) {
            m.expiring = true;
            return -11; // -EAGAIN: the next one takes it away, if nobody comes in between
        }
    }
    // The root goes when nobody is left; until then it can only be made read-only.
    if (root && (how & kDetach) == 0) return mount_change(at, m.flags | kMountReadOnly, false);
    if (m.parent == 0) return -22;
    if ((how & kDetach) == 0) {
        if (m.children != 0 || m.users != 0) return -16;
        if (in_tree(m) && testament_last(m.root.at.id)) return -16; // (a file in it is mapped)
    }
    detach(at.mount);
    return 0;
}

int64_t mount_pivot(Esper *e, const Place &to, const Place &old) {
    const Place was = esper_fs(e).root;
    const uint16_t r = was.mount, n = to.mount;
    if (!ours(was, e->mount_ns) || !ours(to, e->mount_ns)) return -22;
    if (n == r || old.mount == r) return -16;
    if (!(was == g_mounts[r].root) || !(to == g_mounts[n].root) || g_mounts[n].parent == 0) return -22;
    if (!reachable(old, to) || !reachable(to, was)) return -22;
    // Where the old root is mounted -- nowhere, if the namespace begins with it -- the new one
    // will be, and the old one where they want to have it.
    const Place over = g_mounts[r].at;
    if (over.at.fs != 0 && !lateran_handle_dup(over.at)) return -12;
    take_off(n);
    take_off(r);
    const bool ok = put_on(r, old) && (over.mount == 0 || put_on(n, over));
    if (over.at.fs != 0) lateran_handle_close(over.at);
    if (!ok) return -12;
    // Whoever has the old root, or works in it, has the new one (chroot_fs_refs()).
    esper_fs_replace(was, to);
    return 0;
}

bool mount_on(int ns, const Place &p) {
    for (uint16_t i = 1; i < g_top; ++i) {
        const Mount &m = g_mounts[i];
        if (m.used && !m.detached && m.ns == ns && m.parent != 0 && same_thing(m.at, p)) return true;
    }
    return false;
}

void mounts_lift(const Place &gone) {
    for (uint16_t i = 1; i < g_top; ++i)
        if (g_mounts[i].used && g_mounts[i].parent != 0 && same_thing(g_mounts[i].at, gone)) {
            detach(i);
            i = 0;
        }
}

void mounts_renamed(const Place &from, const LateranHandle &dir, const char *name) {
    if (from.up.fs == 0) return; // (a directory is what it is)
    for (uint16_t i = 1; i < g_top; ++i) {
        Mount &m = g_mounts[i];
        if (!m.used || m.parent == 0 || !same_thing(m.at, from)) continue;
        m.at.up = dir;
        copy(m.at.text, name);
    }
}

int64_t mounts_copy(Esper *e) {
    LateranSection section;
    const int from = e->mount_ns;
    uint32_t need = 0, room = 0;
    for (uint16_t i = 1; i < kMaxMounts; ++i) {
        const Mount &m = g_mounts[i];
        if (!m.used) ++room;
        else if (!m.detached && m.ns == from) ++need;
    }
    if (need > room) return -28;
    const int to = ++g_newest_ns;
    const uint32_t before = g_newest;
    uint16_t twin[kMaxMounts] = {};
    bool ok = true;
    for (uint32_t after = 0; ok;) { // (in the order they were made: their numbers say so)
        uint16_t next = 0;
        for (uint16_t i = 1; i < g_top; ++i) {
            const Mount &m = g_mounts[i];
            if (m.used && !m.detached && m.ns == from && m.id > after && m.id <= before && (next == 0 || m.id < g_mounts[next].id)) next = i;
        }
        if (next == 0) break;
        const Mount &m = g_mounts[next];
        after = m.id;
        twin[next] = make(m.type, to, m.root, m.flags, m.source, m.layers);
        ok = twin[next] != 0;
    }
    for (uint16_t i = 1; ok && i < kMaxMounts; ++i) {
        if (twin[i] == 0 || g_mounts[i].parent == 0) continue;
        Place on = g_mounts[i].at;
        on.mount = twin[g_mounts[i].parent];
        ok = put_on(twin[i], on);
    }
    if (!ok) {
        for (uint16_t i = 1; i < kMaxMounts; ++i) if (twin[i] != 0 && g_mounts[twin[i]].used) detach(twin[i]);
        return -28;
    }
    Place *const both[] = {&esper_fs(e).root, &esper_fs(e).cwd};
    for (Place *p : both) {
        if (p->mount == 0 || twin[p->mount] == 0) continue;
        const uint16_t was = p->mount;
        p->mount = twin[was];
        ++g_mounts[p->mount].users;
        --g_mounts[was].users;
        settle(was);
    }
    e->mount_ns = to;
    return 0;
}

void mounts_left(int ns) {
    if (ns == 0) return;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const bool there = esper_any_locked([ns](const Esper &e) { return e.mount_ns == ns; });
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (there) return;
    LateranSection section;
    for (uint16_t i = 1; i < g_top; ++i) {
        const Mount &m = g_mounts[i];
        if (!m.used || m.detached || m.ns != ns || m.parent != 0) continue;
        detach(i);
        i = 0;
    }
}

void mounts_begin() {
    namespace d = imaginary_number_district;
    LateranSection section;
    Place root;
    if (!lateran_handle_open("/", &root.at, kTypeDir)) copy(root.text, "/");
    const uint16_t disk = make(MountType::disk, 0, root, 0, "/dev/vda1");
    if (disk != 1) return; // (somebody has done it already)
    root = g_mounts[disk].root;
    g_nameless = testament_new(0700, 0, 0, {}); // (it keeps the one mount that it is born with)
    const auto place = [&](const char *path, Place *at) {
        // One name after the other; the directory is made if there is none.
        *at = root;
        for (const char *p = path; *p == '/';) {
            char name[32];
            uint32_t n = 0;
            for (++p; *p != 0 && *p != '/'; ++p) name[n++] = *p;
            name[n] = 0;
            Place next;
            LateranEntry st;
            char abs[kLateranPath];
            int overlay = -1;
            place_enter(at);
            if (place_child(*at, name, &next, &st, abs, &overlay) == 0) {
                *at = next;
                continue;
            }
            if (!lateran_mkdir(abs).good() || place_child(*at, name, &next, &st, abs, &overlay) != 0) {
                d::write("[mounts] there is no directory ");
                d::write(path);
                d::writeln(" and it cannot be made");
                return false;
            }
            *at = next;
        }
        return true;
    };
    const auto text = [&](MountType type, const char *path, uint32_t flags, const char *source) {
        Place at, what;
        copy(what.text, path);
        if (!place(path, &at)) return;
        if (const uint16_t m = make(type, 0, what, flags, source)) (void)graft(m, at);
    };
    constexpr uint32_t kNoDevices = kMountNoSuid | kMountNoDev;
    text(MountType::proc, "/proc", kNoDevices | kMountNoExec, "proc");
    text(MountType::sys, "/sys", kNoDevices | kMountNoExec, "sysfs");
    text(MountType::pts, "/dev/pts", kMountNoSuid | kMountNoExec, "devpts");
    if (drivers::stiyl_magnus_status().present) text(MountType::host, "/host", 0, "hostshare");
    // /tmp and /dev/shm are in memory, and empty after every start.
    constexpr const char *kInMemory[] = {"/tmp", "/dev/shm"};
    for (const char *path : kInMemory) {
        Place at;
        if (place(path, &at)) (void)mount_tmpfs(0, at, 01777, 0, 0, testament_usual(), kNoDevices, "tmpfs");
    }
    // The control groups: one tree of directories, and what is written into the files in it
    // is what counts (cgroup_intercept_write()). It is root's: with the 01777 of a /tmp any user
    // could make a group in there and put anybody's processes into it, with next to no memory or
    // CPU time.
    Place at, groups;
    copy(at.text, "/sys/fs/cgroup");
    for (uint16_t i = 1; i < g_top; ++i) if (g_mounts[i].type == MountType::sys) at.mount = i;
    const uint32_t node = at.mount != 0 ? testament_new(0755, 0, 0, {}, /*groups=*/true) : 0;
    if (node == 0) return;
    groups.at = {kLateranHandleTmpfs, node};
    constexpr struct { const char *name, *says; } kFiles[] = {
        {"/cgroup.controllers", "cpuset cpu io memory pids\n"}, {"/cgroup.subtree_control", ""}, {"/cgroup.procs", ""}};
    for (const auto &file : kFiles) {
        char abs[kLateranPath];
        copy(abs + lateran_anchor(abs, groups.at), file.name);
        (void)lateran_write_file(abs, file.says, length(file.says));
    }
    const uint16_t m = make(MountType::groups, 0, groups, kNoDevices | kMountNoExec, "cgroup2");
    testament_mounted(node, false);
    if (m != 0) (void)graft(m, at);
}

// ---- /proc/mounts --------------------------------------------------------------

namespace {
constexpr struct { const char *type; uint32_t dev; } kTypes[] = {
    {"ext2", kDiskDev}, {"proc", kProcDev}, {"sysfs", 5}, {"devpts", 7}, {"9p", kHostDev}, {"tmpfs", 0}, {"cgroup2", 0}, {"overlay", kDiskDev}};

// What of its file system a mount shows, from the root of that one on.
void part_of(const Mount &m, char *out, uint32_t cap) {
    FromTheEnd name(out, cap);
    if (m.root.at.fs != 0) {
        LateranHandle at = m.root.at, up;
        char called[256];
        if (m.root.up.fs != 0) {
            name.put(m.root.text);
            at = m.root.up;
        }
        for (; !name.full && lateran_above(at, &up); at = up) name.put(lateran_called(up, at, called) ? called : "?");
    } else if (m.type != MountType::disk) {
        const char *const s = m.root.text;
        uint32_t n = m.root.layered ? 0 : m.type == MountType::pts ? 8 : m.type == MountType::sys ? 4 : 5; // behind "/proc", "/host"
        if (s[n] != 0) name.put(s + n + 1);
    }
    if (name.done() < 0) copy(out, "/");
}
} // namespace

void mounts_text(Report &r, int ns, const Place &root, bool in_full) {
    const auto put_path = [&](const char *s) {
        for (; *s != 0; ++s) *s == ' ' ? r.put("\\040") : *s == '\t' ? r.put("\\011") : *s == '\n' ? r.put("\\012") : *s == '\\' ? r.put("\\134") : r.put(*s);
    };
    const auto options = [&](uint32_t flags) { // show_mnt_opts()
        constexpr struct { uint32_t flag; const char *name; } kNames[] = {
            {kMountNoSuid, ",nosuid"}, {kMountNoDev, ",nodev"}, {kMountNoExec, ",noexec"}, {kMountNoAtime, ",noatime"},
            {kMountNoDirAtime, ",nodiratime"}, {kMountNoLinks, ",nosymfollow"}};
        for (const auto &o : kNames) if ((flags & o.flag) != 0) r.put(o.name);
        if ((flags & kMountNoAtime) == 0) r.put(",relatime");
    };
    LateranSection section;
    for (uint32_t after = 0;;) {
        const Mount *next = nullptr;
        for (uint16_t i = 1; i < g_top; ++i) {
            const Mount &m = g_mounts[i];
            if (m.used && !m.detached && m.ns == ns && m.id > after && (next == nullptr || m.id < next->id)) next = &m;
        }
        if (next == nullptr) return;
        const Mount &m = *next;
        after = m.id;
        // (Whoever lives below another root sees what is mounted there.)
        char where[512];
        bool is_below = false, gone = false;
        if (place_name(m.root, root, where, sizeof(where), &is_below, &gone) < 0 || !is_below) continue;
        const auto &type = kTypes[static_cast<int>(m.type)];
        const bool super_only = (m.flags & kMountSuper) != 0;
        const auto system = [&] { // what the file system itself says
            if (m.type == MountType::host) r.put(",trans=virtio,version=9p2000.L");
            if (TestamentUse t; m.type == MountType::tmpfs && testament_use(m.root.at.id, &t)) { // shmem_show_options()
                const TestamentMost usual = testament_usual();
                if (t.most.pages != usual.pages) r.say(",size=%luk", 4 * t.most.pages);
                if (t.most.inodes != usual.inodes) r.say(",nr_inodes=%lu", t.most.inodes);
                if (t.mode != 01777) r.say(",mode=%03o", t.mode);
                if (t.uid != 0) r.say(",uid=%u", t.uid);
                if (t.gid != 0) r.say(",gid=%u", t.gid);
            }
            if (m.layers == 0) return;
            const OverlayLayers &d = g_layers[m.layers - 1];
            r.put(",lowerdir=");
            for (int i = 0; i < d.n_lower; ++i) {
                if (i != 0) r.put(':');
                put_path(d.lower_name[i]);
            }
            if (!d.has_upper) return;
            r.put(",upperdir=");
            put_path(d.upper_name);
            r.put(",workdir=");
            put_path(d.work_name);
        };
        if (!in_full) {
            put_path(m.source);
            r.put(' ');
            put_path(where);
            r.say(" %s %s", type.type, ((m.flags & kMountReadOnly) != 0 || super_only) ? "ro" : "rw");
            options(m.flags);
            system();
            r.put(" 0 0\n");
            continue;
        }
        char part[512];
        part_of(m, part, sizeof(part));
        uint32_t dev = type.dev;
        LateranEntry st;
        if (dev == 0 && lateran_handle_stat(m.root.at, &st)) dev = st.dev;
        r.say("%u %u %u:%u ", m.id, m.parent != 0 ? g_mounts[m.parent].id : m.id, dev_major(dev), dev_minor(dev));
        put_path(part);
        r.put(' ');
        put_path(where);
        r.put((m.flags & kMountReadOnly) != 0 ? " ro" : " rw");
        options(m.flags);
        r.say(" - %s ", type.type);
        put_path(m.source[0] != 0 ? m.source : "none");
        r.put(super_only ? " ro" : " rw");
        system();
        r.put('\n');
    }
}

// ---- overlays ------------------------------------------------------------------

// (What is brought up, removed or marked in here is not one operation, but several, and what is decided goes by what several
// layers have. So whoever does that waits for the disk on the spot.)
int64_t overlay_raise(int slot, char *abs, bool itself) {
    if (slot < 0) return 0;
    if (folios_missed()) return -5; // (what the caller has decided until now is void: orsola.hpp)
    const FoliosOnTheSpot here;
    const OverlayLayers &d = g_layers[slot];
    if (!d.has_upper) return -30; // -EROFS
    char rest[kLateranPath];
    if (layer_in(d, abs, rest) == -1 && itself) return 0;
    if (!join(abs, d.upper, rest)) return -36;
    for (uint32_t i = 1; rest[0] != 0; ++i) {
        const char c = rest[i];
        if (c != '/' && c != 0) continue;
        if (c == 0 && !itself) break;
        rest[i] = 0;
        const int64_t no = bring_up(d, rest);
        rest[i] = c;
        if (no != 0 || c == 0) return no;
    }
    return 0;
}

LateranHandle overlay_top(int slot) {
    LateranHandle top;
    const OverlayLayers &d = g_layers[slot];
    (void)lateran_anchored(d.has_upper ? d.upper : d.lower[0], &top);
    return top;
}

bool overlay_lower(int slot, const char *abs) {
    if (slot < 0) return false;
    const FoliosOnTheSpot here;
    const OverlayLayers &d = g_layers[slot];
    char rest[kLateranPath], low[kLateranPath];
    (void)layer_in(d, abs, rest);
    return !cut_off(d, rest) && lower_with(d, rest, low) >= 0;
}

int64_t overlay_moved(int slot, const char *abs) {
    if (!overlay_lower(slot, abs)) return 0;
    const FoliosOnTheSpot here;
    const OverlayLayers &d = g_layers[slot];
    char rest[kLateranPath], mark[kLateranPath];
    (void)layer_in(d, abs, rest);
    return mark_for(mark, d, rest) ? leave_mark(mark) : -36;
}

namespace {
// Is there a name in the directory for which `wanted` says yes?
template <typename Wanted> bool any_name(const char *dir, Wanted wanted) {
    uint64_t at = 0;
    auto *const names = reinterpret_cast<LateranEntry *>(g_names);
    while (const uint32_t n = lateran_names(dir, &at, names, kNames))
        for (uint32_t k = 0; k < n; ++k) {
            const char *name = names[k].name;
            if (name[0] == '.' && (name[1] == 0 || (name[1] == '.' && name[2] == 0))) continue;
            if (wanted(name)) return true;
        }
    return false;
}
} // namespace

int64_t overlay_remove(int slot, char *abs, bool dir) {
    if (folios_missed()) return -5;
    const FoliosOnTheSpot here;
    const OverlayLayers &d = g_layers[slot];
    if (!d.has_upper) return -30;
    char rest[kLateranPath], at[kLateranPath];
    const bool upper = layer_in(d, abs, rest) == -1;
    if (rest[0] == 0) return -16; // -EBUSY
    if (dir) {
        // Is there anything in it, in any layer?
        const uint32_t end = length(rest);
        const bool anew = mark_in(at, d, rest) && marked(at);
        for (int i = -1; i < (anew ? 0 : d.n_lower); ++i) {
            if (!join(at, i < 0 ? d.upper : d.lower[i], rest) || procfs_path(at) || !lateran_is_dir(at)) continue;
            char mark[kLateranPath];
            const bool still = any_name(at, [&](const char *name) {
                if (is_mark(name)) return false;
                if (i < 0 || end + 1 + length(name) >= sizeof(rest)) return true;
                rest[end] = '/';
                copy(rest + end + 1, name);
                const bool gone = mark_for(mark, d, rest) && marked(mark);
                rest[end] = 0;
                return !gone;
            });
            if (still) return -39; // -ENOTEMPTY
        }
    }
    const bool lower = overlay_lower(slot, abs);
    if (upper) {
        if (dir) { // (its marks are all that is left in it)
            (void)any_name(abs, [&](const char *name) {
                if (!is_mark(name) || !join(at, abs, "/", kLateranPath - length(name))) return false;
                copy(at + length(at), name);
                (void)lateran_unlink(at);
                return false;
            });
        }
        if (const Outcome gone = lateran_unlink(abs); !gone.good()) return gone.no;
    }
    if (!lower) return 0;
    if (const int64_t no = overlay_raise(slot, abs, /*itself=*/false); no != 0) return no;
    return mark_for(at, d, rest) ? leave_mark(at) : -36;
}

void overlay_new_dir(int slot, const char *abs) {
    if (slot < 0) return;
    const FoliosOnTheSpot here;
    const OverlayLayers &d = g_layers[slot];
    char rest[kLateranPath], at[kLateranPath];
    (void)layer_in(d, abs, rest);
    if (lower_with(d, rest, at) >= 0 && mark_in(at, d, rest)) (void)leave_mark(at);
}

// One layer after the other. A position is one in a layer, with the layer's number on top:
// 0 for the upper one, 1 and so on for the lower ones.
uint32_t overlay_names(int slot, const char *abs, uint64_t *at, LateranEntry *out, uint32_t max) {
    constexpr uint32_t kLayer = 60;
    const OverlayLayers &d = g_layers[slot];
    char rest[kLateranPath], dir[kLateranPath], other[kLateranPath];
    const uint32_t first = static_cast<uint32_t>(layer_in(d, abs, rest) + 1), layers = static_cast<uint32_t>(d.n_lower) + 1;
    const uint32_t end = length(rest);
    const uint64_t began = *at;
    uint32_t count = 0;
    if (*at >> kLayer < first) *at = static_cast<uint64_t>(first) << kLayer;
    // Has another layer, one that is asked before, the name that is in `rest` now? (Or a
    // mark that it is gone.)
    const auto known = [&](uint32_t layer) {
        for (uint32_t k = first; k < layer; ++k)
            if (join(other, k == 0 ? d.upper : d.lower[k - 1], rest) && exists(other)) return true;
        return first == 0 && mark_for(other, d, rest) && marked(other);
    };
    while (count < max && *at >> kLayer < layers) {
        const uint32_t layer = static_cast<uint32_t>(*at >> kLayer);
        uint64_t inner = *at & ((1ULL << kLayer) - 1);
        uint32_t n = 0;
        if (layer == first) {
            n = lateran_names(abs, &inner, out + count, max - count);
        } else {
            // A lower one is not to be seen when the directory was made anew, or below a
            // layer that has a file of this name.
            bool seen = first != 0 || !((mark_in(other, d, rest) && marked(other)) || cut_off(d, rest));
            for (uint32_t k = first + 1; k < layer && seen; ++k)
                seen = !join(other, d.lower[k - 1], rest) || lateran_is_dir(other) || !exists(other);
            if (!seen) {
                *at = static_cast<uint64_t>(layers) << kLayer;
                break;
            }
            if (join(dir, d.lower[layer - 1], rest) && !procfs_path(dir) && lateran_is_dir(dir))
                n = lateran_names(dir, &inner, out + count, max - count);
        }
        *at = n == 0 ? static_cast<uint64_t>(layer + 1) << kLayer : static_cast<uint64_t>(layer) << kLayer | inner;
        for (uint32_t k = 0, from = count; k < n; ++k) {
            LateranEntry &e = out[from + k];
            const char *name = e.name;
            if (is_mark(name)) continue;
            if (layer != first) {
                if (name[0] == '.' && (name[1] == 0 || (name[1] == '.' && name[2] == 0))) continue;
                if (end + 1 + length(name) >= sizeof(rest)) continue;
                rest[end] = '/';
                copy(rest + end + 1, name);
                const bool twice = known(layer);
                rest[end] = 0;
                if (twice) continue;
            }
            e.after |= static_cast<uint64_t>(layer) << kLayer;
            if (&out[count] != &e) out[count] = e;
            ++count;
        }
    }
    if (folios_missed()) { // (whether one of them is hidden by another layer cannot be said yet)
        *at = began;
        return 0;
    }
    return count;
}

} // namespace index
