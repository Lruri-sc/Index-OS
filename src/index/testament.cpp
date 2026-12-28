#include "index/testament.hpp"

#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/kazakiri.hpp"
#include "index/shahon.hpp"
#include "index/tree_diagram.hpp"

namespace index {

namespace {

constexpr uint64_t kPageSize = 4096;
constexpr uint32_t kNameMost = 255;   // NAME_MAX
constexpr uint64_t kDirentBytes = 20; // what a name adds to st_size of its directory on Linux
constexpr uint64_t kLongest = 0x7fffffffffffffffull;

struct Node;

// A name: an entry of a directory. The text is behind it.
struct Name {
    Name *chain = nullptr;            // the next one with a hash like this one's (g_names)
    Name *next = nullptr, *before = nullptr; // in its directory, the newest first
    Name *other = nullptr;            // another name of the same thing
    Node *in = nullptr, *of = nullptr;
    // Every new name gets the next number. It is the position of the name in a listing.
    uint64_t number = 0;
    uint32_t hash = 0;
    uint32_t length = 0;
    char *text() { return reinterpret_cast<char *>(this + 1); }
    const char *text() const { return reinterpret_cast<const char *>(this + 1); }
};

struct Tree {
    Node *nodes = nullptr;     // all that are in it, those without a name among them
    Node *root = nullptr;      // nullptr: no mount shows it any more
    ShahonRoom *room = nullptr; // how many pages its files have, and may have
    uint32_t mounts = 0;
    uint32_t dev = 0;          // st_dev: no two have the same one
    uint64_t inodes = 0, most_inodes = 0;
    uint32_t mode = 0, uid = 0, gid = 0;
    bool groups = false;       // the tree of the control groups
};

// A file, a directory, a link itself: what a handle leads to. It goes when it has neither a
// name nor a user any more.
struct Node {
    Node *chain = nullptr;     // the next one with a hash like this one's (g_nodes)
    Node *next = nullptr, *before = nullptr; // in its tree
    Tree *tree = nullptr;
    Name *names = nullptr;     // the last one that it got comes first. A root has none
    uint32_t id = 0;           // its handle, and st_ino: nobody else has it at the same time
    uint32_t mode = 0;         // with the type
    uint32_t uid = 0, gid = 0;
    uint32_t links = 0;        // how many names; a directory: 1, or 0 when it has been removed
    uint32_t opens = 0;        // users: open file descriptions, working directories, mounts
    uint32_t writers = 0;      // of them, those that may write it
    uint32_t subdirs = 0;      // of a directory: how many are in it, each with a ".." (st_nlink)
    LateranTime atime, mtime, ctime, btime;
    uint64_t size = 0;         // of a file, of what a link says; of a directory: how many names
    Shahon *bytes = nullptr;   // of a file: its pages. nullptr: it has none yet
    char *says = nullptr;      // of a link
    Name *first = nullptr;     // of a directory
    Name *mark = nullptr;      // the last one that a listing has shown (tmpfs_names)
    // Of a directory that was removed while somebody was in it: the one it had been in. It
    // is pinned for that long, there is still a way up.
    Node *was_in = nullptr;
    // The directory that a rename() has put it into while somebody had it open: there is its name now.
    uint32_t moved = 0;
};

bool is(const Node &n, uint32_t type) { return (n.mode & kTypeMask) == type; }
bool is_dir(const Node &n) { return is(n, kTypeDir); }

// ---- finding them ---------------------------------------------------------------
// Lists by hash, about as many as there are things in them. (When there is no memory for
// more lists they become longer.)
uint32_t mixed(uint32_t x) { return x * 0x9E3779B1u; }
uint32_t hash_of(const Name &n) { return n.hash; }
uint32_t hash_of(const Node &n) { return mixed(n.id); }
template <typename T> struct Lists {
    static constexpr uint32_t kLeast = 6;
    static constexpr uint32_t kMost = 19; // 4 MiB of heads
    T *few[1u << kLeast] = {};
    T **many = nullptr;
    uint32_t bits = kLeast, count = 0;

    T *&head(uint32_t hash) { return (many != nullptr ? many : few)[hash >> (32 - bits)]; }
    void add(T *t) {
        T *&at = head(hash_of(*t));
        t->chain = at;
        at = t;
        if (++count > 1u << bits) fit(bits + 1);
    }
    void remove(T *t) {
        T **at = &head(hash_of(*t));
        while (*at != t) at = &(*at)->chain;
        *at = t->chain;
        if (--count < (1u << bits) / 8) fit(bits - 2);
    }
    void fit(uint32_t want) {
        want = want < kLeast ? kLeast : want > kMost ? kMost : want;
        if (want == bits) return;
        T **const was = many, **now = nullptr;
        const uint32_t lists = 1u << bits;
        if (want != kLeast) {
            now = static_cast<T **>(dark_matter_alloc(sizeof(T *) << want));
            if (now == nullptr) return;
            for (uint32_t i = 0; i < 1u << want; ++i) now[i] = nullptr;
        }
        T *all = nullptr;
        for (uint32_t i = 0; i < lists; ++i)
            for (T *&from = (was != nullptr ? was : few)[i]; from != nullptr;) {
                T *const t = from;
                from = t->chain;
                t->chain = all;
                all = t;
            }
        many = now;
        bits = want;
        while (all != nullptr) {
            T *const t = all;
            all = t->chain;
            T *&at = head(hash_of(*t));
            t->chain = at;
            at = t;
        }
        dark_matter_free(was);
    }
};
Lists<Node> g_nodes;
Lists<Name> g_names;
uint32_t g_last_id = 0;
uint32_t g_last_dev = 16;      // (16 and below are other file systems')
uint64_t g_last_number = 0;

Node *node_of(uint32_t id) {
    if (id == 0) return nullptr;
    Node *n = g_nodes.head(mixed(id));
    while (n != nullptr && n->id != id) n = n->chain;
    return n;
}
Node *file_of(uint32_t id) {
    Node *const n = node_of(id);
    return n != nullptr && is(*n, kTypeFile) ? n : nullptr;
}

uint32_t length_of(const char *s) {
    uint32_t n = 0;
    while (s[n] != 0) ++n;
    return n;
}
uint32_t hash_in(const Node &dir, const char *text, uint32_t length) {
    uint32_t h = 2166136261u ^ dir.id;
    for (uint32_t i = 0; i < length; ++i) h = (h ^ static_cast<uint8_t>(text[i])) * 16777619u;
    return mixed(h ^ h >> 15);
}
Name *find(const Node &dir, const char *text, uint32_t length) {
    const uint32_t hash = hash_in(dir, text, length);
    for (Name *n = g_names.head(hash); n != nullptr; n = n->chain)
        if (n->hash == hash && n->in == &dir && n->length == length && __builtin_memcmp(n->text(), text, length) == 0) return n;
    return nullptr;
}

// ---- making them, and letting them go -------------------------------------------
template <typename T> T *new_one(uint64_t more = 0) {
    T *const t = static_cast<T *>(dark_matter_alloc(sizeof(T) + more));
    if (t != nullptr) *t = T{};
    return t;
}

// Room for one inode more in `tree`?
// (One that has been removed is one for as long as it is mapped.)
uint64_t inodes_of(const Tree &tree) { return tree.inodes + __atomic_load_n(&tree.room->gone, __ATOMIC_RELAXED); }
bool one_more(Tree &tree) {
    if (tree.most_inodes != 0 && inodes_of(tree) >= tree.most_inodes) return false;
    ++tree.inodes;
    return true;
}

// A new name, nowhere yet. (How it is called may lie in memory that goes before it does.)
Name *new_name(const char *text, uint32_t length) {
    Name *const n = new_one<Name>(length + 1);
    if (n == nullptr) return nullptr;
    __builtin_memcpy(n->text(), text, length);
    n->text()[length] = 0;
    n->length = length;
    return n;
}

Node *new_node(Tree &tree, uint32_t mode, int64_t *no) {
    if (!one_more(tree)) {
        *no = -28; // -ENOSPC
        return nullptr;
    }
    Node *const n = new_one<Node>();
    if (n == nullptr) {
        --tree.inodes;
        *no = -12; // -ENOMEM
        return nullptr;
    }
    do ++g_last_id; while (g_last_id == 0 || node_of(g_last_id) != nullptr);
    n->id = g_last_id;
    n->mode = mode;
    n->uid = lateran_create().uid; // of whoever makes it
    n->gid = lateran_create().gid;
    n->atime = n->mtime = n->ctime = n->btime = lateran_now();
    n->tree = &tree;
    n->next = tree.nodes;
    if (n->next != nullptr) n->next->before = n;
    tree.nodes = n;
    g_nodes.add(n);
    return n;
}

void changed(Node &n) { n.mtime = n.ctime = lateran_now(); }

// `name` is a name of `n` from now on, in the directory `dir`.
void give(Name *name, Node &dir, Node &n) {
    name->in = &dir;
    name->of = &n;
    name->hash = hash_in(dir, name->text(), name->length);
    name->number = ++g_last_number;
    name->next = dir.first;
    if (name->next != nullptr) name->next->before = name;
    dir.first = name;
    g_names.add(name);
    name->other = n.names;
    n.names = name;
    ++n.links;
    ++dir.size;
    if (is_dir(n)) ++dir.subdirs;
    changed(dir);
    n.ctime = dir.ctime;
}

// `name` is one of `n` no longer, whose it was, but of `other`. It stays where it is: whoever
// lists the directory finds it at the same place.
void not_of(Name *name) {
    Node &n = *name->of;
    Name **at = &n.names;
    while (*at != name) at = &(*at)->other;
    *at = name->other;
    if (is_dir(n)) --name->in->subdirs;
    --n.links;
    name->of = nullptr;
}
void now_of(Name *name, Node &n) {
    name->of = &n;
    name->other = n.names;
    n.names = name;
    ++n.links;
    if (is_dir(n)) ++name->in->subdirs;
    changed(*name->in);
    n.ctime = name->in->ctime;
}

void drop_tree(Tree *tree) {
    if (tree->mounts != 0 || tree->nodes != nullptr) return;
    shahon_room_drop(tree->room);
    dark_matter_free(tree);
}

// A user fewer (`user`), or a name: if that was all, `n` goes, and then perhaps the
// directory that it was in.
void release(Node *n, bool user) {
    while (n != nullptr) {
        if (user && n->opens != 0) --n->opens;
        if (n->opens != 0 || n->links != 0) return;
        Node *const up = n->was_in; // it needs nobody to stay there for it any more
        Tree *const tree = n->tree;
        (n->before != nullptr ? n->before->next : tree->nodes) = n->next;
        if (n->next != nullptr) n->next->before = n->before;
        g_nodes.remove(n);
        // Who watches it hears that it is gone (or that the whole file system is).
        kazakiri_gone(kazakiri_key(LateranHandle{kLateranHandleTmpfs, n->id}), 
                      tree->root != nullptr ? IN_DELETE_SELF : is_dir(*n) ? IN_UNMOUNT | IN_ISDIR : IN_UNMOUNT);
        shahon_leave(n->bytes);
        dark_matter_free(n->says);
        dark_matter_free(n);
        --tree->inodes;
        if (up == nullptr) drop_tree(tree);
        n = up;
        user = true;
    }
}

// Takes `name` out of its directory. What has no other name goes with it, unless somebody
// has it open.
void take_away(Name *name) {
    Node &n = *name->of, &dir = *name->in;
    not_of(name);
    (name->before != nullptr ? name->before->next : dir.first) = name->next;
    if (name->next != nullptr) name->next->before = name->before;
    if (dir.mark == name) dir.mark = name->before; // (all from the first one to that have been shown)
    --dir.size;
    g_names.remove(name);
    dark_matter_free(name);
    changed(dir);
    n.ctime = dir.ctime;
    if (is_dir(n)) {
        if (n.links == 0 && n.opens != 0) { // whoever is in it still finds the way up
            n.was_in = &dir;
            ++dir.opens;
        }
    } else if (n.links != 0) {
        --n.tree->inodes; // (its further names have counted, too)
    }
    release(&n, false);
}

// ---- paths ------------------------------------------------------------------------
// What a path leads to, and the name it is reached by: a root has none.
struct There {
    Node *node = nullptr;
    Name *name = nullptr;
};

// What is behind "//2:<node>" up to `end`. (Nobody walks along "." and ".." here, or along a
// link: church_walk() has.)
There walk(const char *path, const char *end) {
    LateranHandle from;
    There at;
    const char *p = lateran_anchored(path, &from);
    if (p == nullptr || from.fs != kLateranHandleTmpfs) return at;
    at.node = node_of(from.id);
    while (at.node != nullptr) {
        while (p < end && *p == '/') ++p;
        if (p >= end) break;
        const char *const start = p;
        while (p < end && *p != '/') ++p;
        at.name = is_dir(*at.node) ? find(*at.node, start, static_cast<uint32_t>(p - start)) : nullptr;
        at.node = at.name != nullptr ? at.name->of : nullptr;
    }
    return at;
}
There resolve(const char *path) { return walk(path, path + length_of(path)); }

// The directory that a new name is to be in, and the name. False: there is none, or it has
// been removed.
struct Last {
    Node *dir = nullptr;
    const char *text = nullptr;
    uint32_t length = 0;
};
bool resolve_last(const char *path, Last *out) {
    const char *end = path + length_of(path);
    while (end > path && *(end - 1) == '/') --end;
    const char *start = end;
    while (start > path && *(start - 1) != '/') --start;
    out->text = start;
    out->length = static_cast<uint32_t>(end - start);
    if (out->length == 0 || out->length > kNameMost || start <= path + 2) return false; // (an anchor is not a name)
    out->dir = walk(path, start - 1).node;
    return out->dir != nullptr && is_dir(*out->dir) && out->dir->links != 0;
}

// Something new with the name that `path` ends in. `usual`: its permission bits when whoever
// makes it does not say any. nullptr: `*no` says why.
Node *make(const char *path, uint32_t type, uint32_t usual, int64_t *no) {
    Last at;
    *no = !resolve_last(path, &at) ? -2 : find(*at.dir, at.text, at.length) != nullptr ? -17 : 0;
    if (*no != 0) return nullptr;
    Name *const name = new_name(at.text, at.length);
    if (name == nullptr) *no = -12;
    Node *const n = name != nullptr ? new_node(*at.dir->tree, type | lateran_create_mode(usual), no) : nullptr;
    if (n == nullptr) {
        dark_matter_free(name);
        return nullptr;
    }
    give(name, *at.dir, *n);
    return n;
}

void tell(const Node &n, const Name *name, LateranEntry *out) {
    out->name[0] = 0;
    if (name != nullptr) __builtin_memcpy(out->name, name->text(), name->length + 1);
    out->is_dir = is_dir(n);
    out->size = out->is_dir ? kDirentBytes * (2 + n.size) : n.size;
    out->blocks512 = n.bytes != nullptr ? shahon_present(n.bytes) * (kPageSize / 512) : 0;
    out->first_cluster = 0;
    out->uid = n.uid;
    out->gid = n.gid;
    out->mode = n.mode;
    out->atime = n.atime;
    out->mtime = n.mtime;
    out->ctime = n.ctime;
    out->btime = n.btime;
    out->nlink = out->is_dir && n.links != 0 ? 2 + n.subdirs : n.links;
    out->ino = n.id;
    out->dev = n.tree->dev;
    out->handle = {kLateranHandleTmpfs, n.id};
}

// Whose cgroup has to pay for a page: the one of whoever is at it.
const Esper *who() {
    const int i = esper_running_index();
    return i >= 0 ? esper_at(static_cast<uint32_t>(i)) : nullptr;
}

} // namespace

// ---- trees --------------------------------------------------------------------------

TestamentMost testament_usual() {
    const uint64_t half = tree_diagram_total_pages() / 2;
    return {half, half};
}

uint32_t testament_new(uint32_t mode, uint32_t uid, uint32_t gid, const TestamentMost &most, bool groups) {
    Tree *const tree = new_one<Tree>();
    if (tree == nullptr) return 0;
    tree->most_inodes = most.inodes;
    tree->room = shahon_room(most.pages);
    int64_t no = 0;
    Node *const root = tree->room != nullptr ? new_node(*tree, kTypeDir | (mode & 07777u), &no) : nullptr;
    if (root == nullptr) {
        shahon_room_drop(tree->room);
        dark_matter_free(tree);
        return 0;
    }
    root->uid = uid;
    root->gid = gid;
    root->links = 1;
    tree->root = root;
    tree->mounts = 1;
    // (As Linux puts together the number of something that has no device, 0:n.)
    if (++g_last_dev >= 1u << 20) g_last_dev = 17;
    tree->dev = (g_last_dev & 0xffu) | (g_last_dev & ~0xffu) << 12;
    tree->mode = mode & 07777u;
    tree->uid = uid;
    tree->gid = gid;
    tree->groups = groups;
    return root->id;
}

bool testament_use(uint32_t node, TestamentUse *out) {
    const Node *const n = node_of(node);
    if (n == nullptr) return false;
    const Tree &t = *n->tree;
    *out = {{t.room->most, t.most_inodes}, __atomic_load_n(&t.room->used, __ATOMIC_RELAXED), inodes_of(t), t.mode, t.uid, t.gid};
    return true;
}

bool testament_limit(uint32_t node, const TestamentMost &most) {
    TestamentUse now;
    if (!testament_use(node, &now)) return false;
    if (most.pages != now.most.pages && most.pages != 0 && (now.most.pages == 0 || now.pages > most.pages)) return false;
    if (most.inodes != now.most.inodes && most.inodes != 0 && (now.most.inodes == 0 || now.inodes > most.inodes)) return false;
    Tree &t = *node_of(node)->tree;
    __atomic_store_n(&t.room->most, most.pages, __ATOMIC_RELAXED);
    t.most_inodes = most.inodes;
    return true;
}

void testament_mounted(uint32_t node, bool on) {
    Node *const at = node_of(node);
    if (at == nullptr) return;
    Tree &tree = *at->tree;
    if (on) {
        ++tree.mounts;
        return;
    }
    if (--tree.mounts != 0) return;
    // No name is left, and no way from one to another: whatever is not open goes.
    ++tree.mounts; // (the tree itself comes last)
    tree.root = nullptr;
    for (Node *n = tree.nodes; n != nullptr; n = n->next) {
        while (Name *const name = n->first) {
            n->first = name->next;
            g_names.remove(name);
            dark_matter_free(name);
        }
        n->mark = nullptr;
        n->names = nullptr;
        n->links = n->subdirs = 0;
        n->size = is_dir(*n) ? 0 : n->size;
    }
    for (Node *n = tree.nodes; n != nullptr;) {
        Node *const next = n->next; // (one that goes may take the one it was in with it)
        if (next != nullptr) ++next->opens;
        ++n->opens;
        release(n, true);
        if (next != nullptr) --next->opens;
        n = next;
    }
    --tree.mounts;
    drop_tree(&tree);
}

bool testament_last(uint32_t node) {
    const Node *const at = node_of(node);
    if (at == nullptr || at->tree->mounts != 1) return false;
    if (__atomic_load_n(&at->tree->room->gone, __ATOMIC_RELAXED) != 0) return true;
    for (const Node *n = at->tree->nodes; n != nullptr; n = n->next)
        if (!is_dir(*n) && (n->opens != 0 || (n->bytes != nullptr && shahon_mapped(n->bytes)))) return true;
    return false;
}

bool testament_group(const char *path, char *name, uint32_t cap) {
    if (!tmpfs_owns_path(path)) return false;
    Last last;
    const Node *n = resolve(path).node;
    const bool there = n != nullptr;
    if (!there) {
        if (!resolve_last(path, &last)) return false;
        n = last.dir;
    }
    if (!n->tree->groups) return false;
    // From the end on, and then to the front.
    uint32_t at = cap - 1;
    name[at] = 0;
    const auto put = [&](const char *part, uint32_t length) {
        if (length + 1 > at) return false;
        at -= length;
        for (uint32_t i = 0; i < length; ++i) name[at + i] = part[i];
        name[--at] = '/';
        return true;
    };
    if (!there && !put(last.text, last.length)) return false;
    for (; n->names != nullptr; n = n->names->in) if (!put(n->names->text(), n->names->length)) return false;
    if (!put("sys/fs/cgroup", 13)) return false;
    for (uint32_t i = 0;; ++i) if ((name[i] = name[at + i]) == 0) return true;
}

Shahon *testament_bytes(uint32_t node, bool made) {
    Node *const n = file_of(node);
    if (n == nullptr) return nullptr;
    if (n->bytes == nullptr && made) n->bytes = shahon_file({kLateranHandleTmpfs, n->id}, n->tree->room, n->size);
    return n->bytes;
}

bool tmpfs_owns_path(const char *path) {
    return path != nullptr && path[0] == '/' && path[1] == '/' && path[2] == '0' + kLateranHandleTmpfs && path[3] == ':';
}

// ---- names --------------------------------------------------------------------------

bool tmpfs_stat(const char *path, LateranEntry *out) {
    const There at = resolve(path);
    if (at.node == nullptr) return false;
    tell(*at.node, at.name, out);
    return true;
}

bool tmpfs_lookup(uint32_t dir, const char *name, LateranEntry *out) {
    const Node *const d = node_of(dir);
    const Name *const n = d != nullptr && is_dir(*d) ? find(*d, name, length_of(name)) : nullptr;
    if (n == nullptr) return false;
    tell(*n->of, n, out);
    return true;
}

bool tmpfs_above(uint32_t dir, uint32_t *up) {
    const Node *const n = node_of(dir);
    if (n == nullptr) return false;
    const Node *const in = n->names != nullptr ? n->names->in : n->was_in;
    if (in == nullptr) return false;
    *up = in->id;
    return true;
}

bool tmpfs_called(uint32_t dir, uint32_t what, char *name) {
    const Node *const d = node_of(dir), *const n = node_of(what);
    if (d == nullptr || n == nullptr) return false;
    for (const Name *i = n->names; i != nullptr; i = i->other)
        if (i->in == d) {
            __builtin_memcpy(name, i->text(), i->length + 1);
            return true;
        }
    return false;
}

uint32_t tmpfs_moved_to(uint32_t what) { // (another name that it has as well is not the one)
    const Node *const n = node_of(what);
    return n != nullptr && n->names != nullptr ? n->moved : 0;
}

int64_t tmpfs_link(const char *old_path, const char *new_path) {
    Node *const n = resolve(old_path).node;
    if (n == nullptr) return -2; // ENOENT
    Last at;
    if (!resolve_last(new_path, &at)) return -2;
    if (at.dir->tree != n->tree) return -18; // EXDEV
    if (find(*at.dir, at.text, at.length) != nullptr) return -17; // EEXIST, including dangling links
    if (is_dir(*n)) return -1; // EPERM
    if (n->links == 0) return -2; // (its last name is gone: there is no way back)
    if (!one_more(*n->tree)) return -28;
    Name *const name = new_name(at.text, at.length);
    if (name == nullptr) {
        --n->tree->inodes;
        return -12;
    }
    give(name, *at.dir, *n);
    return 0;
}

int64_t tmpfs_write_file(const char *path, const char *buf, uint32_t len) {
    Node *n = resolve(path).node;
    int64_t no = 0;
    if (n == nullptr) n = make(path, kTypeFile, 0644, &no);
    else if (is(*n, kTypeFile)) (void)tmpfs_truncate_h(n->id, 0); // (an empty one, too: fallocate() may have kept pages for it)
    if (n == nullptr) return no;
    if (!is(*n, kTypeFile)) return -1;
    return len != 0 ? tmpfs_pwrite_h(n->id, 0, buf, len) : 0;
}

int64_t tmpfs_pwrite(const char *path, uint64_t off, const char *buf, uint32_t len) {
    const Node *const n = resolve(path).node;
    return n != nullptr ? tmpfs_pwrite_h(n->id, off, buf, len) : -1;
}

Outcome tmpfs_mknod(const char *path, uint32_t type) {
    Outcome o;
    (void)make(path, type, 0644, &o.no);
    return o;
}
Outcome tmpfs_mkdir(const char *path) {
    Outcome o;
    (void)make(path, kTypeDir, 0755, &o.no);
    return o;
}

Outcome tmpfs_unlink(const char *path) {
    const There at = resolve(path);
    if (at.node == nullptr) return {-2};
    if (at.name == nullptr) return {-16}; // -EBUSY: a root
    if (is_dir(*at.node) && at.node->first != nullptr) return {-39}; // -ENOTEMPTY
    take_away(at.name); // the file itself stays while something has it open
    return {};
}

int64_t tmpfs_rename(LateranRename &move) {
    const There src = resolve(move.old_path);
    if (src.node == nullptr) return -2;
    if (src.name == nullptr) return -16; // a root
    Last at;
    if (!resolve_last(move.new_path, &at)) return -2;
    if (at.dir->tree != src.node->tree) return -18;
    Name *const dst = find(*at.dir, at.text, at.length);
    const auto inside = [](const Node *dir, const Node *ancestor) {
        for (; dir != nullptr; dir = dir->names != nullptr ? dir->names->in : nullptr)
            if (dir == ancestor) return true;
        return false;
    };
    const bool dir = is_dir(*src.node), dst_dir = dst != nullptr && is_dir(*dst->of);
    const int64_t no = move.check(dir, dst != nullptr, dst_dir, dir && inside(at.dir, src.node),
                                  dst_dir && inside(src.name->in, dst->of), dst != nullptr && dst->of == src.node);
    if (no != 0) return no < 0 ? no : 0;

    if (dst == nullptr) { // a new name first: there may be no memory for it
        Name *const name = new_name(at.text, at.length);
        if (name == nullptr) return -12;
        give(name, *at.dir, *src.node);
        ++src.node->tree->inodes; // (taking away the old one gives this back)
        take_away(src.name);
        if (dir) --src.node->tree->inodes;
    } else if (move.flags == kRenameExchange) {
        // The names stay where they are, and change what they are names of.
        Node &other = *dst->of;
        Name *const name = src.name;
        not_of(name);
        not_of(dst);
        now_of(name, other);
        now_of(dst, *src.node);
        other.moved = name->in->id;
    } else {
        if (dst_dir && dst->of->first != nullptr) return -39; // ENOTEMPTY
        // What the new name was one of goes as if by unlink(); the name itself stays.
        Node &gone = *dst->of;
        ++gone.opens;
        not_of(dst);
        gone.ctime = lateran_now();
        if (!dst_dir && gone.links != 0) --gone.tree->inodes;
        if (dst_dir && gone.opens > 1) {
            gone.was_in = at.dir;
            ++at.dir->opens;
        }
        now_of(dst, *src.node);
        if (!dir) ++src.node->tree->inodes;
        take_away(src.name);
        release(&gone, true);
    }
    src.node->moved = at.dir->id;
    move.moved = true;
    return 0;
}

Outcome tmpfs_symlink(const char *target, const char *path) {
    const uint32_t length = length_of(target);
    char *const says = static_cast<char *>(dark_matter_alloc(length + 1));
    int64_t no = -12;
    Node *const n = says != nullptr ? make(path, kTypeLink, 0777, &no) : nullptr;
    if (n == nullptr) {
        dark_matter_free(says);
        return {no};
    }
    __builtin_memcpy(says, target, length + 1);
    n->mode = kTypeLink | 0777u; // a link's own mode is always rwxrwxrwx
    n->says = says;
    n->size = length;
    return {};
}

static int32_t link_says(const Node *n, char *out, uint32_t cap) {
    if (n == nullptr || n->says == nullptr || n->size + 1 > cap) return -1;
    __builtin_memcpy(out, n->says, n->size + 1);
    return static_cast<int32_t>(n->size);
}
int32_t tmpfs_readlink(const char *path, char *out, uint32_t cap) { return link_says(resolve(path).node, out, cap); }
int32_t tmpfs_readlink_h(uint32_t id, char *out, uint32_t cap) { return link_says(node_of(id), out, cap); }

Outcome tmpfs_chmod(const char *path, uint32_t mode) {
    const Node *const n = resolve(path).node;
    return n != nullptr ? tmpfs_chmod_h(n->id, mode) : Outcome{-2};
}
Outcome tmpfs_chown(const char *path, uint32_t uid, uint32_t gid) {
    const Node *const n = resolve(path).node;
    return n != nullptr ? tmpfs_chown_h(n->id, uid, gid) : Outcome{-2};
}
Outcome tmpfs_utime(const char *path, const LateranTime &atime, const LateranTime &mtime) {
    const Node *const n = resolve(path).node;
    return n != nullptr ? tmpfs_utime_h(n->id, atime, mtime) : Outcome{-2};
}

// The newest name comes first. A position is the number of the name before it, and the
// numbers become smaller. What gets a name while somebody lists has a greater one.
uint32_t tmpfs_names(const char *path, uint64_t *at, LateranEntry *out, uint32_t max) {
    Node *const dir = resolve(path).node;
    if (dir == nullptr || !is_dir(*dir)) return 0;
    // From the place where the last listing was: that is mostly this one.
    Name *i = dir->first;
    if (*at != 0 && dir->mark != nullptr) i = dir->mark;
    while (*at != 0 && i != nullptr && i->number < *at && i->before != nullptr) i = i->before;
    while (*at != 0 && i != nullptr && i->number >= *at) i = i->next;
    uint32_t count = 0;
    for (; i != nullptr && count < max; i = i->next) {
        tell(*i->of, i, &out[count]);
        *at = out[count++].after = i->number;
        dir->mark = i;
    }
    return count;
}

// ---- by handle: what an open file uses ------------------------------------------------
bool tmpfs_pin(uint32_t id) {
    Node *const n = node_of(id);
    if (n == nullptr) return false;
    if (n->opens++ == 0) n->moved = 0;
    return true;
}
void tmpfs_unpin(uint32_t id) {
    Node *const n = node_of(id);
    if (n != nullptr && n->opens != 0) release(n, true);
}
uint32_t *tmpfs_writers(uint32_t id) {
    Node *const n = node_of(id);
    return n != nullptr ? &n->writers : nullptr;
}

int64_t tmpfs_pread_h(uint32_t id, uint64_t off, char *buf, uint32_t len) {
    const Node *const n = file_of(id);
    if (n == nullptr) return -1;
    if (off >= n->size) return 0;
    if (len > n->size - off) len = static_cast<uint32_t>(n->size - off);
    if (n->bytes != nullptr) shahon_load(n->bytes, off, buf, len);
    else __builtin_memset(buf, 0, len);
    return len;
}

// What is sealed of it (F_ADD_SEALS).
static uint32_t seals_of(const Node &n) { return n.bytes != nullptr ? n.bytes->seals : kSealSeal; }

int64_t tmpfs_sealed_h(uint32_t id, uint32_t seals) {
    Shahon *const bytes = testament_bytes(id, true);
    if (bytes == nullptr) return -12;
    bytes->seals = seals; // (nobody knows of it yet)
    return 0;
}
int64_t tmpfs_seals_h(uint32_t id) {
    const Node *const n = file_of(id);
    return n != nullptr ? static_cast<int64_t>(seals_of(*n)) : -22;
}
int64_t tmpfs_seal_h(uint32_t id, uint32_t seals) {
    const Node *const n = file_of(id);
    if (n == nullptr) return -22;
    if ((seals_of(*n) & kSealSeal) != 0) return -1;
    if (!shahon_seal(n->bytes, seals)) return -16;
    // A program that stays one stays as it is, too (Linux memfd_add_seals()).
    if ((seals & kSealExec) != 0 && (n->mode & 0111u) != 0) n->bytes->seals |= kSealShrink | kSealGrow | kSealWrite | kSealNewWrite;
    return 0;
}

int64_t tmpfs_pwrite_h(uint32_t id, uint64_t off, const char *buf, uint32_t len) {
    Node *const n = file_of(id);
    if (n == nullptr) return -5;
    if (len == 0) return 0;
    if (const uint32_t seals = seals_of(*n); (seals & ~kSealSeal) != 0) {
        if ((seals & (kSealWrite | kSealNewWrite)) != 0) return -1;
        if ((seals & kSealGrow) != 0 && off + len > n->size) { // of each page all that was asked for, or nothing
            const uint64_t last = n->size & ~uint64_t{4095};
            if (off >= last) return -1;
            len = static_cast<uint32_t>(last - off);
        }
    }
    if (off >= kLongest) return -27; // EFBIG
    if (len > kLongest - off) len = static_cast<uint32_t>(kLongest - off);
    Shahon *const bytes = testament_bytes(id, true);
    if (bytes == nullptr) return -12;
    // What lies between the end and there is zeros, also if somebody has stored something
    // behind the end through a mapping.
    if (off > n->size) shahon_tail(bytes, n->size);
    const int64_t done = shahon_store(who(), bytes, off, buf, len);
    if (done > 0 && off + static_cast<uint64_t>(done) > n->size) {
        n->size = off + static_cast<uint64_t>(done);
        shahon_longer(bytes, n->size);
    }
    if (done > 0) changed(*n);
    return done;
}

bool tmpfs_size_h(uint32_t id, uint64_t *size) {
    const Node *const n = file_of(id);
    if (n == nullptr) return false;
    *size = n->size;
    return true;
}

int64_t tmpfs_truncate_h(uint32_t id, uint64_t new_size) {
    Node *const n = file_of(id);
    if (n == nullptr) return -5;
    if (const uint32_t seals = seals_of(*n); (new_size < n->size && (seals & kSealShrink) != 0) || (new_size > n->size && (seals & kSealGrow) != 0)) return -1;
    if (new_size > kLongest) return -27;
    if (n->bytes != nullptr) shahon_length(n->bytes, n->size, new_size);
    n->size = new_size;
    changed(*n);
    return 0;
}

int64_t tmpfs_reserve_h(uint32_t id, uint64_t off, uint64_t len, bool keep) {
    Node *const n = file_of(id);
    if (n == nullptr) return -5;
    if (off > kLongest || len > kLongest - off) return -27;
    if ((seals_of(*n) & kSealGrow) != 0 && off + len > n->size) return -1;
    Shahon *const bytes = testament_bytes(id, true);
    if (bytes == nullptr) return -12;
    const int64_t done = shahon_reserve(who(), bytes, off, len);
    if (done < 0) return done;
    if (static_cast<uint64_t>(done) == len && !keep && off + len > n->size) {
        shahon_length(bytes, n->size, off + len);
        n->size = off + len;
    }
    changed(*n);
    return done;
}
int64_t tmpfs_hole_h(uint32_t id, uint64_t off, uint64_t len) {
    Node *const n = file_of(id);
    if (n == nullptr) return -5;
    if (off > kLongest || len > kLongest - off) return -27;
    if ((seals_of(*n) & (kSealWrite | kSealNewWrite)) != 0) return -1;
    if (n->bytes != nullptr) shahon_hole(n->bytes, off, len);
    changed(*n);
    return 0;
}

int64_t tmpfs_seek_h(uint32_t id, uint64_t off, bool data) {
    const Node *const n = file_of(id);
    if (n == nullptr || off >= n->size) return -1;
    const uint64_t at = n->bytes != nullptr ? shahon_seek(n->bytes, off, data) : data ? n->size : off;
    return at < n->size ? static_cast<int64_t>(at) : data ? -1 : static_cast<int64_t>(n->size);
}

bool tmpfs_stat_h(uint32_t id, LateranEntry *out) {
    const Node *const n = node_of(id);
    if (n == nullptr || out == nullptr) return false;
    tell(*n, n->names, out);
    return true;
}
Outcome tmpfs_chmod_h(uint32_t id, uint32_t mode) {
    Node *const n = node_of(id);
    if (n == nullptr) return {-2};
    if ((seals_of(*n) & kSealExec) != 0 && ((n->mode ^ mode) & 0111u) != 0) return {-1};
    n->mode = (n->mode & kTypeMask) | (mode & 07777u);
    n->ctime = lateran_now();
    return {};
}
Outcome tmpfs_chown_h(uint32_t id, uint32_t uid, uint32_t gid) {
    Node *const n = node_of(id);
    if (n == nullptr) return {-2};
    if (uid != 0xffffffffu) n->uid = uid;
    if (gid != 0xffffffffu) n->gid = gid;
    n->ctime = lateran_now();
    return {};
}
Outcome tmpfs_utime_h(uint32_t id, const LateranTime &atime, const LateranTime &mtime) {
    Node *const n = node_of(id);
    if (n == nullptr) return {-2};
    if (!atime.omitted()) n->atime = atime;
    if (!mtime.omitted()) n->mtime = mtime;
    n->ctime = lateran_now();
    return {};
}

} // namespace index
