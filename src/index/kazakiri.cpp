#include "index/kazakiri.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/artificial_heaven.hpp"
#include "index/cabinet.hpp"
#include "index/dark_matter.hpp"
#include "index/item.hpp"
#include "index/ledger.hpp"
#include "index/perfect_memory.hpp"
#include "index/tree_diagram.hpp"

namespace index {

uint32_t g_kazakiri_watches = 0;
int g_kazakiri_news = -1;

namespace {

// One event, and behind it the name (and a NUL), if there is one.
struct Event {
    Event *next = nullptr;
    int32_t wd = 0;
    uint32_t mask = 0, cookie = 0;
    uint32_t length = 0; // of the name
    char *name() { return reinterpret_cast<char *>(this + 1); }
    // With the name padded with NULs up to a multiple of the header's size (at least one).
    uint32_t size() const { return length != 0 ? 16 + ((length + 16) & ~15u) : 16; }
};

struct Watch {
    struct Link {
        Watch *next = nullptr, **at = nullptr; // `at`: what leads here
    };
    Link same_key, same_wd, same_reader;
    uint64_t key = 0;
    uint32_t mask = 0; // IN_ALL, IN_ONESHOT, IN_EXCL_UNLINK
    int32_t wd = 0;
    int reader = -1;
};

struct Kazakiri {
    uint32_t refs = 0;
    uint32_t uid = 0; // who pays
    Event *first = nullptr, *last = nullptr;
    uint32_t events = 0;
    uint64_t bytes = 0;
    uint64_t published = 0; // (PollStamp)
    Event lost{};           // stands in the queue where events were lost (IN_Q_OVERFLOW)
    bool lost_some = false; // it does
    int32_t last_wd = 0;    // the numbers go on, and come back only after two thousand million
    Watch *watches = nullptr;
    bool new_ones = false;  // it stands in the line of those that will be told
    int next_told = -1;
};

constexpr uint32_t kLineBits = 10;
Cabinet<Kazakiri, kMostKazakiri> g_all;
Watch *g_by_key[1u << kLineBits], *g_by_wd[1u << kLineBits];
// A leaf: nothing but the heap and the ledger is asked under it. The file system's lock may be held.
AntiSkill g_kazakiri_lock;

struct Listening {
    const uint64_t flags = anti_skill_lock_irqsave(g_kazakiri_lock);
    Listening() = default;
    Listening(const Listening &) = delete;
    ~Listening() { anti_skill_unlock_irqrestore(g_kazakiri_lock, flags); }
};

uint32_t line_of(uint64_t key) { return static_cast<uint32_t>((key ^ key >> 29) * 0x9E3779B97F4A7C15ull >> (64 - kLineBits)); }
Watch *&key_line(uint64_t key) { return g_by_key[line_of(key)]; }
Watch *&wd_line(int reader, int32_t wd) { return g_by_wd[line_of(static_cast<uint64_t>(reader) << 32 | static_cast<uint32_t>(wd))]; }

using Link = Watch::Link;
void step_in(Watch *&line, Watch *w, Link Watch::*in) {
    Link &l = w->*in;
    l.next = line;
    l.at = &line;
    if (line != nullptr) (line->*in).at = &l.next;
    __atomic_store_n(&line, w, __ATOMIC_RELEASE); // (kazakiri_cares() looks without the lock)
}
void step_out(Watch *w, Link Watch::*in) {
    Link &l = w->*in;
    if (l.next != nullptr) (l.next->*in).at = l.at;
    __atomic_store_n(l.at, l.next, __ATOMIC_RELEASE);
    l = Link{};
}

Kazakiri *held(int n) {
    Kazakiri *const k = g_all.at(n);
    return k != nullptr && k->refs != 0 ? k : nullptr;
}
Watch *watch_at(int n, int32_t wd) {
    Watch *w = wd_line(n, wd);
    while (w != nullptr && (w->reader != n || w->wd != wd)) w = w->same_wd.next;
    return w;
}

void append(Kazakiri &k, int n, Event *e) {
    e->next = nullptr;
    (k.last != nullptr ? k.last->next : k.first) = e;
    k.last = e;
    ++k.events;
    k.bytes += e->size();
    ++k.published;
    if (k.new_ones) return;
    k.new_ones = true;
    k.next_told = g_kazakiri_news;
    __atomic_store_n(&g_kazakiri_news, n, __ATOMIC_RELAXED);
}
// One event more. If it is the same as the last one, which nobody has read yet, that one says it.
// If there is no room (or no memory) it is lost, and the reader hears of that instead: once.
void happens(Kazakiri &k, int n, int32_t wd, uint32_t mask, uint32_t cookie, const char *name) {
    if (k.refs == 0) return; // it is being closed
    uint32_t length = 0;
    while (name[length] != 0) ++length;
    Event *e = nullptr;
    if (k.events < kKazakiriEvents) {
        if (Event *const l = k.last; l != nullptr && l->mask == mask && l->wd == wd && l->length == length &&
                                     (length == 0 || __builtin_memcmp(l->name(), name, length) == 0))
            return;
        e = static_cast<Event *>(dark_matter_alloc(sizeof(Event) + (length != 0 ? length + 1 : 0)));
    }
    if (e == nullptr) {
        if (k.lost_some) return;
        k.lost_some = true;
        k.lost = Event{};
        k.lost.wd = -1;
        k.lost.mask = IN_Q_OVERFLOW;
        return append(k, n, &k.lost);
    }
    *e = Event{};
    e->wd = wd;
    e->mask = mask;
    e->cookie = cookie;
    e->length = length;
    if (length != 0) __builtin_memcpy(e->name(), name, length + 1);
    append(k, n, e);
}

// The watch ends. (Its reader hears of it unless that is what ends.)
void take_away(Watch *w) {
    Kazakiri &k = *g_all.at(w->reader);
    step_out(w, &Watch::same_key);
    step_out(w, &Watch::same_wd);
    step_out(w, &Watch::same_reader);
    __atomic_store_n(&g_kazakiri_watches, g_kazakiri_watches - 1, __ATOMIC_RELAXED);
    ledger_give(k.uid, Good::watched, 1);
    happens(k, w->reader, w->wd, IN_IGNORED, 0, "");
    dark_matter_free(w);
}

// For whom it is that: everybody on the line of `key` with a watch on this very thing.
void all_hear(uint64_t key, uint32_t mask, uint32_t cookie, const char *name, bool nameless) {
    // (That a directory was removed or moved itself inotify has always said without IN_ISDIR.)
    const uint32_t says = (mask & (IN_DELETE_SELF | IN_MOVE_SELF)) != 0 ? mask & ~IN_ISDIR : mask;
    for (Watch *w = key_line(key), *next; w != nullptr; w = next) {
        next = w->same_key.next;
        if (w->key != key || ((w->mask | IN_UNMOUNT) & mask & (IN_ALL | IN_UNMOUNT)) == 0) continue;
        if (nameless && (w->mask & IN_EXCL_UNLINK) != 0) continue;
        happens(*g_all.at(w->reader), w->reader, w->wd, says, cookie, name);
        if ((w->mask & IN_ONESHOT) != 0) take_away(w);
    }
}

void put_u32(uint8_t *p, uint32_t v) {
    for (uint32_t i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>(v >> 8 * i);
}

} // namespace

uint64_t kazakiri_most_watches() {
    constexpr uint64_t kEach = 1280; // (what Linux reckons with: a watch keeps the file's inode in memory, too)
    const uint64_t most = tree_diagram_total_pages() / 100 * kTreeDiagramPageSize / kEach;
    return most < 8192 ? 8192 : most > 1048576 ? 1048576 : most;
}

// ---- the descriptors ----------------------------------------------------------
int kazakiri_new(uint32_t uid) {
    if (!ledger_take(uid, Good::watchers, 1, kKazakiriOfAUser)) return -24; // -EMFILE
    int n;
    {
        const Listening lock;
        n = g_all.take();
        if (n >= 0) {
            Kazakiri &k = *g_all.at(n);
            k.refs = 1;
            k.uid = uid;
        }
    }
    if (n < 0) ledger_give(uid, Good::watchers, 1);
    return n;
}

void kazakiri_hold(int n) {
    const Listening lock;
    if (Kazakiri *const k = held(n); k != nullptr) ++k->refs;
}

void kazakiri_drop(int n) {
    Event *e;
    uint32_t uid;
    {
        const Listening lock;
        Kazakiri *const k = held(n);
        if (k == nullptr || --k->refs != 0) return;
        // From here on nothing more happens to it, and nobody else has its number.
        e = k->first;
        uid = k->uid;
        k->first = k->last = nullptr;
    }
    // (There can be thousands of watches and of events: some at a time.)
    for (bool more = true; more;) {
        const Listening lock;
        Kazakiri &k = *g_all.at(n);
        for (uint32_t i = 0; i < 64 && k.watches != nullptr; ++i) take_away(k.watches);
        more = k.watches != nullptr;
        if (more) continue;
        if (k.new_ones) { // it still stands in the line of those that will be told
            int *at = &g_kazakiri_news;
            while (*at != n) at = &g_all.at(*at)->next_told;
            __atomic_store_n(at, k.next_told, __ATOMIC_RELAXED);
        }
        // The note of what was lost is a part of it.
        for (Event **p = &e; *p != nullptr; p = &(*p)->next)
            if (*p == &k.lost) {
                *p = k.lost.next;
                break;
            }
        g_all.leave(n);
    }
    while (e != nullptr) {
        Event *const next = e->next;
        dark_matter_free(e);
        e = next;
    }
    ledger_give(uid, Good::watchers, 1);
}

int64_t kazakiri_watch(int n, uint64_t key, uint32_t mask) {
    constexpr uint32_t kFlags = IN_ONESHOT | IN_EXCL_UNLINK;
    const Listening lock;
    Kazakiri *const k = held(n);
    if (k == nullptr) return -9;
    for (Watch *w = key_line(key); w != nullptr; w = w->same_key.next) {
        if (w->key != key || w->reader != n) continue;
        if ((mask & IN_MASK_CREATE) != 0) return -17; // -EEXIST
        w->mask = (mask & (IN_ALL | kFlags)) | ((mask & IN_MASK_ADD) != 0 ? w->mask : 0);
        return w->wd;
    }
    if (!ledger_take(k->uid, Good::watched, 1, kazakiri_most_watches())) return -28; // -ENOSPC
    Watch *const w = static_cast<Watch *>(dark_matter_alloc(sizeof(Watch)));
    if (w == nullptr) {
        ledger_give(k->uid, Good::watched, 1);
        return -12;
    }
    *w = Watch{};
    w->key = key;
    w->mask = mask & (IN_ALL | kFlags);
    w->reader = n;
    do k->last_wd = k->last_wd == INT32_MAX ? 1 : k->last_wd + 1; while (watch_at(n, k->last_wd) != nullptr);
    w->wd = k->last_wd;
    step_in(key_line(key), w, &Watch::same_key);
    step_in(wd_line(n, w->wd), w, &Watch::same_wd);
    step_in(k->watches, w, &Watch::same_reader);
    __atomic_store_n(&g_kazakiri_watches, g_kazakiri_watches + 1, __ATOMIC_RELAXED);
    return w->wd;
}

int64_t kazakiri_unwatch(int n, int32_t wd) {
    const Listening lock;
    Watch *const w = held(n) != nullptr ? watch_at(n, wd) : nullptr;
    if (w == nullptr) return -22; // -EINVAL
    take_away(w);
    return 0;
}

int64_t kazakiri_take(int n, uint8_t out[kKazakiriRecord], uint64_t room) {
    Event *e;
    {
        const Listening lock;
        Kazakiri *const k = held(n);
        if (k == nullptr) return -9;
        e = k->first;
        if (e == nullptr) return -11;
        if (e->size() > room) return -22;
        k->first = e->next;
        if (k->first == nullptr) k->last = nullptr;
        --k->events;
        k->bytes -= e->size();
        if (e == &k->lost) { // (what is in there belongs to whoever has the lock)
            k->lost_some = false;
            put_u32(out + 0, static_cast<uint32_t>(-1));
            put_u32(out + 4, IN_Q_OVERFLOW);
            put_u32(out + 8, 0);
            put_u32(out + 12, 0);
            return 16;
        }
    }
    const uint32_t size = e->size();
    put_u32(out + 0, static_cast<uint32_t>(e->wd));
    put_u32(out + 4, e->mask);
    put_u32(out + 8, e->cookie);
    put_u32(out + 12, size - 16);
    __builtin_memset(out + 16, 0, size - 16);
    __builtin_memcpy(out + 16, e->name(), e->length);
    dark_matter_free(e);
    return size;
}

int64_t kazakiri_queued(int n) {
    const Listening lock;
    const Kazakiri *const k = held(n);
    return k != nullptr ? static_cast<int64_t>(k->bytes) : -9;
}

bool kazakiri_has(int n, PollStamp *stamp) {
    const Listening lock;
    const Kazakiri *const k = held(n);
    if (k == nullptr) return false;
    if (stamp != nullptr) stamp->input = k->published;
    return k->first != nullptr;
}

bool kazakiri_next(int n, KazakiriSeen *watch) {
    const Listening lock;
    const Kazakiri *const k = held(n);
    if (k == nullptr) return false;
    const Watch *w = watch->wd != 0 ? watch_at(n, watch->wd) : nullptr;
    w = watch->wd == 0 ? k->watches : w != nullptr ? w->same_reader.next : nullptr;
    if (w == nullptr) return false;
    *watch = {w->wd, w->mask, w->key};
    return true;
}

// ---- what happens -------------------------------------------------------------
bool kazakiri_cares(uint64_t key) {
    if (__atomic_load_n(&key_line(key), __ATOMIC_ACQUIRE) == nullptr) return false;
    const Listening lock;
    const Watch *w = key_line(key);
    while (w != nullptr && w->key != key) w = w->same_key.next;
    return w != nullptr;
}

namespace {
// What has been told and may not have happened: of each CPU, the last one first.
struct Rumour {
    Rumour *before;
    uint64_t itself, dir;
    uint32_t mask, cookie;
    bool nameless;
    char *name() { return reinterpret_cast<char *>(this + 1); }
};
Rumour *g_rumours[kMaxCpus];

void tell(uint64_t itself, uint64_t dir, const char *name, uint32_t mask, uint32_t cookie, bool nameless) {
    const Listening lock;
    if (dir != 0) all_hear(dir, mask, cookie, name, nameless);
    if (itself != 0) all_hear(itself, mask, cookie, "", nameless);
}
} // namespace

void kazakiri_tell(uint64_t itself, uint64_t dir, const char *name, uint32_t mask, uint32_t cookie, bool nameless) {
    if (!kazakiri_any()) return;
    if (folios_are_patient()) {
        uint32_t n = 0;
        while (name[n] != 0) ++n;
        // (Without memory for it, it is told now: once too often is better than not at all.)
        if (auto *const r = static_cast<Rumour *>(dark_matter_alloc(sizeof(Rumour) + n + 1)); r != nullptr) {
            Rumour *&last = g_rumours[arch::this_cpu_id()];
            *r = {last, itself, dir, mask, cookie, nameless};
            __builtin_memcpy(r->name(), name, n + 1);
            last = r;
            return;
        }
    }
    tell(itself, dir, name, mask, cookie, nameless);
}

void kazakiri_settle(bool counts) {
    Rumour *&last = g_rumours[arch::this_cpu_id()], *first = nullptr;
    while (Rumour *const r = last) {
        last = r->before;
        r->before = first;
        first = r;
    }
    while (Rumour *const r = first) {
        first = r->before;
        if (counts) tell(r->itself, r->dir, r->name(), r->mask, r->cookie, r->nameless);
        dark_matter_free(r);
    }
}

void kazakiri_gone(uint64_t key, uint32_t last) {
    // (A file that has gone is one step that cannot be taken back: so what this CPU has told before has happened, too.)
    if (folios_are_patient()) kazakiri_settle(true);
    if (!kazakiri_any() || __atomic_load_n(&key_line(key), __ATOMIC_ACQUIRE) == nullptr) return;
    const Listening lock;
    all_hear(key, last, 0, "", false);
    for (Watch *w = key_line(key), *next; w != nullptr; w = next) {
        next = w->same_key.next;
        if (w->key == key) take_away(w);
    }
}

void kazakiri_moved(uint64_t from, uint64_t to) {
    if (from == to || !kazakiri_cares(from)) return;
    if (folios_are_patient()) kazakiri_settle(true); // (what has been told of it goes by the old name)
    const Listening lock;
    for (Watch *w = key_line(from), *next; w != nullptr; w = next) {
        next = w->same_key.next;
        if (w->key != from) continue;
        step_out(w, &Watch::same_key);
        w->key = to;
        step_in(key_line(to), w, &Watch::same_key);
    }
}

uint32_t kazakiri_cookie() {
    static uint32_t g_last = 0;
    uint32_t cookie;
    do cookie = __atomic_add_fetch(&g_last, 1, __ATOMIC_RELAXED); while (cookie == 0);
    return cookie;
}

void kazakiri_ring_all() {
    for (;;) {
        int n;
        {
            const Listening lock;
            n = g_kazakiri_news;
            if (n < 0) return;
            Kazakiri &k = *g_all.at(n);
            __atomic_store_n(&g_kazakiri_news, k.next_told, __ATOMIC_RELAXED);
            k.next_told = -1;
            k.new_ones = false;
        }
        (void)item_ring(Thing::inotify, n, kHearIn);
    }
}

} // namespace index
