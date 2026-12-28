#include "index/exterior.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/artificial_heaven.hpp" // kMaxCpus
#include "index/bank.hpp"
#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/event_queue.hpp" // linux_timerfd_now_ns
#include "index/item.hpp"
#include "index/linux_abi.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/report.hpp"
#include "index/shahon.hpp"
#include "index/tree_diagram.hpp"
#include "index/usermode.hpp"
#include "index/walking_church.hpp"

// [Exterior] See exterior.hpp.

namespace index {

namespace {

constexpr uint32_t kCreate = 01000, kExclusive = 02000, kNoWait = 04000; // IPC_*
constexpr uint32_t kRemove = 0, kSet = 1, kStat = 2, kInfo = 3;
constexpr uint32_t kCapIpcLock = 14, kCapIpcOwner = 15;
constexpr uint64_t kPage = 4096;

int64_t seconds() { return static_cast<int64_t>(linux_timerfd_now_ns(true) / 1000000000u); }

uint64_t counter() {
    uint64_t v = arch::counter();
    return v;
}

void copy(void *to, const void *from, uint64_t n) {
    auto *t = static_cast<uint8_t *>(to);
    const auto *f = static_cast<const uint8_t *>(from);
    for (uint64_t i = 0; i < n; ++i) t[i] = f[i];
}

// ---- who, and which ----------------------------------------------------------------

// A process, for whoever asks later. It may have ended by then.
struct Who : NumberRef {
    Who() = default;
    explicit Who(const Esper *e) : NumberRef(e != nullptr ? e->group->number : nullptr) {}
};

[[clang::no_destroy]] Who g_for[kMaxCpus]; // exterior_for()
Who who_now() {
    const Who &other = g_for[arch::this_cpu_id()];
    return other ? other : Who(esper_running());
}

// What the three kinds have in common (struct kern_ipc_perm).
struct Card {
    int32_t key = 0; // 0 (IPC_PRIVATE): nothing leads here but the number
    int32_t id = 0;  // the place on the shelf, and above it how often the places have been gone through
    uint32_t mode = 0, uid = 0, gid = 0, cuid = 0, cgid = 0;
    int64_t changed = 0;
};
constexpr uint32_t kPlaces = 1u << 15;

// The things of one kind in one namespace, by their place and by their key. A T has a `card`,
// `on` (its shelf) and `alike` (the next one whose key has the same hash).
template <typename T> struct Shelf {
    static constexpr uint32_t kLines = 128;
    int32_t ns = 0;
    Shelf *next = nullptr; // that of another namespace
    bool over = false;     // nobody is left in the namespace: it goes with the last thing on it
    T **at = nullptr;      // `room` places
    uint32_t room = 0, count = 0;
    uint32_t top = 0;      // from this place on there is nothing
    int32_t last = -1;     // the place that was given away last,
    uint32_t round = 0;    // and how often they have been gone through
    T *keys[kLines] = {};
};
template <typename T> T **line_of(Shelf<T> &s, int32_t key) {
    return &s.keys[static_cast<uint32_t>(key) * 0x9E3779B1u >> 25];
}

bool has(const Esper *me, uint32_t cap) { return ((me->cap_eff >> cap) & 1u) != 0; }

// ipcperms(). `flags`: what is asked for, in any of the three triples.
bool may(const Esper *me, const Card &c, uint32_t flags) {
    const uint32_t asked = flags >> 6 | flags >> 3 | flags;
    uint32_t mode = c.mode;
    const Visitor v = visitor(me);
    if (me->euid == c.cuid || me->euid == c.uid) mode >>= 6;
    else if (church_group(v, c.cgid) || church_group(v, c.gid)) mode >>= 3;
    return (asked & ~mode & 7) == 0 || has(me, kCapIpcOwner);
}
// To change or remove it (ipcctl_obtain_check()).
bool rules(const Esper *me, const Card &c) { return me->euid == c.cuid || me->euid == c.uid || has(me, kCapSysAdmin); }

template <typename T> Shelf<T> *shelf_of(Shelf<T> &first, int32_t ns) {
    Shelf<T> *s = &first;
    while (s != nullptr && s->ns != ns) s = s->next;
    return s;
}
// The first one at place `from` or behind it, nullptr: there is none.
template <typename T> T *next_on(const Shelf<T> *s, uint32_t from) {
    if (s == nullptr) return nullptr;
    while (from < s->top && s->at[from] == nullptr) ++from;
    return from < s->top ? s->at[from] : nullptr;
}
uint32_t place_of(const Card &c) { return static_cast<uint32_t>(c.id) % kPlaces; }

template <typename T> T *by_number(Shelf<T> &first, const Esper *me, int32_t id, bool place = false) {
    const Shelf<T> *const s = shelf_of(first, me->ipc_ns);
    const uint32_t i = static_cast<uint32_t>(id) % kPlaces;
    T *const t = s != nullptr && id >= 0 && i < s->top ? s->at[i] : nullptr;
    return t != nullptr && (place || t->card.id == id) ? t : nullptr;
}

// No key leads to it any more.
template <typename T> void forget_key(T *t) {
    if (t->card.key == 0) return;
    T **p = line_of(*t->on, t->card.key);
    while (*p != t) p = &(*p)->alike;
    *p = t->alike;
    t->card.key = 0;
}
// Lets go of a shelf on which there is nothing any more (not of the first).
template <typename T> void put_away(Shelf<T> &first, Shelf<T> *s) {
    Shelf<T> *p = &first;
    while (p->next != s) p = p->next;
    p->next = s->next;
    dark_matter_free(s->at);
    dark_matter_free(s);
}
// Takes it off its shelf, and lets go of it.
template <typename T> void clear_away(Shelf<T> &first, T *t) {
    Shelf<T> *const s = t->on;
    forget_key(t);
    s->at[place_of(t->card)] = nullptr;
    --s->count;
    while (s->top != 0 && s->at[s->top - 1] == nullptr) --s->top;
    t->~T();
    dark_matter_free(t);
    if (s->over && s->count == 0) put_away(first, s);
}

// xxxget() (ipcget()). There may be `most` in a namespace. `small`: is the one that is there too
// small for what the caller wants? `wrong`: may there not be such a one (an errno)? `fill` gives a
// new one, which has `more` bytes behind it, its contents: 0 or an errno.
template <typename T, typename Small, typename Wrong, typename Fill>
int64_t get(Shelf<T> &first, uint32_t most, const Esper *me, int32_t key, uint32_t flags, uint64_t more, Small small, Wrong wrong, Fill fill) {
    Shelf<T> *s = shelf_of(first, me->ipc_ns);
    for (const T *t = key != 0 && s != nullptr ? *line_of(*s, key) : nullptr; t != nullptr; t = t->alike) {
        if (t->card.key != key) continue;
        if ((flags & kCreate) != 0 && (flags & kExclusive) != 0) return -17; // -EEXIST
        if (small(*t)) return -22;
        return may(me, t->card, flags) ? t->card.id : -13;
    }
    if (key != 0 && (flags & kCreate) == 0) return -2; // -ENOENT
    if (const int64_t no = wrong(); no != 0) return no;
    if (s == nullptr) {
        s = static_cast<Shelf<T> *>(dark_matter_alloc(sizeof(Shelf<T>)));
        if (s == nullptr) return -12;
        *s = Shelf<T>{};
        s->ns = me->ipc_ns;
        s->next = first.next;
        first.next = s;
    }
    if (s->count >= most) return -28; // -ENOSPC
    // The next free place behind the one that was given away last: a number does not come back
    // soon. (Linux ipc_idr_alloc())
    uint32_t range = s->count * 3 / 2, place = static_cast<uint32_t>(s->last + 1);
    range = range < 64 ? 64 : range > kPlaces ? kPlaces : range;
    const auto look = [&](uint32_t from) {
        while (from < range && from < s->room && s->at[from] != nullptr) ++from;
        return from;
    };
    place = look(place);
    if (place >= range) place = look(0);
    if (place >= s->room) {
        uint32_t room = 64;
        while (room <= place) room *= 2;
        auto **const at = static_cast<T **>(dark_matter_alloc(room * sizeof(T *)));
        if (at == nullptr) return -12;
        for (uint32_t i = 0; i < room; ++i) at[i] = i < s->room ? s->at[i] : nullptr;
        dark_matter_free(s->at);
        s->at = at;
        s->room = room;
    }
    auto *const t = static_cast<T *>(dark_matter_alloc(sizeof(T) + more));
    if (t == nullptr) return -12;
    __builtin_memset(static_cast<void *>(t), 0, sizeof(T) + more); // (nobody is remembered in there yet)
    *t = T{};
    if (const int64_t no = fill(*t); no != 0) {
        dark_matter_free(t);
        return no;
    }
    if (static_cast<int32_t>(place) <= s->last) s->round = (s->round + 1) % 0xffff;
    s->last = static_cast<int32_t>(place);
    s->over = false; // (somebody has come back to a namespace that was left)
    s->at[place] = t;
    ++s->count;
    if (s->top <= place) s->top = place + 1;
    t->on = s;
    t->card = Card{key, static_cast<int32_t>(s->round * kPlaces + place), flags & 0777u, me->euid, me->egid, me->euid, me->egid, seconds()};
    if (key != 0) {
        t->alike = *line_of(*s, key);
        *line_of(*s, key) = t;
    }
    return t->card.id;
}

// The last place that is taken, for those who go through them all (xxx_INFO).
template <typename T> int64_t last_place(const Shelf<T> *s) { return s != nullptr && s->top != 0 ? s->top - 1 : 0; }

struct Perm { // struct ipc64_perm
    int32_t key;
    uint32_t uid, gid, cuid, cgid, mode;
    uint16_t seq, pad;
    uint64_t unused[2];
};
static_assert(sizeof(Perm) == 48);
Perm perm_of(const Card &c, const Esper *me) {
    return {c.key, linux_id_seen(me, c.uid, false), linux_id_seen(me, c.gid, true), linux_id_seen(me, c.cuid, false),
            linux_id_seen(me, c.cgid, true), c.mode, static_cast<uint16_t>(c.id >> 15), 0, {}};
}
// IPC_SET. The ids are the caller's.
bool change(Card &c, const Perm &p, const Esper *me) {
    uint32_t uid = 0, gid = 0;
    if (!linux_id_meant(me, p.uid, false, &uid) || !linux_id_meant(me, p.gid, true, &gid)) return false;
    c.uid = uid;
    c.gid = gid;
    c.mode = (c.mode & ~0777u) | (p.mode & 0777u);
    c.changed = seconds();
    return true;
}

// ---- memory. The VM lock ---------------------------------------------------------------

constexpr uint32_t kDoomed = 01000, kLocked = 02000; // SHM_DEST, SHM_LOCKED in the mode

} // namespace
struct Segment {
    Card card;
    Shelf<Segment> *on = nullptr;
    Segment *alike = nullptr;
    Shahon *memory = nullptr;
    uint64_t size = 0;   // as it was asked for
    uint64_t mapped = 0; // how many mappings there are of it
    int32_t named = 0;   // the key it was made with; its memory is called by that also when nobody can find it any more
    int64_t came = 0, went = 0;
    Who maker, last;
};
namespace {
Shelf<Segment> g_segments;

void remove(Segment *s) {
    s->memory->segment = nullptr;
    shahon_drop(s->memory);
    clear_away(g_segments, s);
}
// It goes with its last mapping. Until then no key leads to it, but its number does.
void doom(Segment *s) {
    forget_key(s);
    s->card.mode |= kDoomed;
    if (s->mapped == 0) remove(s);
}

struct ShmStat { // struct shmid64_ds
    Perm perm;
    uint64_t size;
    int64_t came, went, changed;
    uint32_t maker, last;
    uint64_t mapped, unused[2];
};
static_assert(sizeof(ShmStat) == 112);

int64_t shmget(const Esper *me, int32_t key, uint64_t size, uint32_t flags) {
    Pr2Section vm;
    return get(g_segments, kShmMost, me, key, flags, 0,
               [&](const Segment &s) { return s.size < size; },
               [&]() -> int64_t {
                   if (size == 0 || size > kShmMax) return -22;
                   if ((flags & 04000u /*SHM_HUGETLB*/) != 0) return -12; // there are no large pages
                   return (size - 1) / kPage >= tree_diagram_total_pages() ? -12 : 0;
               },
               [&](Segment &s) -> int64_t {
                   Shahon *const memory = shahon_memory((size + kPage - 1) / kPage);
                   if (memory == nullptr) return -12;
                   memory->segment = &s;
                   s.memory = memory;
                   s.size = size;
                   s.named = key;
                   s.maker = who_now();
                   return 0;
               });
}

int64_t shmat(Esper *me, int32_t id, uint64_t addr, uint32_t flags) {
    constexpr uint32_t kReadOnly = 010000, kRound = 020000, kReplace = 040000, kExec = 0100000;
    const uint64_t at = addr & ~(kPage - 1);
    if (id < 0 || (at != addr && (flags & kRound) == 0) || (at == 0 && (flags & kReplace) != 0)) return -22;
    Pr2Section vm;
    const Segment *s = by_number(g_segments, me, id);
    if (s == nullptr) return -22;
    if (!may(me, s->card, 0444u | ((flags & kReadOnly) != 0 ? 0 : 0222u) | ((flags & kExec) != 0 ? 0111u : 0))) return -13;
    Vma what;
    what.kind = VmaKind::Shared;
    what.object = s->memory;
    what.prot = static_cast<uint8_t>(kVmaProtR | ((flags & kReadOnly) != 0 ? 0 : kVmaProtW) | ((flags & kExec) != 0 ? kVmaProtX : 0));
    if ((flags & kReadOnly) != 0) what.flags = kVmaNoWrite;
    const int64_t r = pr2_map(me, at, s->memory->pages * kPage,
                              at == 0 ? MapHow::anywhere : (flags & kReplace) != 0 ? MapHow::fixed : MapHow::keep, what);
    return r == -17 ? -22 : r;
}

int64_t shmctl(Esper *me, int32_t id, int32_t command, uint64_t to) {
    if (id < 0 || command < 0) return -22;
    if (command == kInfo || command == 14 /*SHM_INFO*/) {
        struct { int32_t used, pad; uint64_t all, present, swapped, tries, hits; } info = {};
        const uint64_t limits[9] = {kShmMax, 1, kShmMost, kShmMost, kShmMax, 0, 0, 0, 0};
        int64_t last = 0;
        {
            Pr2Section vm;
            const Shelf<Segment> *const shelf = shelf_of(g_segments, me->ipc_ns);
            last = last_place(shelf);
            if (shelf != nullptr) info.used = static_cast<int32_t>(shelf->count);
            for (const Segment *s = next_on(shelf, 0); s != nullptr && command != kInfo; s = next_on(shelf, place_of(s->card) + 1)) {
                info.all += s->memory->pages;
                info.present += s->memory->present;
            }
        }
        const bool there = command == kInfo ? pr2_copy_to_user(me, to, limits, sizeof limits) : pr2_copy_to_user(me, to, &info, sizeof info);
        return there ? last : -14;
    }
    if (command == kStat || command == 13 /*SHM_STAT*/ || command == 15 /*SHM_STAT_ANY*/) {
        ShmStat stat = {};
        int64_t r = 0;
        {
            Pr2Section vm;
            const Segment *s = by_number(g_segments, me, id, command != kStat);
            if (s == nullptr) return -22;
            if (command != 15 && !may(me, s->card, 0444)) return -13;
            stat = {perm_of(s->card, me), s->size, s->came, s->went, s->card.changed, s->maker.seen(me), s->last.seen(me), s->mapped, {}};
            if (command != kStat) r = s->card.id;
        }
        return pr2_copy_to_user(me, to, &stat, sizeof stat) ? r : -14;
    }
    ShmStat wish = {};
    if (command == kSet && !pr2_copy_from_user(me, to, &wish, sizeof wish)) return -14;
    if (command != kSet && command != kRemove && command != 11 /*SHM_LOCK*/ && command != 12 /*SHM_UNLOCK*/) return -22;
    Pr2Section vm;
    Segment *s = by_number(g_segments, me, id);
    if (s == nullptr) return -22;
    if (command == 11 || command == 12) {
        // (There is nowhere else that memory could go to: it is only noted.)
        if (!has(me, kCapIpcLock)) {
            const uint64_t limit = me->group->rlimits[8 /*RLIMIT_MEMLOCK*/].cur;
            if (me->euid != s->card.uid && me->euid != s->card.cuid) return -1;
            if (command == 11 && limit == 0) return -1;
            if (command == 11 && (s->card.mode & kLocked) == 0 && s->memory->pages * kPage > limit) return -12;
        }
        if (command == 11) s->card.mode |= kLocked;
        else s->card.mode &= ~kLocked;
        return 0;
    }
    if (!rules(me, s->card)) return -1;
    if (command == kSet) return change(s->card, wish.perm, me) ? 0 : -22;
    doom(s);
    return 0;
}

// ---- semaphores and messages. g_outside ------------------------------------------------

AntiSkill g_outside;
struct Outside {
    uint64_t flags;
    Outside() : flags(anti_skill_lock_irqsave(g_outside)) {}
    ~Outside() { leave(); }
    Outside(const Outside &) = delete;
    void leave() {
        if (in) anti_skill_unlock_irqrestore(g_outside, flags);
        in = false;
    }
    bool in = true;
};

struct Sem {
    int32_t value;
    Who last; // who changed it last, or waited for its zero
};
struct Link;
struct UndoSet;
struct Line { // those who wait, in the order in which they came
    Link *first = nullptr, *last = nullptr;
};
struct SemSet {
    Card card;
    Shelf<SemSet> *on = nullptr;
    SemSet *alike = nullptr;
    uint32_t count = 0;
    int64_t used = 0;
    Line waiting;
    UndoSet *undo = nullptr; // what is to be undone to it
    Sem *sems() { return reinterpret_cast<Sem *>(this + 1); }
    const Sem *sems() const { return reinterpret_cast<const Sem *>(this + 1); }
};
struct SemOp { // struct sembuf
    uint16_t of;
    int16_t by, flags;
};
constexpr int16_t kUndo = 010000;

// What semop() is to take back when the last of those who share this has ended: for each
// semaphore of a set the sum of what was done to it, the other way round.
struct UndoSet {
    UndoSet *next, **here;     // of the same tasks
    UndoSet *beside, **there;  // for the same set
    SemSet *set;
    int16_t *by() { return reinterpret_cast<int16_t *>(this + 1); }
    void take_off() {
        if ((*here = next) != nullptr) next->here = here;
        if ((*there = beside) != nullptr) beside->there = there;
    }
};
struct Undo {
    uint32_t tasks = 1;
    UndoSet *first = nullptr;
};

struct Message {
    Message *next;
    int64_t type;
    uint64_t size;
    char *text() { return reinterpret_cast<char *>(this + 1); }
};
struct Queue {
    Card card;
    Shelf<Queue> *on = nullptr;
    Queue *alike = nullptr;
    uint64_t bytes = 0, count = 0, room = kMsgRoom;
    int64_t sent = 0, taken = 0;
    Who sender, taker;
    Message *first = nullptr, *last = nullptr;
    Line senders, takers;
};

Shelf<SemSet> g_sets;
Shelf<Queue> g_queues;

// What a sleeping task waits for.
enum class Which : uint8_t { any, same, other, upto };
struct Link {
    Line *in = nullptr; // where it waits
    int slot = -1;      // who does
    Link *next = nullptr, *prev = nullptr;
    bool used = false;
    bool over = false; // it is decided, and nobody but its owner looks at the rest any more
    bool alters = false;
    Which which = Which::any;
    int64_t result = 0;
    Who who;
    // semop(): the operations, and the one that cannot be done yet
    SemOp *ops = nullptr;
    uint32_t count = 0, stuck = 0;
    UndoSet *undo = nullptr;
    // msgsnd(): the message. msgrcv(): what kind it is to be and how much there is room for,
    // and then the message
    Message *message = nullptr;
    int64_t type = 0;
    uint64_t room = 0;
};

} // namespace
// Esper::cord. A task has one from the first time on that it waits here, or has something to be undone.
struct Cord {
    uint32_t slot = 0;    // whose it is
    Undo *undo = nullptr; // nullptr: there is nothing to undo
    Link link;
};
namespace {

constexpr int64_t kAfresh = -1000; // (a result: begin again)

// nullptr: there is no memory for it.
Cord *cord_of(Esper &e) {
    if (e.cord == nullptr) {
        auto *const c = static_cast<Cord *>(dark_matter_alloc(sizeof(Cord)));
        if (c == nullptr) return nullptr;
        __builtin_memset(static_cast<void *>(c), 0, sizeof(Cord)); // (nobody is remembered in there yet)
        *c = Cord{};
        c->slot = e.slot;
        e.cord = c;
    }
    return e.cord;
}
bool is_over(int slot) { return __atomic_load_n(&esper_at(static_cast<uint32_t>(slot))->cord->link.over, __ATOMIC_ACQUIRE); }

void join(Line &line, Link &l) {
    l.used = true;
    l.in = &line;
    l.prev = line.last;
    (line.last != nullptr ? line.last->next : line.first) = &l;
    line.last = &l;
}
void leave(Link &l) {
    if (l.in == nullptr) return;
    (l.prev != nullptr ? l.prev->next : l.in->first) = l.next;
    (l.next != nullptr ? l.next->prev : l.in->last) = l.prev;
    l.in = nullptr;
    l.next = l.prev = nullptr;
}
// It is decided for whoever waits there. (g_esper_lock comes behind g_outside.)
void end(Link &l, int64_t result) {
    leave(l);
    l.result = result;
    l.undo = nullptr;
    const int slot = l.slot; // (its owner may take it away as soon as it says that it is over)
    __atomic_store_n(&l.over, true, __ATOMIC_RELEASE);
    (void)item_ring(Thing::link, slot, kHearIn);
}

// Takes the link out. The memory in it is the caller's, who lets go of it without the lock.
Link unlink(Cord &c) {
    leave(c.link);
    const Link was = c.link;
    c.link = Link{};
    return was;
}
void drop(const Link &l) {
    dark_matter_free(l.ops);
    dark_matter_free(l.message);
}

// Has this call left a link behind, and goes on from there?
bool goes_on(const Esper &me) { return me.svc.begun && me.cord != nullptr && me.cord->link.used; }

// Sleeps until the link of this task is decided; `was` is what it says then, and it is gone. That is also
// so when the time is up (svc.until), or the call is called away.
// false: the task sleeps, and will make the call again, or it has ended: `frame` is not to be touched.
// (`was` is empty when it is called: who sleeps does not come back here, and what is on the stack is lost.)
bool wait(int slot, Esper *me, uint64_t *frame, Link *was) {
    Cord &cord = *me->cord;
    for (;;) {
        const uint64_t until = me->svc.until;
        const bool late = until != 0 && counter() >= until;
        const bool away = !late && called_away(*me);
        if (late || away || is_over(slot)) {
            bool over;
            {
                Outside o;
                over = cord.link.over;
                *was = unlink(cord);
            }
            if (over) return true;
            drop(*was);
            *was = Link{};
            was->result = late ? -11 /*-EAGAIN*/ : call_cut_short(*me, frame);
            return true;
        }
        if (ipc_park_unless_ready(slot, rest_for(Thing::link, slot, kHearIn), frame, is_over)) return false;
    }
}

// ---- semaphores ----

// Does them all, or none: 0, 1 (*stuck cannot be done yet), or an errno.
int64_t operate(SemSet &s, const SemOp *ops, uint32_t count, UndoSet *undo, const Who &who, uint32_t *stuck) {
    int64_t r = 0;
    uint32_t i = 0;
    for (; i < count; ++i) {
        const SemOp &op = ops[i];
        Sem &sem = s.sems()[op.of];
        const int32_t value = sem.value + op.by;
        if (op.by == 0 ? sem.value != 0 : value < 0) {
            *stuck = i;
            r = (op.flags & static_cast<int16_t>(kNoWait)) != 0 ? -11 : 1;
            break;
        }
        if (value > static_cast<int32_t>(kSemMax)) r = -34; // -ERANGE
        if (r == 0 && (op.flags & kUndo) != 0) {
            const int32_t back = undo->by()[op.of] - op.by;
            if (back < -32768 || back > 32767) r = -34;
            else undo->by()[op.of] = static_cast<int16_t>(back);
        }
        if (r != 0) break;
        sem.value = value;
    }
    if (r == 0) {
        for (uint32_t k = 0; k < count; ++k) s.sems()[ops[k].of].last = who;
        s.used = seconds();
        return 0;
    }
    while (i-- > 0) {
        s.sems()[ops[i].of].value -= ops[i].by;
        if ((ops[i].flags & kUndo) != 0) undo->by()[ops[i].of] = static_cast<int16_t>(undo->by()[ops[i].of] + ops[i].by);
    }
    return r;
}

// Something has changed in the set: whoever can go on now does, those first who only wait
// for a zero.
void go_on(SemSet &s) {
    for (bool again = true; again;) {
        again = false;
        for (int alters = 0; alters < 2 && !again; ++alters) {
            for (Link *l = s.waiting.first, *next; l != nullptr; l = next) {
                next = l->next;
                if (l->alters != (alters != 0)) continue;
                const int64_t r = operate(s, l->ops, l->count, l->undo, l->who, &l->stuck);
                if (r > 0) continue;
                end(*l, r);
                again = r == 0 && l->alters;
                if (again) break;
            }
        }
    }
}

// What those of this task have to undo. nullptr: there is no memory for it.
Undo *undo_of(Esper &e) {
    Cord *const c = cord_of(e);
    if (c != nullptr && c->undo == nullptr) {
        auto *const u = static_cast<Undo *>(dark_matter_alloc(sizeof(Undo)));
        if (u != nullptr) *u = Undo{};
        c->undo = u;
    }
    return c != nullptr ? c->undo : nullptr;
}
// Where the caller's undoing for this set is noted. nullptr: there is no memory for it.
UndoSet *undo_for(Esper &e, SemSet &s) {
    Undo *const u = undo_of(e);
    if (u == nullptr) return nullptr;
    for (UndoSet *p = u->first; p != nullptr; p = p->next)
        if (p->set == &s) return p;
    const uint64_t size = sizeof(UndoSet) + s.count * sizeof(int16_t);
    auto *const p = static_cast<UndoSet *>(dark_matter_alloc(size));
    if (p == nullptr) return nullptr;
    __builtin_memset(p, 0, size);
    p->set = &s;
    p->here = &u->first;
    if ((p->next = u->first) != nullptr) p->next->here = &p->next;
    p->there = &s.undo;
    if ((p->beside = s.undo) != nullptr) p->beside->there = &p->beside;
    return u->first = s.undo = p;
}
// Nothing is to be undone to it any more: SETVAL and SETALL (`of` -1: to none of them).
void undo_nothing(SemSet &s, int32_t of) {
    for (UndoSet *p = s.undo; p != nullptr; p = p->beside)
        for (uint32_t i = of < 0 ? 0 : static_cast<uint32_t>(of), n = of < 0 ? s.count : i + 1; i < n; ++i) p->by()[i] = 0;
}
// To one of the sets. false: there is none left.
bool undo_one(Undo &u, const Who &who) {
    UndoSet *const p = u.first;
    if (p == nullptr) return false;
    SemSet &s = *p->set;
    for (uint32_t i = 0; i < s.count; ++i) {
        if (p->by()[i] == 0) continue;
        const int32_t value = s.sems()[i].value + p->by()[i];
        s.sems()[i] = Sem{value < 0 ? 0 : value > static_cast<int32_t>(kSemMax) ? static_cast<int32_t>(kSemMax) : value, who};
    }
    s.used = seconds();
    p->take_off();
    dark_matter_free(p);
    go_on(s);
    return true;
}

void remove(SemSet *s) {
    while (s->waiting.first != nullptr) end(*s->waiting.first, -43); // -EIDRM
    while (UndoSet *const p = s->undo) {
        p->take_off();
        dark_matter_free(p);
    }
    for (uint32_t i = 0; i < s->count; ++i) s->sems()[i].~Sem();
    clear_away(g_sets, s);
}

int64_t semget(const Esper *me, int32_t key, int32_t count, uint32_t flags) {
    if (count < 0 || count > static_cast<int32_t>(kSemPerSet)) return -22;
    Outside o;
    return get(g_sets, kSemMost, me, key, flags, static_cast<uint64_t>(count) * sizeof(Sem),
               [&](const SemSet &s) { return s.count < static_cast<uint32_t>(count); },
               [&]() -> int64_t { return count == 0 ? -22 : 0; },
               [&](SemSet &s) -> int64_t {
                   s.count = static_cast<uint32_t>(count); // (each is 0, and nobody has changed it)
                   return 0;
               });
}

void semop(int slot, Esper *me, uint64_t *frame, bool timed) {
    Link was;
    if (!goes_on(*me)) {
        SemOp ops[kSemPerCall];
        const auto answer = [&](int64_t r) { frame[0] = static_cast<uint64_t>(r); };
        const int32_t id = static_cast<int32_t>(frame[0]);
        const uint32_t count = static_cast<uint32_t>(frame[2]);
        const bool limit = timed && frame[3] != 0;
        int64_t time[2] = {};
        if (limit && !pr2_copy_from_user(me, frame[3], time, sizeof time)) return answer(-14);
        if (count > kSemPerCall) return answer(-7); // -E2BIG
        if (count != 0 && !pr2_copy_from_user(me, frame[1], ops, count * sizeof(SemOp))) return answer(-14);
        if (count == 0 || id < 0 || (limit && (time[0] < 0 || time[1] < 0 || time[1] >= 1000000000))) return answer(-22);
        bool alters = false, undoes = false;
        uint32_t highest = 0;
        for (uint32_t i = 0; i < count; ++i) {
            alters = alters || ops[i].by != 0;
            undoes = undoes || (ops[i].flags & kUndo) != 0;
            if (ops[i].of > highest) highest = ops[i].of;
        }
        int64_t r = 0;
        {
            Outside o;
            SemSet *s = by_number(g_sets, me, id);
            UndoSet *undo = s != nullptr && undoes ? undo_for(*me, *s) : nullptr;
            uint32_t stuck = 0;
            if (s == nullptr) r = -22;
            else if (undoes && undo == nullptr) r = -12;
            else if (highest >= s->count) r = -27; // -EFBIG
            else if (!may(me, s->card, alters ? 0222u : 0444u)) r = -13;
            else r = operate(*s, ops, count, undo, Who(me), &stuck);
            if (r == 0 && alters) go_on(*s);
            if (r > 0) {
                auto *kept = static_cast<SemOp *>(dark_matter_alloc(count * sizeof(SemOp)));
                Cord *const cord = cord_of(*me);
                if (kept == nullptr || cord == nullptr) {
                    dark_matter_free(kept);
                    r = -12;
                } else {
                    copy(kept, ops, count * sizeof(SemOp));
                    Link &l = cord->link;
                    l = Link{};
                    l.slot = slot;
                    l.alters = alters;
                    // (0 would be no limit at all.)
                    me->svc.until = !limit ? 0 : linux_relative_counter_deadline(counter(), static_cast<uint64_t>(time[0]), static_cast<uint64_t>(time[1])) | 1u;
                    l.who = Who(me);
                    l.ops = kept;
                    l.count = count;
                    l.stuck = stuck;
                    l.undo = undo;
                    join(s->waiting, l);
                }
            }
        }
        if (r <= 0) return answer(r);
    }
    if (!wait(slot, me, frame, &was)) return;
    drop(was);
    frame[0] = static_cast<uint64_t>(was.result);
}

struct SemStat { // struct semid64_ds
    Perm perm;
    int64_t used, changed;
    uint64_t count, unused[2];
};
static_assert(sizeof(SemStat) == 88);

int64_t semctl(Esper *me, int32_t id, int32_t of, int32_t command, uint64_t arg) {
    if (id < 0) return -22;
    enum { getpid = 11, getval, getall, getncnt, getzcnt, setval, setall, sem_stat, sem_info, sem_stat_any };
    int64_t r = 0;
    switch (command) {
    case kInfo:
    case sem_info: {
        int32_t info[10] = {kSemMost * kSemPerSet, kSemMost, kSemMost * kSemPerSet, kSemMost * kSemPerSet, kSemPerSet, kSemPerCall, kSemPerCall, 20, kSemMax, kSemMax};
        {
            Outside o;
            const Shelf<SemSet> *const shelf = shelf_of(g_sets, me->ipc_ns);
            r = last_place(shelf);
            if (command == sem_info) {
                info[7] = shelf != nullptr ? static_cast<int32_t>(shelf->count) : 0;
                info[9] = 0;
                for (const SemSet *s = next_on(shelf, 0); s != nullptr; s = next_on(shelf, place_of(s->card) + 1)) info[9] += static_cast<int32_t>(s->count);
            }
        }
        return pr2_copy_to_user(me, arg, info, sizeof info) ? r : -14;
    }
    case kStat:
    case sem_stat:
    case sem_stat_any: {
        SemStat stat = {};
        {
            Outside o;
            const SemSet *s = by_number(g_sets, me, id, command != kStat);
            if (s == nullptr) return -22;
            if (command != sem_stat_any && !may(me, s->card, 0444)) return -13;
            stat = {perm_of(s->card, me), s->used, s->card.changed, s->count, {}};
            if (command != kStat) r = s->card.id;
        }
        return pr2_copy_to_user(me, arg, &stat, sizeof stat) ? r : -14;
    }
    case getall:
    case setall: {
        // (The values go over a block of our own: nobody's memory is touched under the lock.)
        uint32_t count = 0;
        {
            Outside o;
            const SemSet *s = by_number(g_sets, me, id);
            if (s == nullptr) return -22;
            if (!may(me, s->card, command == setall ? 0222u : 0444u)) return -13;
            count = s->count;
        }
        auto *values = static_cast<uint16_t *>(dark_matter_alloc(count * sizeof(uint16_t)));
        if (values == nullptr) return -12;
        if (command == setall) {
            if (!pr2_copy_from_user(me, arg, values, count * sizeof(uint16_t))) r = -14;
            for (uint32_t i = 0; r == 0 && i < count; ++i)
                if (values[i] > kSemMax) r = -34;
        }
        if (r == 0) {
            Outside o;
            SemSet *s = by_number(g_sets, me, id);
            if (s == nullptr) r = -43;
            for (uint32_t i = 0; s != nullptr && i < count; ++i) {
                if (command == getall) values[i] = static_cast<uint16_t>(s->sems()[i].value);
                else s->sems()[i] = Sem{values[i], Who(me)};
            }
            if (s != nullptr && command == setall) {
                undo_nothing(*s, -1);
                s->card.changed = seconds();
                go_on(*s);
            }
        }
        if (r == 0 && command == getall && !pr2_copy_to_user(me, arg, values, count * sizeof(uint16_t))) r = -14;
        dark_matter_free(values);
        return r;
    }
    case setval: {
        const int32_t value = static_cast<int32_t>(arg);
        if (value < 0 || value > static_cast<int32_t>(kSemMax)) return -34;
        Outside o;
        SemSet *s = by_number(g_sets, me, id);
        if (s == nullptr || of < 0 || static_cast<uint32_t>(of) >= s->count) return -22;
        if (!may(me, s->card, 0222)) return -13;
        undo_nothing(*s, of);
        s->sems()[of] = Sem{value, Who(me)};
        s->card.changed = seconds();
        go_on(*s);
        return 0;
    }
    case getval:
    case getpid:
    case getncnt:
    case getzcnt: {
        Outside o;
        const SemSet *s = by_number(g_sets, me, id);
        if (s == nullptr) return -22;
        if (!may(me, s->card, 0444)) return -13;
        if (of < 0 || static_cast<uint32_t>(of) >= s->count) return -22;
        if (command == getval) return s->sems()[of].value;
        if (command == getpid) return s->sems()[of].last.seen(me);
        // How many wait for it to grow, or to become zero: each for the operation only that
        // it cannot do.
        for (const Link *l = s->waiting.first; l != nullptr; l = l->next) {
            const SemOp &op = l->ops[l->stuck];
            if (op.of == of && (command == getzcnt ? op.by == 0 : op.by < 0)) ++r;
        }
        return r;
    }
    case kSet:
    case kRemove: {
        SemStat wish = {};
        if (command == kSet && !pr2_copy_from_user(me, arg, &wish, sizeof wish)) return -14;
        Outside o;
        SemSet *s = by_number(g_sets, me, id);
        if (s == nullptr) return -22;
        if (!rules(me, s->card)) return -1;
        if (command == kSet) return change(s->card, wish.perm, me) ? 0 : -22;
        remove(s);
        return 0;
    }
    default:
        return -22;
    }
}

// ---- messages ----

bool wants(const Link &l, const Message &m) {
    switch (l.which) {
    case Which::any: return true;
    case Which::same: return m.type == l.type;
    case Which::other: return m.type != l.type;
    default: return m.type <= l.type;
    }
}
// Takes the message out of the queue that `l` wants, if it is there and there is room for it:
// -E2BIG, and it stays. 0 and no message: there is none.
int64_t take(Queue &q, const Link &l, Message **got) {
    Message **at = nullptr;
    for (Message **p = &q.first; *p != nullptr; p = &(*p)->next) {
        // (Of all up to a type the one with the lowest, and of those the first.)
        if (!wants(l, **p) || (at != nullptr && (*p)->type >= (*at)->type)) continue;
        at = p;
        if (l.which != Which::upto) break;
    }
    if (at == nullptr) return 0;
    Message *m = *at;
    if (m->size > l.room) return -7;
    *at = m->next;
    if (q.last == m) {
        q.last = nullptr;
        for (Message *p = q.first; p != nullptr; p = p->next) q.last = p;
    }
    --q.count;
    q.bytes -= m->size;
    q.taken = seconds();
    q.taker = l.who;
    *got = m;
    return 0;
}
bool fits(const Queue &q, uint64_t size) { return q.bytes + size <= q.room && q.count + 1 <= q.room; }
// A message comes in: to the first one who waits for it, or into the queue.
void put(Queue &q, Message *m, const Who &who) {
    q.sender = who;
    q.sent = seconds();
    for (Link *l = q.takers.first, *next; l != nullptr; l = next) {
        next = l->next;
        if (!wants(*l, *m)) continue;
        if (m->size > l->room) {
            end(*l, -7);
            continue;
        }
        q.taken = q.sent;
        q.taker = l->who;
        l->message = m;
        end(*l, 0);
        return;
    }
    m->next = nullptr;
    (q.last != nullptr ? q.last->next : q.first) = m;
    q.last = m;
    ++q.count;
    q.bytes += m->size;
}
// There is more room in it: whoever waits with a message that fits now gets rid of it.
void let_in(Queue &q) {
    for (Link *l = q.senders.first, *next; l != nullptr; l = next) {
        next = l->next;
        if (!fits(q, l->message->size)) continue;
        Message *m = l->message;
        l->message = nullptr;
        put(q, m, l->who);
        end(*l, 0);
    }
}

// Whoever waits begins again: they may no longer be allowed to, or there is more room.
void afresh(Queue &q, int64_t result) {
    while (q.senders.first != nullptr) end(*q.senders.first, result);
    while (q.takers.first != nullptr) end(*q.takers.first, result);
}
void remove(Queue *q) {
    afresh(*q, -43); // -EIDRM
    while (Message *m = q->first) {
        q->first = m->next;
        dark_matter_free(m);
    }
    clear_away(g_queues, q);
}

int64_t msgget(const Esper *me, int32_t key, uint32_t flags) {
    Outside o;
    return get(g_queues, kMsgMost, me, key, flags, 0, [](const Queue &) { return false; }, []() -> int64_t { return 0; }, [](Queue &) -> int64_t { return 0; });
}

void msgsnd(int slot, Esper *me, uint64_t *frame) {
    const auto answer = [&](int64_t r) { frame[0] = static_cast<uint64_t>(r); };
    for (;;) {
        Link was;
        if (!goes_on(*me)) {
            const int32_t id = static_cast<int32_t>(frame[0]);
            const uint64_t size = frame[2];
            int64_t type = 0;
            if (!pr2_copy_from_user(me, frame[1], &type, sizeof type)) return answer(-14);
            if (size > kMsgMax || id < 0 || type < 1) return answer(-22);
            auto *m = static_cast<Message *>(dark_matter_alloc(sizeof(Message) + size));
            if (m == nullptr) return answer(-12);
            *m = Message{nullptr, type, size};
            if (size != 0 && !pr2_copy_from_user(me, frame[1] + 8, m->text(), size)) {
                dark_matter_free(m);
                return answer(-14);
            }
            int64_t r = 0;
            {
                Outside o;
                Queue *q = by_number(g_queues, me, id);
                if (q == nullptr) r = -22;
                else if (!may(me, q->card, 0222)) r = -13;
                else if (fits(*q, size)) put(*q, m, Who(me));
                else if ((frame[3] & kNoWait) != 0) r = -11;
                else if (cord_of(*me) == nullptr) r = -12;
                else {
                    Link &l = me->cord->link;
                    l = Link{};
                    l.slot = slot;
                    l.who = Who(me);
                    l.message = m;
                    join(q->senders, l);
                    r = 1;
                }
            }
            if (r < 0) dark_matter_free(m);
            if (r <= 0) return answer(r);
        }
        if (!wait(slot, me, frame, &was)) return;
        drop(was);
        if (was.result != kAfresh) return answer(was.result);
    }
}

void msgrcv(int slot, Esper *me, uint64_t *frame) {
    const auto answer = [&](int64_t r) { frame[0] = static_cast<uint64_t>(r); };
    constexpr uint32_t kCut = 010000, kExcept = 020000, kCopy = 040000; // MSG_NOERROR, MSG_EXCEPT, MSG_COPY
    for (;;) {
        Link l;
        if (!goes_on(*me)) {
            const uint32_t flags = static_cast<uint32_t>(frame[4]);
            const int64_t type = static_cast<int64_t>(frame[3]);
            const int32_t id = static_cast<int32_t>(frame[0]);
            if (id < 0 || static_cast<int64_t>(frame[2]) < 0) return answer(-22);
            if ((flags & kCopy) != 0) return answer((flags & kExcept) != 0 || (flags & kNoWait) == 0 ? -22 : -38); // (-ENOSYS: it is for checkpoints)
            l.which = type == 0 ? Which::any : type < 0 ? Which::upto : (flags & kExcept) != 0 ? Which::other : Which::same;
            l.type = type >= 0 ? type : type == INT64_MIN ? INT64_MAX : -type;
            l.room = (flags & kCut) != 0 ? ~0ull : frame[2];
            l.slot = slot;
            l.who = Who(me);
            int64_t r = 0;
            {
                Outside o;
                Queue *q = by_number(g_queues, me, id);
                if (q == nullptr) r = -22;
                else if (!may(me, q->card, 0444)) r = -13;
                else r = take(*q, l, &l.message);
                if (r == 0 && l.message != nullptr) let_in(*q);
                else if (r == 0 && (flags & kNoWait) != 0) r = -42; // -ENOMSG
                else if (r == 0 && cord_of(*me) == nullptr) r = -12;
                else if (r == 0) {
                    me->cord->link = l;
                    join(q->takers, me->cord->link);
                    l = Link{};
                    r = 1;
                }
            }
            if (r < 0) return answer(r);
            if (r > 0 && !wait(slot, me, frame, &l)) return;
        } else if (!wait(slot, me, frame, &l)) {
            return;
        }
        if (l.result == kAfresh) continue;
        if (l.message == nullptr) return answer(l.result);
        // It is out of the queue, and lost if it cannot be stored.
        Message *m = l.message;
        const uint64_t n = m->size < frame[2] ? m->size : frame[2];
        const bool there = pr2_copy_to_user(me, frame[1], &m->type, sizeof m->type) &&
                           (n == 0 || pr2_copy_to_user(me, frame[1] + 8, m->text(), n));
        dark_matter_free(m);
        return answer(there ? static_cast<int64_t>(n) : -14);
    }
}

struct MsgStat { // struct msqid64_ds
    Perm perm;
    int64_t sent, taken, changed;
    uint64_t bytes, count, room;
    uint32_t sender, taker;
    uint64_t unused[2];
};
static_assert(sizeof(MsgStat) == 120);

int64_t msgctl(Esper *me, int32_t id, int32_t command, uint64_t to) {
    if (id < 0 || command < 0) return -22;
    if (command == kInfo || command == 12 /*MSG_INFO*/) {
        struct { int32_t pool, map, max, room, objects, segment, headers; uint16_t segments, pad; } info = {
            kMsgMost * kMsgRoom / 1024, kMsgRoom, kMsgMax, kMsgRoom, kMsgMost, 16, kMsgRoom, 0xffff, 0};
        static_assert(sizeof info == 32);
        int64_t last = 0;
        {
            Outside o;
            const Shelf<Queue> *const shelf = shelf_of(g_queues, me->ipc_ns);
            last = last_place(shelf);
            if (command != kInfo) {
                info.pool = shelf != nullptr ? static_cast<int32_t>(shelf->count) : 0;
                info.map = info.headers = 0;
                for (const Queue *q = next_on(shelf, 0); q != nullptr; q = next_on(shelf, place_of(q->card) + 1)) {
                    info.map += static_cast<int32_t>(q->count);
                    info.headers += static_cast<int32_t>(q->bytes);
                }
            }
        }
        return pr2_copy_to_user(me, to, &info, sizeof info) ? last : -14;
    }
    if (command == kStat || command == 11 /*MSG_STAT*/ || command == 13 /*MSG_STAT_ANY*/) {
        MsgStat stat = {};
        int64_t r = 0;
        {
            Outside o;
            const Queue *q = by_number(g_queues, me, id, command != kStat);
            if (q == nullptr) return -22;
            if (command != 13 && !may(me, q->card, 0444)) return -13;
            stat = {perm_of(q->card, me), q->sent, q->taken, q->card.changed, q->bytes, q->count, q->room, q->sender.seen(me), q->taker.seen(me), {}};
            if (command != kStat) r = q->card.id;
        }
        return pr2_copy_to_user(me, to, &stat, sizeof stat) ? r : -14;
    }
    if (command != kSet && command != kRemove) return -22;
    MsgStat wish = {};
    if (command == kSet && !pr2_copy_from_user(me, to, &wish, sizeof wish)) return -14;
    Outside o;
    Queue *q = by_number(g_queues, me, id);
    if (q == nullptr) return -22;
    if (!rules(me, q->card)) return -1;
    if (command == kRemove) {
        remove(q);
        return 0;
    }
    if (wish.room > kMsgRoom && !has(me, kCapSysResource)) return -1;
    if (!change(q->card, wish.perm, me)) return -22;
    q->room = wish.room;
    afresh(*q, kAfresh);
    return 0;
}

// Nobody is left in namespace `ns`: what is on its shelf goes, one thing at a time under the lock.
template <typename Lock, typename T, typename Go> void leave_behind(Shelf<T> &first, int32_t ns, Go go) {
    for (uint32_t from = 0;;) {
        Lock lock;
        Shelf<T> *const s = shelf_of(first, ns);
        if (s == nullptr) return;
        T *const t = next_on(s, from);
        if (t == nullptr) {
            s->over = true;
            if (s->count == 0) put_away(first, s);
            return;
        }
        from = place_of(t->card) + 1;
        go(t);
    }
}

} // namespace

// ---- for the others ------------------------------------------------------------------

void exterior_shm(Esper *me, uint64_t *frame) {
    const int32_t first = static_cast<int32_t>(frame[0]);
    int64_t r = -38;
    switch (frame[8]) {
    case 194: r = shmget(me, first, frame[1], static_cast<uint32_t>(frame[2])); break;
    case 195: r = shmctl(me, first, static_cast<int32_t>(frame[1]), frame[2]); break;
    case 196: r = shmat(me, first, frame[1], static_cast<uint32_t>(frame[2])); break;
    case 197: r = (frame[0] & (kPage - 1)) != 0 ? -22 : pr2_shm_unmap(me, frame[0]); break;
    }
    frame[0] = static_cast<uint64_t>(r);
}

void exterior_ipc(int slot, Esper *me, uint64_t *frame) {
    const int32_t first = static_cast<int32_t>(frame[0]), second = static_cast<int32_t>(frame[1]), third = static_cast<int32_t>(frame[2]);
    int64_t r = -38;
    switch (frame[8]) {
    case 186: r = msgget(me, first, static_cast<uint32_t>(second)); break;
    case 187: r = msgctl(me, first, second, frame[2]); break;
    case 188: return msgrcv(slot, me, frame);
    case 189: return msgsnd(slot, me, frame);
    case 190: r = semget(me, first, second, static_cast<uint32_t>(third)); break;
    case 191: r = semctl(me, first, second, third, frame[3]); break;
    case 192: return semop(slot, me, frame, true);
    case 193: return semop(slot, me, frame, false);
    }
    frame[0] = static_cast<uint64_t>(r);
}

void exterior_mapped(const Shahon *memory, int by) {
    Segment &s = *memory->segment;
    s.last = who_now();
    if (by > 0) {
        ++s.mapped;
        s.came = seconds();
        return;
    }
    s.went = seconds();
    if (--s.mapped == 0 && (s.card.mode & kDoomed) != 0) remove(&s); // (the mapping still has its reference)
}

void exterior_known(const Shahon *memory, int32_t *key, int32_t *id) {
    *key = memory->segment->named;
    *id = memory->segment->card.id;
}

void exterior_for(const Esper *who) {
    const uint32_t cpu = arch::this_cpu_id();
    g_for[cpu] = Who(who);
}

bool exterior_cloned(Esper &child, Esper &parent, bool share) {
    if (!share) return true;
    Outside o;
    Undo *const u = undo_of(parent);
    if (u == nullptr || cord_of(child) == nullptr) return false;
    ++u->tasks;
    child.cord->undo = u;
    return true;
}

void exterior_gone(Esper &e) {
    // (Nobody else gives it one, or takes it away. It does not run any more, or it is the caller.)
    Cord *const c = e.cord;
    if (c == nullptr) return;
    e.cord = nullptr;
    Link was;
    Undo *u;
    {
        Outside o;
        was = unlink(*c);
        u = c->undo;
        if (u != nullptr && --u->tasks != 0) u = nullptr;
    }
    drop(was);
    dark_matter_free(c);
    if (u == nullptr) return;
    const Who who(&e);
    for (bool more = true; more;) {
        Outside o;
        more = undo_one(*u, who);
    }
    dark_matter_free(u);
}

void exterior_left(int ns) {
    if (ns == 0) return;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const bool there = esper_any_locked([ns](const Esper &e) { return e.ipc_ns == ns; });
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (there) return;
    leave_behind<Pr2Section>(g_segments, ns, doom);
    leave_behind<Outside>(g_sets, ns, [](SemSet *s) { remove(s); });
    leave_behind<Outside>(g_queues, ns, [](Queue *q) { remove(q); });
}

uint32_t exterior_live() {
    uint32_t n = 0;
    const auto count = [&n](const auto *shelf) { for (; shelf != nullptr; shelf = shelf->next) n += shelf->count; };
    {
        Pr2Section vm;
        count(&g_segments);
    }
    Outside o;
    count(&g_sets);
    count(&g_queues);
    return n;
}

void exterior_given_up(Esper &me) {
    if (me.cord == nullptr || !me.cord->link.used) return;
    Link was;
    {
        Outside o;
        was = unlink(*me.cord);
    }
    drop(was);
}

// One line of /proc/sysvipc.
struct Told {
    Card card;
    uint64_t v[3];
    int64_t t[3];
    uint32_t one, two;
};
// The first one from place `from` on. false: there is none.
static bool next_told(uint64_t kind, const Esper *me, int32_t ns, uint32_t from, Told *l) {
    if (kind == kExteriorShm) {
        Pr2Section vm;
        const Segment *const s = next_on(shelf_of(g_segments, ns), from);
        if (s != nullptr) *l = {s->card, {s->size, s->mapped, s->memory->present * kPage}, {s->came, s->went, s->card.changed}, s->maker.seen(me), s->last.seen(me)};
        return s != nullptr;
    }
    Outside o;
    if (kind == kExteriorSem) {
        const SemSet *const s = next_on(shelf_of(g_sets, ns), from);
        if (s != nullptr) *l = {s->card, {s->count, 0, 0}, {s->used, s->card.changed, 0}, 0, 0};
        return s != nullptr;
    }
    const Queue *const q = next_on(shelf_of(g_queues, ns), from);
    if (q != nullptr) *l = {q->card, {q->bytes, q->count, 0}, {q->sent, q->taken, q->card.changed}, q->sender.seen(me), q->taker.seen(me)};
    return q != nullptr;
}

int64_t exterior_tell(Report &r, const Asked &a) {
    const Esper *me = bank_reader();
    const int32_t ns = me != nullptr ? me->ipc_ns : 0;
    r.put(a.arg == kExteriorShm   ? "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n"
          : a.arg == kExteriorSem ? "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n"
                                  : "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n");
    // (Each is copied first: nothing is put together under a lock.)
    Told l;
    for (uint32_t from = 0; next_told(a.arg, me, ns, from, &l); from = place_of(l.card) + 1) {
        const Perm p = perm_of(l.card, me);
        r.say("%10d %10d  %4o ", p.key, l.card.id, p.mode);
        if (a.arg == kExteriorShm)
            r.say("%21lu %5u %5u  %5lu %5u %5u %5u %5u %10ld %10ld %10ld %21lu %21lu\n", l.v[0], l.one, l.two, l.v[1], p.uid, p.gid, p.cuid, p.cgid,
                  l.t[0], l.t[1], l.t[2], l.v[2], 0ul);
        else if (a.arg == kExteriorSem)
            r.say("%10lu %5u %5u %5u %5u %10ld %10ld\n", l.v[0], p.uid, p.gid, p.cuid, p.cgid, l.t[0], l.t[1]);
        else
            r.say(" %10lu %10lu %5u %5u %5u %5u %5u %5u %10ld %10ld %10ld\n", l.v[0], l.v[1], l.one, l.two, p.uid, p.gid, p.cuid, p.cgid, l.t[0], l.t[1], l.t[2]);
    }
    return 0;
}

} // namespace index
