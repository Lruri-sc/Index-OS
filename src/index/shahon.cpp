#include "index/shahon.hpp"

#include "arch/aarch64/cpu.hpp"
#include "index/anti_skill.hpp"
#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/perfect_memory.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/teleport.hpp"
#include "index/testament.hpp"
#include "index/tree_diagram.hpp"

namespace index {
namespace {

constexpr uint64_t kPageSize = 4096;
constexpr uint64_t kInPage = kPageSize - 1;
constexpr uint64_t kEnd = ~0ULL; // behind the last page of anything

uint64_t load(const uint64_t &entry) { return __atomic_load_n(&entry, __ATOMIC_ACQUIRE); }
void put(uint64_t &entry, uint64_t value) { __atomic_store_n(&entry, value, __ATOMIC_RELEASE); }
void mark(uint64_t *entry, uint64_t marks) { __atomic_fetch_or(entry, marks, __ATOMIC_ACQ_REL); }
void unmark(uint64_t *entry, uint64_t marks) { __atomic_fetch_and(entry, ~marks, __ATOMIC_ACQ_REL); }

uint8_t *bytes_at(uint64_t entry) { return reinterpret_cast<uint8_t *>(teleport_high_alias(entry & kShahonPage)); }
uint64_t *table_at(uint64_t entry) { return reinterpret_cast<uint64_t *>(bytes_at(entry)); }

void copy(void *to, const void *from, uint64_t n) { __builtin_memcpy(to, from, n); }
void blank(void *to, uint64_t n) { __builtin_memset(to, 0, n); }

// ---- the tree -----------------------------------------------------------------
// The number of a page is taken apart nine bits at a time, as the page tables do
// with an address. Shahon::tree is the topmost table, with the number of levels in
// its top bits; 0: there is nothing in the tree. One level is enough for 2 MiB, two
// for 1 GiB, six for the longest file there can be.
//
// With no level at all it is not a table but the entry of page 0: most files of a tmpfs
// are no longer. A file on the disk always has a table, because its entries are marked
// under one lock and added under the other.
constexpr uint32_t kBits = 9;
constexpr uint64_t kFan = 1ULL << kBits;
constexpr uint32_t kLevels = 56; // in Shahon::tree

uint64_t new_table() {
    const uint64_t pa = tree_diagram_alloc_page();
    if (pa != 0) blank(bytes_at(pa), kPageSize);
    return pa;
}

// The place of page `index` in the tree, with the tables that lead to it. nullptr:
// there is no memory for them. (Tables that were made in vain go with the others.)
uint64_t *place_for(Shahon *o, uint64_t index) {
    uint64_t tree = o->tree, levels = o->on_disk() ? 1 : 0;
    while (index >> (kBits * levels) != 0) ++levels;
    if (tree == 0 && levels == 0) return &o->tree;
    if (tree == 0 || tree >> kLevels < levels) {
        // What there is comes to lie under the first entries of the new tables.
        do {
            const uint64_t top = new_table();
            if (top == 0) return nullptr;
            // (Without a table it was an entry, and keeps its marks.)
            if (tree != 0) put(table_at(top)[0], tree >> kLevels == 0 ? tree : (tree & kShahonPage) | kShahonThere);
            tree = top | kShahonThere | (tree != 0 ? (tree >> kLevels) + 1 : levels) << kLevels;
            put(o->tree, tree);
        } while (tree >> kLevels < levels);
    }
    uint64_t *entry = &o->tree;
    for (uint64_t level = tree >> kLevels, at = tree; level != 0;) {
        if (at == 0) {
            at = new_table();
            if (at == 0) return nullptr;
            at |= kShahonThere;
            put(*entry, at);
        }
        entry = &table_at(at)[(index >> (kBits * --level)) % kFan];
        at = *entry;
    }
    return entry;
}

// How many pages there are of files on the disk, and of all else.
uint64_t g_pages[2];
void more_pages(Shahon *o, uint64_t n) { // (n: how many, or that many fewer)
    __atomic_fetch_add(&g_pages[o->on_disk() ? 0 : 1], n, __ATOMIC_RELAXED);
    __atomic_fetch_add(&o->present, n, __ATOMIC_RELAXED);
}

// Lets go of the pages [first, end) in the table `at`, whose entries stand for 512^level
// pages each, and of the tables below it that are empty then. true: so is this one.
bool clear(uint64_t at, uint64_t level, uint64_t first, uint64_t end, uint64_t &gone) {
    bool empty = true;
    const uint64_t each = 1ULL << (kBits * level);
    for (uint64_t i = 0; i < kFan; ++i) {
        uint64_t &entry = table_at(at)[i];
        if (entry == 0) continue;
        const uint64_t begin = i * each; // and the two, as seen from there:
        const uint64_t from = first > begin ? first - begin : 0, to = end > begin ? end - begin : 0;
        if (from >= each || to == 0) { // all of it stays
            empty = false;
        } else if (level == 0) {
            page_unref(entry & kShahonPage);
            put(entry, 0);
            ++gone;
        } else if (clear(entry, level - 1, from, to, gone)) {
            tree_diagram_free_page(entry & kShahonPage);
            put(entry, 0);
        } else {
            empty = false;
        }
    }
    return empty;
}
// How many of the pages [first, end) there are in the table `at` and below it.
uint64_t count(uint64_t at, uint64_t level, uint64_t first, uint64_t end) {
    uint64_t n = 0;
    const uint64_t each = 1ULL << (kBits * level);
    for (uint64_t i = first / each; i < kFan && i * each < end; ++i) {
        const uint64_t entry = load(table_at(at)[i]), begin = i * each;
        if (entry != 0) n += level == 0 ? 1 : count(entry, level - 1, first > begin ? first - begin : 0, end - begin);
    }
    return n;
}
void cut(Shahon *o, uint64_t first, uint64_t end) {
    const uint64_t tree = o->tree, levels = tree >> kLevels;
    if (tree == 0 || first >= end || (levels == 0 && first != 0)) return;
    uint64_t gone = 0;
    if (levels == 0) {
        page_unref(tree & kShahonPage);
        put(o->tree, 0);
        gone = 1;
    } else if (clear(tree, levels - 1, first, end, gone)) {
        put(o->tree, 0);
        tree_diagram_free_page(tree & kShahonPage);
    }
    more_pages(o, 0 - gone);
    if (o->room != nullptr) __atomic_fetch_sub(&o->room->used, gone, __ATOMIC_RELAXED);
}

// Page `index` holds other bytes than before: the instruction caches do not know them. (The
// VM lock marks what they know, and keeps the entry where it is.)
void other_bytes(Shahon *o, uint64_t index) {
    if ((shahon_page(o, index) & kShahonCode) == 0) return;
    Pr2Section vm;
    if (uint64_t *entry = shahon_entry(o, index)) unmark(entry, kShahonCode);
}
// The bytes [from, to) of a page, zeros from now on.
void blank_part(Shahon *o, uint64_t index, uint64_t from, uint64_t to) {
    const uint64_t page = shahon_page(o, index);
    if (page == 0 || from >= to) return;
    blank(bytes_at(page) + from, to - from);
    other_bytes(o, index);
}
// What lies behind the end of a file in its last page is not the file's. It is zeros
// when the page is read in; a mapping may have left something else there.
void blank_behind(Shahon *o, uint64_t size) {
    if ((size & kInPage) != 0) blank_part(o, size / kPageSize, size & kInPage, kPageSize);
}

// A page for `o`, with whatever is in it. 0: *why.
uint64_t page_for(const Esper *e, Shahon *o, Touched *why) {
    ShahonRoom *const room = o->room;
    if (room != nullptr) {
        const uint64_t used = __atomic_add_fetch(&room->used, 1, __ATOMIC_RELAXED);
        const uint64_t most = __atomic_load_n(&room->most, __ATOMIC_RELAXED);
        if (most != 0 && used > most) {
            __atomic_fetch_sub(&room->used, 1, __ATOMIC_RELAXED);
            *why = Touched::beyond;
            return 0;
        }
    }
    const uint64_t pa = new_user_page(e);
    if (pa != 0) return pa;
    if (room != nullptr) __atomic_fetch_sub(&room->used, 1, __ATOMIC_RELAXED);
    *why = Touched::refused;
    return 0;
}
void not_needed(Shahon *o, uint64_t pa) {
    page_unref(pa);
    if (o->room != nullptr) __atomic_fetch_sub(&o->room->used, 1, __ATOMIC_RELAXED);
}

// ---- the files on the disk that are mapped, by number. The file system's lock ----
constexpr uint32_t kHeads = 64;
Shahon *g_files[kHeads];
// How many times the last mapping of a file has gone, and with how many of those
// shahon_settle() is done.
uint64_t g_let_go = 0, g_settled = 0;

int32_t refs_of(const Shahon *o) { return __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE); }

uint32_t g_live = 0;

Shahon *new_shahon() {
    auto *o = static_cast<Shahon *>(dark_matter_alloc(sizeof(Shahon)));
    if (o != nullptr) {
        *o = Shahon{};
        o->refs = 1;
        __atomic_fetch_add(&g_live, 1, __ATOMIC_RELAXED);
    }
    return o;
}
void free_shahon(Shahon *o) {
    cut(o, 0, kEnd);
    if (o->gone) __atomic_fetch_sub(&o->room->gone, 1, __ATOMIC_RELAXED);
    shahon_room_drop(o->room);
    dark_matter_free(o);
    __atomic_fetch_sub(&g_live, 1, __ATOMIC_RELAXED);
}

// Writes the next pages of `o` from number `at` on that have been stored to: as many
// as follow one another, kRun at most, which is one transaction of the file system.
// `at` moves behind them, or to `to` when there are none. 0 or an error number; what
// could not be written stays marked. The file system's lock.
constexpr uint32_t kRun = 16;
alignas(16) uint8_t g_out[kRun * kPageSize];

int64_t write_run(Shahon *o, uint64_t &at, uint64_t to) {
    uint64_t *entry;
    while ((entry = shahon_next(o, at)) != nullptr && at < to && (load(*entry) & kShahonDirty) == 0) ++at;
    if (entry == nullptr || at >= to) {
        at = to;
        return 0;
    }
    uint64_t *run[kRun];
    uint32_t n = 0;
    do {
        run[n++] = entry;
    } while (n < kRun && at + n < to && (entry = shahon_entry(o, at + n)) != nullptr &&
             (load(*entry) & kShahonDirty) != 0);
    // In this order: what is stored until nobody can store without a fault any more
    // is written now, and with a fault the mark is set again.
    for (uint32_t i = 0; i < n; ++i) unmark(run[i], kShahonDirty);
    if (refs_of(o) != 0) {
        Pr2Section vm;
        pr2_recall(o, at, at + n, Recall::notice);
    }
    const uint64_t off = at * kPageSize;
    at += n;
    const FoliosOnTheSpot here; // (whoever this is done for, it is not his: it must not fail because he may begin again)
    uint64_t size = 0;
    int64_t wrote = -5;
    uint32_t want = n * static_cast<uint32_t>(kPageSize);
    if (lateran_raw_size(o->file, &size) && off < size) {
        if (want > size - off) want = static_cast<uint32_t>(size - off);
        for (uint32_t i = 0; i < n; ++i) copy(g_out + i * kPageSize, bytes_at(load(*run[i])), kPageSize);
        wrote = lateran_raw_pwrite(o->file, off, reinterpret_cast<const char *>(g_out), want);
    }
    if (wrote == static_cast<int64_t>(want)) return 0;
    for (uint32_t i = wrote > 0 ? static_cast<uint32_t>(wrote / kPageSize) : 0; i < n; ++i) mark(run[i], kShahonDirty);
    return wrote >= 0 || wrote == -28 ? -28 : -5; // ENOSPC, EIO
}

// Is there anything in it that the file does not have yet?
bool dirty(const Shahon *o) {
    uint64_t at = 0;
    for (const uint64_t *entry; (entry = shahon_next(o, at)) != nullptr; ++at)
        if ((load(*entry) & kShahonDirty) != 0) return true;
    return false;
}

// Lets go of the copies that nobody maps any more. The first that has to be written
// before that is returned, with a reference: others are to get at the file system
// between two pieces of it. nullptr: there is nothing left to do.
Shahon *sweep() {
    LateranSection fs;
    const uint64_t let_go = load(g_let_go);
    for (Shahon *&head : g_files) {
        for (Shahon **link = &head; *link != nullptr;) {
            Shahon *o = *link;
            if (refs_of(o) != 0) {
                link = &o->next;
                continue;
            }
            // A file without a name that nobody has open is gone in a moment.
            if (!o->lost && dirty(o) && !lateran_raw_last(o->file)) {
                shahon_hold(o);
                return o;
            }
            *link = o->next;
            const LateranHandle file = o->file;
            free_shahon(o);
            lateran_handle_close(file);
        }
    }
    put(g_settled, let_go);
    return nullptr;
}

} // namespace

ShahonRoom *shahon_room(uint64_t most) {
    auto *room = static_cast<ShahonRoom *>(dark_matter_alloc(sizeof(ShahonRoom)));
    if (room != nullptr) *room = {most, 0, 0, 1};
    return room;
}
void shahon_room_drop(ShahonRoom *room) {
    if (room != nullptr && __atomic_sub_fetch(&room->refs, 1, __ATOMIC_ACQ_REL) == 0) dark_matter_free(room);
}

uint64_t *shahon_entry(const Shahon *o, uint64_t index) {
    uint64_t at = load(o->tree), level = at >> kLevels;
    if (index >> (kBits * level) != 0) return nullptr;
    const uint64_t *entry = &o->tree;
    while (at != 0 && level != 0) {
        entry = &table_at(at)[(index >> (kBits * --level)) % kFan];
        at = load(*entry);
    }
    return at != 0 ? const_cast<uint64_t *>(entry) : nullptr;
}

uint64_t shahon_page(const Shahon *o, uint64_t index) {
    uint64_t at = load(o->tree), level = at >> kLevels;
    if (index >> (kBits * level) != 0) return 0;
    while (at != 0 && level != 0) at = load(table_at(at)[(index >> (kBits * --level)) % kFan]);
    return at;
}

uint64_t *shahon_next(const Shahon *o, uint64_t &index) {
    const uint64_t tree = load(o->tree);
    while (tree != 0 && index >> (kBits * (tree >> kLevels)) == 0) {
        uint64_t at = tree, level = tree >> kLevels;
        const uint64_t *entry = &o->tree;
        while (at != 0 && level != 0) {
            entry = &table_at(at)[(index >> (kBits * --level)) % kFan];
            at = load(*entry);
        }
        if (at != 0) return const_cast<uint64_t *>(entry);
        index = ((index >> (kBits * level)) + 1) << (kBits * level); // nothing in all that the entry would lead to
    }
    return nullptr;
}

Shahon *shahon_find(const LateranHandle &file) {
    if (file.fs != kLateranHandleExt2) return nullptr;
    for (Shahon *o = g_files[file.id % kHeads]; o != nullptr; o = o->next)
        if (o->file.id == file.id) return o;
    return nullptr;
}

Shahon *shahon_of(const LateranHandle &file) {
    LateranSection fs;
    Shahon *o = file.fs == kLateranHandleTmpfs ? testament_bytes(file.id, true) : shahon_find(file);
    if (o != nullptr) {
        shahon_hold(o);
        o->lost = false;
        return o;
    }
    if (file.fs != kLateranHandleExt2) return nullptr;
    o = new_shahon();
    if (o == nullptr) return nullptr;
    if (!lateran_handle_dup(file)) {
        free_shahon(o);
        return nullptr;
    }
    o->file = file;
    o->next = g_files[file.id % kHeads];
    g_files[file.id % kHeads] = o;
    return o;
}

Shahon *shahon_memory(uint64_t pages) {
    static uint32_t last = 0;
    Shahon *o = new_shahon();
    if (o == nullptr) return nullptr;
    o->pages = pages;
    o->number = __atomic_add_fetch(&last, 1, __ATOMIC_RELAXED);
    return o;
}

Shahon *shahon_image(const Esper *e, const void *bytes, uint64_t len) {
    Shahon *o = shahon_memory((len + kInPage) / kPageSize); // (nobody else knows of it yet)
    if (o != nullptr && len != 0 &&
        shahon_store(e, o, 0, static_cast<const char *>(bytes), len) != static_cast<int64_t>(len)) {
        shahon_drop(o);
        return nullptr;
    }
    return o;
}

void shahon_hold(Shahon *o) {
    if (o != nullptr) __atomic_fetch_add(&o->refs, 1, __ATOMIC_ACQ_REL);
}

void shahon_drop(Shahon *o) {
    if (o == nullptr) return;
    // (Asked before: with the last reference it may be gone for others to use.)
    const bool on_disk = o->on_disk();
    if (__atomic_sub_fetch(&o->refs, 1, __ATOMIC_ACQ_REL) != 0) return;
    if (on_disk) { // it can still be found by its number, and is as good as before then
        __atomic_fetch_add(&g_let_go, 1, __ATOMIC_ACQ_REL);
        return;
    }
    free_shahon(o);
}

uint32_t shahon_live() { return __atomic_load_n(&g_live, __ATOMIC_RELAXED); }
void shahon_pages(uint64_t *files, uint64_t *memory) {
    *files = load(g_pages[0]);
    *memory = load(g_pages[1]);
}

void shahon_settle() {
    if (load(g_let_go) == load(g_settled)) return;
    if (lateran_held() || pr2_held() || anti_skill_mine(g_esper_lock)) return;
    while (Shahon *o = sweep()) {
        if (shahon_flush(o, 0, kEnd) != 0) o->lost = true;
        shahon_drop(o);
    }
}

// ---- when memory is short ----------------------------------------------------------------
namespace {
struct Hand { // points to this page of this file, which has this place in g_files
    uint32_t head = 0;
    decltype(LateranHandle::id) file = 0; // 0: the first one there
    uint64_t page = 0;
    bool operator==(const Hand &) const = default;
};
// (The file system's lock.) One pair for the machine, one for the cgroups that are short.
struct Hands {
    Hand first, second;
    uint64_t apart = 0; // about so many pages lie between them
} g_hands[2];
uint64_t g_looked = 0, g_given = 0;
constexpr uint32_t kLooks = 64; // under one hold of the locks

// The file that it points to, or the next one that there is. nullptr: there is none.
Shahon *at(Hand &hand) {
    for (uint32_t i = 0; i <= kHeads; ++i) {
        Shahon *o = g_files[hand.head];
        while (hand.file != 0 && o != nullptr && o->file.id != hand.file) o = o->next;
        if (o != nullptr) {
            if (hand.file == 0) hand = {hand.head, o->file.id, 0};
            return o;
        }
        hand = {(hand.head + 1) % kHeads, 0, 0};
    }
    return nullptr;
}
void on(Hand &hand, const Shahon *o) {
    if (o->next != nullptr) hand = {hand.head, o->next->file.id, 0};
    else hand = {(hand.head + 1) % kHeads, 0, 0};
}
bool pays(int cgroup, uint64_t pa) { return cgroup < 0 || tree_diagram_sheet(pa)->payer == cgroup + 1; }

// The first hand goes `n` pages on. false: there are none.
bool go_ahead(Hands &h, int cgroup, uint64_t n) {
    uint64_t steps = 2 * (n + kHeads + __atomic_load_n(&g_live, __ATOMIC_RELAXED)); // (there may be files without a page)
    while (n != 0 && steps != 0) {
        Shahon *wet = nullptr;
        uint64_t from = 0, to = 0;
        {
            LateranSection fs;
            Pr2Section vm;
            for (uint32_t looks = kLooks; looks != 0 && n != 0 && steps != 0 && wet == nullptr; --looks, --steps) {
                Shahon *const o = at(h.first);
                if (o == nullptr) return false;
                const uint64_t *entry = shahon_next(o, h.first.page);
                if (entry == nullptr) {
                    on(h.first, o);
                    continue;
                }
                // Some that lie next to one another, at once.
                from = to = h.first.page;
                bool stored = false, mapped = false;
                for (; entry != nullptr && to - from < kRun && to - from < n; entry = shahon_entry(o, to)) {
                    const uint64_t value = load(*entry);
                    if ((value & kShahonPage) == 0 || !pays(cgroup, value & kShahonPage)) break;
                    stored = stored || (value & kShahonDirty) != 0;
                    mapped = mapped || page_refcount(value & kShahonPage) != 1;
                    ++to;
                }
                const uint64_t met = to != from ? to - from : 1; // (or one that somebody else pays for)
                h.first.page = from + met;
                put(h.apart, h.apart + met);
                n -= met < n ? met : n;
                __atomic_fetch_add(&g_looked, met, __ATOMIC_RELAXED);
                if (stored) {
                    shahon_hold(o);
                    wet = o;
                } else if (mapped) {
                    pr2_recall(o, from, to, Recall::idle);
                }
            }
        }
        if (wet == nullptr) continue;
        if (shahon_flush(wet, from, to) == 0) {
            LateranSection fs;
            Pr2Section vm;
            pr2_recall(wet, from, to, Recall::idle);
        }
        shahon_drop(wet);
    }
    return true;
}

// The second one goes on until it has given back `n`, or is where the first one is. How many it were.
uint32_t follow(Hands &h, int cgroup, uint32_t n) {
    uint32_t given = 0;
    bool round = load(h.apart) >= load(g_pages[0]); // the first one has been everywhere, and may stand at the same place again
    for (bool more = true; more && given < n;) {
        LateranSection fs;
        Pr2Section vm;
        for (uint32_t looks = kLooks; looks != 0 && given < n; --looks) {
            Shahon *const o = at(h.second);
            if (o == nullptr || (h.second == h.first && !round)) put(h.apart, 0);
            round = false;
            if (h.apart == 0) {
                more = false;
                break;
            }
            const uint64_t *const entry = shahon_next(o, h.second.page);
            if (entry == nullptr) {
                on(h.second, o);
                continue;
            }
            const uint64_t index = h.second.page++, value = load(*entry);
            put(h.apart, h.apart - 1);
            if ((value & kShahonDirty) != 0 || !pays(cgroup, value & kShahonPage) || page_refcount(value & kShahonPage) != 1) continue;
            cut(o, index, index + 1);
            __atomic_fetch_add(&g_given, 1, __ATOMIC_RELAXED);
            ++given;
        }
    }
    return given;
}
} // namespace

uint64_t shahon_keeps() {
    const uint64_t kb = tree_diagram_total_pages() * (kPageSize / 1024) * 16;
    uint64_t root = 0;
    for (uint64_t bit = 1ull << 31; bit != 0; bit >>= 1)
        if ((root + bit) * (root + bit) <= kb) root += bit;
    return root / (kPageSize / 1024);
}

uint32_t shahon_spare(int cgroup, uint32_t n) {
    Hands &h = g_hands[cgroup >= 0 ? 1 : 0];
    uint32_t given = 0;
    // A quarter of all pages lies between the two, but that comes little by little: nobody is to wait for the
    // first hand to go all that way. Twice around, and there is nothing.
    for (uint64_t left = 2 * load(g_pages[0]); given < n && left != 0;) {
        const uint64_t all = load(g_pages[0]), stay = cgroup < 0 ? shahon_keeps() : 0;
        if (all <= stay) break;
        const uint32_t want = n - given < all - stay ? n - given : static_cast<uint32_t>(all - stay);
        const uint64_t behind = load(h.apart);
        uint64_t ahead = behind < all / 4 ? 4 * n : n;
        if (ahead > left) ahead = left;
        if (ahead + behind > all) ahead = behind < all ? all - behind : 0; // (not more than once around)
        left -= ahead;
        if (!go_ahead(h, cgroup, ahead)) break;
        given += follow(h, cgroup, want);
    }
    shahon_settle();
    return given;
}
ShahonSpared shahon_spared() { return {load(g_looked), load(g_given)}; }

uint64_t *shahon_blank(const Esper *e, Shahon *o, uint64_t index, Touched *why) {
    const uint64_t pa = page_for(e, o, why);
    if (pa == 0) return nullptr;
    uint64_t *entry = place_for(o, index);
    if (entry == nullptr) {
        not_needed(o, pa);
        *why = Touched::refused;
        return nullptr;
    }
    blank(bytes_at(pa), kPageSize);
    put(*entry, pa | kShahonThere);
    more_pages(o, 1);
    return entry;
}

Touched shahon_fetch(const Esper *e, Shahon *o, uint64_t index) {
    LateranSection fs;
    if (shahon_page(o, index) != 0) return Touched::present; // somebody else was faster
    const uint64_t off = index * kPageSize;
    uint64_t size = 0;
    const bool known = lateran_raw_size(o->file, &size);
    if (!known && folios_missed()) return Touched::refused; // (nobody can say yet)
    if (!known || off >= size) return Touched::beyond;
    const uint64_t pa = new_user_page(e);
    if (pa == 0) return Touched::refused;
    uint64_t *entry = place_for(o, index);
    if (entry == nullptr) {
        page_unref(pa);
        return Touched::refused;
    }
    const uint32_t len = static_cast<uint32_t>(size - off < kPageSize ? size - off : kPageSize);
    if (lateran_raw_pread(o->file, off, reinterpret_cast<char *>(bytes_at(pa)), len, /*touched=*/true) != static_cast<int64_t>(len)) {
        page_unref(pa);
        return folios_missed() ? Touched::refused : Touched::beyond;
    }
    blank(bytes_at(pa) + len, kPageSize - len);
    put(*entry, pa | kShahonThere);
    more_pages(o, 1);
    return Touched::present;
}

bool shahon_running(const LateranHandle &file) {
    LateranSection fs;
    const Shahon *o = file.fs == kLateranHandleTmpfs ? testament_bytes(file.id, false) : shahon_find(file);
    return o != nullptr && __atomic_load_n(&o->running, __ATOMIC_ACQUIRE) != 0;
}

Touched shahon_peek(const Esper *e, Shahon *o, uint64_t off, void *to, uint64_t n) {
    for (auto *out = static_cast<uint8_t *>(to); n != 0;) {
        LateranSection fs;
        const uint64_t index = off / kPageSize, in = off & kInPage, take = n < kPageSize - in ? n : kPageSize - in;
        if (o->on_disk()) {
            if (const Touched t = shahon_fetch(e, o, index); t != Touched::present) return t;
        } else if (index >= load(o->pages)) {
            return Touched::beyond;
        }
        const uint64_t page = shahon_page(o, index);
        if (page != 0) copy(out, bytes_at(page) + in, take);
        else blank(out, take);
        out += take;
        off += take;
        n -= take;
    }
    return Touched::present;
}

int64_t shahon_flush(Shahon *o, uint64_t from, uint64_t to) {
    int64_t error = 0;
    while (o->on_disk() && from < to) {
        LateranSection fs;
        const int64_t now = write_run(o, from, to);
        if (error == 0) error = now;
    }
    return error;
}

int64_t shahon_flush_file(const LateranHandle &file) {
    Shahon *o;
    {
        LateranSection fs;
        o = shahon_find(file);
        shahon_hold(o);
    }
    if (o == nullptr) return 0;
    const int64_t error = shahon_flush(o, 0, kEnd);
    shahon_drop(o);
    shahon_settle();
    return error;
}

void shahon_flush_all() {
    const auto held = [](Shahon *const &link) {
        LateranSection fs;
        shahon_hold(link);
        return link;
    };
    for (Shahon *const &head : g_files)
        for (Shahon *o = held(head); o != nullptr;) { // one that is held stays in its list
            shahon_flush(o, 0, kEnd);
            Shahon *next = held(o->next);
            shahon_drop(o);
            o = next;
        }
    shahon_settle();
}

const uint8_t *shahon_newer(const Shahon *o, uint64_t off, uint32_t &n) {
    const uint64_t page = off / kPageSize, end = off + n;
    uint64_t index = page;
    const uint64_t *entry;
    while ((entry = shahon_next(o, index)) != nullptr && index * kPageSize < end && (load(*entry) & kShahonDirty) == 0) ++index;
    if (entry == nullptr || index * kPageSize >= end) return nullptr;
    if (index != page) {
        n = static_cast<uint32_t>(index * kPageSize - off);
        return nullptr;
    }
    const uint32_t left = static_cast<uint32_t>(kPageSize - (off & kInPage));
    if (n > left) n = left;
    return bytes_at(load(*entry)) + (off & kInPage);
}

void shahon_written(Shahon *o, uint64_t old_size, uint64_t off, uint64_t n) {
    if (off + n > old_size) blank_behind(o, old_size);
    for (uint64_t index = off / kPageSize; uint64_t *entry = shahon_next(o, index); ++index) {
        const uint64_t page = index * kPageSize;
        if (page >= off + n) break;
        const uint64_t from = page > off ? page : off;
        const uint64_t to = page + kPageSize < off + n ? page + kPageSize : off + n;
        lateran_raw_pread(o->file, from, reinterpret_cast<char *>(bytes_at(load(*entry)) + (from - page)),
                          static_cast<uint32_t>(to - from));
        unmark(entry, kShahonCode);
    }
}

void shahon_resized(Shahon *o, uint64_t old_size, uint64_t new_size) {
    blank_behind(o, new_size < old_size ? new_size : old_size);
    if (new_size >= old_size) return;
    const uint64_t first = (new_size + kInPage) / kPageSize;
    Pr2Section vm;
    pr2_recall(o, first, kEnd, Recall::all);
    cut(o, first, kEnd);
}

// ---- files that are nowhere else ------------------------------------------------
Shahon *shahon_file(const LateranHandle &file, ShahonRoom *room, uint64_t size) {
    Shahon *o = shahon_memory((size + kInPage) / kPageSize);
    if (o == nullptr) return nullptr;
    o->file = file;
    o->room = room;
    __atomic_fetch_add(&room->refs, 1, __ATOMIC_ACQ_REL);
    return o;
}
void shahon_leave(Shahon *o) {
    if (o == nullptr) return;
    o->file = {}; // (that number may be another file's some day)
    o->gone = true;
    __atomic_fetch_add(&o->room->gone, 1, __ATOMIC_RELAXED);
    shahon_drop(o);
}
bool shahon_mapped(const Shahon *o) { return refs_of(o) > 1; }
bool shahon_seal(Shahon *o, uint32_t seals) {
    const Pr2Section section; // (a mapping that comes later finds it: pr2_map())
    if ((seals & ~o->seals & kSealWrite) != 0)
        for (const Vma *v = o->shown; v != nullptr; v = v->alike)
            if (vma_is_shared(*v) && (v->flags & kVmaNoWrite) == 0) return false;
    o->seals |= seals;
    return true;
}
uint64_t shahon_present(const Shahon *o) { return load(o->present); }

// The pages do not go while the file system's lock is held, and `to` and `from` may be memory
// that has to be made present first: nothing is copied with the VM lock held.
void shahon_load(const Shahon *o, uint64_t off, char *to, uint64_t n) {
    while (n != 0) {
        const uint64_t in = off & kInPage, take = n < kPageSize - in ? n : kPageSize - in;
        const uint64_t page = shahon_page(o, off / kPageSize);
        if (page != 0) copy(to, bytes_at(page) + in, take);
        else blank(to, take);
        to += take;
        off += take;
        n -= take;
    }
}

int64_t shahon_store(const Esper *e, Shahon *o, uint64_t off, const char *from, uint64_t n) {
    uint64_t done = 0;
    while (done < n) {
        const uint64_t index = (off + done) / kPageSize, in = (off + done) & kInPage;
        const uint64_t take = n - done < kPageSize - in ? n - done : kPageSize - in;
        uint64_t page = shahon_page(o, index);
        if (page == 0) {
            // A new one is filled before anybody sees it.
            Touched why = Touched::refused;
            const uint64_t pa = page_for(e, o, &why);
            uint8_t *const bytes = bytes_at(pa);
            if (pa != 0) {
                blank(bytes, in);
                copy(bytes + in, from + done, take);
                blank(bytes + in + take, kPageSize - in - take);
                Pr2Section vm;
                uint64_t *entry = place_for(o, index);
                if (entry != nullptr && *entry == 0) {
                    put(*entry, pa | kShahonThere);
                    more_pages(o, 1);
                    done += take;
                    continue;
                }
                not_needed(o, pa); // (or somebody has touched it through a mapping, and it is there now)
                page = entry != nullptr ? *entry : 0;
            }
            if (page == 0) return done != 0 ? static_cast<int64_t>(done) : why == Touched::beyond ? -28 : -12;
        }
        copy(bytes_at(page) + in, from + done, take);
        other_bytes(o, index);
        done += take;
    }
    return static_cast<int64_t>(done);
}

// Takes the pages [first, end) away from everybody who has them mapped, and out of the tree.
// So many at a time: other CPUs may be waiting for the VM lock.
static void take_out(Shahon *o, uint64_t first, uint64_t end, Recall what) {
    constexpr uint64_t kPiece = 512;
    while (first < end) {
        Pr2Section vm;
        if (shahon_next(o, first) == nullptr || first >= end) return;
        const uint64_t to = end - first < kPiece ? end : first + kPiece;
        if (shahon_mapped(o)) pr2_recall(o, first, to, what);
        cut(o, first, to);
        first = to;
    }
}

void shahon_tail(Shahon *o, uint64_t size) { blank_behind(o, size); }

void shahon_length(Shahon *o, uint64_t old_size, uint64_t new_size) {
    const uint64_t pages = (new_size + kInPage) / kPageSize;
    blank_behind(o, new_size < old_size ? new_size : old_size);
    put(o->pages, pages); // from now on nobody gets one behind that
    if (new_size > old_size) return;
    take_out(o, pages, kEnd, Recall::all); // (also what fallocate() has kept there)
    // A copy of its own that somebody has made goes too, also of a page that the file itself
    // has lost since: a hole takes only the file's.
    Pr2Section vm;
    if (shahon_mapped(o)) pr2_recall(o, pages, kEnd, Recall::all);
}
void shahon_longer(Shahon *o, uint64_t size) {
    const uint64_t pages = (size + kInPage) / kPageSize;
    if (pages > load(o->pages)) put(o->pages, pages);
}

int64_t shahon_reserve(const Esper *e, Shahon *o, uint64_t off, uint64_t len) {
    const uint64_t first = off / kPageSize, end = (off + len + kInPage) / kPageSize;
    const uint64_t most = o->room != nullptr ? load(o->room->most) : 0, used = most != 0 ? load(o->room->used) : 0;
    // (Asked first: a range without an end is not counted through.)
    if (most != 0 && end - first > most) return -28;
    if (end - first > tree_diagram_total_pages()) return -12;
    const uint64_t tree = load(o->tree), levels = tree >> kLevels;
    const uint64_t missing = end - first - (tree == 0 ? 0 : levels == 0 ? first == 0 : count(tree, levels - 1, first, end));
    if (most != 0 && (used > most || missing > most - used)) return -28;
    if (missing > folios_memory_left()) return -12;
    uint64_t at = first;
    for (uint32_t work = 1024 * 16; at < end && work >= 16; ++at) { // what is made counts 16, what is there already 1
        --work;
        if (shahon_page(o, at) != 0) continue;
        work -= 15;
        Touched why = Touched::refused;
        Pr2Section vm;
        if (shahon_page(o, at) == 0 && shahon_blank(e, o, at, &why) == nullptr) return why == Touched::beyond ? -28 : -12;
    }
    return static_cast<int64_t>(at == end ? len : at * kPageSize - off);
}

void shahon_hole(Shahon *o, uint64_t off, uint64_t len) {
    const uint64_t end = off + len, first = off / kPageSize, last = end / kPageSize; // the pages it begins and ends in
    if (first == last) return blank_part(o, first, off & kInPage, end & kInPage);
    if ((off & kInPage) != 0) blank_part(o, first, off & kInPage, kPageSize);
    blank_part(o, last, 0, end & kInPage);
    take_out(o, (off + kInPage) / kPageSize, last, Recall::pages);
}

uint64_t shahon_seek(const Shahon *o, uint64_t off, bool data) {
    const uint64_t first = off / kPageSize;
    uint64_t index = first;
    if (data) {
        if (shahon_next(o, index) == nullptr) return kEnd;
    } else {
        while (shahon_page(o, index) != 0) ++index;
    }
    return index == first ? off : index * kPageSize;
}

} // namespace index
