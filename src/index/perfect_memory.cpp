#include "index/perfect_memory.hpp"

#include "arch/aarch64/cpu.hpp"
#include "drivers/underline.hpp"
#include "index/artificial_heaven.hpp"
#include "index/item.hpp"
#include "index/johanns_pen.hpp" // pen_failed()
#include "index/teleport.hpp"
#include "index/tree_diagram.hpp"

namespace index {

AntiSkill g_shelf;
uint32_t g_wet_blocks = 0, g_way_blocks = 0, g_ink_blocks = 0, g_kept_blocks = 0;

namespace {

using drivers::Errand;

constexpr uint32_t kLeast = 256; // folios that stay, however short memory is: a megabyte
constexpr uint32_t kLent = 128;  // of these may be asked for by whoever must have some

uint32_t g_block = kFolioBytes, g_per_folio = 1; // bytes of a block, blocks in a folio
uint32_t g_blocks = 0;                         // that the volume has
uint32_t g_look = 1;

// The register: by number.
Folio **g_register = nullptr;
uint32_t g_shift = 0;
Folio *&head_of(uint32_t number) { return g_register[number * 0x9E3779B1u >> g_shift]; }

Folio *g_newest = nullptr, *g_oldest = nullptr;
uint32_t g_folios = 0;
Folio *g_ready = nullptr; // folios that say nothing, with a page
uint32_t g_readies = 0;
Folio *g_blank = nullptr; // and without one

uint8_t *here(uint64_t pa) { return reinterpret_cast<uint8_t *>(teleport_high_alias(pa)); }
uint64_t physical(const void *p) { return reinterpret_cast<uint64_t>(p) & ~kHighHalfBase; }

// ---- (with g_shelf) ------------------------------------------------------------------------
Folio *find(uint32_t number) {
    Folio *l = head_of(number);
    while (l != nullptr && l->number != number) l = l->next;
    return l;
}
void append(Folio &l) {
    l.newer = nullptr;
    (g_newest != nullptr ? g_newest->newer : g_oldest) = &l;
    g_newest = &l;
}
void how_many(uint32_t n) { __atomic_store_n(&g_folios, n, __ATOMIC_RELAXED); }
bool is_looked_at(const Folio &l) { return g_look - l.look < kFolioLooks; }
void needed(Folio &l) {
    if (l.look == g_look) return; // (it is the one that has been looked at last)
    if (!is_looked_at(l)) l.used = true;
    l.look = ++g_look;
}
// Of those that nobody needs the one that has been here longest, with its page; it is in no list any
// more. One that has been needed again since it came gets another turn, but nobody goes through all of them
// for that. nullptr: there is none.
Folio *let_go() {
    uint32_t turns = 64;
    for (uint32_t n = g_folios; n != 0; --n) {
        Folio &l = *g_oldest;
        g_oldest = l.newer;
        if (g_oldest == nullptr) g_newest = nullptr;
        if (l.busy() || is_looked_at(l) || (l.used && turns != 0)) {
            if (l.used && turns != 0) --turns;
            l.used = false;
            append(l);
            continue;
        }
        Folio **at = &head_of(l.number);
        while (*at != &l) at = &(*at)->next;
        *at = l.next;
        how_many(g_folios - 1);
        return &l;
    }
    return nullptr;
}
void give_blank(Folio &l) {
    l.next = g_blank;
    g_blank = &l;
}
void make_ready(Folio &l) { // (it keeps its page)
    l.next = g_ready;
    g_ready = &l;
    ++g_readies;
}
Folio *take_ready() {
    Folio *const l = g_ready;
    if (l != nullptr) g_ready = l->next, --g_readies;
    return l;
}

// ---- (with the lock of the file system) -----------------------------------------------------
Folio *take_blank() {
    {
        const Shelf shelf;
        if (Folio *const l = g_blank; l != nullptr) {
            g_blank = l->next;
            return l;
        }
    }
    const uint64_t page = tree_diagram_page_if_any();
    if (page == 0) return nullptr;
    auto *const folios = reinterpret_cast<Folio *>(here(page));
    const Shelf shelf;
    for (uint32_t i = 1; i < kFolioBytes / sizeof(Folio); ++i) give_blank(folios[i]);
    return &folios[0];
}

Folio *new_folio() { // from memory that nobody has
    const uint64_t page = tree_diagram_page_if_any();
    if (page == 0) return nullptr;
    Folio *const l = take_blank();
    if (l == nullptr) tree_diagram_free_page(page);
    else l->bytes = here(page);
    return l;
}
// One with a page, in no list. If there is no memory, and all the others are held, but only until the disk has
// got them, that is waited for. nullptr: that does not help, or it is an operation that holds them.
Folio *take_folio() {
    {
        const Shelf shelf;
        if (Folio *const l = take_ready(); l != nullptr) return l;
    }
    if (Folio *const l = new_folio(); l != nullptr) return l;
    for (uint64_t looks = 0;; drivers::underline_round(looks)) {
        bool comes;
        {
            const Shelf shelf;
            if (Folio *const l = let_go(); l != nullptr) return l;
            comes = g_way_blocks + g_kept_blocks != 0;
        }
        if (pen_failed() || (!comes && !pen_relieves())) return nullptr;
    }
}

// The folio `number`, whatever it says. nullptr: there is no memory for it.
Folio *place(uint32_t number) {
    {
        const Shelf shelf;
        if (Folio *const l = find(number); l != nullptr) {
            needed(*l);
            return l;
        }
    }
    Folio *const l = take_folio();
    if (l == nullptr) return nullptr;
    uint8_t *const bytes = l->bytes;
    const Shelf shelf;
    *l = Folio();
    l->bytes = bytes;
    l->number = number;
    l->look = ++g_look;
    Folio *&head = head_of(number);
    l->next = head;
    head = l;
    append(*l);
    how_many(g_folios + 1);
    return l;
}

// ---- reading ----------------------------------------------------------------------------------
// What is fetched with one errand: blocks that lie next to one another on the disk.
struct Fetch {
    Errand errand;
    Folio *folios[drivers::kErrandParts] = {};
    uint8_t bits[drivers::kErrandParts] = {};
    uint32_t n = 0;
    uint32_t end = 0;     // the block behind the last one
    uint32_t round = 0;   // how often it has been used: they are counted all together
    bool busy = false;    // (cleared as the last thing of all)
    bool wanted = false;  // somebody waits for it on the spot
};
constexpr uint32_t kFetches = 16;
Fetch g_fetches[kFetches];
uint32_t g_rounds = 0;
uint32_t g_landed = 0; // a bit for each one that is back: whoever sleeps for it is to hear of that

struct Patience {
    bool on = false;
    bool minds = true; // if something is missing
    int at = 0;        // folios_awaited()
};
// Which of them, and which time, as one number.
constexpr uint32_t kRounds = 1u << 26;
int awaited(uint32_t slot, uint32_t round) { return static_cast<int>(1 + slot + kFetches * (round % kRounds)); }
Patience g_patience[kMaxCpus];
Patience &mine() { return g_patience[arch::this_cpu_id()]; }
uint64_t g_trial = 0, g_looks = 0; // (the tests)

// It is back.
void arrived(Fetch &f) {
    {
        const Shelf shelf;
        for (uint32_t i = 0; i < f.n; ++i) {
            if (f.errand.ok) f.folios[i]->has |= f.bits[i];
            else f.folios[i]->failed |= f.bits[i];
            __atomic_store_n(&f.folios[i]->coming, static_cast<uint8_t>(f.folios[i]->coming & ~f.bits[i]), __ATOMIC_RELEASE);
        }
    }
    const bool wanted = f.wanted; // (nobody can sleep for one of these: the lock has been held all the time)
    __atomic_store_n(&f.busy, false, __ATOMIC_RELEASE);
    if (!wanted) __atomic_fetch_or(&g_landed, 1u << (&f - g_fetches), __ATOMIC_ACQ_REL);
}
void arrives(Errand &e) { arrived(*static_cast<Fetch *>(e.of)); }

Fetch *free_fetch(bool wanted) {
    for (uint64_t looks = 0;; drivers::underline_round(looks)) {
        for (Fetch &f : g_fetches) {
            if (__atomic_load_n(&f.busy, __ATOMIC_ACQUIRE)) continue;
            __atomic_store_n(&f.round, ++g_rounds, __ATOMIC_RELAXED);
            __atomic_store_n(&f.busy, true, __ATOMIC_RELEASE); // (folios_came() looks at this first, and then at the round)
            f.wanted = wanted;
            f.n = 0;
            f.errand = Errand();
            f.errand.of = &f;
            if (!wanted) f.errand.done = arrives, f.errand.calls = false; // (until somebody lies down for it: folios_call())
            return &f;
        }
        if (!wanted) return nullptr;
        folios_here();
    }
}

// Sends for those of `n` blocks from `first` on that are neither here nor on their way, and for all the others of the
// folios that they are in: it is the same errand. Was anything missing?
bool fetch(uint32_t first, uint32_t n, bool wanted) {
    Fetch *f = nullptr;
    const auto send = [&] {
        if (f != nullptr) drivers::underline_send(f->errand);
        f = nullptr;
    };
    bool missing = false;
    for (const uint32_t end = n < g_blocks - first ? first + n : g_blocks; first < end;) {
        Folio *const l = place(first / g_per_folio);
        if (l == nullptr) break;
        uint32_t block = first - first % g_per_folio, asked = 0;
        const uint32_t behind = g_per_folio < g_blocks - block ? block + g_per_folio : g_blocks;
        for (; first < end && first < behind; ++first) asked |= folio_bit(first);
        uint32_t gone;
        {
            const Shelf shelf;
            gone = ~static_cast<uint32_t>(l->has | l->coming);
        }
        if ((gone & asked) == 0) continue;
        missing = true;
        for (; block < behind; ++block) {
            const uint8_t bit = folio_bit(block);
            if ((gone & bit) == 0) continue;
            // (Folios that lie next to one another in memory are one part, so there may be more of them.)
            const bool full = f != nullptr && f->n == drivers::kErrandParts && f->folios[f->n - 1] != l;
            if (f != nullptr && (full || f->end != block || !f->errand.add(folio_bytes(*l, block), g_block))) send();
            if (f == nullptr) {
                f = free_fetch(wanted);
                if (f == nullptr) return missing;
                f->errand.sector = static_cast<uint64_t>(block) * (g_block / drivers::kUnderlineSectorSize);
                (void)f->errand.add(folio_bytes(*l, block), g_block);
            }
            f->end = block + 1;
            const Shelf shelf;
            if (f->n == 0 || f->folios[f->n - 1] != l) {
                f->folios[f->n] = l;
                f->bits[f->n++] = 0;
            }
            f->bits[f->n - 1] |= bit;
            l->coming |= bit;
            l->failed &= static_cast<uint8_t>(~bit);
        }
    }
    send();
    return missing;
}

// Which errand brings the blocks `bits` of this folio? If all of them are out on others, and there was none left for these: the
// one that has been out for longest, for then there will be. False: none is out any more.
bool awaits(Patience &p, const Folio &l, uint8_t bits) {
    Fetch *found = nullptr;
    for (Fetch &f : g_fetches) {
        if (!__atomic_load_n(&f.busy, __ATOMIC_ACQUIRE)) continue;
        bool brings = false;
        for (uint32_t i = 0; i < f.n && !brings; ++i) brings = f.folios[i] == &l && (f.bits[i] & bits) != 0;
        if (brings || found == nullptr || g_rounds - f.round > g_rounds - found->round) found = &f;
        if (brings) break;
    }
    if (found == nullptr) return false;
    p.at = awaited(static_cast<uint32_t>(found - g_fetches), found->round);
    return true;
}

// Somebody patient comes for a block of it. Is it here (or is nobody on the way with it, if it is only to be
// written)? If not it is on its way now; or the disk has failed to bring it: that is for the old way to find out about.
bool is_here(Patience &p, Folio &l, uint32_t block, bool read) {
    const uint8_t bit = folio_bit(block);
    ++g_looks;
    if (g_trial != 0 && --g_trial == 0) { // (it has just come, for whoever asks)
        p.at = awaited(0, g_fetches[0].round - 1);
        return false;
    }
    while ((__atomic_load_n(&l.coming, __ATOMIC_ACQUIRE) & bit) != 0 || (read && (l.has & bit) == 0)) {
        if (((l.coming | l.failed) & bit) == 0) (void)fetch(block, 1, false);
        if ((l.failed & bit) != 0) return true;
        if (awaits(p, l, bit)) return false;
    }
    return true;
}

} // namespace

bool folios_open(uint32_t block_bytes, uint32_t blocks) {
    if (g_register == nullptr) {
        uint32_t bits = 10;
        while (bits < 19 && (1ull << (bits + 3)) <= tree_diagram_total_pages()) ++bits; // one for four to eight pages
        const uint32_t pages = static_cast<uint32_t>((sizeof(Folio *) << bits) + kTreeDiagramPageSize - 1) / kTreeDiagramPageSize;
        const uint64_t run = tree_diagram_alloc_run(pages);
        if (run == 0) return false;
        __builtin_memset(here(run), 0, pages * kTreeDiagramPageSize);
        g_register = reinterpret_cast<Folio **>(here(run));
        g_shift = 32 - bits;
        tree_diagram_ask(folios_give_back);
    }
    g_block = block_bytes;
    g_per_folio = kFolioBytes / block_bytes;
    g_blocks = blocks;
    while (g_folios + g_readies < kLeast) {
        Folio *const l = new_folio();
        if (l == nullptr) return false;
        const Shelf shelf;
        make_ready(*l);
    }
    return true;
}

uint8_t folio_bit(uint32_t block) { return static_cast<uint8_t>(1u << block % g_per_folio); }
uint8_t *folio_bytes(const Folio &l, uint32_t block) { return l.bytes + block % g_per_folio * g_block; }

Folio *folio_if_here(uint32_t block) {
    const Shelf shelf;
    return g_register != nullptr ? find(block / g_per_folio) : nullptr;
}

const uint8_t *folio_here(uint32_t first, uint32_t n) {
    if (__builtin_expect(g_trial != 0, false) && mine().on) return nullptr; // (each of them is to be looked at by itself)
    const uint32_t bits = ((1u << n) - 1) << first % g_per_folio;
    const Shelf shelf;
    Folio *const l = find(first / g_per_folio);
    if (l == nullptr || (l->has & bits) != bits) return nullptr;
    needed(*l);
    return folio_bytes(*l, first);
}

bool folio_comes(uint32_t block) {
    const Shelf shelf;
    const Folio *const l = find(block / g_per_folio);
    return l != nullptr && ((l->has | l->coming) & folio_bit(block)) != 0;
}

Folio *folio_of(uint32_t block, bool read) {
    if (block >= g_blocks) return nullptr;
    Folio *const l = place(block / g_per_folio);
    if (l == nullptr) return nullptr;
    const uint8_t bit = folio_bit(block);
    if (Patience &p = mine(); p.on && !is_here(p, *l, block, read)) {
        if (p.minds) pen_fails(); // (whatever operation this is part of)
        return nullptr;
    }
    if ((__atomic_load_n(&l->coming, __ATOMIC_ACQUIRE) & bit) != 0) folios_here(); // (it may have been wanted)
    for (uint64_t looks = 0; (__atomic_load_n(&l->coming, __ATOMIC_ACQUIRE) & bit) != 0;) drivers::underline_round(looks);
    if (!read || (l->has & bit) != 0) return l;
    (void)fetch(block, 1, /*wanted=*/true);
    folios_here();
    if ((l->has & bit) != 0) return l;
    // Perhaps it is one of the others that the disk cannot read.
    if (!drivers::underline_read(drivers::underline_status(), static_cast<uint64_t>(block) * (g_block / drivers::kUnderlineSectorSize), folio_bytes(*l, block), g_block)) return nullptr;
    const Shelf shelf;
    l->has |= bit;
    l->failed &= static_cast<uint8_t>(~bit);
    return l;
}
const uint8_t *folio_look(uint32_t block) {
    const Folio *const l = folio_of(block, true);
    return l != nullptr ? folio_bytes(*l, block) : nullptr;
}

// (Somebody patient hears from folio_of() what it is that he has to wait for.)
bool folios_want(uint32_t first, uint32_t n) { return first < g_blocks && fetch(first, n, /*wanted=*/!mine().on); }
void folios_ahead(uint32_t first, uint32_t n) { if (first < g_blocks) (void)fetch(first, n, false); }
void folios_here() {
    for (Fetch &f : g_fetches) {
        if (!f.wanted || !__atomic_load_n(&f.busy, __ATOMIC_ACQUIRE)) continue;
        (void)drivers::underline_wait(f.errand);
        f.wanted = false;
        arrived(f);
    }
}

void folios_patient(bool on) { mine() = {on, true, 0}; }
bool folios_are_patient() { return mine().on; }
bool folios_missed() { return mine().at != 0; }
int folios_awaited() { return mine().at; }
uint32_t folios_errand(int awaited) { return static_cast<uint32_t>(awaited - 1) % kFetches; }
bool folios_came(int awaited) {
    const Fetch &f = g_fetches[folios_errand(awaited)];
    return !__atomic_load_n(&f.busy, __ATOMIC_ACQUIRE) ||
           __atomic_load_n(&f.round, __ATOMIC_RELAXED) % kRounds != static_cast<uint32_t>(awaited - 1) / kFetches;
}
bool folios_call(int awaited) { return drivers::underline_calls(g_fetches[folios_errand(awaited)].errand); }
FoliosOnTheSpot::FoliosOnTheSpot() : was_(mine().on), minded_(mine().minds), at_(mine().at) { mine() = {}; }
FoliosOnTheSpot::~FoliosOnTheSpot() { mine() = {was_, minded_, at_}; }
FoliosNoMatter::FoliosNoMatter() : was_(mine().on), minded_(mine().minds), at_(mine().at) { mine() = {true, false, 0}; }
FoliosNoMatter::~FoliosNoMatter() { mine() = {was_, minded_, at_}; }
bool folios_news() { return __atomic_load_n(&g_landed, __ATOMIC_RELAXED) != 0; }
void folios_tell() {
    for (uint32_t landed = __atomic_exchange_n(&g_landed, 0, __ATOMIC_ACQ_REL); landed != 0; landed &= landed - 1)
        (void)item_ring(Thing::errand, __builtin_ctz(landed), kHearIn);
}
uint64_t folios_trial(uint64_t n) {
    const uint64_t looks = g_looks;
    g_looks = 0;
    g_trial = n;
    return looks;
}

static uint32_t give_back(uint32_t n, uint32_t stay) {
    uint32_t given = 0;
    while (given < n) {
        uint64_t pages[32];
        uint32_t got = 0;
        {
            const Shelf shelf;
            while (got < 32 && given + got < n && g_folios + g_readies > stay) {
                Folio *l = take_ready();
                if (l == nullptr) l = let_go();
                if (l == nullptr) break;
                pages[got++] = physical(l->bytes);
                give_blank(*l);
            }
        }
        if (got == 0) break;
        for (uint32_t i = 0; i < got; ++i) tree_diagram_free_page(pages[i]);
        given += got;
    }
    return given;
}
uint32_t folios_give_back(uint32_t n) { return give_back(n, kLeast); }
uint32_t folios_lend(uint32_t n) { return give_back(n, kLeast - kLent); }
void folios_forget() {
    {
        const Shelf shelf;
        g_look += kFolioLooks;
        for (Folio *l; (l = let_go()) != nullptr;) make_ready(*l);
    }
    while (folios_give_back(1024) != 0) {}
}

FoliosState folios_state() {
    const Shelf shelf;
    return {g_folios + g_readies, static_cast<uint64_t>(g_wet_blocks + g_ink_blocks) * g_block, static_cast<uint64_t>(g_way_blocks) * g_block};
}
uint64_t folios_memory_left() {
    const FoliosState l = folios_state();
    const uint64_t stay = kLeast + (l.wet + l.on_way + kFolioBytes - 1) / kFolioBytes;
    const uint64_t all = tree_diagram_total_pages(), used = tree_diagram_used_pages();
    return (all > used ? all - used : 0) + (l.pages > stay ? l.pages - stay : 0);
}

} // namespace index
