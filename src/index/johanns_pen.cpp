#include "index/johanns_pen.hpp"

#include "arch/aarch64/cpu.hpp"
#include "drivers/underline.hpp"
#include "index/dark_matter.hpp"
#include "index/hound_dog.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/item.hpp"
#include "index/lateran.hpp"
#include "index/perfect_memory.hpp"
#include "index/system_scan.hpp" // scan_frequency()
#include "index/teleport.hpp"
#include "index/tree_diagram.hpp"

namespace index {

namespace {

namespace district = index::imaginary_number_district;
using drivers::Errand;
using drivers::Haul;

constexpr uint32_t kMost = 512;    // blocks of metadata in one transaction, however long the journal is
constexpr uint32_t kSectors = 8;   // of a block
constexpr uint32_t kSector = drivers::kUnderlineSectorSize;

uint32_t g_block = kFolioBytes, g_per_folio = 1, g_volume = 0; // bytes of a block, blocks in a folio, blocks of the volume
uint32_t g_most = kMost;
uint32_t g_map[2 * kMost];  // the journal's blocks; one half after the other
uint32_t g_half = 0;        // blocks of one half; 0: there is no journal

// ---- transactions -------------------------------------------------------------------------
struct Word { // a block of metadata that has been changed
    Folio *folio;
    uint8_t *before;        // a bitmap: what it said before the transaction
    uint32_t block;
    uint32_t op;            // the last operation that has changed it
    uint32_t undo;          // and what it has noted for the case that it fails
    uint32_t was[kSectors]; // what the disk has there, as a hash of each sector
    bool fresh;             // or nobody knows, or it does not matter
    bool gone;              // it is nobody's any more, and need not be written
};
struct Scroll {
    PenTicket number;
    uint32_t n;                 // words
    uint32_t lines;             // of these are written; closed ones: in the order of their blocks
    uint32_t pages;             // for what they say in the end
    uint8_t *page[kMost];
    uint16_t line[kMost];
    uint32_t maps;              // words that are bitmaps of blocks
    uint16_t map[kMost];
    Word words[kMost];
};
Scroll g_scrolls[2] = {};
Scroll *g_open = &g_scrolls[0], *g_shut = &g_scrolls[1];
uint32_t g_open_words = 0; // that the open one has, for whoever asks without the lock
void has_words(Scroll &s, uint32_t n) {
    s.n = n;
    if (&s == g_open) __atomic_store_n(&g_open_words, n, __ATOMIC_RELAXED);
}
Folio *g_wet = nullptr, **g_wet_end = &g_wet; // contents of files for the open one
uint64_t g_since = 0; // when the open one was changed for the first time; 0: it has not been
bool g_close = false; // somebody waits for it (set with the lock of the file system, asked anywhere)
bool asked_for() { return __atomic_load_n(&g_close, __ATOMIC_RELAXED); }

uint8_t *image(const Scroll &s, uint32_t line) { return s.page[line / g_per_folio] + line % g_per_folio * g_block; }

// Finds accidents -- a block of another time, or half of one --, not intentions. `n`: a multiple of 8.
uint64_t hash_of(const uint8_t *p, uint32_t n) {
    uint64_t h = 0x9E3779B97F4A7C15ull;
    const auto *const w = reinterpret_cast<const uint64_t *>(p);
    for (uint32_t i = 0; i < n / 8; ++i) {
        h = (h ^ w[i]) * 0xD6E8FEB86659FD93ull;
        h ^= h >> 32;
    }
    return h;
}

// ---- pieces of memory of a block's size -----------------------------------------------------
struct Spare {
    Spare *next;
};
Spare *g_spare = nullptr;
uint32_t g_spares = 0;
void give_copy(uint8_t *copy) {
    if (copy == nullptr) return;
    if (g_spares == kPenOwn) return dark_matter_free(copy);
    auto *const s = reinterpret_cast<Spare *>(copy);
    s->next = g_spare;
    g_spare = s;
    ++g_spares;
}

// ---- the operation that is going on -----------------------------------------------------------
struct Undo { // a word, before the operation changed it for the first time
    uint8_t *copy; // nullptr: what it said does not matter
    uint32_t word;
    bool joined, gone, wet;
};
struct Operation {
    uint32_t number = 0; // (none yet)
    uint32_t depth = 0;
    uint32_t words = 0; // of the open transaction when it began
    uint32_t enough = 0; // so many are to do if it can be done in parts
    uint32_t n = 0;
    Undo undo[kMost];
    Folio *left = nullptr; // with blocks that it has given up
    bool failed = false;  // something could not be changed
    bool full = false;    // the transaction has no more room
    bool no_memory = false; // nor the memory
    bool no_block = false; // nor the volume
    bool second = false;  // it is done again
};
constinit Operation g_op = {};
uint64_t g_undone = 0, g_repeated = 0;
bool g_test_undo = false, g_test_again = false;

// When it is the second time, and nobody else is there who could make room, the cache lends some of what it keeps.
template <typename Take> auto must_have(Take take) {
    auto got = take();
    for (uint32_t i = 0; !got && g_op.second && i < 8 && folios_lend(8) != 0; ++i) got = take();
    return got;
}
uint8_t *copy_of(const uint8_t *bytes) {
    void *to = g_spare;
    if (g_spare != nullptr) g_spare = g_spare->next, --g_spares;
    else to = must_have([] { return dark_matter_alloc(g_block); });
    if (to != nullptr) __builtin_memcpy(to, bytes, g_block);
    return static_cast<uint8_t *>(to);
}
void drop_befores(Scroll &s) { // (of one that is closed: nobody asks for them any more)
    while (s.maps != 0) give_copy(s.words[s.map[--s.maps]].before);
}

Word *word_of(const Folio &l, uint32_t block) {
    const uint16_t w = l.word[block % g_per_folio];
    return w != 0 ? &g_open->words[w - 1] : nullptr;
}
void changed() {
    if (g_since == 0) __atomic_store_n(&g_since, arch::counter() | 1, __ATOMIC_RELAXED);
}
// (with g_shelf)
void wets(Folio &l, uint8_t bit) {
    if ((l.wet & bit) != 0) return;
    ++g_wet_blocks;
    if (l.wet == 0) {
        l.next_wet = nullptr;
        l.wet_at = g_wet_end;
        *g_wet_end = &l;
        g_wet_end = &l.next_wet;
    }
    l.wet |= bit;
}
void dries(Folio &l, uint8_t bit) {
    if ((l.wet & bit) == 0) return;
    --g_wet_blocks;
    l.wet &= static_cast<uint8_t>(~bit);
    if (l.wet != 0) return;
    *l.wet_at = l.next_wet;
    (l.next_wet != nullptr ? l.next_wet->wet_at : g_wet_end) = l.wet_at;
}

void undo() {
    Scroll &s = *g_open;
    for (uint32_t i = g_op.n; i-- != 0;) {
        const Undo &u = g_op.undo[i];
        Word &w = s.words[u.word];
        Folio &l = *w.folio;
        const uint8_t bit = folio_bit(w.block);
        if (u.copy != nullptr) __builtin_memcpy(folio_bytes(l, w.block), u.copy, g_block);
        {
            const Shelf shelf;
            if (u.copy == nullptr) l.has &= static_cast<uint8_t>(~bit);
            if (u.wet) wets(l, bit);
            if (u.joined) {
                l.ink &= static_cast<uint8_t>(~bit);
                l.word[w.block % g_per_folio] = 0;
                --g_ink_blocks;
            }
        }
        w.gone = u.gone;
        if (u.copy != w.before) give_copy(u.copy);
        if (u.joined) give_copy(w.before);
    }
    has_words(s, g_op.words);
    while (s.maps != 0 && s.map[s.maps - 1] >= s.n) --s.maps;
    const Shelf shelf;
    for (Folio *l = g_op.left; l != nullptr; l = l->next_left) l->left = 0, l->in_left = false;
}
void keep() {
    for (uint32_t i = 0; i < g_op.n; ++i)
        if (const Undo &u = g_op.undo[i]; u.copy != g_open->words[u.word].before) give_copy(u.copy);
    const Shelf shelf;
    for (Folio *l = g_op.left; l != nullptr; l = l->next_left) {
        // What nobody has any more need not be written.
        for (uint32_t k = 0; k < g_per_folio; ++k) {
            const auto bit = static_cast<uint8_t>(1u << k);
            if ((l->left & bit) == 0) continue;
            if ((l->wet & bit) != 0) scan_took_back(g_block / kSector);
            dries(*l, bit);
            if ((l->ink & bit) != 0) g_open->words[l->word[k] - 1].gone = true;
        }
        l->left = 0;
        l->in_left = false;
    }
}

// ---- the disk's part -------------------------------------------------------------------------
//
// One transaction after the other is brought to the disk, step by step: what belongs to a step is sent, as
// much as there are loads for, and when all of it is back the next one begins. Whoever finds that something
// is back does that (under g_ink; the lock of the file system is not needed).
AntiSkill g_ink;
struct Ink {
    uint64_t flags = anti_skill_lock_irqsave(g_ink);
    Ink() = default;
    ~Ink() { anti_skill_unlock_irqrestore(g_ink, flags); }
    Ink(const Ink &) = delete;
    Ink &operator=(const Ink &) = delete;
};
enum class Step : uint32_t {
    idle,
    writing,  // the contents of files, and the list and what it is about into the journal
    washing,  // (a flush: with it goes what the transaction before has put in its place)
    signing,  // the header: committed
    sealing,  // (a flush) -- it counts
    placing,  // each block of metadata where it belongs
    rinsing,  // (a flush)
    clearing, // the header: nothing needs the journal
};
Step g_step = Step::idle;
bool g_sent = false;        // the one errand of this step has been sent
uint32_t g_out = 0;         // errands that are not back
uint32_t g_at = 0;          // the next of what is sent in this step
Folio *g_due = nullptr;      // the contents of files that have still to be sent
bool g_unclean = false;     // the last header says that something may have to be played back
bool g_broken = false;      // something of the journal or of the metadata did not get to the disk
PenTicket g_count = 0, g_settled = 0, g_in_place = 0; // these count; are in their places; somebody waits for those
PenTicket g_lost = 0;       // of this one contents of files did not get to the disk
bool g_failed = false;
uint32_t g_tidings = 0;
uint64_t g_seq = 0;         // the journal's own count
uint32_t g_list_blocks = 0; // of the closed one
uint64_t g_list_hash = 0;

struct Load { // an errand, and whose contents it carries
    Errand errand;
    Folio *folios[drivers::kErrandParts];
    uint8_t bits[drivers::kErrandParts];
    uint32_t n = 0;
    uint32_t end = 0; // the block behind the last one
    Load *next = nullptr;
};
constexpr uint32_t kLoads = 32;
alignas(Load) uint8_t g_loads[kLoads][sizeof(Load)]; // (take_load() makes them)
Load *g_idle_loads = nullptr;
uint32_t g_loads_made = 0;
alignas(16) uint8_t g_list[kMost * (16 + 4 * kSectors) + kFolioBytes]; // what the journal says about a transaction
alignas(16) uint8_t g_header[kFolioBytes];

bool journals() { return g_half != 0; }
bool signs() { return journals() && (g_shut->lines != 0 || g_unclean); }
bool keeps() { return drivers::underline_status().keeps; }

void go_on();
void came_back(Errand &e) {
    Load &load = *static_cast<Load *>(e.of);
    const Ink ink;
    if (!e.ok) {
        if (load.n != 0) __atomic_store_n(&g_lost, g_shut->number, __ATOMIC_RELEASE);
        else g_broken = true;
    }
    if (load.n != 0) {
        const Shelf shelf;
        for (uint32_t i = 0; i < load.n; ++i) {
            Folio &l = *load.folios[i];
            __atomic_store_n(&l.under, static_cast<uint8_t>(l.under & ~load.bits[i]), __ATOMIC_RELEASE);
            g_way_blocks -= static_cast<uint32_t>(__builtin_popcount(load.bits[i]));
        }
    }
    load.next = g_idle_loads;
    g_idle_loads = &load;
    --g_out;
    go_on();
}

// nullptr: all of them are out.
Load *take_load(Haul what) {
    Load *load = g_idle_loads;
    if (load != nullptr) g_idle_loads = load->next;
    else if (g_loads_made < kLoads) load = reinterpret_cast<Load *>(g_loads[g_loads_made++]);
    else return nullptr;
    load->errand = Errand();
    load->errand.what = what;
    load->errand.done = came_back;
    load->errand.of = load;
    load->n = 0;
    load->end = 0;
    return load;
}
void send(Load &load) {
    ++g_out;
    drivers::underline_send(load.errand);
}
// `n` blocks from `block` on, from `bytes`. False: they are not next to the others, or it is full.
bool add(Load &load, uint32_t block, const uint8_t *bytes, uint32_t n) {
    if (load.errand.parts != 0 && load.end != block) return false;
    if (!load.errand.add(bytes, n * g_block)) return false;
    if (load.end == 0) load.errand.sector = static_cast<uint64_t>(block) * (g_block / kSector);
    load.end = block + n;
    return true;
}

// Each of these sends what there are loads for. True: that was all.
bool send_contents() {
    while (g_due != nullptr) {
        Load *const load = take_load(Haul::write);
        if (load == nullptr) return false;
        while (Folio *const l = load->n < drivers::kErrandParts ? g_due : nullptr) {
            // The first of its blocks, and those that follow it.
            const auto first = static_cast<uint32_t>(__builtin_ctz(l->due));
            uint32_t n = 1;
            while (first + n < g_per_folio && (l->due >> (first + n) & 1) != 0) ++n;
            const uint32_t block = l->number * g_per_folio + first;
            if (!add(*load, block, folio_bytes(*l, block), n)) break;
            const auto bits = static_cast<uint8_t>(((1u << n) - 1) << first);
            load->folios[load->n] = l;
            load->bits[load->n++] = bits;
            const Shelf shelf;
            l->under |= bits;
            l->due &= static_cast<uint8_t>(~bits);
            if (l->due == 0) g_due = l->next_due;
        }
        send(*load);
    }
    return true;
}
uint32_t half_of(uint64_t seq) { return static_cast<uint32_t>(seq % 2) * g_half; }
bool send_journal() {
    const uint32_t all = journals() ? g_list_blocks + g_shut->lines : 0;
    while (g_at < all) {
        Load *const load = take_load(Haul::write);
        if (load == nullptr) return false;
        while (g_at < all && add(*load, g_map[half_of(g_seq + 1) + 1 + g_at],
                                 g_at < g_list_blocks ? g_list + g_at * g_block : image(*g_shut, g_at - g_list_blocks), 1))
            ++g_at;
        send(*load);
    }
    return true;
}
bool send_places() {
    while (g_at < g_shut->lines) {
        Load *const load = take_load(Haul::write);
        if (load == nullptr) return false;
        while (g_at < g_shut->lines && add(*load, g_shut->words[g_shut->line[g_at]].block, image(*g_shut, g_at), 1)) ++g_at;
        send(*load);
    }
    return true;
}
bool send_flush() {
    if (g_sent || !keeps()) return true;
    Load *const load = take_load(Haul::flush);
    if (load == nullptr) return false;
    send(*load);
    return g_sent = true;
}

constexpr uint32_t kClean = 0, kCommitted = 1;
void put32(uint8_t *p, uint32_t v) { __builtin_memcpy(p, &v, 4); }
void put64(uint8_t *p, uint64_t v) { __builtin_memcpy(p, &v, 8); }
uint32_t get32(const uint8_t *p) { uint32_t v; __builtin_memcpy(&v, p, 4); return v; }
uint64_t get64(const uint8_t *p) { uint64_t v; __builtin_memcpy(&v, p, 8); return v; }
constexpr char kMagic[9] = "IDXJPEN2", kMagicBefore[9] = "IDXJPEN1";
bool says(const uint8_t *p, const char *magic) { return __builtin_memcmp(p, magic, 8) == 0; }

void write_header(uint32_t state, uint64_t seq, uint32_t lines, uint32_t list_blocks, uint64_t list_hash) {
    __builtin_memset(g_header, 0, g_block);
    __builtin_memcpy(g_header, kMagic, 8);
    put32(g_header + 8, 2);
    put32(g_header + 12, g_block);
    put32(g_header + 16, 2 * g_half);
    put32(g_header + 20, state);
    put64(g_header + 24, seq);
    put32(g_header + 32, lines);
    put32(g_header + 36, list_blocks);
    put64(g_header + 40, list_hash);
    put64(g_header + 56, hash_of(g_header, 56));
}
bool send_header(uint32_t state, uint64_t seq) {
    if (g_sent) return true;
    Load *const load = take_load(Haul::write);
    if (load == nullptr) return false;
    write_header(state, seq, state == kCommitted ? g_shut->lines : 0, state == kCommitted ? g_list_blocks : 0, state == kCommitted ? g_list_hash : 0);
    (void)add(*load, g_map[half_of(seq)], g_header, 1);
    send(*load);
    return g_sent = true;
}

// Somebody may have got what they wait for: that something is on the disk (kHearIn), or room (kHearOut). They are
// told as soon as no lock is held here: pen_tells().
void tidings(uint32_t what) { __atomic_fetch_or(&g_tidings, what, __ATOMIC_RELEASE); }
void counts() {
    __atomic_store_n(&g_count, g_shut->number, __ATOMIC_RELEASE);
    tidings(kHearIn);
}
void settles() {
    __atomic_store_n(&g_settled, g_shut->number, __ATOMIC_RELEASE);
    tidings(kHearIn);
}
// All its blocks of metadata are where they belong.
void placed() {
    Scroll &s = *g_shut;
    const Shelf shelf;
    for (uint32_t i = 0; i < s.lines; ++i) {
        const Word &w = s.words[s.line[i]];
        w.folio->kept &= static_cast<uint8_t>(~folio_bit(w.block));
    }
    g_kept_blocks -= s.lines;
}

void next_step() {
    switch (g_step) {
    case Step::idle: break;
    case Step::writing:
        g_step = journals() || g_shut->lines == 0 ? Step::washing : Step::placing;
        tidings(kHearOut); // (the contents of files are no longer in the way)
        break;
    case Step::washing:
        if (signs()) {
            g_step = Step::signing;
            break;
        }
        counts(); // (there was no metadata)
        settles();
        g_step = Step::idle;
        break;
    case Step::signing:
        ++g_seq;
        g_unclean = true;
        g_step = Step::sealing;
        break;
    case Step::sealing:
        counts();
        g_step = Step::placing;
        break;
    case Step::placing:
        placed();
        // The next one that is closed needs no more than that; only who asks for it, or a disk that has
        // nothing else to do, makes everything tidy.
        g_step = !journals() || !asked_for() || static_cast<int32_t>(g_in_place - g_settled) > 0 ? Step::rinsing : Step::idle;
        break;
    case Step::rinsing:
        if (!journals()) {
            counts();
            settles();
        }
        g_step = journals() ? Step::clearing : Step::idle;
        break;
    case Step::clearing:
        g_unclean = false;
        settles();
        g_step = Step::idle;
        break;
    }
    g_sent = false;
    g_at = 0;
}
void go_on() { // (with g_ink)
    while (g_step != Step::idle && !g_failed) {
        bool all = true;
        switch (g_step) {
        case Step::idle: break;
        case Step::writing: all = send_contents() && send_journal(); break;
        case Step::signing: all = send_header(kCommitted, g_seq + 1); break;
        case Step::clearing: all = send_header(kClean, g_seq); break;
        case Step::placing: all = send_places(); break;
        case Step::washing:
        case Step::sealing:
        case Step::rinsing: all = send_flush(); break;
        }
        if (!all || g_out != 0) return;
        if (g_broken) { // it stops here, for good: what the disk has is in order, with the journal
            __atomic_store_n(&g_failed, true, __ATOMIC_RELEASE);
            district::writeln("[JohannsPen] the disk has not taken what was written: nothing is changed on it any more");
            tidings(kHearIn | kHearOut);
            return;
        }
        next_step();
    }
}

// ---- closing a transaction ---------------------------------------------------------------------
bool empty() { return g_open->n == 0 && g_wet_blocks == 0; }
uint32_t entry_bytes() { return 16 + 4 * (g_block / kSector); }

void sort(Scroll &s) { // by block (Shell's way)
    for (uint32_t gap = s.lines / 2; gap != 0; gap /= 2)
        for (uint32_t i = gap; i < s.lines; ++i) {
            const uint16_t x = s.line[i];
            uint32_t k = i;
            for (; k >= gap && s.words[s.line[k - gap]].block > s.words[x].block; k -= gap) s.line[k] = s.line[k - gap];
            s.line[k] = x;
        }
}

// The open transaction is closed, and the disk begins with it. (The one before is through.)
void close() {
    Scroll &s = *g_open;
    const Ink ink;
    Scroll &other = *g_shut; // (what it has is not needed any more)
    drop_befores(s);
    while (other.pages > kPenOwn) tree_diagram_free_page(reinterpret_cast<uint64_t>(other.page[--other.pages]) & ~kHighHalfBase);
    s.lines = 0;
    for (uint32_t i = 0; i < s.n; ++i)
        if (!s.words[i].gone) s.line[s.lines++] = static_cast<uint16_t>(i);
    sort(s);
    // What they say now is what the disk gets, whatever is done to them from here on.
    const uint32_t sectors = g_block / kSector, entry = entry_bytes();
    g_list_blocks = journals() ? (s.lines * entry + g_block - 1) / g_block : 0;
    if (g_list_blocks != 0) __builtin_memset(g_list + s.lines * entry, 0, g_list_blocks * g_block - s.lines * entry);
    for (uint32_t i = 0; i < s.lines; ++i) {
        const Word &w = s.words[s.line[i]];
        uint8_t *const to = image(s, i);
        __builtin_memcpy(to, folio_bytes(*w.folio, w.block), g_block);
        if (!journals()) continue;
        uint8_t *const e = g_list + i * entry;
        put32(e, w.block);
        put32(e + 4, w.fresh ? 1 : 0);
        put64(e + 8, hash_of(to, g_block));
        for (uint32_t k = 0; k < sectors; ++k) put32(e + 16 + 4 * k, w.was[k]);
    }
    g_list_hash = hash_of(g_list, g_list_blocks * g_block);
    {
        const Shelf shelf;
        for (uint32_t i = 0; i < s.n; ++i) {
            const Word &w = s.words[i];
            const uint8_t bit = folio_bit(w.block);
            w.folio->ink &= static_cast<uint8_t>(~bit);
            w.folio->word[w.block % g_per_folio] = 0;
            if (!w.gone) w.folio->kept |= bit;
        }
        g_ink_blocks -= s.n;
        g_kept_blocks += s.lines;
        Folio **end = &g_due;
        for (Folio *l = g_wet; l != nullptr; l = l->next_wet) {
            l->due = l->wet;
            l->wet = 0;
            l->next_due = nullptr;
            *end = l;
            end = &l->next_due;
        }
        g_way_blocks += g_wet_blocks;
        g_wet_blocks = 0;
        g_wet = nullptr;
        g_wet_end = &g_wet;
    }
    g_shut = &s;
    g_open = &other;
    other.number = s.number + 1;
    has_words(other, 0);
    __atomic_store_n(&g_since, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_close, false, __ATOMIC_RELAXED);
    g_sent = false;
    g_at = 0;
    g_step = Step::writing;
    go_on();
    tidings(kHearOut);
}

bool idle() {
    const Ink ink;
    return g_step == Step::idle;
}
// Bytes that the disk has not got, in per cent of the memory that is there for that or could be.
bool dirtier_than(uint32_t per_cent) {
    const FoliosState l = folios_state();
    const uint64_t pages = tree_diagram_total_pages() - tree_diagram_used_pages() + l.pages;
    return (l.wet + l.on_way) / kTreeDiagramPageSize * 100 > pages * per_cent;
}
bool in_time() {
    const uint64_t since = __atomic_load_n(&g_since, __ATOMIC_RELAXED);
    return since == 0 || arch::counter() < since + kPenSeconds * scan_frequency();
}
bool presses() {
    if (asked_for()) return true;
    return __atomic_load_n(&g_since, __ATOMIC_RELAXED) != 0 && (!in_time() || __atomic_load_n(&g_open_words, __ATOMIC_RELAXED) > g_most / 2 || dirtier_than(kPenSoon));
}
// Closes it if it is time for that. (Not in the middle of an operation.)
void tend() {
    if (g_op.depth != 0 || pen_failed() || !idle() || !presses()) return;
    if (empty() && !asked_for()) __atomic_store_n(&g_since, 0, __ATOMIC_RELAXED); // (what was written has been given up again)
    else close();
}

// Waits on this CPU until `done`. (With the lock of the file system, not in the middle of an operation.)
template <typename Done> void wait_until(Done done) {
    for (uint64_t looks = 0; !done() && !pen_failed();) {
        tend();
        drivers::underline_round(looks);
    }
}

} // namespace

// ---- operations ------------------------------------------------------------------------------------

bool pen_begin() {
    if (g_op.depth != 0) return ++g_op.depth, true;
    if (pen_failed() || folios_missed()) return false;
    // (Whoever writes very much in one call, or has not asked pen_crowded(), waits here on this CPU.)
    const auto room = [] { return g_open->n + kPenRoom <= g_most && !dirtier_than(kPenCrowded); };
    if (!room()) {
        __atomic_store_n(&g_close, true, __ATOMIC_RELAXED);
        wait_until(room);
        if (pen_failed()) return false;
    }
    if (++g_op.number == 0) g_op.number = 1; // (0: no operation)
    g_op.depth = 1;
    g_op.words = g_open->n;
    g_op.n = 0;
    g_op.left = nullptr;
    g_op.failed = g_op.full = g_op.no_memory = g_op.no_block = false;
    g_op.enough = folios_memory_left() < 2 * kPenRoom ? kPenOwn / 2 : kPenRoom - kPenOwn;
    return true;
}

PenEnd pen_end(bool good) {
    if (--g_op.depth != 0) return good ? PenEnd::done : PenEnd::undone;
    if (g_test_undo && good && !folios_missed()) {
        g_test_undo = false;
        g_op.failed = true;
        g_op.second = true;
    }
    if (g_test_again && !g_op.second && !folios_missed()) {
        g_test_again = false;
        g_op.failed = g_op.full = true;
    }
    if (folios_missed()) g_op.failed = true;
    if (good && !g_op.failed && (!g_op.no_block || g_op.second)) {
        keep();
        folios_patient(false);
        g_op.second = false;
        tend();
        return PenEnd::done;
    }
    undo();
    if ((g_op.full || g_op.no_memory || g_op.no_block) && !g_op.second && !folios_missed()) {
        // It has to be the only one in its transaction, what has lately been given up has to count, or nothing at all is
        // to be held for the disk.
        pen_wait(pen_now(), /*in_place=*/g_op.no_memory);
        ++g_repeated;
        g_op.second = true;
        return PenEnd::again;
    }
    g_op.second = false;
    ++g_undone;
    if (g_op.no_memory) hound_refused(1);
    return g_op.no_memory ? PenEnd::short_of_memory : g_op.failed ? PenEnd::broken : PenEnd::undone;
}

bool pen_enough() { return g_op.n >= g_op.enough; }
void pen_fails() { g_op.failed = true; }
void pen_no_memory() { g_op.failed = g_op.no_memory = true; }

uint8_t *pen_change(uint32_t block, PenBlock what) {
    Scroll &s = *g_open;
    const auto fails = [] { pen_fails(); return nullptr; };
    const auto no_memory = [] { pen_no_memory(); return nullptr; };
    Folio *const folio = folio_of(block, what != PenBlock::fresh);
    if (folio == nullptr) return folio_if_here(block) == nullptr && block < g_volume ? no_memory() : fails();
    if (g_op.depth == 0) return fails();
    Folio &l = *folio;
    const uint8_t bit = folio_bit(block);
    uint8_t *const bytes = folio_bytes(l, block);
    // (What the closed transaction writes of a file's contents it has to write as that was.)
    for (uint64_t looks = 0;; drivers::underline_round(looks)) {
        if (pen_failed()) return fails();
        const Shelf shelf;
        if (((l.due | l.under) & bit) == 0) break;
    }
    Word *w = word_of(l, block);
    const bool joins = w == nullptr;
    if (joins) {
        if (s.n >= g_most) {
            g_op.full = true;
            return fails();
        }
        if (s.pages * g_per_folio <= s.n) {
            const uint64_t page = must_have(tree_diagram_page_if_any);
            if (page == 0) return no_memory();
            s.page[s.pages++] = reinterpret_cast<uint8_t *>(teleport_high_alias(page));
        }
        uint8_t *before = nullptr;
        if (what == PenBlock::bitmap && (before = copy_of(bytes)) == nullptr) return no_memory();
        w = &s.words[s.n];
        *w = {folio, before, block, 0, 0, {}, what == PenBlock::fresh || what == PenBlock::data || (l.wet & bit) != 0, false};
        if (!w->fresh)
            for (uint32_t k = 0; k < g_block / kSector; ++k) w->was[k] = static_cast<uint32_t>(hash_of(bytes + k * kSector, kSector));
    }
    if (w->op != g_op.number) {
        uint8_t *copy = joins ? w->before : nullptr;
        if (copy == nullptr && what != PenBlock::fresh && (copy = copy_of(bytes)) == nullptr) {
            if (joins) give_copy(w->before);
            return no_memory();
        }
        w->undo = g_op.n;
        g_op.undo[g_op.n++] = {copy, static_cast<uint32_t>(w - s.words), joins, w->gone, (l.wet & bit) != 0};
        w->op = g_op.number;
    }
    w->gone = false;
    changed();
    const Shelf shelf;
    if (joins) {
        if (w->before != nullptr) s.map[s.maps++] = static_cast<uint16_t>(s.n);
        has_words(s, s.n + 1);
        l.word[block % g_per_folio] = static_cast<uint16_t>(s.n);
        l.ink |= bit;
        ++g_ink_blocks;
    }
    dries(l, bit); // (the journal takes it along)
    l.has |= bit;
    l.left &= static_cast<uint8_t>(~bit);
    return bytes;
}

uint8_t *pen_data(uint32_t block, bool whole) {
    Folio *const l = folio_of(block, !whole);
    if (l == nullptr) {
        if (folio_if_here(block) == nullptr && block < g_volume) pen_no_memory();
        return nullptr;
    }
    const uint8_t bit = folio_bit(block);
    changed();
    if ((l->wet & bit) == 0) scan_wrote(g_block / kSector);
    const Shelf shelf;
    if ((l->ink & bit) == 0 || word_of(*l, block)->gone) wets(*l, bit);
    l->has |= bit;
    l->left &= static_cast<uint8_t>(~bit);
    return folio_bytes(*l, block);
}

void pen_give_up(uint32_t block) {
    Folio *const l = folio_if_here(block);
    const uint8_t bit = folio_bit(block);
    if (l == nullptr || ((l->wet | l->ink) & bit) == 0) return; // (the disk has nothing to come of it)
    const Shelf shelf;
    l->left |= bit;
    if (l->in_left) return;
    l->in_left = true;
    l->next_left = g_op.left;
    g_op.left = l;
}

PenBefore pen_before(uint32_t block) {
    PenBefore b = {nullptr, nullptr};
    if (const Folio *const l = folio_if_here(block); l != nullptr)
        if (const Word *const w = word_of(*l, block); w != nullptr) {
            b.open = w->before;
            if (w->op == g_op.number) b.now = g_op.undo[w->undo].copy;
        }
    return b;
}
void pen_no_block() {
    // Is there one that was taken before the transaction, and is not now?
    const Scroll &s = *g_open;
    for (uint32_t i = 0; i < s.maps; ++i) {
        const Word &w = s.words[s.map[i]];
        const auto *const was = reinterpret_cast<const uint64_t *>(w.before), *const is = reinterpret_cast<const uint64_t *>(folio_bytes(*w.folio, w.block));
        for (uint32_t k = 0; k < g_block / 8; ++k)
            if ((was[k] & ~is[k]) != 0) g_op.no_block = true;
    }
}

// ---- when it is on the disk ------------------------------------------------------------------------

PenTicket pen_now() { return g_op.depth == 0 && empty() ? g_open->number - 1 : g_open->number; }
bool pen_counts(PenTicket t) { return static_cast<int32_t>(__atomic_load_n(&g_count, __ATOMIC_ACQUIRE) - t) >= 0; }
bool pen_settled(PenTicket t) { return static_cast<int32_t>(__atomic_load_n(&g_settled, __ATOMIC_ACQUIRE) - t) >= 0; }
bool pen_failed() { return __atomic_load_n(&g_failed, __ATOMIC_ACQUIRE); }
bool pen_lost(PenTicket t) { return pen_failed() || __atomic_load_n(&g_lost, __ATOMIC_ACQUIRE) == t; }

void pen_wants(PenTicket t, bool in_place) {
    if (in_place) {
        const Ink ink;
        if (static_cast<int32_t>(t - g_in_place) > 0) g_in_place = t;
    }
    if (!pen_counts(t) && t == g_open->number) __atomic_store_n(&g_close, true, __ATOMIC_RELAXED);
    tend();
}
void pen_wait(PenTicket t, bool in_place) {
    pen_wants(t, in_place);
    wait_until([&] { return in_place ? pen_settled(t) : pen_counts(t); });
}

// (Is one to be closed, and can it be?)
static bool waits() { return presses() && !pen_failed() && idle(); }
bool pen_stirs() { return pen_news() || drivers::underline_stirs() || waits(); }
uint64_t pen_next_due() {
    const uint64_t since = __atomic_load_n(&g_since, __ATOMIC_RELAXED);
    return since == 0 || !idle() || pen_failed() ? 0 : since + kPenSeconds * scan_frequency();
}
void pen_beat() {
    drivers::underline_finish();
    // (The kernel's own shell may be interrupted while it has the lock: then it is not for us to go on.)
    if (waits() && !lateran_held()) {
        const LateranSection section;
        tend();
    }
    if (pen_news()) pen_tells();
}
bool pen_crowded() { return !pen_failed() && (__atomic_load_n(&g_open_words, __ATOMIC_RELAXED) > g_most / 4 * 3 || dirtier_than(kPenCrowded)); }
bool pen_news() { return __atomic_load_n(&g_tidings, __ATOMIC_RELAXED) != 0 || folios_news(); }
void pen_tells() {
    folios_tell();
    if (const uint32_t what = __atomic_exchange_n(&g_tidings, 0, __ATOMIC_ACQ_REL); what != 0) (void)item_ring(Thing::disk, 0, what);
}
void pen_room() {
    if (g_op.depth == 0 && pen_crowded()) {
        __atomic_store_n(&g_close, true, __ATOMIC_RELAXED);
        wait_until([] { return !pen_crowded(); });
    }
}
bool pen_relieves() {
    const LateranSection section;
    const FoliosState l = folios_state();
    if (g_op.depth != 0 || pen_failed() || l.wet + l.on_way == 0) return false;
    pen_wait(pen_now(), false);
    return !pen_failed();
}

// ---- a volume, and what has been written about it -------------------------------------------------------

namespace {

constexpr uint32_t kSuper = 0xFFFFFFFF; // in the journal of old: the superblock, by itself

bool from_disk(uint32_t block, uint8_t *to) {
    if (block == kSuper) {
        __builtin_memset(to, 0, g_block);
        return drivers::underline_read(drivers::underline_status(), 2, to, 1024);
    }
    return drivers::underline_read(drivers::underline_status(), static_cast<uint64_t>(block) * (g_block / kSector), to, g_block);
}
bool to_disk(uint32_t block, const uint8_t *from) {
    if (block == kSuper) return drivers::underline_write(drivers::underline_status(), 2, from, 1024);
    return drivers::underline_write(drivers::underline_status(), static_cast<uint64_t>(block) * (g_block / kSector), from, g_block);
}
bool flush() {
    if (!keeps()) return true;
    Errand e;
    e.what = Haul::flush;
    drivers::underline_send(e);
    return drivers::underline_wait(e);
}
uint64_t old_hash(const uint8_t *p, uint32_t n) { // (FNV-1a)
    uint64_t h = 1469598103934665603ull;
    for (uint32_t i = 0; i < n; ++i) h = (h ^ p[i]) * 1099511628211ull;
    return h;
}

struct Header {
    bool old = false, good = false;
    uint32_t state = 0, lines = 0, events = 0, list_blocks = 0;
    uint64_t seq = 0, list_hash = 0;
};
alignas(16) uint8_t g_page[kFolioBytes], g_other_page[kFolioBytes];
Header header_at(uint32_t block) {
    Header h;
    if (!from_disk(block, g_page)) return h;
    h.old = says(g_page, kMagicBefore);
    if (!h.old && !says(g_page, kMagic)) return h;
    h.good = get32(g_page + 8) == (h.old ? 1 : 2) && get32(g_page + 12) == g_block && get32(g_page + 16) == 2 * g_half &&
             get64(g_page + 56) == (h.old ? old_hash(g_page, 56) : hash_of(g_page, 56));
    h.state = get32(g_page + 20);
    h.seq = get64(g_page + 24);
    h.lines = get32(g_page + 32);
    h.events = h.old ? get32(g_page + 36) : 0;
    h.list_blocks = get32(g_page + (h.old ? 40 : 36));
    h.list_hash = get64(g_page + (h.old ? 48 : 40));
    return h;
}

// The list: for each block which one it is, a hash of what the journal says of it, and hashes of what it may have
// been before. (Of old: 24 bytes for each block, and then 16 for each time that one had been written.)
constexpr uint32_t kOldEntry = 24, kOldEvent = 16;
struct Line {
    uint32_t block;
    uint64_t hash;
    const uint8_t *entry;
};
Line line_of(const Header &h, uint32_t i) {
    const uint8_t *const e = g_list + i * (h.old ? kOldEntry : entry_bytes());
    return {get32(e), get64(e + (h.old ? 16 : 8)), e};
}
// Is what the disk has there (`is`) what it had before the transaction, or what the transaction wants it to be? Or
// has somebody else been at it?
bool known(const Header &h, uint32_t i, const uint8_t *is, const uint8_t *image) {
    const Line line = line_of(h, i);
    if (h.old) {
        const uint64_t now = old_hash(is, g_block);
        if (now == get64(line.entry + 8)) return true;
        const uint8_t *event = g_list + h.lines * kOldEntry;
        for (uint32_t n = 0; n < h.events; ++n, event += kOldEvent)
            if (get32(event) == i && get64(event + 8) == now) return true;
        return false;
    }
    if (get32(line.entry + 4) != 0) return true; // (nobody knew)
    for (uint32_t k = 0; k < g_block / kSector; ++k) {
        const auto now = static_cast<uint32_t>(hash_of(is + k * kSector, kSector));
        if (now != get32(line.entry + 16 + 4 * k) && now != static_cast<uint32_t>(hash_of(image + k * kSector, kSector))) return false;
    }
    return true;
}
// What the journal says has been committed, and may not have got to its place. All of it, or nothing: nullptr, or why not.
const char *play(const Header &h) {
    const uint32_t bytes = h.old ? h.lines * kOldEntry + h.events * kOldEvent : h.lines * entry_bytes();
    if (h.lines > kMost || h.events > kMost || h.list_blocks != (bytes + g_block - 1) / g_block || h.list_blocks * g_block > sizeof(g_list) ||
        1 + h.list_blocks + h.lines > (h.old ? 2 * g_half : g_half)) return "malformed header";
    const uint32_t *const at = &g_map[(h.old ? 0 : half_of(h.seq)) + 1];
    for (uint32_t i = 0; i < h.list_blocks; ++i)
        if (!from_disk(at[i], g_list + i * g_block)) return "descriptor unreadable";
    if ((h.old ? old_hash(g_list, h.list_blocks * g_block) : hash_of(g_list, h.list_blocks * g_block)) != h.list_hash) return "descriptor checksum mismatch";
    for (uint32_t i = 0; i < h.lines; ++i) {
        const Line line = line_of(h, i);
        if (line.block >= g_volume && !(h.old && line.block == kSuper)) return "block out of range";
        if (!from_disk(at[h.list_blocks + i], g_page) || (h.old ? old_hash(g_page, g_block) : hash_of(g_page, g_block)) != line.hash) return "payload checksum mismatch";
        if (!from_disk(line.block, g_other_page)) return "target unreadable";
        if (!known(h, i, g_other_page, g_page)) return "the volume was modified outside the journal";
    }
    for (uint32_t i = 0; i < h.lines; ++i)
        if (!from_disk(at[h.list_blocks + i], g_page) || !to_disk(line_of(h, i).block, g_page)) return "the disk does not take it";
    return nullptr;
}

} // namespace

void pen_opens(uint32_t block_bytes, uint32_t blocks) {
    g_block = block_bytes;
    g_per_folio = kFolioBytes / block_bytes;
    g_volume = blocks;
    g_half = 0;
    g_most = kMost;
    if (g_open->number == 0) g_open->number = 1;
    // What there has to be when all the memory is taken.
    while (g_spares < kPenOwn) {
        auto *const copy = static_cast<uint8_t *>(dark_matter_alloc(g_block));
        if (copy == nullptr) break;
        give_copy(copy);
    }
    for (Scroll &s : g_scrolls)
        while (s.pages * g_per_folio < kPenOwn) {
            const uint64_t page = tree_diagram_alloc_page();
            if (page == 0) break;
            s.page[s.pages++] = reinterpret_cast<uint8_t *>(teleport_high_alias(page));
        }
}

bool pen_attached() { return journals(); }

bool pen_attach(const uint32_t *map, uint32_t n, uint64_t *seq) {
    if (n != 2 * kMost) return false;
    for (uint32_t i = 0; i < n; ++i) g_map[i] = map[i];
    g_half = n / 2;
    Header h = header_at(g_map[0]);
    const Header other = header_at(g_map[g_half]);
    // Whoever opens the volume writes both headers (below): one of old is the last word, whatever the other says.
    if (!(h.good && h.old) && other.good && !other.old && (!h.good || other.seq > h.seq)) h = other;
    if (h.good && h.state == kCommitted) {
        const char *const why = play(h);
        district::write(why == nullptr ? "[JohannsPen] replayed transaction seq=" : "[JohannsPen] WARNING: discarded journaled transaction seq=");
        district::dec(h.seq);
        if (why == nullptr) {
            district::write(" (");
            district::dec(h.lines);
            district::writeln(" block(s)) after an unclean shutdown");
        } else {
            district::write(": ");
            district::writeln(why);
        }
    }
    g_seq = h.good ? h.seq : 0;
    if (other.good && !other.old && other.seq > g_seq) g_seq = other.seq;
    // (A header that says nothing: the file is new, or that was not written to its end. Before "committed" none
    // of the blocks was written, and before "clean" all of them were.)
    bool good = flush();
    for (uint32_t i = 0; good && i < 2; ++i) {
        const uint64_t seq = i == 0 || g_seq == 0 ? g_seq + (i != 0) : g_seq - 1;
        write_header(kClean, seq, 0, 0, 0);
        good = to_disk(g_map[half_of(seq)], g_header);
    }
    if (g_seq == 0) g_seq = 1; // (both numbers have been used)
    *seq = g_seq;
    g_unclean = false;
    const uint32_t entry = entry_bytes();
    g_most = g_half - 2;
    while (1 + (g_most * entry + g_block - 1) / g_block + g_most > g_half) --g_most;
    if (g_most > kMost) g_most = kMost;
    if (!good || !flush()) g_half = 0;
    return g_half != 0;
}

int64_t pen_ctl(uint64_t op, uint64_t arg) {
    switch (op) {
    case 0: return journals() ? 1 : 0;
    case 1: drivers::underline_lose_power(arg, g_block / kSector); return 0;
    case 2: return static_cast<int64_t>(drivers::underline_pieces());
    case 3: drivers::underline_keep_power(); return 0;
    case 4: return __atomic_load_n(&g_count, __ATOMIC_RELAXED);
    case 5: return static_cast<int64_t>(g_repeated);
    case 6: return static_cast<int64_t>(g_undone);
    case 7: g_test_again = true; return 0;
    case 8: g_test_undo = true; return 0;
    case 9: folios_forget(); return 0;
    case 10: return static_cast<int64_t>(folios_trial(arg));
    default: return -22; // EINVAL
    }
}

} // namespace index
