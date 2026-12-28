#include "arch/aarch64/cpu.hpp"
#include "index/tree_diagram.hpp"

#include "index/anti_skill.hpp"
#include "index/hound_dog.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/teleport.hpp"
#include "index/types.hpp"

namespace index {

namespace {

constexpr uint64_t kSize = kTreeDiagramPageSize;
constexpr uint32_t kOrders = kTreeDiagramOrders;
constexpr uint32_t kFront = 1024; // single pages at hand: half of them go back when there are more
constexpr uint32_t kRefill = 5;   // 2^5 of them are fetched when there is none

// Pages have numbers: the address without its last twelve bits.
struct Memory {
    uint32_t first, end;
    Sheet *sheets;
};

AntiSkill g_lock;
Memory g_memory[kMaxMemoryRanges];
uint32_t g_memories = 0;
uint32_t g_free[kOrders]; // the free runs of each size, the last one that came first
uint32_t g_runs[kOrders]; // how many
uint32_t g_front[kFront], g_at_front = 0;
uint64_t g_total = 0, g_used = 0;
// (Changed under the lock, and read without it.)
void now_used(uint64_t pages) { __atomic_store_n(&g_used, pages, __ATOMIC_RELAXED); }

Sheet *sheet_of(uint32_t page) {
    for (uint32_t i = 0; i < g_memories; ++i)
        if (const Memory &m = g_memory[i]; page - m.first < m.end - m.first) return m.sheets + (page - m.first);
    return nullptr;
}

// ---- free runs. A run of 2^k pages begins at a number that 2^k divides ------------------

void put_in(uint32_t page, uint32_t order) {
    Sheet *l = sheet_of(page);
    l->is = SheetIs::free;
    l->order = static_cast<uint8_t>(order);
    l->before = 0;
    l->next = g_free[order];
    if (l->next != 0) sheet_of(l->next)->before = page;
    g_free[order] = page;
    ++g_runs[order];
}

void take_out(uint32_t page) {
    Sheet *l = sheet_of(page);
    if (l->before != 0) sheet_of(l->before)->next = l->next;
    else g_free[l->order] = l->next;
    if (l->next != 0) sheet_of(l->next)->before = l->before;
    --g_runs[l->order];
    l->is = SheetIs::inside;
}

// 2^order pages become free, and one with their other half for as long as that is free, too.
void let_go(uint32_t page, uint32_t order) {
    for (; order + 1 < kOrders; ++order) {
        const uint32_t other = page ^ (1u << order);
        const Sheet *o = sheet_of(other);
        if (o == nullptr || o->is != SheetIs::free || o->order != order) break;
        take_out(other);
        sheet_of(page)->is = SheetIs::inside;
        page &= ~(1u << order);
    }
    put_in(page, order);
}

// The pages [from, to), in pieces as large as their numbers allow.
void give(uint32_t from, uint32_t to) {
    while (from < to) {
        uint32_t order = 0;
        while (order + 1 < kOrders && (from & ((2u << order) - 1)) == 0 && to - from >= 2u << order) ++order;
        let_go(from, order);
        from += 1u << order;
    }
}

// 2^order pages, cut from the shortest run that is long enough. 0: there is none.
uint32_t take(uint32_t order) {
    uint32_t k = order;
    while (k < kOrders && g_free[k] == 0) ++k;
    if (k == kOrders) return 0;
    const uint32_t page = g_free[k];
    take_out(page);
    while (k > order) {
        --k;
        put_in(page + (1u << k), k);
    }
    return page;
}

// ---- single pages ---------------------------------------------------------------------

// Those that have been here longest, `n` of them, go back to the runs.
void drain(uint32_t n) {
    for (uint32_t i = 0; i < n; ++i) let_go(g_front[i], 0);
    g_at_front -= n;
    for (uint32_t i = 0; i < g_at_front; ++i) g_front[i] = g_front[i + n];
}

uint32_t take_one() {
    if (g_at_front == 0) {
        uint32_t order = kRefill;
        uint32_t page = take(order); // (cut from a longer one, or the longest of the short ones)
        while (page == 0 && order != 0) page = take(--order);
        if (page == 0) return 0;
        for (uint32_t i = 1u << order; i-- != 0;) {
            sheet_of(page + i)->is = SheetIs::front;
            g_front[g_at_front++] = page + i;
        }
    }
    return g_front[--g_at_front];
}

void put_back_one(uint32_t page, Sheet *l) {
    if (g_at_front == kFront) drain(kFront / 2);
    l->is = SheetIs::front;
    g_front[g_at_front++] = page;
}

// Somebody lets go of what is not (or no longer) given out. It stays as it is: a page that is free
// twice would be given to two.
void wrong(const char *what, uint64_t pa) {
    imaginary_number_district::write("[DBLFREE] ");
    imaginary_number_district::write(what);
    imaginary_number_district::write(" pa=");
    imaginary_number_district::hex(pa);
    imaginary_number_district::write("\n");
}

// ---- the start --------------------------------------------------------------------------

// The memory range as page numbers, from the end of the image on if that is in it. (What lies before it is
// little, and the firmware's.) Beyond what is mapped nothing can be reached.
bool range_of(const ArtificialHeaven &heaven, uint32_t i, uint64_t image_end, Memory *out) {
    uint64_t from = heaven.memory[i].base, to = from + heaven.memory[i].size;
    if (from < image_end && image_end < to) from = image_end;
    const uint64_t top = teleport_status().mapped_top;
    if (to > top) to = top;
    from = align_up(from, kSize) / kSize;
    to = align_down(to, kSize) / kSize;
    if (from >= to) return false;
    *out = {static_cast<uint32_t>(from), static_cast<uint32_t>(to), nullptr};
    return true;
}

} // namespace

uint64_t tree_diagram_needs(const ArtificialHeaven &heaven, uint64_t image_end) {
    uint64_t pages = 0;
    Memory m;
    for (uint32_t i = 0; i < heaven.memory_count; ++i)
        if (range_of(heaven, i, image_end, &m)) pages += m.end - m.first;
    return pages * sizeof(Sheet);
}

void tree_diagram_begin(const ArtificialHeaven &heaven, uint64_t image_end, uint64_t kept_start, uint64_t kept_end, Sheet *table) {
    for (uint32_t i = 0; i < heaven.memory_count; ++i) {
        Memory &m = g_memory[g_memories];
        if (!range_of(heaven, i, image_end, &m)) continue;
        m.sheets = table;
        table += m.end - m.first;
        ++g_memories;
        // From one thing that is kept to the next.
        for (uint32_t at = m.first; at < m.end;) {
            uint32_t to = m.end, on = m.end;
            const auto keep = [&](uint64_t start, uint64_t end) {
                const uint64_t from = start / kSize, past = align_up(end, kSize) / kSize;
                if (start >= end || past <= at || from >= to) return;
                to = from > at ? static_cast<uint32_t>(from) : at;
                on = past < m.end ? static_cast<uint32_t>(past) : m.end;
            };
            keep(kept_start, kept_end);
            keep(heaven.dtb_addr, heaven.dtb_addr + heaven.dtb_size);
            for (uint32_t k = 0; k < heaven.aim_field_count; ++k)
                keep(heaven.aim_diffusion_field[k].base, heaven.aim_diffusion_field[k].base + heaven.aim_diffusion_field[k].size);
            for (uint32_t p = at; p < to; ++p) sheet_of(p)->is = SheetIs::inside;
            give(at, to);
            g_total += to - at;
            at = on;
        }
    }
}

// ---- for everybody ------------------------------------------------------------------------

Sheet *tree_diagram_sheet(uint64_t pa) { return pa >> 44 != 0 ? nullptr : sheet_of(static_cast<uint32_t>(pa / kSize)); }

namespace {
uint64_t g_given_back[kMaxCpus]; // each by its own CPU
uint32_t (*g_who)(uint32_t) = nullptr;
uint32_t spare(uint32_t pages) { return g_who != nullptr ? g_who(pages) : 0; }
} // namespace
void tree_diagram_ask(uint32_t (*who)(uint32_t)) { g_who = who; }

uint64_t tree_diagram_page_if_any() {
    uint32_t page;
    do {
        const uint64_t flags = anti_skill_lock_irqsave(g_lock);
        page = take_one();
        if (page != 0) {
            Sheet *l = sheet_of(page);
            l->is = SheetIs::page;
            l->count = 0;
            l->payer = 0;
            now_used(g_used + 1);
        }
        anti_skill_unlock_irqrestore(g_lock, flags);
    } while (page == 0 && spare(1u << kRefill) != 0);
    return page * kSize;
}
uint64_t tree_diagram_alloc_page() {
    if (hound_is_tried()) return 0;
    const uint64_t pa = tree_diagram_page_if_any();
    if (pa == 0) hound_refused(1);
    return pa;
}

void tree_diagram_free_page(uint64_t pa) {
    if (pa == 0) return;
    const auto page = static_cast<uint32_t>(pa / kSize);
    const uint64_t flags = anti_skill_lock_irqsave(g_lock);
    Sheet *l = sheet_of(page);
    const bool good = l != nullptr && l->is == SheetIs::page;
    if (good) {
        put_back_one(page, l);
        now_used(g_used - 1);
        ++g_given_back[arch::this_cpu_id()];
    }
    anti_skill_unlock_irqrestore(g_lock, flags);
    if (!good) wrong("page", pa);
}

namespace {

uint64_t try_run(uint32_t pages, uint32_t order, SheetIs is, SheetIs rest) {
    const uint64_t flags = anti_skill_lock_irqsave(g_lock);
    uint32_t page = pages == 1 ? take_one() : take(order);
    if (page == 0 && g_at_front != 0) { // the single ones may be what is missing
        drain(g_at_front);
        page = take(order);
    }
    if (page != 0) {
        if (pages != 1) give(page + pages, page + (1u << order)); // what is more than was asked for
        Sheet *l = sheet_of(page);
        l->is = is;
        l->count = pages;
        for (uint32_t i = 1; i < pages && rest != SheetIs::inside; ++i) sheet_of(page + i)->is = rest;
        now_used(g_used + pages);
    }
    anti_skill_unlock_irqrestore(g_lock, flags);
    return page * kSize;
}

// (What is given back lies next to one another as it was once handed out. So long as something comes back, a
// run of any length may be among it.)
uint64_t new_run(uint32_t pages, SheetIs is, SheetIs rest) {
    if (pages == 0 || pages > kTreeDiagramMostPages) return 0;
    uint32_t order = 0;
    while (1u << order < pages) ++order;
    uint64_t pa = try_run(pages, order, is, rest);
    while (pa == 0 && spare(pages < 32 ? 32 : pages) != 0) pa = try_run(pages, order, is, rest);
    if (pa == 0) hound_refused(pages);
    return pa;
}

// `pages`: how many, or 0 when the sheet says it.
void end_run(uint64_t pa, uint32_t pages, SheetIs is) {
    if (pa == 0) return;
    const auto page = static_cast<uint32_t>(pa / kSize);
    const uint64_t flags = anti_skill_lock_irqsave(g_lock);
    Sheet *l = sheet_of(page);
    const bool good = l != nullptr && l->is == is;
    if (good) {
        if (pages == 0) pages = l->count;
        if (pages == 1) {
            put_back_one(page, l);
        } else {
            for (uint32_t i = 0; i < pages; ++i) sheet_of(page + i)->is = SheetIs::inside;
            give(page, page + pages);
        }
        now_used(g_used - pages);
        g_given_back[arch::this_cpu_id()] += pages;
    }
    anti_skill_unlock_irqrestore(g_lock, flags);
    if (!good) wrong("run", pa);
}

} // namespace

uint64_t tree_diagram_alloc_run(uint32_t pages) { return new_run(pages, SheetIs::run, SheetIs::inside); }
void tree_diagram_free_run(uint64_t pa) { end_run(pa, 0, SheetIs::run); }
uint64_t tree_diagram_alloc_slab(uint32_t pages) { return new_run(pages, SheetIs::slab, SheetIs::slab_rest); }
void tree_diagram_free_slab(uint64_t pa, uint32_t pages) { end_run(pa, pages, SheetIs::slab); }

bool tree_diagram_has(uint32_t run, uint64_t pages) {
    uint32_t order = 0;
    while (order < kOrders && 1u << order < run) ++order;
    for (;;) {
        const uint64_t flags = anti_skill_lock_irqsave(g_lock);
        bool has = run == 1 && g_at_front != 0;
        for (uint32_t k = order; k < kOrders && !has; ++k) has = g_free[k] != 0;
        has = has && g_total - g_used >= pages;
        anti_skill_unlock_irqrestore(g_lock, flags);
        if (has || spare(1u << kRefill) == 0) return has;
    }
}
uint64_t tree_diagram_given_back() { return g_given_back[arch::this_cpu_id()]; }

uint64_t tree_diagram_total_pages() { return g_total; }
uint64_t tree_diagram_used_pages() { return __atomic_load_n(&g_used, __ATOMIC_RELAXED); }

TreeDiagramState tree_diagram_state() {
    TreeDiagramState s;
    const uint64_t flags = anti_skill_lock_irqsave(g_lock);
    for (uint32_t k = 0; k < kOrders; ++k) s.runs[k] = g_runs[k];
    s.front = g_at_front;
    anti_skill_unlock_irqrestore(g_lock, flags);
    return s;
}

} // namespace index
