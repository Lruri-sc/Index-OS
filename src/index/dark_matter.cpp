#include "index/dark_matter.hpp"

#include "index/anti_skill.hpp"
#include "index/hound_dog.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/teleport.hpp"
#include "index/tree_diagram.hpp"

namespace index {

namespace {

constexpr uint64_t kPage = kTreeDiagramPageSize;

// The sizes there are. A slab has 64 pieces at the most: one word says which are taken.
constexpr uint16_t kSizes[] = {64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048};
constexpr uint32_t kKinds = sizeof(kSizes) / sizeof(kSizes[0]);
constexpr uint32_t kLargest = kSizes[kKinds - 1];
constexpr uint32_t pages_of(uint32_t kind) { return kSizes[kind] > 512 ? 2 : 1; }
constexpr uint32_t pieces_of(uint32_t kind) { return static_cast<uint32_t>(pages_of(kind) * kPage / kSizes[kind]); }

AntiSkill g_lock;
uint32_t g_open[kKinds]; // the slabs of each size that have a piece left, by the number of their page
uint64_t g_used = 0, g_pages = 0, g_allocations = 0, g_frees = 0;

Sheet *sheet_of(uint32_t page) { return tree_diagram_sheet(page * kPage); }

void put_in(uint32_t page, Sheet *l) {
    uint32_t &head = g_open[l->order];
    l->before = 0;
    l->next = head;
    if (head != 0) sheet_of(head)->before = page;
    head = page;
}
void take_out(Sheet *l) {
    if (l->before != 0) sheet_of(l->before)->next = l->next;
    else g_open[l->order] = l->next;
    if (l->next != 0) sheet_of(l->next)->before = l->before;
}

uint32_t new_slab(uint32_t kind) {
    const uint32_t pages = pages_of(kind);
    const uint64_t pa = tree_diagram_alloc_slab(pages);
    if (pa == 0) return 0;
    const auto page = static_cast<uint32_t>(pa / kPage);
    Sheet *l = sheet_of(page);
    l->order = static_cast<uint8_t>(kind);
    l->pieces = 0;
    l->count = 0;
    put_in(page, l);
    g_pages += pages;
    return page;
}
void end_slab(uint32_t page, Sheet *l) { // no piece of it is given out
    const uint32_t pages = pages_of(l->order);
    take_out(l);
    tree_diagram_free_slab(page * kPage, pages);
    g_pages -= pages;
}

// For a kernel that is looked at: what is given out, and what is let go of, has a pattern in it.
void mark(void *p, uint8_t with, uint64_t size) {
#ifdef DARK_MATTER_MARKS
    __builtin_memset(p, with, size);
#else
    (void)p, (void)with, (void)size;
#endif
}

uint64_t piece_from(uint32_t kind) {
    uint32_t page = g_open[kind];
    if (page == 0) page = new_slab(kind);
    if (page == 0) return 0;
    Sheet *l = sheet_of(page);
    const auto i = static_cast<uint32_t>(__builtin_ctzll(~l->pieces));
    l->pieces |= 1ull << i;
    if (++l->count == pieces_of(kind)) take_out(l);
    g_used += kSizes[kind];
    return page * kPage + i * kSizes[kind];
}

// False: that has not been given out.
bool take_back(uint64_t pa, Sheet *l) {
    auto page = static_cast<uint32_t>(pa / kPage);
    if (l->is == SheetIs::slab_rest) l = sheet_of(--page);
    if (l->is == SheetIs::run) {
        const uint32_t pages = l->count;
        if (pa % kPage != 0) return false;
        mark(reinterpret_cast<void *>(teleport_high_alias(pa)), 0x5A, pages * kPage);
        tree_diagram_free_run(pa);
        g_used -= pages * kPage;
        g_pages -= pages;
        return true;
    }
    if (l->is != SheetIs::slab) return false;
    const uint32_t size = kSizes[l->order], at = static_cast<uint32_t>(pa - page * kPage), i = at / size;
    if (at % size != 0 || i >= pieces_of(l->order) || (l->pieces >> i & 1) == 0) return false;
    mark(reinterpret_cast<void *>(teleport_high_alias(pa)), 0x5A, size);
    l->pieces &= ~(1ull << i);
    if (l->count-- == pieces_of(l->order)) put_in(page, l);
    g_used -= size;
    // (One that is empty stays, if there is no other of its size with a piece left.)
    if (l->count == 0 && (l->next != 0 || l->before != 0)) end_slab(page, l);
    return true;
}

} // namespace

void *dark_matter_alloc(uint64_t size) {
    if (size == 0 || size > kDarkMatterMost) return nullptr;
    if (hound_is_tried()) return nullptr;
    uint64_t pa = 0;
    const uint64_t flags = anti_skill_lock_irqsave(g_lock);
    if (size <= kLargest) {
        uint32_t kind = 0;
        while (kSizes[kind] < size) ++kind;
        pa = piece_from(kind);
    } else {
        const auto pages = static_cast<uint32_t>((size + kPage - 1) / kPage);
        pa = tree_diagram_alloc_run(pages);
        if (pa != 0) {
            g_used += pages * kPage;
            g_pages += pages;
        }
    }
    if (pa != 0) ++g_allocations;
    anti_skill_unlock_irqrestore(g_lock, flags);
    if (pa == 0) return nullptr;
    void *const p = reinterpret_cast<void *>(teleport_high_alias(pa));
    mark(p, 0xA5, size);
    return p;
}

void dark_matter_free(void *p) {
    if (p == nullptr) return;
    const uint64_t pa = reinterpret_cast<uint64_t>(p) & ~kHighHalfBase;
    Sheet *l = tree_diagram_sheet(pa);
    const uint64_t flags = anti_skill_lock_irqsave(g_lock);
    const bool good = l != nullptr && take_back(pa, l);
    if (good) ++g_frees;
    anti_skill_unlock_irqrestore(g_lock, flags);
    if (good) return;
    imaginary_number_district::write("[DBLFREE] heap pa=");
    imaginary_number_district::hex(pa);
    imaginary_number_district::write("\n");
}

DarkMatterStats dark_matter_stats() {
    DarkMatterStats s;
    const uint64_t flags = anti_skill_lock_irqsave(g_lock);
    s.used = g_used;
    s.free_bytes = g_pages * kPage - g_used;
    s.allocations = g_allocations;
    s.frees = g_frees;
    anti_skill_unlock_irqrestore(g_lock, flags);
    return s;
}

} // namespace index
