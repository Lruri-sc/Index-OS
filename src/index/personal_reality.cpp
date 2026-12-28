#include "index/personal_reality.hpp"

#include "index/esper.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/teleport.hpp"
#include "index/tree_diagram.hpp"

namespace index {

namespace {

constexpr uint64_t kPageSize = 4096, kAddress = 0x0000FFFFFFFFF000ULL;
constexpr uint32_t kMaxCodePages = 7, kStackPages = 4;

// Descriptor bits (4 KiB granule), matching Teleport's MAIR (index 1 = Normal).
constexpr uint64_t kTable = 0b11ULL;
constexpr uint64_t kPage = 0b11ULL;
constexpr uint64_t kAttrNormal = 1ULL << 2;
constexpr uint64_t kApRwBoth = 1ULL << 6; // EL1 + EL0 read/write
constexpr uint64_t kShInner = 3ULL << 8;
constexpr uint64_t kAf = 1ULL << 10;
constexpr uint64_t kPxn = 1ULL << 53;
constexpr uint64_t kUxn = 1ULL << 54;

// EL0 code: read/write/execute at EL0 (kernel loads it, EL0 runs it); EL1 cannot
// execute it. EL0 stack: read/write, never execute.
constexpr uint64_t kUserCodeAttr = kAttrNormal | kApRwBoth | kShInner | kAf | kPxn | kNotGlobal;
constexpr uint64_t kUserStackAttr = kUserCodeAttr | kUxn;

void *seen(uint64_t pa) { return reinterpret_cast<void *>(teleport_high_alias(pa)); }
uint64_t *table(uint64_t pa) { return static_cast<uint64_t *>(seen(pa)); }
// The last of the three tables: it says what is at each of the lowest 512 pages.
uint64_t *lowest(uint64_t ttbr0) { return table(table(table(ttbr0)[0] & kAddress)[0] & kAddress); }

uint64_t blank() { // 0: there is no memory
    const uint64_t pa = tree_diagram_alloc_page();
    if (pa != 0) __builtin_memset(seen(pa), 0, kPageSize);
    return pa;
}

// One with nothing in it. false: there is no memory, or no number.
bool open(uint64_t *ttbr0, uint32_t *space) {
    uint64_t pages[3];
    bool all = true;
    for (uint64_t &p : pages) all = (p = blank()) != 0 && all;
    const uint32_t number = all ? pr2_take_number() : 0;
    if (number == 0) {
        for (const uint64_t p : pages) if (p != 0) tree_diagram_free_page(p);
        return false;
    }
    table(pages[0])[0] = pages[1] | kTable;
    table(pages[1])[0] = pages[2] | kTable;
    *ttbr0 = pages[0];
    *space = number;
    return true;
}

} // namespace

bool personal_reality_build(Esper &e, const uint8_t *image, uint64_t size) {
    const uint64_t code = (size + kPageSize - 1) / kPageSize;
    uint64_t ttbr0 = 0;
    uint32_t space = 0;
    if (code > kMaxCodePages || !open(&ttbr0, &space)) return false;
    for (uint64_t i = 0; i < code + kStackPages; ++i) {
        const bool stack = i >= code;
        const uint64_t page = blank();
        if (page == 0) {
            personal_reality_drop(ttbr0, space);
            return false;
        }
        const uint64_t va = stack ? kUserStackTop - (code + kStackPages - i) * kPageSize : kUserCodeBase + i * kPageSize;
        lowest(ttbr0)[va / kPageSize] = page | kPage | (stack ? kUserStackAttr : kUserCodeAttr);
        if (stack) continue;
        const uint64_t off = i * kPageSize;
        __builtin_memcpy(seen(page), image + off, size - off < kPageSize ? size - off : kPageSize);
        pr2_make_exec_coherent(page);
    }
    personal_reality_drop(e.ttbr0, e.space); // (of the program before)
    e.ttbr0 = ttbr0;
    e.space = space;
    return true;
}

bool personal_reality_fork(const Esper &parent, Esper &child) {
    if (!open(&child.ttbr0, &child.space)) return false;
    const uint64_t *const from = lowest(parent.ttbr0);
    uint64_t *const to = lowest(child.ttbr0);
    for (uint32_t i = 0; i < 512; ++i) {
        if (from[i] == 0) continue;
        const uint64_t page = tree_diagram_alloc_page();
        if (page == 0) return false;
        __builtin_memcpy(seen(page), seen(from[i] & kAddress), kPageSize);
        if ((from[i] & kUxn) == 0) pr2_make_exec_coherent(page);
        to[i] = (from[i] & ~kAddress) | page;
    }
    return true;
}

uint64_t personal_reality_at(const Esper &e, uint64_t va) {
    if (e.space == 0 || va >= 512 * kPageSize) return 0;
    const uint64_t entry = lowest(e.ttbr0)[va / kPageSize];
    return entry != 0 ? (entry & kAddress) | (va & (kPageSize - 1)) : 0;
}

void personal_reality_drop(uint64_t ttbr0, uint32_t space) {
    if (space == 0) return;
    uint64_t live;
    asm volatile("mrs %0, ttbr0_el1" : "=r"(live));
    if ((live & kAddress) == ttbr0) teleport_enter(teleport_nobody()); // (this CPU is in it, if its program calls exec())
    teleport_forget(space);
    uint64_t *const last = lowest(ttbr0);
    for (uint32_t i = 0; i < 512; ++i)
        if (last[i] != 0) tree_diagram_free_page(last[i] & kAddress);
    const uint64_t second = table(ttbr0)[0] & kAddress;
    tree_diagram_free_page(table(second)[0] & kAddress);
    tree_diagram_free_page(second);
    tree_diagram_free_page(ttbr0);
    pr2_give_number(space);
}

} // namespace index
