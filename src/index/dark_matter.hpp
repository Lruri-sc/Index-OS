#pragma once

#include <stdint.h>

namespace index {

// DarkMatter 未元物質: Kakine Teitoku's ability to create substance from nothing and dissolve it back at will.
// The kernel's heap.
//
// Up to 2 KiB a piece comes out of a slab: a page or two, cut into pieces of one size. What is larger is a run of
// pages of its own (TreeDiagram). How large a piece is, and whether it has been given out at all, is known from the
// page that it lies in. A piece holds whatever was in that memory before; it begins at a multiple of 32 bytes.
//
// One lock of its own, below every other but TreeDiagram's.
constexpr uint64_t kDarkMatterMost = 4u << 20;

void *dark_matter_alloc(uint64_t size); // nullptr: there is none, or that is more than kDarkMatterMost
void dark_matter_free(void *p);         // (nullptr is nothing)

struct DarkMatterStats {
    uint64_t used = 0;       // bytes in the pieces that are given out
    uint64_t free_bytes = 0; // and in the others of the pages that it has
    uint64_t allocations = 0;
    uint64_t frees = 0;
};
DarkMatterStats dark_matter_stats();

} // namespace index
