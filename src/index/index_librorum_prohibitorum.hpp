#pragma once

#include <stdint.h>

#include "index/artificial_heaven.hpp"

namespace index {

// Index Librorum Prohibitorum 禁書目録: what is there before there is anything else. A piece of memory behind the
// kernel's image out of which things are taken that stay for ever, before the pages have anybody who counts them
// (TreeDiagram): his table is the first of them. By physical address.
struct IndexLibrorumProhibitorum {
    uint64_t start = 0;
    uint64_t current = 0;
    uint64_t end = 0;
    bool ready = false;

    // `bytes` of it, where no one else has anything.
    void init(const ArtificialHeaven &heaven, uint64_t kernel_end, uint64_t bytes);
    void *allocate(uint64_t bytes, uint64_t alignment);
    uint64_t used() const { return current - start; }
    uint64_t available() const { return end - current; }
};

} // namespace index
