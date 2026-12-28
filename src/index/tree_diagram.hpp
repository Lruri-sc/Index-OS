#pragma once

#include <stdint.h>

#include "index/artificial_heaven.hpp"

namespace index {

// TreeDiagram 樹形図の設計者: the computer up in its satellite that reckons with everything there is. Here
// it knows of every page of the machine's memory what it is and whose; it hands pages out, one by one or in
// runs, and takes them back.
//
// One lock of its own, below every other: it may be asked wherever memory is needed.
constexpr uint64_t kTreeDiagramPageSize = 4096;
constexpr uint32_t kTreeDiagramOrders = 11; // the longest run: 2^10 pages, 4 MiB
constexpr uint32_t kTreeDiagramMostPages = 1u << (kTreeDiagramOrders - 1);

// What a page is.
enum class SheetIs : uint8_t {
    reserved, // the firmware's, or this very table's: never given out
    free,     // the first of a free run of 2^order pages
    inside,   // belongs to the run that begins before it
    front,    // free, by itself, at hand for the next who asks for one
    page,     // given out, by itself
    run,      // the first of a run that has been given out
    slab,     // DarkMatter's, cut into pieces
    slab_rest,
};

// What is known of each: 24 bytes for 4096.
struct Sheet {
    uint64_t pieces;       // a slab: which of its pieces have been given out
    uint32_t next, before; // in a list of free runs or of slabs, by number; 0: none
    uint32_t count;        // a page: how many have it (personal_reality_v2.cpp); a run: its pages; a slab: pieces given out
    uint16_t payer;        // a page: the cgroup that it is charged to, plus one
    SheetIs is;
    uint8_t order;         // a free run: 2^order pages; a slab: which size its pieces have
};
static_assert(sizeof(Sheet) == 24);

// How much room the table of all sheets takes, and the start with a place for it: zeros, aligned to 8 bytes.
// `kept_start` to `kept_end` are the early heap's, out of which that place comes. Physical addresses.
uint64_t tree_diagram_needs(const ArtificialHeaven &heaven, uint64_t image_end);
void tree_diagram_begin(const ArtificialHeaven &heaven, uint64_t image_end, uint64_t kept_start, uint64_t kept_end, Sheet *table);

// By physical address. 0: there is none. What a page holds is what was in it before.
uint64_t tree_diagram_alloc_page();
void tree_diagram_free_page(uint64_t pa);
// `pages` of them, one behind the other, kTreeDiagramMostPages at the most.
uint64_t tree_diagram_alloc_run(uint32_t pages);
void tree_diagram_free_run(uint64_t pa); // all of it, by its first page
// The same for DarkMatter's slabs. (What a page is stands under this lock, for whoever looks at its neighbour;
// the rest of a slab's sheet is DarkMatter's.)
uint64_t tree_diagram_alloc_slab(uint32_t pages);
void tree_diagram_free_slab(uint64_t pa, uint32_t pages);

// When there is none left `who` is asked to give some back that they can spare: how many they have given is
// what they say. (They are asked with none of this file's locks held, but with whatever the one holds who
// needs memory.) If that does not help either, hound_refused() hears of it.
void tree_diagram_ask(uint32_t (*who)(uint32_t pages));

// The sheet of the page that holds `pa`; nullptr when that is no memory, or the kernel's image.
Sheet *tree_diagram_sheet(uint64_t pa);

// The same for those who can do without: if there is none, nobody hears of it.
uint64_t tree_diagram_page_if_any();
// Are there so many pages just now, and a run of `run` among them? (The next moment they may be somebody else's.)
bool tree_diagram_has(uint32_t run, uint64_t pages);
// How many pages have been given back on this CPU, ever. (Whoever gives up what he has begun, and will have to begin it
// anew, sees by this what that takes.)
uint64_t tree_diagram_given_back();

uint64_t tree_diagram_total_pages();
uint64_t tree_diagram_used_pages();

struct TreeDiagramState {
    uint32_t runs[kTreeDiagramOrders]; // free ones, by their size
    uint32_t front;                    // and single pages
};
TreeDiagramState tree_diagram_state();

} // namespace index
