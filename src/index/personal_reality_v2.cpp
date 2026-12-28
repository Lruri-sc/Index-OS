#include "index/exterior.hpp"
#include "index/personal_reality_v2.hpp"

#include "arch/aarch64/cpu.hpp"  // arch::this_cpu_id for the re-entrant Pr2Guard
#include "index/anti_skill.hpp"  // serialize page-table mutation across cores (Pr2Guard)
#include "index/artificial_heaven.hpp"
#include "index/cgroup.hpp"
#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/genten.hpp"
#include "index/hound_dog.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/lateran.hpp"
#include "index/metamorphose.hpp"
#include "index/perfect_memory.hpp"
#include "index/personal_reality.hpp"
#include "index/shahon.hpp"
#include "index/teleport.hpp"
#include "index/tree_diagram.hpp"

namespace index {

namespace {

constexpr uint64_t kPageSize = 4096;
constexpr uint64_t kPageMask = kPageSize - 1;
constexpr uint32_t kEntriesPerTable = 512;

// Descriptor bits, matching teleport.cpp's table layout (MAIR index 1 =
// Normal, index 0 = Device). Block at L1/L2 vs page at L3 share the bottom
// two bits; tables use 0b11.
constexpr uint64_t kTable = 0b11ULL;
constexpr uint64_t kPage = 0b11ULL;
constexpr uint64_t kAttrNormal = 1ULL << 2;
constexpr uint64_t kApRwBoth = 1ULL << 6;   // EL1 + EL0 RW
constexpr uint64_t kApRoBoth = 3ULL << 6;   // EL1 + EL0 RO
constexpr uint64_t kShInner = 3ULL << 8;
constexpr uint64_t kAf = 1ULL << 10;
constexpr uint64_t kPxn = 1ULL << 53;       // privileged execute-never (always set for EL0 pages)
constexpr uint64_t kUxn = 1ULL << 54;       // unprivileged execute-never
constexpr uint64_t kPaMask = 0x0000FFFFFFFFF000ULL; // the physical address in a descriptor

constexpr uint64_t kUserTop = 1ULL << 39;       // the end of what a process can address
constexpr uint64_t kMapFloor = 0x1000000000ULL; // mappings nobody placed begin here (kLinuxMmapBase)
constexpr uint64_t kMinAddr = 0x10000;          // nothing is mapped below: null pointers must trap
constexpr uint64_t kNoLimit = ~0ULL;            // RLIM_INFINITY

// L1 entries cover 1 GiB each (bits [38:30]); L2 covers 2 MiB (bits [29:21]);
// L3 covers 4 KiB (bits [20:12]). Standard 4 KiB granule, 39-bit VA.
constexpr uint64_t l1_index(uint64_t va) { return (va >> 30) & 0x1ff; }
constexpr uint64_t l2_index(uint64_t va) { return (va >> 21) & 0x1ff; }
constexpr uint64_t l3_index(uint64_t va) { return (va >> 12) & 0x1ff; }

// Read/write a physical page via its high-half alias. TTBR1 still points at
// the kernel g_l1 even while a user's private TTBR0 is loaded, so a kernel
// pointer of the form (kHighHalfBase | pa) is always valid for RAM PAs.
uint64_t *table_at(uint64_t phys) {
    return reinterpret_cast<uint64_t *>(teleport_high_alias(phys));
}

void zero_page(uint64_t phys) {
    __builtin_memset(reinterpret_cast<void *>(teleport_high_alias(phys)), 0, kPageSize);
}

// One 4 KiB page. 0: there is none. The plain one holds whatever it held before: for a
// caller that fills all of it.
uint64_t alloc_page() { return tree_diagram_alloc_page(); }
uint64_t alloc_page_zeroed() {
    const uint64_t pa = alloc_page();
    if (pa != 0) zero_page(pa);
    return pa;
}

void make_exec_coherent(uint64_t pa, uint64_t n = kPageSize);
// SMP coherency for a freshly written executable page. The code bytes were
// written through the kernel's high-half alias of page_pa, so clean those lines
// from the D-cache to the PoU, then invalidate the I-cache for the page on EVERY
// PE: `ic ivau` broadcasts in the inner-shareable domain (ARMv8 instruction-
// cache maintenance is by-PA to the PoU, so cleaning/invalidating via the alias
// VA is architecturally correct). The previous `ic iallu` only flushed the
// faulting core's I-cache -- a sibling core that executed the page kept a stale
// line and took the intermittent SMP instruction-permission fault (single core
// has one I-cache, flushed locally, so it never reproduced there).
void make_exec_coherent(uint64_t pa, uint64_t n) {
    const uint64_t from = teleport_high_alias(pa) & ~63ULL, to = teleport_high_alias(pa) + n;
    for (uint64_t line = from; line < to; line += 64) {
        asm volatile("dc cvau, %0" ::"r"(line) : "memory");
    }
    asm volatile("dsb ish" ::: "memory");
    for (uint64_t line = from; line < to; line += 64) {
        asm volatile("ic ivau, %0" ::"r"(line) : "memory");
    }
    asm volatile("dsb ish; isb" ::: "memory");
}

// --- physical-page reference counts ---------------------------------------
// A page of data can be in the tables of several address spaces at once, and in the
// tree of the object it belongs to (shahon.hpp) as well. Each of these has a
// reference, and the page goes back to TreeDiagram with the last of them. A private
// mapping may write to a page that is its own alone; one that others have as well is
// copied first. Page-table pages (L1/L2/L3) are per-process and freed directly on
// teardown, so they are not refcounted here.
//
// The count is in the page's sheet (tree_diagram.hpp), and so is the cgroup that has to pay
// for it. What has no sheet is not counted: the framebuffer, which lies in the kernel's image.
Sheet *counted(uint64_t pa) { return tree_diagram_sheet(pa); }

// /dev/fb0: what a mapping of the kind Device may lead to (make_present). ramfb sets it;
// by default there is nothing.
uint64_t g_devfb_lo = 0, g_devfb_hi = 0;
bool is_devfb_pa(uint64_t pa) { return pa >= g_devfb_lo && pa < g_devfb_hi; }

} // namespace

// Atomic, because not everybody who has a page holds the same lock: the pages of a file
// belong to the file system's, a page table to the VM lock. Whoever lets go of the last
// one has to see all that the others have written.
void page_ref(uint64_t pa) {
    if (Sheet *l = counted(pa)) __atomic_fetch_add(&l->count, 1, __ATOMIC_ACQ_REL);
}

uint32_t page_refcount(uint64_t pa) {
    const Sheet *l = counted(pa);
    return l != nullptr ? __atomic_load_n(&l->count, __ATOMIC_ACQUIRE) : 1;
}

void page_unref(uint64_t pa) {
    Sheet *l = counted(pa);
    if (l == nullptr) return;
    if (l->is != SheetIs::page || __atomic_load_n(&l->count, __ATOMIC_ACQUIRE) == 0) { // somebody has lost count
        imaginary_number_district::write("[DBLFREE] page let go once too often: pa=");
        imaginary_number_district::hex(pa);
        imaginary_number_district::writeln("");
        return;
    }
    if (__atomic_sub_fetch(&l->count, 1, __ATOMIC_ACQ_REL) != 0) return;
    if (l->payer != 0) cgroup_uncharge_page(l->payer - 1);
    tree_diagram_free_page(pa);
}

uint64_t new_user_page(const Esper *e) {
    const int payer = e != nullptr ? e->group->cgroup : -1;
    if (!cgroup_charge_page(payer)) {
        hound_refused(1, payer);
        return 0;
    }
    const uint64_t pa = alloc_page();
    if (pa == 0) {
        cgroup_uncharge_page(payer);
        return 0;
    }
    Sheet &l = *tree_diagram_sheet(pa);
    l.payer = static_cast<uint16_t>(payer + 1);
    __atomic_store_n(&l.count, 1, __ATOMIC_RELEASE);
    return pa;
}

namespace {

void copy_bytes(void *to, const void *from, uint64_t n) { __builtin_memcpy(to, from, n); }

// Convert (prot, kind) to descriptor attribute bits for a page at L3.
// PROT_NONE keeps its page -- mprotect back to readable must show the same
// contents -- but EL0 gets no access at all (AP[2:1] = 00: EL1 read/write
// only). It used to be mapped like a read-only page: guard pages and reserved
// address space could be read, and a runtime that arms a polling page by
// making it PROT_NONE never saw the fault it was waiting for.
uint64_t page_attrs(uint8_t prot) {
    uint64_t a = kAttrNormal | kShInner | kAf | kPxn | kNotGlobal;
    if ((prot & (kVmaProtR | kVmaProtW | kVmaProtX)) == 0) return a | kUxn; // AP = 00
    a |= (prot & kVmaProtW) ? kApRwBoth : kApRoBoth;
    if (!(prot & kVmaProtX)) {
        a |= kUxn;
    }
    return a;
}

// Walk (or lazily build) L1 -> L2 -> L3 for VA `va` in `mm`. Returns a
// pointer to the L3 entry, or nullptr if a page-table page couldn't be
// allocated.
uint64_t *ensure_l3_entry(PersonalReality *mm, uint64_t va) {
    uint64_t *l1 = table_at(mm->ttbr0);
    uint64_t &l1e = l1[l1_index(va)];
    // (An entry of these two levels is empty or leads to a table, never a block: all
    // of it is the process's own. Putting a table where there was nothing needs the
    // barrier, so that the walkers find it filled in, and no TLB to be told.)
    if ((l1e & 0b11ULL) != kTable) {
        const uint64_t l2_pa = alloc_page_zeroed();
        if (l2_pa == 0) return nullptr;
        asm volatile("dsb ishst" ::: "memory");
        l1e = l2_pa | kTable;
        asm volatile("dsb ish" ::: "memory");
        ++mm->tables;
    }
    uint64_t &l2e = table_at(l1e & kPaMask)[l2_index(va)];
    if ((l2e & 0b11ULL) != kTable) {
        const uint64_t l3_pa = alloc_page_zeroed();
        if (l3_pa == 0) return nullptr;
        asm volatile("dsb ishst" ::: "memory");
        l2e = l3_pa | kTable;
        asm volatile("dsb ish" ::: "memory");
        ++mm->tables;
    }
    const uint64_t l3_pa = l2e & kPaMask;
    uint64_t *l3 = table_at(l3_pa);
    return &l3[l3_index(va)];
}

// ---- [MovePoint] 座標移動: where things lie in an address space ---------------
//
// The mappings of an address space are in mm->maps (eleven_dimensions.hpp). Only the
// operations further down change them -- pr2_map, pr2_unmap, pr2_protect, pr2_remap,
// pr2_brk, pr2_advise, pr2_lock, the growth of a stack, pr2_fork --, each under one hold of
// the VM lock from its first look to its last change. Everything in this section
// expects its caller to hold that lock.
//
// A mapping has hold of what is behind it: its object (shahon.hpp), and the open file it
// was made from. enters() takes the two, leaves() gives them back, and nobody else puts a
// mapping into an address space or takes one out of it.

// How many mappings an address space may have (/proc/sys/vm/max_map_count). It is asked as
// Linux asks: what comes as a whole may be the one that is too many.
uint32_t g_most_maps = 65530;
uint32_t most_maps() { return __atomic_load_n(&g_most_maps, __ATOMIC_RELAXED); }

// The mapping that holds `va`. A task without an mm (Index legacy pool) has none.
const Vma *find_vma(const Esper *e, uint64_t va) {
    return e != nullptr && e->mm != nullptr ? e->mm->maps.holding(va) : nullptr;
}

// How many bytes of [lo, hi) are in mappings that `counts` says yes to.
template <typename F>
uint64_t bytes_in(const PersonalReality *mm, uint64_t lo, uint64_t hi, F counts) {
    uint64_t sum = 0;
    for (const Vma *v = lo < hi ? mm->maps.at(lo) : nullptr; v != nullptr && v->start < hi; v = v->after)
        if (counts(*v)) sum += (v->end < hi ? v->end : hi) - (v->start > lo ? v->start : lo);
    return sum;
}

// May there be `bytes` in the place of what is mapped in [lo, hi) now? RLIMIT_DATA
// is asked about data only, RLIMIT_AS about everything.
bool data_fits(const Esper *e, uint64_t bytes, uint64_t lo = 0, uint64_t hi = 0) {
    const uint64_t limit = e->group->rlimits[2].cur;
    if (limit == kNoLimit) return true;
    const uint64_t goes = bytes_in(e->mm, lo, hi, [](const Vma &v) { return vma_is_data(v.kind, v.prot); });
    return e->mm->maps.data - goes + bytes <= (limit & ~kPageMask);
}
bool fits(const Esper *e, uint64_t bytes, bool data, uint64_t lo = 0, uint64_t hi = 0) {
    if (const uint64_t limit = e->group->rlimits[9].cur; limit != kNoLimit) {
        const uint64_t goes = bytes_in(e->mm, lo, hi, [](const Vma &) { return true; });
        if (e->mm->maps.bytes - goes + bytes > (limit & ~kPageMask)) return false;
    }
    return !data || data_fits(e, bytes, lo, hi);
}
// More than there is memory: a mapping of such a size that is private and writable,
// or of memory without a file, is refused outright unless it was asked for with
// MAP_NORESERVE (what Linux does by default).
bool beyond_memory(VmaKind kind, uint8_t prot, uint8_t flags, uint64_t bytes) {
    const bool counts = vma_is_data(kind, prot) || kind == VmaKind::Shared || (kind == VmaKind::Stack && (prot & kVmaProtW) != 0);
    return counts && (flags & kVmaNoReserve) == 0 && bytes / kPageSize > tree_diagram_total_pages();
}

// Is nothing mapped in [lo, hi)? With `apart`, a stack right above it has to keep
// its distance as well.
bool is_free(const PersonalReality *mm, uint64_t lo, uint64_t hi, bool apart = false) {
    const Vma *const next = mm->maps.at(lo);
    return next == nullptr || next->start >= hi + (apart && next->kind == VmaKind::Stack ? kStackGap : 0);
}

// A place for `len` bytes that the caller did not choose: where the last such
// mapping ended while that is free -- the cheap, usual case --, else the lowest
// gap that is large enough. 0 = there is none.
uint64_t place(const PersonalReality *mm, uint64_t len) {
    const uint64_t top = mm->mmap_top, next = mm->mmap_next;
    if (len == 0 || top <= kMapFloor || len > top - kMapFloor) return 0;
    if (next >= kMapFloor && next <= top - len && is_free(mm, next, next + len, true)) return next;
    return mm->maps.gap(kMapFloor, len, top);
}

bool may_lock(const Esper *e, uint64_t more); // RLIMIT_MEMLOCK

// The mapping an ACCESS at `va` meets. This is where a stack gets longer: it
// begins as a window below its top and reaches further down when something below
// it is touched, up to RLIMIT_STACK and at a distance from what lies underneath.
// (The window used to be all there was: a program that needed more than 1 MiB of
// stack was killed, while getrlimit() promised it 8.)
Vma *vma_touched(Esper *e, uint64_t va) {
    if (e == nullptr || e->mm == nullptr) return nullptr;
    Mappings &maps = e->mm->maps;
    Vma *const v = maps.at(va);
    if (v == nullptr || v->start <= va) return v;
    if (v->kind != VmaKind::Stack || va < kMinAddr) return nullptr;
    const uint64_t start = va & ~kPageMask;
    if (v->end - start > e->group->rlimits[3].cur) return nullptr;
    if (const Vma *const below = v->before; below != nullptr && below->kind != VmaKind::Stack &&
                                            (below->prot & kVmaProtAny) != 0 && start - below->end < kStackGap) return nullptr;
    if (!fits(e, v->start - start, false)) return nullptr;
    if ((v->flags & kVmaLocked) != 0 && !may_lock(e, v->start - start)) return nullptr;
    maps.resize(v, start, v->end);
    return v;
}

// ---- into it and out of it ----

// Does it show something that goes on from file_off?
bool shows(const Vma &v) { return v.object != nullptr || v.file != nullptr || v.kind == VmaKind::Device; }
uint64_t offset_at(const Vma &v, uint64_t va) { return shows(v) ? v.file_off + (va - v.start) : 0; }
// The number of the page of its object that `v` has at `va`.
uint64_t page_number(const Vma &v, uint64_t va) { return (v.file_off + (va - v.start)) / kPageSize; }

// The mappings that an operation may need: they are there before it changes anything, and those
// that it did not need go back.
struct Spare {
    Vma *first = nullptr;
    Spare() = default;
    Spare(const Spare &) = delete;
    Spare &operator=(const Spare &) = delete;
    ~Spare() {
        while (Vma *const v = first) {
            first = v->after;
            dark_matter_free(v);
        }
    }
    bool get(uint32_t n) {
        for (; n != 0; --n) {
            auto *const v = static_cast<Vma *>(dark_matter_alloc(sizeof(Vma)));
            if (v == nullptr) return false;
            v->after = first;
            first = v;
        }
        return true;
    }
    Vma *like(const Vma &what) {
        Vma *const v = first;
        first = v->after;
        *v = what;
        return v;
    }
};

// `v` lies in this address space from now on, where nothing was. (`last`: behind all others.)
void enters(PersonalReality *mm, Vma *v, bool last = false) {
    v->mm = mm;
    if (Shahon *const o = v->object) {
        shahon_hold(o);
        v->alike_before = nullptr;
        v->alike = o->shown;
        if (v->alike != nullptr) v->alike->alike_before = v;
        o->shown = v;
        if (o->segment != nullptr) exterior_mapped(o, 1);
    }
    if (v->file != nullptr) genten_hold(v->file);
    if (last) mm->maps.append(v);
    else mm->maps.put(v);
}

// What has left waits here until this CPU has no lock any more: with a mapping may go the last
// reference on its file, and the end of a file is work for all the others (pr2_settle).
struct {
    Vma *first;
    bool busy;
} g_gone[kMaxCpus];

void left(Vma *v) {
    if (Shahon *const o = v->object) {
        (v->alike_before != nullptr ? v->alike_before->alike : o->shown) = v->alike;
        if (v->alike != nullptr) v->alike->alike_before = v->alike_before;
        if (o->segment != nullptr) exterior_mapped(o, -1);
        shahon_drop(o);
    }
    auto &gone = g_gone[arch::this_cpu_id()];
    v->after = gone.first;
    gone.first = v;
}
void leaves(PersonalReality *mm, Vma *v) {
    mm->maps.take(v);
    left(v);
}

// `v` ends at `at`, and what it had behind that is a mapping of its own.
void split(PersonalReality *mm, Vma *v, uint64_t at, Spare &spare) {
    Vma *const rest = spare.like(*v);
    rest->start = at;
    rest->file_off = offset_at(*v, at);
    mm->maps.resize(v, v->start, at);
    enters(mm, rest);
}
// Is `b` simply the continuation of `a`?
bool joins(const Vma &a, const Vma &b) {
    if (a.end != b.start || a.kind != b.kind || a.prot != b.prot || a.flags != b.flags || a.object != b.object || a.file != b.file) return false;
    if (!shows(a)) return true;
    if (a.object != nullptr && a.object->segment != nullptr) return false; // (they are counted: shm_nattch)
    return b.file_off == offset_at(a, a.end);
}
// `what` comes to lie where nothing is, and is more of a neighbour that it continues, or a mapping of
// its own. false: there is no memory for one, and nothing has changed.
bool add(PersonalReality *mm, const Vma &what, Spare &spare) {
    Vma *const above = mm->maps.at(what.start), *const below = above != nullptr ? above->before : mm->maps.last;
    const bool goes_on = above != nullptr && joins(what, *above);
    if (below != nullptr && joins(*below, what)) {
        const uint64_t end = goes_on ? above->end : what.end;
        if (goes_on) leaves(mm, above);
        mm->maps.resize(below, below->start, end);
    } else if (goes_on) {
        above->file_off = what.file_off;
        mm->maps.resize(above, what.start, above->end);
    } else {
        if (spare.first == nullptr && !spare.get(1)) return false;
        enters(mm, spare.like(what));
    }
    return true;
}

// [lo, hi), which lies in `v`, gets these rights and flags instead of those it has: it becomes more
// of a neighbour that has them already, or a mapping of its own. Its pages are left as they are.
// false: that would be too many, or there is no memory for one, and nothing has changed.
bool modify(PersonalReality *mm, Vma *v, uint64_t lo, uint64_t hi, uint8_t prot, uint8_t flags) {
    const bool first = lo == v->start, last = hi == v->end;
    Vma what = *v;
    what.start = lo;
    what.end = hi;
    what.file_off = offset_at(*v, lo);
    what.prot = prot;
    what.flags = flags;
    Spare spare;
    if (!(first && v->before != nullptr && joins(*v->before, what)) && !(last && v->after != nullptr && joins(what, *v->after))) {
        if (first && last) {
            mm->maps.change(v, v->kind, prot, flags);
            return true;
        }
        const uint32_t more = first || last ? 1 : 2;
        if (mm->maps.count + more > most_maps() || !spare.get(more)) return false;
    }
    if (first && last) {
        leaves(mm, v);
    } else if (first) {
        v->file_off = offset_at(*v, hi);
        mm->maps.resize(v, hi, v->end);
    } else {
        if (!last) split(mm, v, hi, spare);
        mm->maps.resize(v, v->start, lo);
    }
    return add(mm, what, spare);
}

// ---- the pages behind it ----

// Calls f(entry, va) for every level-3 entry of [lo, hi) that is not empty. Where
// a table is missing the walk steps over everything that table would have covered
// (1 GiB at level 1, 2 MiB at level 2).
//
// Every walk over a range that came from user space goes through here. The callers
// hold the one VM lock with interrupts off, so a loop that stepped page by page
// through the caller's numbers kept every core waiting: half a terabyte of nothing
// for munmap, mprotect, madvise, or a fork with a large reservation, and no end at
// all for msync(p, SIZE_MAX / 2, ...).
template <typename F>
void each_entry(uint64_t l1_pa, uint64_t lo, uint64_t hi, F f) {
    const uint64_t *l1 = table_at(l1_pa);
    for (uint64_t va = lo; va < hi;) {
        const uint64_t l1e = l1[l1_index(va)];
        if ((l1e & 0b11ULL) != kTable) {
            va = ((va >> 30) + 1) << 30;
            continue;
        }
        const uint64_t l2e = table_at(l1e & kPaMask)[l2_index(va)];
        if ((l2e & 0b11ULL) != kTable) {
            va = ((va >> 21) + 1) << 21;
            continue;
        }
        uint64_t *l3 = table_at(l2e & kPaMask);
        do {
            uint64_t &entry = l3[l3_index(va)];
            if (entry != 0) f(entry, va);
            va += kPageSize;
        } while (va < hi && l3_index(va) != 0);
    }
}

// The addresses of one space whose translation every core has to forget. A few are
// named one by one; beyond that all of the space goes, which costs less than the names.
struct Shootdown {
    static constexpr uint32_t kNamed = 32;
    const uint32_t number; // the space's
    uint64_t page[kNamed];
    uint64_t count = 0;
    explicit Shootdown(const PersonalReality *mm) : number(mm->number) {}
    void add(uint64_t va) {
        if (count < kNamed) page[count] = va >> 12;
        ++count;
    }
    // When this returns no core can reach a page through an old translation.
    void done() {
        if (count == 0) return;
        if (count <= kNamed) {
            asm volatile("dsb ishst" ::: "memory");
            for (uint64_t i = 0; i < count; ++i)
                asm volatile("tlbi vae1is, %0" ::"r"(static_cast<uint64_t>(number) << 48 | page[i]));
            asm volatile("dsb ish; isb" ::: "memory");
        } else {
            teleport_forget(number);
        }
        count = 0;
    }
};
void forget(const PersonalReality *mm, uint64_t va) {
    Shootdown one(mm);
    one.add(va);
    one.done();
}

void installed(PersonalReality *mm) {
    asm volatile("dsb ish; isb" ::: "memory"); // an empty entry is never cached: no TLB to tell
    if (++mm->rss_pages > mm->rss_peak) mm->rss_peak = mm->rss_pages;
}

// Takes the pages of [lo, hi) out of the tables and lets go of them. A page may
// belong to somebody else the moment it is let go, so every core has to have
// forgotten it before: first the entries are switched off (the address stays in
// them), then the TLBs are told -- once for all of them --, then the pages go.
// (`goes`: is that page, at that address, one of them?)
template <typename F>
void drop_pages(PersonalReality *mm, uint64_t lo, uint64_t hi, F goes) {
    Shootdown gone(mm);
    each_entry(mm->ttbr0, lo, hi, [&](uint64_t &entry, uint64_t va) {
        if (!goes(entry & kPaMask, va)) return;
        entry &= ~1ULL;
        gone.add(va);
    });
    if (gone.count == 0) return;
    mm->rss_pages -= gone.count;
    gone.done();
    each_entry(mm->ttbr0, lo, hi, [&](uint64_t &entry, uint64_t) {
        if ((entry & 1ULL) != 0) return;
        const uint64_t pa = entry & kPaMask;
        entry = 0;
        page_unref(pa);
    });
}

void drop_pages(PersonalReality *mm, uint64_t lo, uint64_t hi) {
    drop_pages(mm, lo, hi, [](uint64_t, uint64_t) { return true; });
}

// Gives back the tables that [lo, hi), where nothing is mapped any more, leaves
// without a use. (They used to stay until the process ended: 4000 rounds of
// mapping 4 MiB, touching it and unmapping it kept 16 MiB of them.)
void free_tables(PersonalReality *mm, uint64_t lo, uint64_t hi) {
    constexpr uint64_t kSpan2 = 1ULL << 21, kSpan1 = 1ULL << 30; // what an entry of level 2, 1 covers
    const Vma *const next = mm->maps.at(lo), *const before = next != nullptr ? next->before : mm->maps.last;
    const uint64_t below = before != nullptr ? before->end : 0, above = next != nullptr ? next->start : kUserTop;
    uint64_t *l1 = table_at(mm->ttbr0);
    for (uint64_t g = lo & ~(kSpan1 - 1); g < hi; g += kSpan1) {
        uint64_t &l1e = l1[l1_index(g)];
        if ((l1e & 0b11ULL) != kTable) continue;
        const uint64_t l2_pa = l1e & kPaMask;
        uint64_t *l2 = table_at(l2_pa);
        const uint64_t first = (lo & ~(kSpan2 - 1)) > g ? (lo & ~(kSpan2 - 1)) : g;
        for (uint64_t m = first; m < hi && m < g + kSpan1; m += kSpan2) {
            uint64_t &l2e = l2[l2_index(m)];
            if ((l2e & 0b11ULL) != kTable || m < below || m + kSpan2 > above) continue;
            const uint64_t l3_pa = l2e & kPaMask;
            l2e = 0;
            forget(mm, m); // the walk, too, may have been cached
            tree_diagram_free_page(l3_pa);
            --mm->tables;
        }
        if (g < below || g + kSpan1 > above) continue;
        uint32_t used = 0;
        while (used < kEntriesPerTable && l2[used] == 0) ++used;
        if (used < kEntriesPerTable) continue;
        l1e = 0;
        forget(mm, g);
        tree_diagram_free_page(l2_pa);
        --mm->tables;
    }
}

// Does [lo, hi) lie in the middle of one mapping? Then that is two when it has been taken out.
bool in_the_middle(const PersonalReality *mm, uint64_t lo, uint64_t hi) {
    const Vma *const v = mm->maps.at(lo);
    return v != nullptr && v->start < lo && v->end > hi;
}
// Takes [lo, hi) out of the address space, whatever is mapped there. (`spare` has one if it lies
// in the middle.)
void unmap(PersonalReality *mm, uint64_t lo, uint64_t hi, Spare &spare) {
    Vma *v = mm->maps.at(lo);
    if (v == nullptr || v->start >= hi) return;
    drop_pages(mm, lo, hi);
    if (v->start < lo) {
        if (v->end > hi) split(mm, v, hi, spare);
        mm->maps.resize(v, v->start, lo);
        v = v->after;
    }
    while (v != nullptr && v->end <= hi) {
        Vma *const next = v->after;
        leaves(mm, v);
        v = next;
    }
    if (v != nullptr && v->start < hi) {
        v->file_off = offset_at(*v, hi);
        mm->maps.resize(v, hi, v->end);
    }
    free_tables(mm, lo, hi);
}

// Page-table serialization. pr2_handle_fault / ensure_l3_entry / pr2_write_user
// / pr2_fork / pr2_destroy / pr2_protect read-modify-write an Esper's page
// tables (L1/L2/L3 descriptors, CoW page copies) and VMA list with no lock.
// Two cores touching the SAME address space then race: e.g. concurrent
// ensure_l3_entry on one empty L1 entry both alloc an L2 and one store wins, so
// the loser's L2/L3 subtree (and every mapping under it) leaks and that user VA
// resolves to a stale / wrong page -- the residual SMP "broad wild-write"
// (a user VA mapped to a kernel page or junk; the process then rets/derefs into
// a kernel address -> EL0 fault). Mainstream kernels serialize this (Linux's
// mmap_lock + the split page-table locks); Index uses one lock around every
// page-table-mutating entry. Same-address-space concurrency arises from threads
// (CLONE_VM share one ttbr0) and from a fault on one core while another core
// writes that process's memory (deliver_pending_status / wait4 reap ->
// pr2_write_user, which walks the *target's* page table).
//
// Same idiom + safety argument as Lateran's FsGuard: re-entrant on one CPU
// (g_pt_owner) so pr2_fork -> pr2_create_addr_space doesn't self-deadlock;
// deliberately NOT irqsave because
// esper_preempt never preempts EL1 (a fault/syscall holding this lock cannot be
// switched out mid-section) and no IRQ handler touches page tables, so there is
// no same-core re-entrant or self-deadlock path. g_esper_lock and the file system's
// lock come before this one (shahon.hpp says why); under it only leaf locks are
// taken, TreeDiagram's allocator lock and the kernel heap's.
AntiSkill g_pt_lock;
int32_t g_pt_owner = -1; // CPU currently mutating page tables, -1 = none
void owned_by(int32_t cpu) { __atomic_store_n(&g_pt_owner, cpu, __ATOMIC_RELAXED); } // (pr2_held() reads it without the lock)

struct Pr2Guard {
    bool owns;
    Pr2Guard() {
        owns = !pr2_held(); // (already inside on this CPU: re-entrant)
        if (!owns) return;
        anti_skill_lock(g_pt_lock);
        owned_by(static_cast<int32_t>(arch::this_cpu_id()));
    }
    ~Pr2Guard() {
        if (!owns) return;
        owned_by(-1);
        anti_skill_unlock(g_pt_lock);
    }
    Pr2Guard(const Pr2Guard &) = delete;
    Pr2Guard &operator=(const Pr2Guard &) = delete;
};

} // namespace

// The same lock, for Pr2Section (see the header).
bool pr2_enter() {
    if (pr2_held()) return false; // already inside on this CPU
    anti_skill_lock(g_pt_lock);
    owned_by(static_cast<int32_t>(arch::this_cpu_id()));
    return true;
}
void pr2_leave(bool entered) {
    if (!entered) return;
    owned_by(-1);
    anti_skill_unlock(g_pt_lock);
    pr2_settle();
}
bool pr2_held() { return __atomic_load_n(&g_pt_owner, __ATOMIC_RELAXED) == static_cast<int32_t>(arch::this_cpu_id()); }

void pr2_settle() {
    auto &gone = g_gone[arch::this_cpu_id()];
    if (gone.first != nullptr && !gone.busy && !lateran_held() && !pr2_held() && !anti_skill_mine(g_esper_lock)) {
        gone.busy = true; // (the end of a file may bring us here again)
        while (Vma *const v = gone.first) {
            gone.first = v->after;
            Genten *const file = v->file;
            dark_matter_free(v);
            genten_drop(file);
        }
        gone.busy = false;
    }
    shahon_settle();
}

namespace {

// [AIM] The numbers of the address spaces, a bit for each that is in use (teleport.hpp). 0 is nobody's.
AntiSkill g_numbers_lock;
uint64_t g_numbers[65536 / 64];
uint32_t g_numbers_from = 0; // where there was one free last

uint32_t g_realities = 0; // how many address spaces there are

} // namespace

void pr2_make_exec_coherent(uint64_t pa) { make_exec_coherent(pa); }

uint32_t pr2_take_number() {
    const uint64_t flags = anti_skill_lock_irqsave(g_numbers_lock);
    g_numbers[0] |= 1;
    const uint32_t words = teleport_numbers() / 64;
    uint32_t number = 0;
    for (uint32_t i = 0; i < words && number == 0; ++i) {
        const uint32_t word = (g_numbers_from + i) % words;
        if (~g_numbers[word] == 0) continue;
        const uint32_t bit = static_cast<uint32_t>(__builtin_ctzll(~g_numbers[word]));
        g_numbers[word] |= 1ull << bit;
        g_numbers_from = word;
        number = word * 64 + bit;
    }
    anti_skill_unlock_irqrestore(g_numbers_lock, flags);
    return number;
}
void pr2_give_number(uint32_t n) {
    const uint64_t flags = anti_skill_lock_irqsave(g_numbers_lock);
    g_numbers[n / 64] &= ~(1ull << n % 64);
    anti_skill_unlock_irqrestore(g_numbers_lock, flags);
}

uint64_t reality_space(const PersonalReality *mm) { return teleport_space(mm->ttbr0, mm->number); }

PersonalReality *reality_alloc() {
    const uint32_t number = pr2_take_number();
    if (number == 0) return nullptr;
    auto *const mm = static_cast<PersonalReality *>(dark_matter_alloc(sizeof(PersonalReality)));
    if (mm == nullptr) {
        pr2_give_number(number);
        return nullptr;
    }
    *mm = PersonalReality{};
    mm->number = number;
    mm->refs = 1;
    mm->mmap_next = kMapFloor;
    mm->mmap_top = kUserTop;
    __atomic_fetch_add(&g_realities, 1, __ATOMIC_RELAXED);
    return mm;
}

// Per-CPU "address space whose TTBR0 is loaded RIGHT NOW" -- the hardware view,
// updated only by the core itself (load_ctx sets it, leave_user / reality_unref
// clear it). Distinct from esper.cpp's g_running[] (the scheduler's bookkeeping,
// which a CPU that switches tasks changes a moment before it has loaded the new
// space). reality_unref's destroy path spins on this so it never frees page tables
// another core still has loaded (the apt smp=8 "mm wiped while running" UAF).
constexpr uint32_t kPr2MaxCpus = 8;
PersonalReality *g_cpu_active_mm[kPr2MaxCpus] = {};

void pr2_note_active_mm(PersonalReality *mm) {
    const uint32_t c = static_cast<uint32_t>(arch::this_cpu_id());
    if (c < kPr2MaxCpus) {
        __atomic_store_n(&g_cpu_active_mm[c], mm, __ATOMIC_RELEASE);
    }
}

// leave_user calls this: the core goes back to the idle/scheduler loop and is in no
// user's address space any more. In this order: whoever waits for the note to be gone
// (reality_unref_mm) frees the tables next.
extern "C" void pr2_leave_mm() {
    teleport_enter(teleport_nobody());
    pr2_note_active_mm(nullptr);
    esper_clear_active_esper();
}

void reality_ref(PersonalReality *mm) {
    if (mm == nullptr) return;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    ++mm->refs;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

void reality_unref(Esper *e) {
    if (e == nullptr || e->mm == nullptr) return;
    // Under g_esper_lock: whoever takes e->mm out of its slot owns the reference.
    PersonalReality *mm;
    {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        mm = e->mm;
        e->mm = nullptr; // drop e's reference regardless of who frees the space
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
    reality_unref_mm(mm);
}

// [SkillOut] Same drop/destroy as reality_unref, but on a raw mm pointer whose
// owning Esper field was already cleared (the fatal-kill capture). See the
// header note; the body below is the original reality_unref tail, unchanged.
void reality_unref_mm(PersonalReality *mm) {
    if (mm == nullptr) return;
    bool destroy = false;
    {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        if (mm->refs > 0 && --mm->refs == 0) destroy = true;
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
    if (!destroy) return;
    // Get THIS core off the dying space, if it is on it: usually it is another process
    // that reaps an ended child, and its own space must stay in force. (It once did not,
    // and apt ran on with an empty table.)
    uint64_t live_ttbr0 = 0;
    asm volatile("mrs %0, ttbr0_el1" : "=r"(live_ttbr0));
    const bool on_dying_mm =
        (live_ttbr0 & 0x0000FFFFFFFFF000ULL) == (mm->ttbr0 & 0x0000FFFFFFFFF000ULL);
    if (on_dying_mm) {
        teleport_enter(teleport_nobody());
        pr2_note_active_mm(nullptr); // this core is off the (now dying) mm
    }
    // SMP barrier (the apt smp=8 "mm wiped while running" root cause): every task that
    // had this space has been left by its CPU (Esper::remains), but that CPU may still
    // be on its way to another table with this one in TTBR0. Freeing the page tables
    // now would pull them out from under it -> wild jump. g_running[] can't be used
    // (cleared a moment earlier); g_cpu_active_mm[] is the hardware truth (each core
    // clears its own).
    {
        const uint32_t self = static_cast<uint32_t>(arch::this_cpu_id());
        for (uint32_t c = 0; c < kPr2MaxCpus; ++c) {
            if (c == self) continue;
            uint64_t spins = 0;
            while (__atomic_load_n(&g_cpu_active_mm[c], __ATOMIC_ACQUIRE) == mm) {
                if (++spins > 400000000ULL) break; // safety valve: never hard-hang
                asm volatile("yield" ::: "memory");
            }
        }
    }
    // [AIM] No core is in it any more, so none can learn anything new about it: what
    // they still know goes now, before the tables and the pages are somebody else's.
    teleport_forget(mm->number);
    pr2_destroy(mm); // pages, tables, mappings
    if (mm->prey) hound_has_it();
    genten_drop(mm->exe);
    pr2_settle(); // no lock of ours held: this may be work for the file system
    pr2_give_number(mm->number);
    dark_matter_free(mm);
    __atomic_fetch_sub(&g_realities, 1, __ATOMIC_RELAXED);
}

uint32_t reality_active_count() { return __atomic_load_n(&g_realities, __ATOMIC_RELAXED); }

uint32_t pr2_most_maps(const uint32_t *set) {
    if (set != nullptr) __atomic_store_n(&g_most_maps, *set, __ATOMIC_RELAXED);
    return most_maps();
}

// Where /dev/fb0 is (g_devfb_lo).
void pr2_set_devfb_range(uint64_t pa, uint64_t size) {
    g_devfb_lo = pa;
    g_devfb_hi = pa + size;
}

// ---- System V shared memory (exterior.cpp has the segments) ------------------------
// shmdt(at): takes the segment that was attached at `at` out of the address space
// again. The mapping may be in pieces by then (mprotect, munmap): every piece goes
// that lies where it would lie had the segment been attached there. -EINVAL =
// there is none.
int64_t pr2_shm_unmap(Esper *e, uint64_t at) {
    if (e == nullptr || e->mm == nullptr) return -22;
    Pr2Section _g;
    PersonalReality *const mm = e->mm;
    const Shahon *memory = nullptr; // once the first piece has told which segment it is
    uint64_t end = 0;               // and where that would end
    Spare none;
    for (Vma *v = mm->maps.at(at), *next = nullptr; v != nullptr && (memory == nullptr || v->end <= end); v = next) {
        next = v->after;
        if (v->kind != VmaKind::Shared || v->start < at || v->file_off != v->start - at || v->object->segment == nullptr ||
            (memory != nullptr && v->object != memory)) continue;
        // (With its last mapping the segment itself may go: `memory` is only compared then.)
        memory = v->object;
        end = at + memory->pages * kPageSize;
        unmap(mm, v->start, v->end, none);
    }
    return memory != nullptr ? 0 : -22;
}

// ---- for shahon.cpp: where the pages of an object are mapped ---------------------
namespace {
// A system call that has made sure of some memory (pr2_prepare_user_*) reads or writes it without looking again, maybe
// with a lock in its hand that the page could not be fetched again with. So it stays where it is until the call is
// over: this is what each CPU relies on. (Written by that CPU alone, before it makes sure of the pages, one after the other
// under the VM lock; read under that.)
struct InUse {
    const PersonalReality *mm = nullptr;
    uint64_t lo = 0, hi = 0;
};
InUse g_in_use[kMaxCpus];

void relies_on(const PersonalReality *mm, uint64_t lo, uint64_t hi) {
    InUse &u = g_in_use[arch::this_cpu_id()];
    const bool more = u.mm == mm;
    if (!more || lo < u.lo) __atomic_store_n(&u.lo, lo, __ATOMIC_RELAXED);
    if (!more || hi > u.hi) __atomic_store_n(&u.hi, hi, __ATOMIC_RELAXED);
    if (!more) __atomic_store_n(&u.mm, mm, __ATOMIC_RELEASE);
}
bool in_use(const PersonalReality *mm, uint64_t lo, uint64_t hi) {
    for (const InUse &u : g_in_use)
        if (__atomic_load_n(&u.mm, __ATOMIC_ACQUIRE) == mm && lo < __atomic_load_n(&u.hi, __ATOMIC_RELAXED) &&
            hi > __atomic_load_n(&u.lo, __ATOMIC_RELAXED)) return true;
    return false;
}
} // namespace
void pr2_call_over() {
    InUse &u = g_in_use[arch::this_cpu_id()];
    if (u.mm != nullptr) __atomic_store_n(&u.mm, nullptr, __ATOMIC_RELEASE);
}

void pr2_recall(const Shahon *o, uint64_t from, uint64_t to, Recall what) {
    Pr2Guard _g;
    for (const Vma *v = o->shown; v != nullptr; v = v->alike) {
        PersonalReality *const mm = v->mm;
        const uint64_t first = page_number(*v, v->start), pages = (v->end - v->start) / kPageSize;
        const uint64_t lo = from > first ? from - first : 0;
        const uint64_t hi = to <= first ? 0 : to - first < pages ? to - first : pages;
        if (lo >= hi) continue;
        const uint64_t begin = v->start + lo * kPageSize, end = v->start + hi * kPageSize;
        if (what == Recall::idle && (v->flags & kVmaLocked) != 0) continue;
        if (what == Recall::all) {
            drop_pages(mm, begin, end);
        } else if (what == Recall::pages || what == Recall::idle) {
            const bool some = what == Recall::idle && in_use(mm, begin, end); // (of them; the others go)
            drop_pages(mm, begin, end, [&](uint64_t pa, uint64_t va) {
                return !(some && in_use(mm, va, va + kPageSize)) && (shahon_page(o, page_number(*v, va)) & kShahonPage) == pa;
            });
        } else if (v->kind == VmaKind::FileShared) {
            Shootdown changed(mm);
            each_entry(mm->ttbr0, begin, end, [&](uint64_t &entry, uint64_t va) {
                if ((entry & kApRoBoth) != kApRwBoth) return;
                entry |= kApRoBoth;
                changed.add(va);
            });
            changed.done();
        }
    }
}

bool pr2_create_addr_space(Esper *e) {
    if (e == nullptr || e->mm == nullptr) {
        return false;
    }
    Pr2Guard _g;
    const uint64_t l1_pa = alloc_page_zeroed();
    if (l1_pa == 0) {
        return false;
    }
    // Empty: the kernel has nothing in this half. The tables below come with the first
    // page that is needed (ensure_l3_entry).
    e->mm->ttbr0 = l1_pa; // authoritative page-table base
    e->mm->tables = 1;
    e->ttbr0 = l1_pa;     // fast-path cache for the context switch (mirror)
    return true;
}

namespace {

void copy_page(uint64_t to, uint64_t from) {
    copy_bytes(reinterpret_cast<void *>(teleport_high_alias(to)),
               reinterpret_cast<const void *>(teleport_high_alias(from)), kPageSize);
}

// Read-only page-table walk: the L3 entry of `va` in `l1_pa`, or 0 if any level is
// absent (does NOT allocate tables, unlike ensure_l3_entry).
uint64_t lookup_l3(uint64_t l1_pa, uint64_t va) {
    const uint64_t l1e = table_at(l1_pa)[l1_index(va)];
    if ((l1e & 0b11ULL) != kTable) return 0;
    const uint64_t l2e = table_at(l1e & kPaMask)[l2_index(va)];
    if ((l2e & 0b11ULL) != kTable) return 0;
    return table_at(l2e & kPaMask)[l3_index(va)];
}

// Sees to it that the page at `page_va`, which lies in `v`, is in the tables, and
// that it can be stored to if that is what it is needed for (`write`). Whether the
// mapping allows the access is for the caller to know: ptrace, exec() and the like
// store to what the process itself may only read. In memory that others share that
// is `forbidden`; in private memory it needs a page of its own like any other store.
//
//   - Memory without a file, and what a tmpfs file has no page for: a page of zeros, the
//     first time.
//   - A private mapping of an object has the object's own page, read-only, until it
//     is stored to. Then it gets a copy. (The same goes for any private page that
//     two address spaces have since a fork.)
//   - A shared mapping has the object's page for good. When a file on the disk is behind
//     it the first store has to be noticed, because the page has to be written to the file
//     some time: until then the entry is read-only, whatever the mapping allows.
Touched make_present(Esper *e, const Vma &v, uint64_t page_va, bool write) {
    PersonalReality *mm = e->mm;
    const bool shared = vma_is_shared(v), exec = (v.prot & kVmaProtX) != 0;
    if (write && shared && (v.prot & kVmaProtW) == 0) return Touched::forbidden;
    uint64_t *entry = ensure_l3_entry(mm, page_va);
    if (entry == nullptr) return Touched::refused;
    const bool there = (*entry & 0b11ULL) == kPage;

    uint64_t *held = nullptr; // the page of the object, and its marks: these also change without the VM lock
    const auto has = [&held](uint64_t what) { return __atomic_load_n(held, __ATOMIC_ACQUIRE) & what; };
    if (v.object != nullptr && (!there || v.kind == VmaKind::FileShared)) {
        const uint64_t index = page_number(v, page_va);
        // (There may be pages behind the end: fallocate() can keep some for later.)
        if (!v.object->on_disk() && index >= __atomic_load_n(&v.object->pages, __ATOMIC_ACQUIRE)) return Touched::beyond;
        held = shahon_entry(v.object, index);
        if (held == nullptr) {
            if (v.object->on_disk()) return Touched::absent;
            Touched why = Touched::refused;
            held = shahon_blank(e, v.object, index, &why);
            if (held == nullptr) return why;
        }
    }
    uint64_t pa = there ? *entry & kPaMask : held != nullptr ? has(kShahonPage) : 0;
    uint8_t prot = v.prot;
    if (v.kind == VmaKind::Device) {
        // SECURITY: the address is computed from numbers a user had a say in (the
        // offset of an mmap of /dev/fb0; the length of the mapping): without this
        // check it could be any memory of the kernel, page tables included.
        pa = v.file_off + (page_va - v.start);
        if (!is_devfb_pa(pa)) return Touched::beyond;
    } else if (v.kind == VmaKind::FileShared && v.object->on_disk()) {
        if (write) __atomic_fetch_or(held, kShahonDirty, __ATOMIC_ACQ_REL);
        if (has(kShahonDirty) == 0) prot &= static_cast<uint8_t>(~kVmaProtW);
    } else if (!shared && (pa == 0 || held != nullptr || page_refcount(pa) > 1)) { // not its own
        if (pa == 0 || write) {
            const uint64_t mine = new_user_page(e);
            if (mine == 0) return Touched::refused;
            if (pa == 0) zero_page(mine);
            else copy_page(mine, pa);
            if (exec) make_exec_coherent(mine);
            if (there) { // no core may use both at once, and none the old one once it is let go
                *entry = 0;
                forget(mm, page_va);
            }
            *entry = mine | kPage | page_attrs(v.prot);
            if (there) {
                asm volatile("dsb ish; isb" ::: "memory");
                page_unref(pa);
            } else {
                installed(mm);
            }
            scan_page_placed();
            return Touched::present;
        }
        prot &= static_cast<uint8_t>(~kVmaProtW);
    }
    if (exec && held != nullptr && has(kShahonCode) == 0) {
        make_exec_coherent(pa);
        __atomic_fetch_or(held, kShahonCode, __ATOMIC_ACQ_REL);
    }
    const uint64_t want = pa | kPage | page_attrs(prot);
    if (*entry == want) return Touched::present;
    if (!there) page_ref(pa);
    *entry = want;
    if (there) forget(mm, page_va);
    else installed(mm);
    scan_page_placed();
    return Touched::present;
}

// A page of a file that is not in memory yet. The file system is not to be waited
// for with the VM lock held (shahon.hpp): this remembers which page it was while the
// lock is let go.
struct Missing {
    Shahon *object = nullptr;
    uint64_t index = 0;
    void note(const Vma &v, uint64_t va) {
        object = v.object;
        index = page_number(v, va);
        shahon_hold(object);
    }
    // Touched::present: it is there now, and the caller looks again.
    Touched fetch(const Esper *e) {
        Touched t = Touched::refused;
        // Somebody further up on this CPU's stack is in the middle of something with
        // one of the locks: the access fails, which is what he has to be ready for.
        const uint64_t before = scan_has_read();
        if (!pr2_held() && !lateran_held()) t = shahon_fetch(e, object, index);
        if (scan_has_read() != before) scan_page_read();
        shahon_drop(object);
        object = nullptr;
        return t;
    }
};

// There was no memory for a page. If nothing is held that somebody may need who is to give some, it is got here; else
// the operation fails, and it is got at its end (hound_dog.hpp).
bool memory_got(const Esper *e, uint32_t &tries) {
    if (folios_missed()) return false; // (it is not that)
    if (pr2_held() || lateran_held() || anti_skill_mine(g_esper_lock) || ++tries >= 1000 || !hound_hunts()) return false;
    const Esper *const me = esper_running(); // (it may be the one that had to go)
    return esper_task_alive(*e) && (me == nullptr || esper_task_alive(*me));
}

// Goes through [va, va + n) of e's address space, which may be another one than the
// one in use, and calls f(physical address, how many bytes) for the piece in each
// page once it is there. `need`: what the mapping has to allow (0: nothing; a breakpoint
// goes into code that way, and all CPUs hear of it), `write`:
// see make_present. f runs with the VM lock held; between two pages it may have been
// let go of. Touched::present: all of it is done.
constexpr uint32_t kPiece = 32; // pages under one hold: all other cores may be waiting with a fault of their own
template <typename F>
Touched each_user_page(Esper *e, uint64_t va, uint64_t n, uint8_t need, bool write, F f) {
    if (n != 0 && (va > kUserTop || n > kUserTop - va)) return Touched::unmapped;
    uint32_t tries = 0;
    for (uint64_t done = 0; done < n;) {
        Missing page;
        Touched t = Touched::present;
        {
            Pr2Guard _g;
            for (uint32_t pages = 0; done < n && pages < kPiece; ++pages) {
                const uint64_t at = va + done, page_va = at & ~kPageMask;
                const Vma *v = vma_touched(e, at);
                if (v == nullptr) return Touched::unmapped;
                if ((v->prot & need) != need) return Touched::forbidden;
                t = make_present(e, *v, page_va, write);
                if (t == Touched::absent) page.note(*v, page_va);
                if (t != Touched::present) break;
                const uint64_t left = kPageSize - (at & kPageMask), take = left < n - done ? left : n - done;
                const uint64_t pa = (lookup_l3(e->mm->ttbr0, page_va) & kPaMask) | (at & kPageMask);
                f(pa, take);
                if (write && need == 0 && (v->prot & kVmaProtX) != 0) make_exec_coherent(pa, take);
                done += take;
            }
        }
        if (t == Touched::absent) t = page.fetch(e);
        if (t == Touched::refused && memory_got(e, tries)) continue;
        if (t != Touched::present) return t;
    }
    return Touched::present;
}

// Does every byte of [va, va + n) lie in a mapping that allows `need`?
bool range_allows(Esper *e, uint64_t va, uint64_t n, uint8_t need) {
    if (n != 0 && (va > kUserTop || n > kUserTop - va)) return false;
    Pr2Guard _g;
    for (uint64_t at = va; at < va + n;) {
        const Vma *v = vma_touched(e, at);
        if (v == nullptr || (v->prot & need) != need) return false;
        at = v->end;
    }
    return true;
}

} // namespace

bool pr2_write_user(Esper *e, uint64_t va, const void *src, uint64_t n) {
    if (e == nullptr || src == nullptr) {
        return false;
    }
    if (e->abi == Abi::Index) { // all its pages are there, and nobody else has them (personal_reality.hpp)
        for (uint64_t done = 0, take; done < n; done += take) {
            const uint64_t pa = personal_reality_at(*e, va + done), left = kPageSize - ((va + done) & kPageMask);
            take = n - done < left ? n - done : left;
            if (pa == 0) return false;
            copy_bytes(reinterpret_cast<uint8_t *>(teleport_high_alias(pa)), static_cast<const uint8_t *>(src) + done, take);
        }
        return true;
    }
    const auto *from = static_cast<const uint8_t *>(src);
    return each_user_page(e, va, n, 0, true, [&](uint64_t pa, uint64_t take) {
        copy_bytes(reinterpret_cast<uint8_t *>(teleport_high_alias(pa)), from, take);
        from += take;
    }) == Touched::present;
}

bool pr2_clear_user(Esper *e, uint64_t va, uint64_t n) {
    return each_user_page(e, va, n, 0, true, [](uint64_t pa, uint64_t take) {
        __builtin_memset(reinterpret_cast<void *>(teleport_high_alias(pa)), 0, take);
    }) == Touched::present;
}

bool pr2_user_range_writable(Esper *e, uint64_t va, uint64_t n) {
    if (e == nullptr) return false;
    if (n == 0) return true;
    return e->abi != Abi::Index && e->mm != nullptr && range_allows(e, va, n, kVmaProtW);
}

bool pr2_copy_to_user(Esper *e, uint64_t va, const void *src, uint64_t n) {
    if (e == nullptr || src == nullptr) return false;
    if (n == 0) return true;
    // Native Index tasks have the fixed V1 code/stack layout, whose page
    // permissions are already checked by pr2_write_user's native branch.
    if (e->abi == Abi::Index) return pr2_write_user(e, va, src, n);
    // All of it is looked at before the first byte is stored.
    if (e->mm == nullptr || !range_allows(e, va, n, kVmaProtW)) return false;
    const auto *from = static_cast<const uint8_t *>(src);
    return each_user_page(e, va, n, kVmaProtW, true, [&](uint64_t pa, uint64_t take) {
        copy_bytes(reinterpret_cast<uint8_t *>(teleport_high_alias(pa)), from, take);
        from += take;
    }) == Touched::present;
}

namespace {
bool read_user(Esper *e, uint64_t va, void *dst, uint64_t n, uint8_t need) {
    auto *to = static_cast<uint8_t *>(dst);
    return each_user_page(e, va, n, need, false, [&](uint64_t pa, uint64_t take) {
        copy_bytes(to, reinterpret_cast<const uint8_t *>(teleport_high_alias(pa)), take);
        to += take;
    }) == Touched::present;
}
} // namespace

// ptrace PEEK, whatever the mapping allows its own process.
bool pr2_read_user(Esper *e, uint64_t va, void *dst, uint64_t n) {
    return e != nullptr && read_user(e, va, dst, n, 0);
}
// copy_from_user of a system call: the process itself has to be allowed to read it.
// The kernel's alias of the page does not ask, so this has to.
bool pr2_copy_from_user(Esper *e, uint64_t va, void *dst, uint64_t n) {
    return e != nullptr && e->mm != nullptr && dst != nullptr && read_user(e, va, dst, n, kVmaProtR);
}

int pr2_swap_word(Esper *e, uint64_t va, uint32_t *is, uint32_t to) {
    int done = 0;
    if (va % 4 != 0 || e->mm == nullptr) return -1;
    const Touched t = each_user_page(e, va, 4, kVmaProtW, true, [&](uint64_t pa, uint64_t) {
        done = __atomic_compare_exchange_n(reinterpret_cast<uint32_t *>(teleport_high_alias(pa)), is, to, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    });
    return t == Touched::present ? done : -1;
}

void pr2_set_program(Esper *e, Shahon *program, Genten *open) {
    Pr2Guard _g;
    PersonalReality *const mm = e->mm; // (a new one, which has none yet)
    shahon_hold(program);
    __atomic_fetch_add(&program->running, 1, __ATOMIC_ACQ_REL);
    mm->program = program;
    mm->exe = open != nullptr ? genten_hold(open) : nullptr;
}

bool pr2_fork(Esper *parent, Esper *child) {
    if (parent == nullptr || child == nullptr || parent->mm == nullptr) {
        return false;
    }
    // A fork gets a brand-new, independent address space (its own
    // PersonalReality). reality_alloc takes g_esper_lock, so call it OUTSIDE the
    // page-table Pr2Guard to keep the global lock order (g_esper_lock first,
    // then g_pt_lock).
    child->mm = reality_alloc();
    if (child->mm == nullptr) {
        return false; // no memory for one, or no number
    }
    PersonalReality *pm = parent->mm;
    PersonalReality *cm = child->mm;
    bool ok = false;
    {
        Pr2Guard _g; // pr2_create_addr_space below re-enters the guard (no-op)
        if (pr2_create_addr_space(child)) {
            ok = true;
            cm->brk_start = pm->brk_start;
            cm->brk_cur = pm->brk_cur;
            cm->mmap_next = pm->mmap_next;
            cm->mmap_top = pm->mmap_top;
            cm->sigreturn_va = pm->sigreturn_va;
            cm->code_start = pm->code_start;
            cm->code_end = pm->code_end;
            cm->data_start = pm->data_start;
            cm->data_end = pm->data_end;
            cm->stack_start = pm->stack_start;
            cm->arg_start = pm->arg_start;
            cm->arg_end = pm->arg_end;
            cm->env_start = pm->env_start;
            cm->env_end = pm->env_end;
            cm->aux_start = pm->aux_start;
            cm->aux_end = pm->aux_end;
            if (pm->program != nullptr) pr2_set_program(child, pm->program, pm->exe); // the same until execve()
            cm->sealed = pm->sealed;
            cm->barriers = pm->barriers;
            // Copy-on-write: every page that is present is shared from now on,
            // read-only on both sides. The first write on either side takes a
            // permission fault and gets a page of its own (make_present). Pages
            // nobody has touched are faulted in later, by each side for itself.
            Shootdown writable(pm); // what the parent's other threads may still have
            for (const Vma *v = pm->maps.first; ok && v != nullptr; v = v->after) {
                if ((v->flags & kVmaDontFork) != 0) continue;
                Spare spare;
                ok = spare.get(1);
                if (!ok) break;
                // A mapping is the child's from the moment it is among its own:
                // whatever fails after that, letting go of the child's address
                // space undoes exactly what was done.
                Vma *const same = spare.like(*v);
                same->flags &= static_cast<uint8_t>(~kVmaLocked);
                enters(cm, same, /*last=*/true);
                // Shared memory is not copied on write: the child finds the same
                // pages by itself. And some memory it is to find empty.
                if (vma_is_shared(*v) || (v->flags & kVmaWipeOnFork) != 0) continue;
                const uint64_t attrs = page_attrs(static_cast<uint8_t>(v->prot & ~kVmaProtW));
                each_entry(pm->ttbr0, v->start, v->end, [&](uint64_t &entry, uint64_t va) {
                    if (!ok) return;
                    uint64_t *theirs = ensure_l3_entry(cm, va);
                    if (theirs == nullptr) {
                        ok = false;
                        return;
                    }
                    const uint64_t both = (entry & kPaMask) | kPage | attrs;
                    if (entry != both) {
                        entry = both;
                        writable.add(va);
                    }
                    *theirs = both;
                    page_ref(both & kPaMask);
                    ++cm->rss_pages;
                });
            }
            cm->maps.grow();
            cm->rss_peak = cm->rss_pages;
            writable.done();
        }
    }
    if (!ok) {
        reality_unref(child); // release the half-built space (outside Pr2Guard)
        return false;
    }
    return true;
}

void pr2_destroy(PersonalReality *mm) {
    if (mm == nullptr || mm->ttbr0 == 0) {
        return;
    }
    Pr2Section _g;
    const uint64_t l1_pa = mm->ttbr0;
    uint64_t *l1 = table_at(l1_pa);
    for (uint32_t i = 0; i < kEntriesPerTable; ++i) {
        if ((l1[i] & 0b11ULL) != kTable) {
            continue;
        }
        const uint64_t l2_pa = l1[i] & kPaMask;
        uint64_t *l2 = table_at(l2_pa);
        for (uint32_t j = 0; j < kEntriesPerTable; ++j) {
            if ((l2[j] & 0b11ULL) != kTable) {
                continue;
            }
            const uint64_t l3_pa = l2[j] & kPaMask;
            uint64_t *l3 = table_at(l3_pa);
            for (uint32_t k = 0; k < kEntriesPerTable; ++k) {
                if ((l3[k] & 0b11ULL) == kPage) page_unref(l3[k] & kPaMask); // free leaf when last sharer drops
            }
            tree_diagram_free_page(l3_pa); // per-process L3 table page
        }
        tree_diagram_free_page(l2_pa); // per-process L2 table page
    }
    tree_diagram_free_page(l1_pa); // the L1 table page itself
    mm->ttbr0 = 0;
    mm->rss_pages = 0;
    for (Vma *v = mm->maps.first, *next = nullptr; v != nullptr; v = next) {
        next = v->after;
        left(v);
    }
    mm->maps = Mappings();
    if (mm->program == nullptr) return;
    __atomic_fetch_sub(&mm->program->running, 1, __ATOMIC_ACQ_REL);
    shahon_drop(mm->program);
    mm->program = nullptr;
}

// ---- [MovePoint] the operations ----------------------------------------------
//
// What the memory calls of linux_abi.cpp and exec() do to an address space (the
// declarations in the header say what each answers). Each is one hold of the VM
// lock, and one that can fail does so before it has changed anything, unless
// Linux, too, stops half-way.

namespace {

// May `more` bytes be locked (RLIMIT_MEMLOCK; CAP_IPC_LOCK is not held to it)?
bool may_lock(const Esper *e, uint64_t more) {
    if ((e->cap_eff & (1ULL << 14)) != 0 || e->group->rlimits[8].cur == kNoLimit) return true;
    return e->mm->maps.locked + more <= (e->group->rlimits[8].cur & ~kPageMask);
}

// munmap()'s rules for a range, then unmap.
int64_t unmap_checked(PersonalReality *mm, uint64_t lo, uint64_t len, Spare &spare) {
    if (lo > kUserTop || len > kUserTop - lo) return -22;
    if (len == 0) return 0;
    if (in_the_middle(mm, lo, lo + len) &&
        (mm->maps.count >= most_maps() || (spare.first == nullptr && !spare.get(1)))) return -12;
    unmap(mm, lo, lo + len, spare);
    return 0;
}

} // namespace

int64_t pr2_map(Esper *e, uint64_t addr, uint64_t len, MapHow how, const Vma &what) {
    if (e == nullptr || e->mm == nullptr || len == 0 || (len & kPageMask) != 0) return -22;
    if (len > kUserTop) return -12;
    Pr2Section _g;
    PersonalReality *const mm = e->mm;
    // [Testament] Nobody writes a sealed file through a mapping that he makes from now on, and not after mprotect(), either.
    const bool sealed = what.object != nullptr && vma_is_shared(what) && (what.object->seals & (kSealWrite | kSealNewWrite)) != 0;
    if (sealed && (what.prot & kVmaProtW) != 0) return -1;
    if (mm->maps.count > most_maps()) return -12;
    uint64_t at = addr;
    bool chosen = false; // the place is ours, not the caller's
    if (how == MapHow::fixed || how == MapHow::keep) {
        if (at > kUserTop - len) return -12;
        if ((at & kPageMask) != 0) return -22;
        if (at < kMinAddr) return -1; // a null pointer has to trap, for root as well
        if (how == MapHow::keep && !is_free(mm, at, at + len)) return -17;
    } else {
        // A wish counts only if it can be had without disturbing anything
        // (HotSpot asks for its heap this way).
        at = how == MapHow::hint ? addr & ~kPageMask : 0;
        if (at != 0 && at < kMinAddr) at = kMinAddr;
        if (at == 0 || at > kUserTop - len || !is_free(mm, at, at + len, true)) {
            at = place(mm, len);
            if (at == 0) return -12;
            chosen = true;
        }
    }
    const uint64_t end = at + len;
    if ((mm->lock_future != 0 || (what.flags & kVmaLocked) != 0) && !may_lock(e, len)) return -11;
    if (!fits(e, len, vma_is_data(what.kind, what.prot), at, end) ||
        beyond_memory(what.kind, what.prot, what.flags, len)) return -12;
    Vma v = what;
    v.start = at;
    v.end = end;
    if (mm->lock_future != 0) v.flags |= kVmaLocked;
    if (sealed) v.flags |= kVmaNoWrite;
    Spare spare;
    if (!is_free(mm, at, end)) { // what lies there goes, but not before it is certain that this one can come
        const bool middle = in_the_middle(mm, at, end);
        if ((middle && mm->maps.count >= most_maps()) || !spare.get(middle ? 2 : 1)) return -12;
        unmap(mm, at, end, spare);
    }
    if (!add(mm, v, spare)) return -12;
    if (chosen) mm->mmap_next = end;
    return static_cast<int64_t>(at);
}

int64_t pr2_unmap(Esper *e, uint64_t lo, uint64_t len) {
    if (e == nullptr || e->mm == nullptr) return -22;
    Pr2Section _g;
    PersonalReality *const mm = e->mm;
    Spare spare;
    const int64_t r = unmap_checked(mm, lo, len, spare);
    // What was mapped last and goes first leaves its place, tables and all, to
    // the next one.
    if (r == 0 && len != 0 && lo + len == mm->mmap_next && lo >= kMapFloor) mm->mmap_next = lo;
    return r;
}

int64_t pr2_protect(Esper *e, uint64_t lo, uint64_t hi, uint8_t wanted, bool grows_down) {
    if (e == nullptr || e->mm == nullptr) return -12;
    Pr2Section _g;
    PersonalReality *const mm = e->mm;
    if (grows_down) { // from the bottom of the stack that `lo` lies in or below
        const Vma *const v = mm->maps.at(lo);
        if (v == nullptr || v->start >= hi) return -12;
        if (v->kind != VmaKind::Stack) return -22;
        lo = v->start;
    }
    for (uint64_t at = lo; at < hi;) {
        Vma *const v = mm->maps.holding(at);
        if (v == nullptr) return -12; // a hole: what lies before it is done
        const uint64_t end = v->end < hi ? v->end : hi;
        const uint8_t prot = (wanted & 7) | ((wanted & kVmaProtMayX) != 0 && (v->flags & kVmaNoExec) == 0 ? kVmaProtX : 0);
        if (((prot & kVmaProtW) != 0 && (v->flags & kVmaNoWrite) != 0) ||
            ((prot & kVmaProtX) != 0 && (v->flags & kVmaNoExec) != 0)) return -13;
        if (v->prot != prot) {
            if (vma_is_data(v->kind, prot) && !vma_is_data(v->kind, v->prot) &&
                (!data_fits(e, end - at) || beyond_memory(v->kind, prot, v->flags, end - at))) return -12;
            const bool shared = vma_is_shared(*v), of_a_file = v->kind == VmaKind::FileShared && v->object->on_disk();
            if (!modify(mm, v, at, end, prot, v->flags)) return -12;
            Shootdown changed(mm);
            each_entry(mm->ttbr0, at, end, [&](uint64_t &entry, uint64_t va) {
                const uint64_t pa = entry & kPaMask;
                // Where the first store has to be noticed (make_present) the entry stays
                // read-only until there is one.
                const bool notice = shared ? of_a_file : page_refcount(pa) > 1;
                const uint8_t now = notice ? static_cast<uint8_t>(prot & ~kVmaProtW) : prot;
                const uint64_t want = pa | kPage | page_attrs(now);
                if (entry == want) return;
                if ((prot & kVmaProtX) != 0) make_exec_coherent(pa);
                entry = want;
                changed.add(va);
            });
            changed.done();
        }
        at = end;
    }
    return 0;
}

int64_t pr2_remap(Esper *e, uint64_t at, uint64_t old_len, uint64_t new_len, uint32_t how, uint64_t to) {
    constexpr uint32_t kMayMove = 1, kFixed = 2, kDontUnmap = 4;
    if (e == nullptr || e->mm == nullptr) return -14;
    Pr2Section _g;
    PersonalReality *const mm = e->mm;
    if (mm->maps.holding(at) == nullptr) return -14;
    const bool elsewhere = (how & (kFixed | kDontUnmap)) != 0;
    if (old_len > kUserTop) return elsewhere || old_len >= new_len ? -22 : -14;
    Spare spare;
    if (elsewhere) {
        if ((to & kPageMask) != 0 || new_len > kUserTop || to > kUserTop - new_len) return -22;
        if (at + old_len > to && to + new_len > at) return -22; // the two places overlap
        // What was at both of them may be split, and then it is too late to refuse. (There, and
        // here behind the old end or on both sides of the old place; and the new mapping.)
        if (mm->maps.count + 5 >= most_maps() || !spare.get(3)) return -12;
        if ((how & kFixed) != 0) {
            if (to < kMinAddr) return -1;
            unmap(mm, to, to + new_len, spare);
        }
        if (old_len > new_len) {
            const int64_t r = unmap_checked(mm, at + new_len, old_len - new_len, spare);
            if (r < 0) return r;
            old_len = new_len;
        }
    } else if (old_len >= new_len) { // shorter: the tail goes, and may be missing already
        const int64_t r = unmap_checked(mm, at + new_len, old_len - new_len, spare);
        return r < 0 ? r : static_cast<int64_t>(at);
    }

    Vma *const v = mm->maps.holding(at); // again: it may have been what lay at `to`
    if (v == nullptr) return -14;
    if (old_len == 0 && !vma_is_shared(*v)) return -22; // a second mapping of the same memory: only of shared
    if (old_len > v->end - at) return -14;
    const uint64_t more = new_len - old_len;
    if (more != 0) {
        if (v->kind == VmaKind::Device) return -14; // it has the size it has
        if ((v->flags & kVmaLocked) != 0 && !may_lock(e, more)) return -11;
        if (!fits(e, more, vma_is_data(v->kind, v->prot)) ||
            beyond_memory(v->kind, v->prot, v->flags, new_len)) return -12;
    }
    if ((how & kDontUnmap) != 0 && !fits(e, old_len, false)) return -12;

    // Longer in place, if the piece reaches to the end of its mapping and nothing
    // is behind it.
    if (!elsewhere && old_len == v->end - at && more <= kUserTop - v->end && is_free(mm, v->end, v->end + more)) {
        const uint64_t end = v->end;
        mm->maps.resize(v, v->start, end + more);
        if (mm->mmap_next == end) mm->mmap_next = v->end;
        if (Vma *const next = v->after; next != nullptr && joins(*v, *next)) {
            const uint64_t all = next->end;
            leaves(mm, next);
            mm->maps.resize(v, v->start, all);
        }
        return static_cast<int64_t>(at);
    }
    if ((how & kMayMove) == 0) return -12;

    // Somewhere else. The pages themselves stay what they are; only the entries
    // that lead to them move, and what nobody has touched stays untouched. (The
    // contents used to be copied page by page into new anonymous memory.)
    if (!elsewhere && (mm->maps.count + 3 >= most_maps() || !spare.get(2))) return -12; // the new one, and a hole where the old one was
    uint64_t dest = to;
    bool chosen = false;
    if ((how & kFixed) == 0 &&
        ((how & kDontUnmap) == 0 || to < kMinAddr || !is_free(mm, to, to + new_len, true))) {
        dest = place(mm, new_len);
        if (dest == 0) return -12;
        chosen = true;
    }
    Vma moved = *v;
    moved.start = dest;
    moved.end = dest + new_len;
    moved.file_off = offset_at(*v, at);
    // The tables first, while nothing has changed yet: that can fail.
    bool room = true;
    each_entry(mm->ttbr0, at, at + old_len, [&](uint64_t &, uint64_t va) {
        if (room && ensure_l3_entry(mm, dest + (va - at)) == nullptr) room = false;
    });
    if (!room) {
        free_tables(mm, dest, dest + new_len);
        return -12;
    }
    Shootdown gone(mm);
    each_entry(mm->ttbr0, at, at + old_len, [&](uint64_t &entry, uint64_t va) {
        *ensure_l3_entry(mm, dest + (va - at)) = entry;
        entry = 0;
        gone.add(va);
    });
    gone.done();
    if ((how & kDontUnmap) != 0) // the lock goes along with the pages (as on Linux, for all of that mapping)
        mm->maps.change(v, v->kind, v->prot, static_cast<uint8_t>(v->flags & ~kVmaLocked));
    const uint64_t most = mm->maps.most; // (that it lies at both places for a moment does not count)
    (void)add(mm, moved, spare); // (there is one for it)
    if ((how & kDontUnmap) == 0 && old_len != 0) unmap(mm, at, at + old_len, spare);
    mm->maps.most = mm->maps.bytes > most ? mm->maps.bytes : most;
    if (chosen) mm->mmap_next = dest + new_len;
    return static_cast<int64_t>(dest);
}

uint64_t pr2_brk(Esper *e, uint64_t want, bool *refused) {
    if (refused != nullptr) *refused = false;
    if (e == nullptr || e->mm == nullptr) return 0;
    Pr2Section _g;
    PersonalReality *const mm = e->mm;
    if (want < mm->brk_start || want > kUserTop - kPageSize) return mm->brk_cur; // also: just asking
    const uint64_t end = (mm->brk_cur + kPageMask) & ~kPageMask;
    const uint64_t wanted = (want + kPageMask) & ~kPageMask;
    Spare spare;
    if (wanted < end) {
        if (const int64_t no = unmap_checked(mm, wanted, end - wanted, spare); no != 0) {
            if (refused != nullptr) *refused = no == -12;
            return mm->brk_cur;
        }
    } else if (wanted > end) {
        Vma heap;
        heap.start = end;
        heap.end = wanted;
        heap.kind = VmaKind::Anon;
        heap.prot = kVmaProtR | kVmaProtW | ((e->persona & kReadImpliesExec) != 0 ? kVmaProtX : 0);
        if (mm->lock_future != 0) heap.flags = kVmaLocked;
        // One page stays free behind the heap, so that running over its end does
        // not go unnoticed.
        if (!is_free(mm, end, wanted + kPageSize, true) || mm->maps.count > most_maps() ||
            !fits(e, wanted - end, true) || beyond_memory(heap.kind, heap.prot, 0, wanted - end) ||
            (mm->lock_future != 0 && !may_lock(e, wanted - end))) return mm->brk_cur;
        if (!add(mm, heap, spare)) {
            if (refused != nullptr) *refused = true;
            return mm->brk_cur;
        }
    }
    mm->brk_cur = want;
    return want;
}

namespace {

// One piece [at, end) of one mapping gets this advice. 0 or an error number.
int64_t advise_piece(PersonalReality *mm, Vma *v, uint64_t at, uint64_t end, int advice) {
    const bool shared = vma_is_shared(*v);
    const bool locked = (v->flags & kVmaLocked) != 0;
    uint8_t set = 0, clear = 0;
    switch (advice) {
    case 4 /*MADV_DONTNEED*/:
    case 8 /*MADV_FREE*/:
    case 24 /*MADV_DONTNEED_LOCKED*/:
        // Give the pages BACK, and the caller counts on it: a private anonymous
        // page reads as zeros afterwards (allocators reuse such memory as fresh),
        // a private file page as the file again. What an object holds stays in it.
        // (MADV_FREE may wait; freeing at once is one of the outcomes it allows. It
        // is for anonymous memory only.)
        if (v->kind == VmaKind::Device || (locked && advice != 24)) return -22;
        if (advice == 8 && (shared || v->object != nullptr)) return -22;
        drop_pages(mm, at, end);
        return 0;
    case 20 /*MADV_COLD*/:
    case 21 /*MADV_PAGEOUT*/: return locked || v->kind == VmaKind::Device ? -22 : 0;
    case 10 /*MADV_DONTFORK*/: set = kVmaDontFork; break;
    case 11 /*MADV_DOFORK*/:
        if (v->kind == VmaKind::Device) return -22;
        clear = kVmaDontFork;
        break;
    case 18 /*MADV_WIPEONFORK*/:
        if (shared || v->object != nullptr || v->file != nullptr) return -22;
        set = kVmaWipeOnFork;
        break;
    case 19 /*MADV_KEEPONFORK*/: clear = kVmaWipeOnFork; break;
    default: return 0; // a hint
    }
    const uint8_t flags = static_cast<uint8_t>((v->flags | set) & ~clear);
    return flags == v->flags || modify(mm, v, at, end, v->prot, flags) ? 0 : -11; // -EAGAIN (-ENOMEM is for holes)
}

// MADV_REMOVE: what is mapped shared in [lo, hi) is zeros from now on for everybody who has it,
// and its pages are given back (Linux madvise_remove(): a hole in the file).
int64_t remove_pages(Esper *e, uint64_t lo, uint64_t hi) {
    int64_t result = 0; // a hole is reported when all the rest is done
    for (uint64_t at = lo; at < hi;) {
        Shahon *o = nullptr;
        uint64_t off = 0, len = 0;
        {
            Pr2Guard _g;
            const PersonalReality *mm = e->mm;
            const Vma *const v = mm->maps.at(at);
            if (v == nullptr || v->start > at) result = -12;
            if (v == nullptr || v->start >= hi) break;
            if (at < v->start) at = v->start;
            if ((v->flags & kVmaLocked) != 0 || v->object == nullptr) return -22;
            if (!vma_is_shared(*v) || (v->flags & kVmaNoWrite) != 0) return -13; // -EACCES
            if (v->object->on_disk()) return -95; // -EOPNOTSUPP, as by fallocate()
            o = v->object;
            shahon_hold(o);
            off = page_number(*v, at) * kPageSize;
            len = (v->end < hi ? v->end : hi) - at;
            at += len;
        }
        {
            LateranSection fs; // (this comes before the VM lock)
            shahon_hole(o, off, len);
        }
        shahon_drop(o);
    }
    return result;
}

} // namespace

int64_t pr2_advise(Esper *e, uint64_t lo, uint64_t hi, int advice) {
    if (e == nullptr || e->mm == nullptr) return -12;
    if (advice == 9 /*MADV_REMOVE*/) return remove_pages(e, lo, hi);
    Pr2Section _g;
    PersonalReality *const mm = e->mm;
    int64_t result = 0; // a hole is reported when all the rest is done
    for (uint64_t at = lo; at < hi;) {
        Vma *const v = mm->maps.at(at);
        if (v == nullptr || v->start > at) result = -12;
        if (v == nullptr || v->start >= hi) break;
        if (v->start > at) at = v->start;
        const uint64_t end = v->end < hi ? v->end : hi;
        if (const int64_t r = advise_piece(mm, v, at, end, advice); r != 0) return r;
        at = end;
    }
    return result;
}

int64_t pr2_resident(Esper *e, uint64_t lo, uint64_t hi, uint8_t *out) {
    if (e == nullptr || e->mm == nullptr) return -12;
    for (uint64_t i = 0; i < (hi - lo) / kPageSize; ++i) out[i] = 0;
    Pr2Guard _g;
    const PersonalReality *mm = e->mm;
    each_entry(mm->ttbr0, lo, hi, [&](uint64_t &, uint64_t va) { out[(va - lo) / kPageSize] = 1; });
    const Vma *v = mm->maps.at(lo);
    for (uint64_t at = lo; at < hi; at = v->end, v = v->after) {
        if (v == nullptr || v->start > at) return -12;
        // Of an object, what is in memory counts, whoever brought it there.
        if (v->object == nullptr) continue;
        const uint64_t first = page_number(*v, at), end = page_number(*v, v->end < hi ? v->end : hi);
        for (uint64_t page = first; shahon_next(v->object, page) != nullptr && page < end; ++page)
            out[(at - lo) / kPageSize + (page - first)] = 1;
    }
    return 0;
}

int64_t pr2_populate(Esper *e, uint64_t lo, uint64_t hi, uint32_t most) {
    if (e == nullptr || e->mm == nullptr) return static_cast<int64_t>(hi);
    for (uint64_t at = lo;;) {
        Missing page;
        uint32_t work = kPiece * 16; // what is made counts 16, what is there already 1
        {
            Pr2Guard _g;
            PersonalReality *mm = e->mm;
            for (const Vma *it = mm->maps.at(at); work != 0 && page.object == nullptr && it != nullptr && it->start < hi; it = it->after) {
                const Vma &v = *it;
                const uint64_t end = v.end < hi ? v.end : hi;
                if (at < v.start) at = v.start;
                --work;
                if ((v.prot & kVmaProtAny) == 0) continue; // nobody may touch these
                const bool write = !vma_is_shared(v) && (v.prot & kVmaProtW) != 0;
                for (; work != 0 && at < end; at += kPageSize) {
                    --work;
                    const uint64_t entry = lookup_l3(mm->ttbr0, at);
                    if ((entry & 0b11ULL) == kPage && (!write || (entry & kApRoBoth) == kApRwBoth)) continue;
                    if (most == 0) return static_cast<int64_t>(at);
                    const Touched t = make_present(e, v, at, write);
                    if (t == Touched::refused) return -12;
                    if (t == Touched::absent) page.note(v, at);
                    if (t != Touched::present) break; // beyond: so is the rest of this mapping
                    --most;
                    work = work > 15 ? work - 15 : 0;
                }
            }
            if (page.object == nullptr && work != 0) return static_cast<int64_t>(hi);
        }
        if (page.object == nullptr) continue;
        const Touched t = page.fetch(e);
        if (t == Touched::refused) return -12;
        if (t == Touched::beyond) at += kPageSize;
    }
}

int64_t pr2_lock(Esper *e, uint64_t lo, uint64_t hi, bool on) {
    if (e == nullptr || e->mm == nullptr) return -12;
    Pr2Section _g;
    PersonalReality *const mm = e->mm;
    if (on && !may_lock(e, hi - lo - bytes_in(mm, lo, hi, [](const Vma &v) { return (v.flags & kVmaLocked) != 0; }))) return -12;
    for (uint64_t at = lo; at < hi;) {
        Vma *const v = mm->maps.holding(at);
        if (v == nullptr) return -12; // a hole: what lies before it is done
        const uint64_t end = v->end < hi ? v->end : hi;
        if (((v->flags & kVmaLocked) != 0) != on && !modify(mm, v, at, end, v->prot, v->flags ^ kVmaLocked)) return -12;
        at = end;
    }
    return 0;
}

int64_t pr2_lock_all(Esper *e, bool now, uint8_t future) {
    if (e == nullptr || e->mm == nullptr) return -12;
    Pr2Section _g;
    PersonalReality *const mm = e->mm;
    if (now && !may_lock(e, mm->maps.bytes - mm->maps.locked)) return -12;
    mm->lock_future = future;
    if (!now && future != 0) return 0; // MCL_FUTURE alone leaves what there is as it is
    for (uint64_t at = 0; Vma *const v = mm->maps.at(at);) {
        at = v->end;
        if (((v->flags & kVmaLocked) != 0) != now)
            (void)modify(mm, v, v->start, v->end, v->prot, v->flags ^ kVmaLocked); // (a whole one: it cannot fail)
    }
    return 0;
}

int64_t pr2_msync(Esper *e, uint64_t lo, uint64_t hi, bool write, bool invalidate, bool keep) {
    if (e == nullptr || e->mm == nullptr) return -12;
    int64_t result = 0; // a hole is reported when all the rest is done
    for (uint64_t at = lo; at < hi;) {
        Shahon *o = nullptr;
        uint64_t from = 0, to = 0;
        {
            Pr2Guard _g;
            const PersonalReality *mm = e->mm;
            const Vma *const v = mm->maps.at(at);
            if (v == nullptr || v->start > at) result = -12;
            if (v == nullptr || v->start >= hi) break;
            if (at < v->start) at = v->start;
            if (invalidate && (v->flags & kVmaLocked) != 0) return -16;
            const uint64_t end = v->end < hi ? v->end : hi;
            if (write && v->kind == VmaKind::FileShared) {
                o = v->object;
                from = page_number(*v, at);
                to = page_number(*v, end);
                shahon_hold(o);
            }
            at = end;
        }
        if (o == nullptr) continue;
        const int64_t r = shahon_flush(o, from, to);
        if (PenTicket in; keep && lateran_changed(o->file, &in)) e->keeps.until(in);
        shahon_drop(o);
        if (r != 0) return r;
    }
    shahon_settle();
    return result;
}

bool pr2_mapping_at(Esper *e, uint64_t va, Vma *out) {
    if (e == nullptr || e->mm == nullptr) return false;
    Pr2Guard _g;
    const Vma *v = find_vma(e, va);
    if (v != nullptr) *out = *v;
    return v != nullptr;
}

bool pr2_user_shared(Esper *e, uint64_t va, const void **object, uint64_t *at) {
    if (e == nullptr) return false;
    Pr2Guard _g;
    const Vma *v = find_vma(e, va & ~kPageMask);
    if (v == nullptr || !vma_is_shared(*v)) return false;
    *object = v->object;
    *at = offset_at(*v, va);
    return true;
}

uint64_t pr2_user_phys(Esper *e, uint64_t va) {
    uint64_t phys = 0;
    if (e != nullptr) each_user_page(e, va, 1, kVmaProtR, false, [&](uint64_t pa, uint64_t) { phys = pa; });
    return phys;
}

bool pr2_prepare_user_range(Esper *e, uint64_t va, uint64_t len, bool write) {
    if (e == nullptr || len == 0) return true;
    relies_on(e->mm, va, va + len);
    const uint8_t need = write ? kVmaProtW : kVmaProtR;
    return range_allows(e, va, len, need) &&
           each_user_page(e, va, len, need, write, [](uint64_t, uint64_t) {}) == Touched::present;
}

uint64_t pr2_prepare_user_prefix(Esper *e, uint64_t va, uint64_t len, bool write) {
    if (e == nullptr || e->mm == nullptr) return len;
    relies_on(e->mm, va, va + len);
    uint64_t ready = 0;
    (void)each_user_page(e, va, len, write ? kVmaProtW : kVmaProtR, write, [&](uint64_t, uint64_t take) { ready += take; });
    return ready;
}

Touched pr2_handle_fault(Esper *e, uint64_t far, int access, bool *idle) {
    if (e == nullptr || e->mm == nullptr) return Touched::unmapped;
    const uint8_t need = access == 1 ? kVmaProtW : access == 2 ? kVmaProtX : kVmaProtR;
    const uint64_t page_va = far & ~kPageMask;
    const auto entry = [&] { Pr2Guard _g; return lookup_l3(e->mm->ttbr0, page_va); };
    const uint64_t before = idle != nullptr ? entry() : 0;
    const Touched t = each_user_page(e, page_va, 1, need, access == 1, [](uint64_t, uint64_t) {});
    if (t == Touched::present) {
        if (idle != nullptr) *idle = entry() == before;
        // If the entry was in order already, this core's TLB is what is behind.
        asm volatile("tlbi vaae1, %0" ::"r"(page_va >> 12));
        asm volatile("dsb nsh; isb" ::: "memory");
    }
    return t;
}

// [WD] Walk `l1_pa`'s tables for `va` and print each level's descriptor. PA-
// bounds-checked at every step (RAM is [0x40000000, 0x80000000) on this board)
// so a corrupted descriptor can't make the dumper itself fault. Called from the
// fatal EL0 fault path to expose page-table corruption (e.g. a level-1 perm
// fault whose L1 entry is garbage / a reused page = use-after-free).
void pr2_dump_walk(uint64_t l1_pa, uint64_t va) {
    namespace d = imaginary_number_district;
    auto in_ram = [](uint64_t pa) {
        return pa >= 0x40000000ULL && pa < 0x80000000ULL;
    };
    d::write("[pr2 walk] ttbr0="); d::hex(l1_pa);
    d::write(" va="); d::hex(va);
    if (!in_ram(l1_pa)) { d::writeln(" (L1 PA out of RAM!)"); return; }
    const uint64_t l1e = table_at(l1_pa)[l1_index(va)];
    d::write(" | L1["); d::dec(l1_index(va)); d::write("]="); d::hex(l1e);
    if ((l1e & 0b11ULL) != kTable) { d::writeln(" (L1 not a table desc)"); return; }
    const uint64_t l2_pa = l1e & 0x0000FFFFFFFFF000ULL;
    if (!in_ram(l2_pa)) { d::writeln(" (L2 PA out of RAM!)"); return; }
    const uint64_t l2e = table_at(l2_pa)[l2_index(va)];
    d::write(" | L2["); d::dec(l2_index(va)); d::write("]="); d::hex(l2e);
    if ((l2e & 0b11ULL) != kTable) { d::writeln(" (L2 not a table desc)"); return; }
    const uint64_t l3_pa = l2e & 0x0000FFFFFFFFF000ULL;
    if (!in_ram(l3_pa)) { d::writeln(" (L3 PA out of RAM!)"); return; }
    const uint64_t l3e = table_at(l3_pa)[l3_index(va)];
    d::write(" | L3["); d::dec(l3_index(va)); d::write("]="); d::hex(l3e);
    if ((l3e & 0b11ULL) == kPage) {
        const uint64_t leaf_pa = l3e & 0x0000FFFFFFFFF000ULL;
        if (in_ram(leaf_pa)) {
            const uint32_t *p = reinterpret_cast<const uint32_t *>(
                teleport_high_alias(leaf_pa) + (va & 0xFFFu));
            d::write(" pa="); d::hex(leaf_pa);
            d::write(" insn@far="); d::hex(p[0]);
            d::write(","); d::hex(p[1]);
            d::write(" rc="); d::dec(page_refcount(leaf_pa));
        }
    }
    d::writeln("");
}

// [JVMDIAG] dump the VMA covering `va` (prot/kind/range) -- to see whether a
// faulting write hit a VMA that is read-only by design or wrongly mapped.
void pr2_dump_vma(Esper *e, uint64_t va) {
    namespace d = imaginary_number_district;
    Pr2Guard _g;
    const Vma *v = find_vma(e, va & ~kPageMask);
    if (v == nullptr) { d::write("[pr2 vma] none for "); d::hex(va); d::writeln(""); return; }
    d::write("[pr2 vma] va="); d::hex(va);
    d::write(" start="); d::hex(v->start); d::write(" end="); d::hex(v->end);
    d::write(" prot="); d::dec(static_cast<uint64_t>(v->prot));
    d::write("(R"); d::dec((v->prot & kVmaProtR) ? 1 : 0);
    d::write("W"); d::dec((v->prot & kVmaProtW) ? 1 : 0);
    d::write("X"); d::dec((v->prot & kVmaProtX) ? 1 : 0); d::write(")");
    d::write(" kind="); d::dec(static_cast<uint64_t>(v->kind));
    d::write(" off="); d::hex(v->file_off); d::writeln("");
}

void pr2_see(const PersonalReality *mm, const Vma &v, uint64_t from, uint64_t to, PagesSeen &seen) {
    if (v.kind == VmaKind::Device || mm->ttbr0 == 0) return;
    each_entry(mm->ttbr0 & kPaMask, from, to, [&](const uint64_t &entry, uint64_t va) {
        const uint64_t pa = entry & kPaMask;
        const uint64_t common = v.object == nullptr ? 0 : shahon_page(v.object, page_number(v, va));
        const bool of_object = (common & kShahonPage) == pa;
        uint32_t holders = page_refcount(pa);
        if (of_object && holders > 1) --holders; // (one reference is the object's)
        if (holders == 0) holders = 1;
        // (A page of its own has been written to: that is how it came to be.)
        const bool dirty = !of_object || (common & kShahonDirty) != 0;
        ++(!of_object ? seen.anonymous : v.object->on_disk() ? seen.of_files : seen.of_memory);
        ++(holders > 1 ? dirty ? seen.shared_dirty : seen.shared_clean : dirty ? seen.private_dirty : seen.private_clean);
        seen.share += kPageSize / holders;
    });
}

uint64_t pr2_peek(const PersonalReality *mm, uint64_t va, void *to, uint64_t n) {
    Pr2Guard _g;
    uint64_t done = 0;
    while (done < n && mm->ttbr0 != 0) {
        const uint64_t at = va + done, page = at & ~(kPageSize - 1);
        uint64_t pa = 0;
        each_entry(mm->ttbr0 & kPaMask, page, page + kPageSize, [&](const uint64_t &entry, uint64_t) { pa = entry & kPaMask; });
        if (pa == 0) break;
        const auto *from = reinterpret_cast<const uint8_t *>(teleport_high_alias(pa)) + (at - page);
        for (uint64_t left = page + kPageSize - at; left != 0 && done < n; --left) static_cast<uint8_t *>(to)[done++] = *from++;
    }
    return done;
}

} // namespace index
