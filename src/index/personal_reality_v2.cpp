#include "index/personal_reality_v2.hpp"

#include "arch/aarch64/cpu.hpp"  // arch::this_cpu_id for the re-entrant Pr2Guard
#include "index/anti_skill.hpp"  // serialize page-table mutation across cores (Pr2Guard)
#include "index/artificial_heaven.hpp"
#include "index/esper.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/lateran.hpp"
#include "index/testament.hpp"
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
constexpr uint64_t kBlock = 0b01ULL; // L1/L2 block descriptor (kernel maps 1GiB blocks)
constexpr uint64_t kPage = 0b11ULL;
constexpr uint64_t kAttrNormal = 1ULL << 2;
constexpr uint64_t kApRwBoth = 1ULL << 6;   // EL1 + EL0 RW
constexpr uint64_t kApRoBoth = 3ULL << 6;   // EL1 + EL0 RO
constexpr uint64_t kShInner = 3ULL << 8;
constexpr uint64_t kAf = 1ULL << 10;
constexpr uint64_t kPxn = 1ULL << 53;       // privileged execute-never (always set for EL0 pages)
constexpr uint64_t kUxn = 1ULL << 54;       // unprivileged execute-never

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
    auto *p = reinterpret_cast<uint64_t *>(teleport_high_alias(phys));
    for (uint32_t i = 0; i < kPageSize / sizeof(uint64_t); ++i) {
        p[i] = 0;
    }
}

// Allocate a 4 KiB page from TreeDiagram, zeroed. Returns its PA or 0 on OOM.
uint64_t alloc_page_zeroed() {
    void *p = tree_diagram_alloc_page();
    if (p == nullptr) {
        return 0;
    }
    const uint64_t pa = reinterpret_cast<uint64_t>(p) & ~kHighHalfBase;
    zero_page(pa);
    return pa;
}

// SMP coherency for a freshly written executable page. The code bytes were
// written through the kernel's high-half alias of page_pa, so clean those lines
// from the D-cache to the PoU, then invalidate the I-cache for the page on EVERY
// PE: `ic ivau` broadcasts in the inner-shareable domain (ARMv8 instruction-
// cache maintenance is by-PA to the PoU, so cleaning/invalidating via the alias
// VA is architecturally correct). The previous `ic iallu` only flushed the
// faulting core's I-cache -- a sibling core that executed the page kept a stale
// line and took the intermittent SMP instruction-permission fault (single core
// has one I-cache, flushed locally, so it never reproduced there).
void make_exec_coherent(uint64_t page_pa) {
    const uint64_t kva = teleport_high_alias(page_pa);
    for (uint64_t off = 0; off < kPageSize; off += 64) {
        asm volatile("dc cvau, %0" ::"r"(kva + off) : "memory");
    }
    asm volatile("dsb ish" ::: "memory");
    for (uint64_t off = 0; off < kPageSize; off += 64) {
        asm volatile("ic ivau, %0" ::"r"(kva + off) : "memory");
    }
    asm volatile("dsb ish; isb" ::: "memory");
}

// --- physical-page reference counts ---------------------------------------
// A leaf (data) page can be mapped into more than one address space at once
// (CoW fork shares it read-only; this is the only sharing for now). We track a
// reference count per physical page so the page is returned to TreeDiagram only
// when the last mapping drops. Page-table pages (L1/L2/L3) are per-process and
// freed directly on teardown, so they are not refcounted here.
//
// virt RAM starts at 0x40000000; we cover 2 GiB above that. Index =
// (pa - base) >> 12. Out-of-range PAs (shouldn't happen for user pages) are
// ignored, so refcounting silently no-ops rather than corrupting memory.
constexpr uint64_t kRamBase = 0x40000000ULL;
constexpr uint64_t kRefSpanPages = 0x80000000ULL / kPageSize; // 2 GiB / 4 KiB
uint16_t g_page_refs[kRefSpanPages];

uint64_t ref_index(uint64_t pa) {
    if (pa < kRamBase) {
        return kRefSpanPages; // sentinel "out of range"
    }
    const uint64_t idx = (pa - kRamBase) >> 12;
    return idx < kRefSpanPages ? idx : kRefSpanPages;
}

// Lock-free atomics on the refcount: lets linux_deliver_signal hold
// g_sched_lock across pr2_write_user (which calls page_ref / page_unref
// on the COW path) without re-entering the scheduler lock. ACQ_REL on the
// inc/dec gives release-ordered publication of the page's content to
// future readers and acquire on the "reached zero" observation so the
// freer sees all prior writes.
// /dev/fb0 framebuffer pages live in reserved BSS -- tracked by the refcount
// array's PA span but never allocated from the heap. They must never be
// ref'd/unref'd: a stray unref-to-zero would tree_diagram_free_page() a reserved
// page into the heap allocator. ramfb sets this range; default empty -> no-op.
uint64_t g_devfb_lo = 0, g_devfb_hi = 0;
static inline bool is_devfb_pa(uint64_t pa) {
    return g_devfb_hi > g_devfb_lo && pa >= g_devfb_lo && pa < g_devfb_hi;
}

// ---- Shared-memory pool (SysV shm + MAP_SHARED). A contiguous RAM region
// carved into segments. Like the framebuffer, these pages are NEVER refcounted
// or freed by per-process unmap (is_shm_pa skips page_ref/unref) -- the segment
// owns them; a process's exit/unmap just drops its PTE. Segments map a contiguous
// pool sub-range, so a Shared VMA is Device-like (file_off = base PA).
constexpr uint32_t kShmPoolPages = 2048; // 8 MiB shared-memory pool
alignas(4096) uint8_t g_shm_pool[kShmPoolPages * 4096];
uint64_t g_shm_lo = 0, g_shm_hi = 0;
bool g_shm_used_pg[kShmPoolPages] = {};
static inline bool is_shm_pa(uint64_t pa) {
    return g_shm_hi > g_shm_lo && pa >= g_shm_lo && pa < g_shm_hi;
}
constexpr uint32_t kShmMaxSegs = 32;
// `anon` marks a MAP_SHARED|MAP_ANONYMOUS segment (no key): unlike a SysV segment
// it has no independent lifetime, so it is freed as soon as the last Shared VMA
// mapping it goes away (nattach hits 0) -- mirroring Linux, where an anonymous
// shared mapping dies with its last unmap. SysV segments (anon=false) persist
// until an explicit shmctl(IPC_RMID). `nattach` counts Shared VMAs referencing
// the segment across ALL address spaces (bumped by mmap-anon/shmat/fork, dropped
// by munmap/shmdt/exit) -- g_shm_lock keeps it atomic across cores.
struct ShmSeg { bool used; int32_t key; int32_t ipc_ns; uint32_t first_page; uint32_t n_pages; uint32_t nattach; bool rmid; bool anon; };
ShmSeg g_shm_segs[kShmMaxSegs] = {};
AntiSkill g_shm_lock; // leaf lock (takes no other lock) -> ordered after g_pt_lock

// ---- File page cache (file-backed MAP_SHARED). A pool of RAM pages keyed by
// (inode, file page offset): EVERY process mapping the same file region at the
// same offset maps the SAME pool page, so their writes are mutually visible.
// Dirty content is written back to the file on msync and when the last mapper
// unmaps. Like the shm pool, these pages are never refcounted by page_ref/unref
// (is_fcache_pa skips them); pr2_fcache_map/unmap keep their own per-page refs.
// g_fcache_lock is ordered under g_pt_lock and above the FS lock (it reads/writes
// the file while held). Coherence caveat: read()/write() syscalls still hit ext2
// directly, so mixing them with an active MAP_SHARED mapping of the same file is
// not coherent (the common mmap-only pattern is).
constexpr uint32_t kFCachePages = 512; // 2 MiB file page cache
alignas(4096) uint8_t g_fcache_pool[kFCachePages * 4096];
uint64_t g_fcache_lo = 0, g_fcache_hi = 0;
struct FCacheEnt { bool used; uint32_t ino; uint64_t off; uint32_t pageidx; uint32_t refs; uint32_t wb_len; char path[96]; };
FCacheEnt g_fcache[kFCachePages] = {};
bool g_fcache_used_pg[kFCachePages] = {};
AntiSkill g_fcache_lock;
static inline bool is_fcache_pa(uint64_t pa) {
    return g_fcache_hi > g_fcache_lo && pa >= g_fcache_lo && pa < g_fcache_hi;
}
void fcache_init() {
    if (g_fcache_lo != 0) return;
    anti_skill_init(g_fcache_lock);
    g_fcache_lo = reinterpret_cast<uint64_t>(g_fcache_pool) & ~kHighHalfBase;
    g_fcache_hi = g_fcache_lo + sizeof(g_fcache_pool);
}
// Resolve a path to a page-cache key inode: a real ext2 inode (< 2^31), OR a
// tmpfs node inode with the high bit set (so the ext2 and tmpfs inode spaces
// never collide in the shared cache), OR 0 if uncacheable. Tagging tmpfs lets a
// MAP_SHARED tmpfs file (e.g. a POSIX sem_open/shm_open object under /dev/shm)
// share one cache page across processes just like an ext2 file. (Definition is
// pr2_fcache_key_ino, moved just past this anonymous namespace so linux_abi.cpp's
// mmap can resolve the key at map time -- see below.)
// Fault-in the shared cache page for (ino, off_page) of file `path`, reading its
// contents from the file on first use. Bumps the page's refcount; returns its PA
// (0 = uncacheable / pool or table full -> caller falls back to a private copy).
uint64_t pr2_fcache_map(uint32_t ino, const char *path, uint64_t off_page) {
    if (ino == 0) return 0; // only ext2 files with a stable inode are shareable
    fcache_init();
    const uint64_t f = anti_skill_lock_irqsave(g_fcache_lock);
    int freeslot = -1;
    for (uint32_t i = 0; i < kFCachePages; ++i) {
        if (!g_fcache[i].used) { if (freeslot < 0) freeslot = static_cast<int>(i); continue; }
        if (g_fcache[i].ino == ino && g_fcache[i].off == off_page) {
            g_fcache[i].refs++;
            const uint64_t pa = g_fcache_lo + static_cast<uint64_t>(g_fcache[i].pageidx) * 4096;
            anti_skill_unlock_irqrestore(g_fcache_lock, f);
            return pa;
        }
    }
    if (freeslot < 0) { anti_skill_unlock_irqrestore(g_fcache_lock, f); return 0; } // table full
    int pg = -1;
    for (uint32_t i = 0; i < kFCachePages; ++i) if (!g_fcache_used_pg[i]) { pg = static_cast<int>(i); break; }
    if (pg < 0) { anti_skill_unlock_irqrestore(g_fcache_lock, f); return 0; } // pool full
    g_fcache_used_pg[pg] = true;
    const uint64_t pa = g_fcache_lo + static_cast<uint64_t>(pg) * 4096;
    auto *dst = reinterpret_cast<char *>(teleport_high_alias(pa));
    for (uint32_t b = 0; b < 4096; ++b) dst[b] = 0;
    // Both keys read BY INODE -- immune to the mapped file being renamed/unlinked
    // while still mapped (musl sem_open write()s a temp, mmaps it, link()s to the
    // final name, then unlink()s the temp before the first fault). tmpfs high-bit
    // key -> tmpfs node table; ext2 key -> ext2 inode.
    const int64_t nr = (ino & 0x80000000u)
        ? tmpfs_pread_ino(ino & 0x7fffffffu, off_page, dst, 4096)
        : lateran_pread_ino(ino, off_page, dst, 4096);
    FCacheEnt &e = g_fcache[freeslot];
    e.used = true; e.ino = ino; e.off = off_page; e.pageidx = static_cast<uint32_t>(pg);
    e.refs = 1; e.wb_len = (nr > 0) ? static_cast<uint32_t>(nr) : 0;
    uint32_t n = 0; while (path && path[n] && n < 95) { e.path[n] = path[n]; ++n; } e.path[n] = 0;
    anti_skill_unlock_irqrestore(g_fcache_lock, f);
    return pa;
}
// Flush a cache page back to its file given only its pool PA (msync walks PTEs).
void pr2_fcache_writeback_pa(uint64_t pa) {
    if (!is_fcache_pa(pa)) return;
    const uint32_t pageidx = static_cast<uint32_t>((pa - g_fcache_lo) / 4096);
    const uint64_t f = anti_skill_lock_irqsave(g_fcache_lock);
    for (uint32_t i = 0; i < kFCachePages; ++i) {
        if (g_fcache[i].used && g_fcache[i].pageidx == pageidx) {
            if (g_fcache[i].wb_len > 0) {
                const auto *src = reinterpret_cast<const char *>(teleport_high_alias(pa));
                if (g_fcache[i].ino & 0x80000000u)
                    tmpfs_pwrite_ino(g_fcache[i].ino & 0x7fffffffu, g_fcache[i].off, src, g_fcache[i].wb_len);
                else
                    lateran_pwrite(g_fcache[i].path, g_fcache[i].off, src, g_fcache[i].wb_len);
            }
            break;
        }
    }
    anti_skill_unlock_irqrestore(g_fcache_lock, f);
}

// Drop a mapper's reference given only the pool PA (the leaf-page teardown walks
// PTEs and knows the PA, not the (ino,off) key). Same last-ref writeback+free.
void pr2_fcache_unmap_pa(uint64_t pa) {
    if (!is_fcache_pa(pa)) return;
    const uint32_t pageidx = static_cast<uint32_t>((pa - g_fcache_lo) / 4096);
    const uint64_t f = anti_skill_lock_irqsave(g_fcache_lock);
    for (uint32_t i = 0; i < kFCachePages; ++i) {
        if (g_fcache[i].used && g_fcache[i].pageidx == pageidx) {
            if (g_fcache[i].refs > 0) g_fcache[i].refs--;
            if (g_fcache[i].refs == 0) {
                if (g_fcache[i].wb_len > 0) {
                    const auto *src = reinterpret_cast<const char *>(teleport_high_alias(pa));
                    if (g_fcache[i].ino & 0x80000000u)
                        tmpfs_pwrite_ino(g_fcache[i].ino & 0x7fffffffu, g_fcache[i].off, src, g_fcache[i].wb_len);
                    else
                        lateran_pwrite(g_fcache[i].path, g_fcache[i].off, src, g_fcache[i].wb_len);
                }
                g_fcache_used_pg[pageidx] = false;
                g_fcache[i].used = false;
            }
            break;
        }
    }
    anti_skill_unlock_irqrestore(g_fcache_lock, f);
}
void shm_pool_init() {
    if (g_shm_lo != 0) return;
    anti_skill_init(g_shm_lock);
    g_shm_lo = reinterpret_cast<uint64_t>(g_shm_pool) & ~kHighHalfBase;
    g_shm_hi = g_shm_lo + sizeof(g_shm_pool);
}
int shm_pool_alloc(uint32_t n) { // first-fit contiguous run -> first page index, or -1
    if (n == 0 || n > kShmPoolPages) return -1;
    for (uint32_t i = 0; i + n <= kShmPoolPages; ++i) {
        bool ok = true;
        for (uint32_t j = 0; j < n; ++j) if (g_shm_used_pg[i + j]) { ok = false; i += j; break; }
        if (ok) { for (uint32_t j = 0; j < n; ++j) g_shm_used_pg[i + j] = true; return static_cast<int>(i); }
    }
    return -1;
}
void shm_pool_free(uint32_t first, uint32_t n) {
    for (uint32_t j = 0; j < n && first + j < kShmPoolPages; ++j) g_shm_used_pg[first + j] = false;
}

void page_ref(uint64_t pa) {
    if (is_devfb_pa(pa) || is_shm_pa(pa) || is_fcache_pa(pa)) return; // fb/shm/fcache never refcounted here
    const uint64_t i = ref_index(pa);
    if (i < kRefSpanPages) {
        __atomic_fetch_add(&g_page_refs[i], 1, __ATOMIC_ACQ_REL);
    }
}

uint16_t page_refcount(uint64_t pa) {
    const uint64_t i = ref_index(pa);
    return i < kRefSpanPages
        ? __atomic_load_n(&g_page_refs[i], __ATOMIC_ACQUIRE)
        : 1; // untracked -> treat as unique
}

// Drop one reference; free the page back to TreeDiagram when it hits zero.
// CAS loop preserves the "> 0" guard the legacy single-core version had
// (silently no-op on underflow instead of corrupting the counter).
void page_unref(uint64_t pa) {
    if (is_devfb_pa(pa) || is_shm_pa(pa) || is_fcache_pa(pa)) return; // fb/shm/fcache not heap-freed here
    const uint64_t i = ref_index(pa);
    if (i >= kRefSpanPages) {
        return; // untracked page: leave it alone
    }
    uint16_t expected = __atomic_load_n(&g_page_refs[i], __ATOMIC_ACQUIRE);
    while (expected > 0) {
        if (__atomic_compare_exchange_n(&g_page_refs[i], &expected,
                static_cast<uint16_t>(expected - 1), false,
                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            if (expected == 1) {
                tree_diagram_free_page(pa);
            }
            return;
        }
    }
}

// Convert (prot, kind) to descriptor attribute bits for a page at L3.
uint64_t page_attrs(uint8_t prot) {
    uint64_t a = kAttrNormal | kShInner | kAf | kPxn;
    a |= (prot & kVmaProtW) ? kApRwBoth : kApRoBoth;
    if (!(prot & kVmaProtX)) {
        a |= kUxn;
    }
    return a;
}

// Walk (or lazily build) L1 -> L2 -> L3 for VA `va` in `l1_pa`. Returns a
// pointer to the L3 entry, or nullptr if a page-table page couldn't be
// allocated.
uint64_t *ensure_l3_entry(uint64_t l1_pa, uint64_t va) {
    uint64_t *l1 = table_at(l1_pa);
    uint64_t &l1e = l1[l1_index(va)];
    // SECURITY: refuse to descend into a table still SHARED with the kernel's
    // master L1 (the inherited kernel mappings -- e.g. the kernel's own GiB at
    // L1[1], a kTable -> kernel g_l2/g_l3). Otherwise a user fault in that VA
    // range walks into the kernel's shared leaf tables and pr2_handle_fault
    // rewrites a kernel PTE to an EL0-accessible page -> the faulting process
    // gains RW to kernel memory across every address space (a mmap MAP_FIXED at
    // 0x40000000 then a touch is enough). RAM-block entries (L1[2..], kBlock) are
    // privatized by the break-before-make below and never alias the kernel's
    // tables, so only the shared kTable is dangerous. Mainstream kernels keep
    // user mappings strictly in the user half; here we reject any VA whose
    // top-level entry is still the kernel's shared table -> the access SIGSEGVs.
    if ((l1e & 0b11ULL) == kTable && l1e == teleport_kernel_l1()[l1_index(va)]) {
        return nullptr;
    }
    uint64_t l2_pa;
    if ((l1e & 0b11ULL) == kTable) {
        l2_pa = l1e & 0x0000FFFFFFFFF000ULL;
    } else {
        const uint64_t old_l1e = l1e;
        l2_pa = alloc_page_zeroed();
        if (l2_pa == 0) {
            return nullptr;
        }
        // BREAK-BEFORE-MAKE. l1e here is NOT a table -- it is either invalid
        // (0b00) or a valid 1 GiB BLOCK (0b01). The block case is the norm:
        // pr2_create_addr_space copies the kernel L1 (all 1 GiB device/RAM
        // blocks) into every address space, so a process's first fault in a
        // given 1 GiB window converts that inherited block into a per-process
        // table. ARM (Arm ARM D8 "Using break-before-make") FORBIDS replacing a
        // live block with a table for the same VA in one store: the TLB may then
        // cache the old block AND the new table simultaneously -> a TLB conflict
        // abort or an UNPREDICTABLE/amalgamated translation. That is the broad,
        // intermittent, SMP-only corruption seen here (user L1 permission fault
        // on the process's own code, wild kernel branches). Do it correctly:
        // invalidate, DSB, broadcast TLB flush, then write the table. (Every
        // mainstream arm64 kernel -- Linux, seL4, Xen -- follows BBM.)
        if ((old_l1e & 0b11ULL) == kBlock) {
            l1e = 0;
            asm volatile("dsb ish" ::: "memory");
            asm volatile("tlbi vmalle1is" ::: "memory");
            asm volatile("dsb ish; isb" ::: "memory");
        }
        l1e = l2_pa | kTable;
        asm volatile("dsb ish" ::: "memory"); // make the new L1 entry visible to the walker
    }
    uint64_t *l2 = table_at(l2_pa);
    uint64_t &l2e = l2[l2_index(va)];
    uint64_t l3_pa;
    if ((l2e & 0b11ULL) == kTable) {
        l3_pa = l2e & 0x0000FFFFFFFFF000ULL;
    } else {
        const uint64_t old_l2e = l2e;
        l3_pa = alloc_page_zeroed();
        if (l3_pa == 0) {
            return nullptr;
        }
        // Break-before-make for an inherited 2 MiB BLOCK -> table, same ARM rule
        // as the L1 level above. (Per-process L2s are usually freshly-zeroed so
        // this rarely fires, but a shared kernel L2 with block entries would.)
        if ((old_l2e & 0b11ULL) == kBlock) {
            l2e = 0;
            asm volatile("dsb ish" ::: "memory");
            asm volatile("tlbi vmalle1is" ::: "memory");
            asm volatile("dsb ish; isb" ::: "memory");
        }
        l2e = l3_pa | kTable;
        asm volatile("dsb ish" ::: "memory");
    }
    uint64_t *l3 = table_at(l3_pa);
    return &l3[l3_index(va)];
}

// Find the VMA covering `va` in e's (shared) address space. The list lives in
// e->mm (the PersonalReality jointly owned by all threads), so every thread
// sees the same map. nullptr mm = Index legacy-pool Esper -> no VMA list.
const Vma *find_vma(const Esper *e, uint64_t va) {
    if (e == nullptr || e->mm == nullptr) {
        return nullptr;
    }
    const PersonalReality *mm = e->mm;
    for (uint32_t i = 0; i < mm->vma_count; ++i) {
        const Vma &v = mm->vmas[i];
        if (v.kind != VmaKind::Free && va >= v.start && va < v.end) {
            return &v;
        }
    }
    return nullptr;
}

// Page-table serialization. pr2_handle_fault / ensure_l3_entry / pr2_write_user
// / pr2_fork / pr2_destroy / pr2_mprotect read-modify-write an Esper's page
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
// (g_pt_owner) so pr2_write_user -> pr2_handle_fault and pr2_fork ->
// pr2_create_addr_space don't self-deadlock; deliberately NOT irqsave because
// esper_preempt never preempts EL1 (a fault/syscall holding this lock cannot be
// switched out mid-section) and no IRQ handler touches page tables, so there is
// no same-core re-entrant or self-deadlock path. The lock only ever nests
// TreeDiagram's allocator lock and never takes g_esper_lock, so the global
// order g_esper_lock -> g_pt_lock -> tree_diagram lock has no cycle.
AntiSkill g_pt_lock;
volatile int32_t g_pt_owner = -1; // CPU currently mutating page tables, -1 = none

struct Pr2Guard {
    bool owns;
    Pr2Guard() {
        const int32_t cpu = static_cast<int32_t>(arch::this_cpu_id());
        if (g_pt_owner == cpu) { // already inside on this CPU -> re-entrant
            owns = false;
            return;
        }
        anti_skill_lock(g_pt_lock);
        g_pt_owner = cpu;
        owns = true;
    }
    ~Pr2Guard() {
        if (!owns) return;
        g_pt_owner = -1;
        anti_skill_unlock(g_pt_lock);
    }
    Pr2Guard(const Pr2Guard &) = delete;
    Pr2Guard &operator=(const Pr2Guard &) = delete;
};

} // namespace

// Resolve a file's page-cache key inode (ext2 inode, or tmpfs inode | 0x80000000,
// 0 = uncacheable). External linkage so linux_abi.cpp's mmap can stamp the key at
// map time -- musl sem_open unlinks its temp before the first fault, so resolving
// lazily by path at fault time would fail. See the comment in the anon namespace.
uint32_t pr2_fcache_key_ino(const char *path) {
    if (path == nullptr || path[0] == '\0') return 0;
    const uint32_t e = lateran_resolve_disk_ino(path);
    if (e != 0 && e < 0x80000000u) return e; // ext2
    LateranEntry st;
    if (tmpfs_stat(path, &st) && st.ino != 0) return st.ino | 0x80000000u; // tmpfs
    return 0;
}

// ---- PersonalReality (address space / mm) pool + refcount -----------------
// The Index analogue of Linux mm_struct allocation. 2*kMaxEspers slots cover
// the transient fork/exec window where a process briefly references two address
// spaces. Each slot is ~28 KiB (Vma[512]); the pool is a line-scanned table
// guarded by g_esper_lock, exactly like usermode.cpp's g_as_refs. fork/exec are
// rare so the linear scan + lock latency is negligible.
namespace {
constexpr uint32_t kMaxRealities = 2 * kMaxEspers;
PersonalReality g_realities[kMaxRealities];
} // namespace

PersonalReality *reality_alloc() {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    for (auto &r : g_realities) {
        if (!r.in_use) {
            // Reset only the metadata -- NOT `r = PersonalReality{}`, which would
            // materialize a ~78 KiB stack temporary (Vma vmas[512] incl. file_path)
            // and overflow the 64 KiB kernel stack (boot hung in init's first
            // reality_alloc once file_path grew the struct). vmas[] need not be
            // cleared: vma_count gates every read (find_vma loops i<vma_count) and
            // pr2_add_vma fully rewrites each slot (incl. file_path) before use.
            r.ttbr0 = 0;
            r.vma_count = 0;
            r.brk_start = 0;
            r.brk_cur = 0;
            r.mmap_next = 0;
            r.in_use = true;
            r.refs = 1;
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            return &r;
        }
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return nullptr; // pool exhausted
}

// Per-CPU "address space whose TTBR0 is loaded RIGHT NOW" -- the hardware view,
// updated only by the core itself (load_ctx sets it, leave_user / reality_unref
// clear it). Distinct from esper.cpp's g_running[] (the scheduler's bookkeeping,
// which esper_group_exit_and_pick clears from the faulting core BEFORE the target
// core has actually stopped). reality_unref's destroy path spins on this so it
// never frees page tables a sibling thread is still executing on (the apt smp=8
// "mm wiped while running" UAF).
constexpr uint32_t kPr2MaxCpus = 8;
PersonalReality *g_cpu_active_mm[kPr2MaxCpus] = {};

void pr2_note_active_mm(PersonalReality *mm) {
    const uint32_t c = static_cast<uint32_t>(arch::this_cpu_id());
    if (c < kPr2MaxCpus) {
        __atomic_store_n(&g_cpu_active_mm[c], mm, __ATOMIC_RELEASE);
    }
}

// C-linkage hook for leave_user (asm): this CPU just reinstalled the kernel TTBR0
// and is returning to the idle/scheduler loop, so it is no longer executing in any
// user address space. Clearing here (one place) keeps the reality_unref barrier
// from needlessly spinning on a stale active-mm slot left by a now-idle core.
extern "C" void pr2_leave_mm() { pr2_note_active_mm(nullptr); esper_clear_active_esper(); }

void reality_ref(PersonalReality *mm) {
    if (mm == nullptr) return;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    ++mm->refs;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

void pr2_shm_detach_mm(PersonalReality *mm); // defined below (shm section)

void reality_unref(Esper *e) {
    if (e == nullptr || e->mm == nullptr) return;
    // [SkillOut] Strip e->mm UNDER g_esper_lock: the fatal-kill capture
    // (skill_out_capture_locked) strips the same fields under this lock from
    // another CPU, and the old unlocked read-then-null pair here could let
    // BOTH sides walk away holding the same reference -- a double unref that
    // frees a CLONE_VM-shared space while a live sibling still runs in it.
    // Whoever takes the lock first owns the reference; the loser sees nullptr.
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
    // ★ROOT of the smp=8 apt TTBR0=0 FAULTLOOP★ Only get THIS CPU off the dying
    // mm if it is actually RUNNING on it. The old code switched TTBR0 to the
    // kernel table UNCONDITIONALLY -- but reality_unref is usually called by a
    // DIFFERENT process reaping an exited child (wait4 -> reality_unref(child)),
    // and that caller's CPU is running on ITS OWN live mm. Clobbering TTBR0 to the
    // kernel(0) table there left the reaping process (apt-get) executing with
    // TTBR0=0: every user fetch then translation-faults (FAR==ELR, valid VMA but
    // "unmapped") until the loop guard kills it. We only need the
    // switch-to-kernel when this CPU itself was on the mm being freed (a process
    // freeing its own address space). Mirror Linux: switch to init_mm before
    // mmdrop, but ONLY for the task whose mm it is.
    uint64_t live_ttbr0 = 0;
    asm volatile("mrs %0, ttbr0_el1" : "=r"(live_ttbr0));
    const bool on_dying_mm =
        (live_ttbr0 & 0x0000FFFFFFFFF000ULL) == (mm->ttbr0 & 0x0000FFFFFFFFF000ULL);
    if (on_dying_mm) {
        // Switch to the kernel table BEFORE freeing the page tables so a kernel
        // fetch through TTBR0 can't hit a page we just returned to the allocator.
        asm volatile("msr ttbr0_el1, %0" ::"r"(teleport_kernel_ttbr0()) : "memory");
        asm volatile("dsb ish; tlbi vmalle1is; dsb ish; isb" ::: "memory");
        pr2_note_active_mm(nullptr); // this core is off the (now dying) mm
    }
    // SMP barrier (the apt smp=8 "mm wiped while running" root cause): a CLONE_VM
    // sibling thread can still be EXECUTING in this address space on another core
    // when refs hits 0 -- esper_group_exit_and_pick marks such siblings exited and
    // clears their scheduler run-slot from the FAULTING core, but the hardware keeps
    // running them (TTBR0 still pointed here) until that core takes an IRQ and
    // reschedules. Freeing the page tables now would pull them out from under a
    // running core -> wild jump. esper_group_exit_and_pick already IPI'd the
    // siblings (esper_kick_secondaries); wait until every other core has actually
    // rescheduled off this mm before reclaiming. g_running[] can't be used (cleared
    // early); g_cpu_active_mm[] is the hardware truth (each core clears its own).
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
    // Drop this address space's Shared-segment references before the VMA list is
    // gone: reclaims anonymous MAP_SHARED segments (the leak) and keeps SysV
    // nattach accurate. Safe here -- the SMP barrier above guarantees no other
    // core still runs on this mm, so mm->vmas is stable.
    pr2_shm_detach_mm(mm);
    pr2_destroy(mm); // frees page tables + leaf pages; sets mm->ttbr0 = 0
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    mm->in_use = false;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

uint32_t reality_active_count() {
    uint32_t n = 0;
    for (auto &r : g_realities) if (r.in_use) ++n;
    return n;
}

void pr2_set_vma_ino(Esper *e, uint64_t va, uint32_t ino) {
    if (e == nullptr || e->mm == nullptr) return;
    PersonalReality *mm = e->mm; // single-field set right after pr2_add_vma (mmap)
    for (uint32_t i = 0; i < mm->vma_count; ++i) {
        Vma &v = mm->vmas[i];
        if (v.kind != VmaKind::Free && va >= v.start && va < v.end) { v.file_ino = ino; return; }
    }
}

// Register the /dev/fb0 framebuffer's physical range (g_devfb_lo/hi live in the
// anonymous namespace above; the implicit using-directive makes them reachable
// here in the same TU). page_ref/unref skip this range so the reserved BSS
// framebuffer pages are never freed into the heap.
void pr2_set_devfb_range(uint64_t pa, uint64_t size) {
    g_devfb_lo = pa;
    g_devfb_hi = pa + size;
}

// ---- Shared-memory segment API (SysV shm + MAP_SHARED). External linkage so
// linux_abi.cpp's shmget/shmat/shmctl/shmdt + mmap(MAP_SHARED) can drive it.
// These access the anon-namespace shm pool/table above (same TU).
int pr2_shm_get(int key, uint64_t size, bool create, int ipc_ns, bool anon) {
    shm_pool_init();
    if (key != 0 /*IPC_PRIVATE*/) {
        // Key lookup is scoped to the caller's IPC namespace (CLONE_NEWIPC): the
        // same key in a different ipc_ns is a different segment.
        for (uint32_t i = 0; i < kShmMaxSegs; ++i)
            if (g_shm_segs[i].used && !g_shm_segs[i].rmid &&
                g_shm_segs[i].key == key && g_shm_segs[i].ipc_ns == ipc_ns)
                return static_cast<int>(i);
    }
    if (!create) return -1;
    int slot = -1;
    for (uint32_t i = 0; i < kShmMaxSegs; ++i) if (!g_shm_segs[i].used) { slot = static_cast<int>(i); break; }
    if (slot < 0) return -1;
    const uint32_t n = static_cast<uint32_t>((size + 4095) / 4096);
    if (n == 0) return -1;
    const int fp = shm_pool_alloc(n);
    if (fp < 0) return -1;
    uint8_t *base = g_shm_pool + static_cast<uint32_t>(fp) * 4096;
    for (uint32_t b = 0; b < n * 4096; ++b) base[b] = 0; // segments start zero-filled
    g_shm_segs[slot] = ShmSeg{ true, static_cast<int32_t>(key), static_cast<int32_t>(ipc_ns), static_cast<uint32_t>(fp), n, 0, false, anon };
    return slot;
}
uint64_t pr2_shm_base_pa(int segid) {
    if (segid < 0 || segid >= static_cast<int>(kShmMaxSegs) || !g_shm_segs[segid].used) return 0;
    shm_pool_init();
    return g_shm_lo + static_cast<uint64_t>(g_shm_segs[segid].first_page) * 4096;
}
uint64_t pr2_shm_size(int segid) {
    if (segid < 0 || segid >= static_cast<int>(kShmMaxSegs) || !g_shm_segs[segid].used) return 0;
    return static_cast<uint64_t>(g_shm_segs[segid].n_pages) * 4096;
}
void pr2_shm_attach(int segid) {
    if (segid < 0 || segid >= static_cast<int>(kShmMaxSegs)) return;
    const uint64_t f = anti_skill_lock_irqsave(g_shm_lock);
    if (g_shm_segs[segid].used) g_shm_segs[segid].nattach++;
    anti_skill_unlock_irqrestore(g_shm_lock, f);
}
void pr2_shm_detach(int segid) {
    if (segid < 0 || segid >= static_cast<int>(kShmMaxSegs)) return;
    const uint64_t f = anti_skill_lock_irqsave(g_shm_lock);
    ShmSeg &s = g_shm_segs[segid];
    if (s.used) {
        if (s.nattach > 0) s.nattach--;
        // Free when no VMA maps it AND it has no independent lifetime: an anonymous
        // MAP_SHARED segment (anon) or a SysV segment already marked for removal
        // (rmid). SysV segments with rmid=false linger until shmctl(IPC_RMID).
        if ((s.rmid || s.anon) && s.nattach == 0) { shm_pool_free(s.first_page, s.n_pages); s.used = false; }
    }
    anti_skill_unlock_irqrestore(g_shm_lock, f);
}
void pr2_shm_rmid(int segid) {
    if (segid < 0 || segid >= static_cast<int>(kShmMaxSegs)) return;
    const uint64_t f = anti_skill_lock_irqsave(g_shm_lock);
    ShmSeg &s = g_shm_segs[segid];
    if (s.used) {
        s.rmid = true;
        if (s.nattach == 0) { shm_pool_free(s.first_page, s.n_pages); s.used = false; }
    }
    anti_skill_unlock_irqrestore(g_shm_lock, f);
}
// Add one Shared-VMA reference to the segment with base PA `base_pa`. Used when a
// fork copies a Shared VMA into the child: the child now maps the same segment,
// so nattach must count it (else the parent's exit would free a segment the child
// still maps -> use-after-free). Atomic under g_shm_lock.
void shm_attach_base_pa(uint64_t base_pa) {
    if (base_pa == 0) return;
    const uint64_t f = anti_skill_lock_irqsave(g_shm_lock);
    for (uint32_t s = 0; s < kShmMaxSegs; ++s) {
        ShmSeg &sg = g_shm_segs[s];
        if (!sg.used) continue;
        const uint64_t seg_base = g_shm_lo + static_cast<uint64_t>(sg.first_page) * 4096;
        if (seg_base == base_pa) { sg.nattach++; break; }
    }
    anti_skill_unlock_irqrestore(g_shm_lock, f);
}

// Drop one Shared-VMA reference to whichever segment has base PA `base_pa` (a
// Shared VMA stores it in file_off). Find + decrement + maybe-free are one atomic
// critical section so a concurrent detach on another core can't double-free.
// This is THE detach chokepoint: every Shared VMA removal (munmap/shmdt full
// unmap, and process teardown) funnels through here, so nattach stays == the
// number of Shared VMAs mapping the segment.
void shm_detach_base_pa(uint64_t base_pa) {
    if (base_pa == 0) return;
    const uint64_t f = anti_skill_lock_irqsave(g_shm_lock);
    for (uint32_t s = 0; s < kShmMaxSegs; ++s) {
        ShmSeg &sg = g_shm_segs[s];
        if (!sg.used) continue;
        const uint64_t seg_base = g_shm_lo + static_cast<uint64_t>(sg.first_page) * 4096;
        if (seg_base != base_pa) continue;
        if (sg.nattach > 0) sg.nattach--;
        if ((sg.rmid || sg.anon) && sg.nattach == 0) { shm_pool_free(sg.first_page, sg.n_pages); sg.used = false; }
        break;
    }
    anti_skill_unlock_irqrestore(g_shm_lock, f);
}

// Detach every Shared segment mapped by a dying address space (process exit or
// execve replacing the image). Called from reality_unref for the last sharer,
// while mm->vmas is still intact -- this is the exit-side of the attach done at
// mmap-anon/shmat/fork, so anonymous segments are reclaimed instead of leaking.
void pr2_shm_detach_mm(PersonalReality *mm) {
    if (mm == nullptr) return;
    for (uint32_t i = 0; i < mm->vma_count; ++i)
        if (mm->vmas[i].kind == VmaKind::Shared) shm_detach_base_pa(mm->vmas[i].file_off);
}

// shmdt(addr): find the Shared VMA covering `va` and remove it; the removal path
// (pr2_remove_vma_range) detaches the segment via shm_detach_base_pa.
void pr2_shm_detach_at(Esper *e, uint64_t va) {
    if (e == nullptr || e->mm == nullptr) return;
    PersonalReality *mm = e->mm;
    for (uint32_t i = 0; i < mm->vma_count; ++i) {
        Vma &v = mm->vmas[i];
        if (v.kind != VmaKind::Shared || va < v.start || va >= v.end) continue;
        const uint64_t start = v.start, end = v.end;
        pr2_remove_vma_range(e, start, end);
        return;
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
    // Inherit the kernel's mappings -- entry 1 keeps the kernel RAM block
    // (AP=EL1-only so EL0 can't reach it), other kernel device blocks stay
    // for any future kernel access. Then leave entry 0 empty (the user's
    // low-VA space) plus any other entries the user might want; faults on
    // those VAs will trigger pr2_handle_fault, which will lazily install
    // L2/L3 tables and pages.
    const uint64_t *kl1 = teleport_kernel_l1();
    uint64_t *l1 = table_at(l1_pa);
    for (uint32_t i = 0; i < kEntriesPerTable; ++i) {
        l1[i] = kl1[i];
    }
    // entry 0 was a device block in the kernel; clear it so EL0 faults land
    // in pr2_handle_fault for the typical low-VA layout (entry 0 = 0..1 GiB,
    // covers 0x10000 / 0x400000 / etc).
    l1[0] = 0;
    e->mm->ttbr0 = l1_pa; // authoritative page-table base
    e->ttbr0 = l1_pa;     // fast-path cache for the context switch (mirror)
    e->mm->vma_count = 0;
    return true;
}

bool pr2_add_vma(Esper *e, uint64_t start, uint64_t end, uint8_t prot,
                 uint8_t kind, const uint8_t *file_src, uint64_t file_off,
                 uint64_t file_size, uint64_t seg_vaddr,
                 const char *file_path) {
    if (e == nullptr || e->mm == nullptr || end <= start) {
        return false;
    }
    PersonalReality *mm = e->mm; // VMAs live in the shared address space
    Pr2Guard _g; // the VMA list is read by find_vma during concurrent faults
    // Reuse a Free slot left behind by pr2_remove_vma_range. Without this the
    // table fills monotonically: busybox shell's malloc rounds large allocs
    // to mmap+munmap, and every command leaks ~1 slot. kMaxVmas=32 was hit
    // around 20-25 commands -> mmap returned -ENOMEM -> "sh: out of memory".
    uint32_t slot = kMaxVmas;
    for (uint32_t i = 0; i < mm->vma_count; ++i) {
        if (mm->vmas[i].kind == VmaKind::Free) { slot = i; break; }
    }
    if (slot == kMaxVmas) {
        if (mm->vma_count >= kMaxVmas) {
            return false;
        }
        slot = mm->vma_count++;
    }
    Vma &v = mm->vmas[slot];
    v.start = start & ~kPageMask;                                  // page-align down
    v.end = (end + kPageMask) & ~kPageMask;                        // and up
    v.prot = prot;
    v.kind = static_cast<VmaKind>(kind);
    v.file_src = file_src;
    v.file_off = file_off;
    v.file_size = file_size;
    v.seg_pad = (seg_vaddr != 0 && seg_vaddr >= v.start) ? (seg_vaddr - v.start) : 0;
    // Demand-paging source path (for file_src==nullptr file mmaps). Copied so it
    // outlives the fd, which a program may close right after mmap. Slot reuse
    // requires always (re)setting it -- clear it when no path is given.
    if (file_path != nullptr) {
        uint32_t i = 0;
        for (; i + 1 < sizeof(v.file_path) && file_path[i] != '\0'; ++i) v.file_path[i] = file_path[i];
        v.file_path[i] = '\0';
    } else {
        v.file_path[0] = '\0';
    }
    // Resolve + cache the ext2 inode NOW, at VMA creation (the file was just
    // open()ed by the caller, so the directory walk is in a calm state). Page
    // faults then read by this stable inode instead of re-walking file_path,
    // which races with concurrent directory writes (a sibling dpkg unpack) and
    // transiently fails -> a zero code page got mapped -> waitpid@plt SIGILL.
    // 0 for resident (file_src) ELF segments and tmpfs/9p (kept on the path).
    v.file_ino = (file_src == nullptr && v.file_path[0] != '\0')
                     ? lateran_resolve_disk_ino(v.file_path) : 0;
    return true;
}

// Resolve a user VA to its physical page (faulting it in), returning a
// kernel-usable pointer to the exact byte via the high-half alias, or nullptr
// if the VA isn't backed by a VMA / out of memory.
static uint8_t *user_byte_ptr(Esper *e, uint64_t va) {
    if (!pr2_handle_fault(e, va)) {
        return nullptr;
    }
    uint64_t *l3e = ensure_l3_entry(e->ttbr0, va & ~kPageMask);
    if (l3e == nullptr || (*l3e & 0b11ULL) != kPage) {
        return nullptr;
    }
    const uint64_t pa = (*l3e & 0x0000FFFFFFFFF000ULL) | (va & kPageMask);
    return reinterpret_cast<uint8_t *>(teleport_high_alias(pa));
}

// Force-break copy-on-write for a page the kernel is about to write on the
// tracee's behalf (ptrace POKE). pr2_handle_fault only breaks CoW for WRITABLE
// VMAs (an EL0 write there faults); but ptrace POKETEXT writes a breakpoint into
// the RO .text VMA, and after fork that page is CoW-shared refcount>1 -- writing
// it directly via the kernel alias would mutate the sibling's code. Copy it into
// a private page first (preserving the page's existing, possibly-RO, EL0 perms).
// No-op if the page is absent (caller faults it) or already private/shared-by-
// design (shm/fb/file-cache pages are intentionally shared, never CoW).
static bool break_cow_for_write(Esper *e, uint64_t va) {
    const uint64_t page_va = va & ~kPageMask;
    uint64_t *l3e = ensure_l3_entry(e->ttbr0, page_va);
    if (l3e == nullptr || (*l3e & 0b11ULL) != kPage) return true;
    const uint64_t pa = *l3e & 0x0000FFFFFFFFF000ULL;
    if (is_shm_pa(pa) || is_devfb_pa(pa) || is_fcache_pa(pa)) return true;
    if (page_refcount(pa) <= 1) return true; // already private
    const uint64_t npa = alloc_page_zeroed();
    if (npa == 0) return false;
    const uint8_t *src = reinterpret_cast<const uint8_t *>(teleport_high_alias(pa));
    uint8_t *dst = reinterpret_cast<uint8_t *>(teleport_high_alias(npa));
    for (uint64_t b = 0; b < kPageSize; ++b) dst[b] = src[b];
    page_unref(pa);
    page_ref(npa);
    const uint64_t attrs = *l3e & ~0x0000FFFFFFFFF000ULL; // preserve perm/attr bits
    *l3e = npa | attrs;
    make_exec_coherent(npa); // I-cache invalidate: a POKETEXT breakpoint must be seen
    asm volatile("dsb ish" ::: "memory");
    asm volatile("tlbi vaae1is, %0" ::"r"(page_va >> 12));
    asm volatile("dsb ish; isb" ::: "memory");
    return true;
}

bool pr2_write_user(Esper *e, uint64_t va, const void *src, uint64_t n) {
    if (e == nullptr) {
        return false;
    }
    Pr2Guard _g; // hold across the whole multi-byte/multi-page write
    const auto *s = static_cast<const uint8_t *>(src);
    uint64_t cur_page = ~0ULL;
    for (uint64_t i = 0; i < n; ++i) {
        const uint64_t byte_va = va + i;
        const uint64_t page_va = byte_va & ~kPageMask;
        // Once per page: fault it in, then break CoW so the write lands on a
        // PRIVATE copy (ptrace POKE into a fork-shared RO .text must not mutate
        // the sibling). user_byte_ptr below then re-derives dst from the new PA.
        if (page_va != cur_page) {
            if (!pr2_handle_fault(e, byte_va)) return false;
            if (!break_cow_for_write(e, byte_va)) return false;
            cur_page = page_va;
        }
        uint8_t *dst = user_byte_ptr(e, byte_va);
        if (dst == nullptr) {
            return false;
        }
        *dst = s[i];
    }
    return true;
}

// Read n bytes from `e`'s user address space (va) into kernel `dst`. The mirror
// of pr2_write_user, used by ptrace PEEK to read a tracee's memory from the
// tracer's syscall context (user_byte_ptr faults the page in via e's own page
// table). Returns false if any byte's VA is unmapped/unfaultable.
bool pr2_read_user(Esper *e, uint64_t va, void *dst, uint64_t n) {
    if (e == nullptr) {
        return false;
    }
    Pr2Guard _g;
    auto *d = static_cast<uint8_t *>(dst);
    for (uint64_t i = 0; i < n; ++i) {
        const uint8_t *src = user_byte_ptr(e, va + i);
        if (src == nullptr) {
            return false;
        }
        d[i] = *src;
    }
    return true;
}

// Read-only page-table walk: return the L3 entry value for `va` in `l1_pa`, or
// 0 if any level is absent (does NOT allocate tables, unlike ensure_l3_entry).
static uint64_t lookup_l3(uint64_t l1_pa, uint64_t va) {
    uint64_t *l1 = table_at(l1_pa);
    const uint64_t l1e = l1[l1_index(va)];
    if ((l1e & 0b11ULL) != kTable) return 0;
    uint64_t *l2 = table_at(l1e & 0x0000FFFFFFFFF000ULL);
    const uint64_t l2e = l2[l2_index(va)];
    if ((l2e & 0b11ULL) != kTable) return 0;
    uint64_t *l3 = table_at(l2e & 0x0000FFFFFFFFF000ULL);
    return l3[l3_index(va)];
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
        return false; // address-space pool exhausted
    }
    PersonalReality *pm = parent->mm;
    PersonalReality *cm = child->mm;
    bool ok = false;
    {
        Pr2Guard _g; // pr2_create_addr_space below re-enters the guard (no-op)
        if (pr2_create_addr_space(child)) {
            // Copy the VMA list verbatim (file_src pointers are shared read-only
            // ELF image bytes; the caller refcounts those images). brk/mmap
            // bookkeeping is part of the address space, so copy it too.
            cm->vma_count = pm->vma_count;
            for (uint32_t i = 0; i < pm->vma_count; ++i) {
                cm->vmas[i] = pm->vmas[i];
            }
            cm->brk_start = pm->brk_start;
            cm->brk_cur = pm->brk_cur;
            cm->mmap_next = pm->mmap_next;
            // Copy-on-write: share every currently-mapped page between parent and
            // child read-only, bumping its refcount. The first write in either
            // address space takes a permission fault that pr2_handle_fault
            // resolves by copying the page privately. Far cheaper than an eager
            // whole-copy; unmapped pages still fault in independently later.
            ok = true;
            for (uint32_t i = 0; i < pm->vma_count && ok; ++i) {
                Vma &pv = pm->vmas[i];
                if (pv.kind == VmaKind::Free) continue;
                // Shared memory (SysV shm / MAP_SHARED) is NOT copy-on-write: leave
                // the parent's pages writable and let the child fault the same shm
                // pool pages in on demand -> both address spaces share them writable.
                // The child's copied VMA is a new reference to the segment, so bump
                // nattach (the child's exit will detach it) -- otherwise freeing on
                // the parent's exit would pull the pages from under the child.
                if (pv.kind == VmaKind::Shared) { shm_attach_base_pa(pv.file_off); continue; }
                // File-backed MAP_SHARED is NOT copy-on-write either: the child
                // re-faults each page through the page cache and shares the same
                // pool page (its per-page fcache refcount is bumped on that fault),
                // so parent and child see each other's writes.
                if (pv.kind == VmaKind::FileShared) continue;
                for (uint64_t va = pv.start; va < pv.end; va += kPageSize) {
                    uint64_t *pe = ensure_l3_entry(parent->ttbr0, va);
                    if (pe == nullptr || (*pe & 0b11ULL) != kPage) {
                        continue; // not mapped in parent -> child faults it in later
                    }
                    const uint64_t ppa = *pe & 0x0000FFFFFFFFF000ULL;
                    // Downgrade the parent's mapping to read-only so its next
                    // write also copy-on-writes (preserve exec/UXN bits + PA).
                    const uint64_t attrs_ro = page_attrs(static_cast<uint8_t>(pv.prot & ~kVmaProtW));
                    *pe = ppa | kPage | attrs_ro;
                    // Map the same physical page read-only in the child + share.
                    uint64_t *ce = ensure_l3_entry(child->ttbr0, va);
                    if (ce == nullptr) { ok = false; break; }
                    *ce = ppa | kPage | attrs_ro;
                    page_ref(ppa); // now mapped in two address spaces
                    // dsb BEFORE the tlbi (was missing): order the RO PTE write
                    // above ahead of the broadcast invalidate. Without it a tlbi is
                    // unordered w.r.t. the store, so another core re-walking this VA
                    // could reload the stale WRITABLE entry after the invalidate but
                    // before the RO write propagates -> write the shared CoW page
                    // without copying. [ARM ARM: tlbi requires a preceding dsb.]
                    asm volatile("dsb ish" ::: "memory");
                    asm volatile("tlbi vaae1is, %0" ::"r"(va >> 12)); // flush stale RW
                }
            }
            asm volatile("dsb ish; isb" ::: "memory");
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
    Pr2Guard _g;
    const uint64_t l1_pa = mm->ttbr0;
    uint64_t *l1 = table_at(l1_pa);
    const uint64_t *kl1 = teleport_kernel_l1();
    constexpr uint64_t kAddrMask = 0x0000FFFFFFFFF000ULL;
    for (uint32_t i = 0; i < kEntriesPerTable; ++i) {
        // Inherited kernel entries are identical to the kernel L1 -- skip them
        // (they map kernel RAM / device space we must not free). Only entries
        // pr2 created for this process differ and point to per-process tables.
        if (l1[i] == kl1[i] || (l1[i] & 0b11ULL) != kTable) {
            continue;
        }
        const uint64_t l2_pa = l1[i] & kAddrMask;
        uint64_t *l2 = table_at(l2_pa);
        for (uint32_t j = 0; j < kEntriesPerTable; ++j) {
            if ((l2[j] & 0b11ULL) != kTable) {
                continue;
            }
            const uint64_t l3_pa = l2[j] & kAddrMask;
            uint64_t *l3 = table_at(l3_pa);
            for (uint32_t k = 0; k < kEntriesPerTable; ++k) {
                if ((l3[k] & 0b11ULL) == kPage) {
                    const uint64_t lpa = l3[k] & kAddrMask;
                    // File page-cache page: drop this address space's reference (last
                    // one writes the page back to the file + frees it). page_unref
                    // then no-ops on it (is_fcache_pa skips the heap allocator).
                    if (is_fcache_pa(lpa)) pr2_fcache_unmap_pa(lpa);
                    page_unref(lpa); // free leaf when last sharer drops
                }
            }
            tree_diagram_free_page(l3_pa); // per-process L3 table page
        }
        tree_diagram_free_page(l2_pa); // per-process L2 table page
    }
    tree_diagram_free_page(l1_pa); // the L1 table page itself
    mm->ttbr0 = 0;
}

// Punch a hole [lo, hi) out of the address space: truncate or invalidate any
// VMA that overlaps the range and clear the corresponding L3 page table
// entries. Used by MAP_FIXED to displace an existing mapping (ld-musl's
// PT_LOAD layout: a wide R|X cover from offset 0, then RW MAP_FIXED over the
// tail for .data/.bss). A VMA completely contained in [lo, hi) is freed; one
// that pokes out on exactly one side is truncated. A VMA straddling both
// sides (hole in the middle) loses the tail past `lo` -- a real split would
// need a free VMA slot we may not have, and ld-musl doesn't generate that
// pattern.
void pr2_remove_vma_range(Esper *e, uint64_t lo, uint64_t hi) {
    if (e == nullptr || e->mm == nullptr || hi <= lo) {
        return;
    }
    PersonalReality *mm = e->mm; // munmap operates on the shared address space
    Pr2Guard _g;
    lo &= ~kPageMask;
    hi = (hi + kPageMask) & ~kPageMask;
    for (uint32_t i = 0; i < mm->vma_count; ++i) {
        Vma &v = mm->vmas[i];
        if (v.kind == VmaKind::Free || v.end <= lo || v.start >= hi) {
            continue;
        }
        if (lo <= v.start && v.end <= hi) {
            // Completely covered: free the slot. A Shared VMA drops its reference
            // to the backing segment here (file_off holds the segment base PA) --
            // the truncate/split branches keep at least one Shared VMA on the
            // segment, so they must NOT detach.
            if (v.kind == VmaKind::Shared) shm_detach_base_pa(v.file_off);
            v.kind = VmaKind::Free;
            v.start = v.end = 0;
            v.file_src = nullptr;
            v.file_size = 0;
            v.file_off = 0;
            v.seg_pad = 0;
            v.prot = 0;
        } else if (v.start < lo && v.end <= hi) {
            v.end = lo;                      // truncate tail
        } else if (v.start >= lo && v.end > hi) {
            // truncate head; adjust file_off so file_src still points at the
            // right byte for whatever's left of the segment.
            const uint64_t shift = hi - v.start;
            if (v.kind == VmaKind::File) {
                v.file_off += shift;
                v.file_size = (v.file_size > shift) ? (v.file_size - shift) : 0;
                if (v.seg_pad > shift) v.seg_pad -= shift;
                else                   v.seg_pad = 0;
            }
            v.start = hi;
        } else {
            // Middle hole: SPLIT into head [start, lo) and tail [hi, orig.end).
            // The old code DROPPED the tail ("losing the tail past lo") -- a real
            // bug. glibc's _dl_map_segments maps a shared lib's WHOLE span as one
            // file-backed reservation, then MAP_FIXEDs .data over the middle; the
            // MAP_FIXED carve calls us, and dropping the tail lost the lib's .bss
            // (memsz>filesz, the reservation tail) -> .bss had NO VMA -> dpkg/echo
            // faulted READING their unmapped .bss (FAR in a no-VMA hole). Re-add
            // the tail with file_off/seg_pad rebased (mirrors pr2_mprotect's
            // split) so demand faults read the right bytes. Pr2Guard is re-entrant
            // so calling pr2_add_vma here is safe; the new tail has start>=hi so it
            // is skipped by the remaining iterations of this loop.
            const Vma orig = v;
            v.end = lo; // head retains start / file_off / seg_pad
            const uint64_t seg_va = orig.start + orig.seg_pad; // file-data origin
            const uint64_t seg_end = seg_va + orig.file_size;  // file-data end
            if (orig.kind == VmaKind::File &&
                (orig.file_src != nullptr || orig.file_path[0] != '\0')) {
                const uint64_t fe = (seg_end < orig.end) ? seg_end : orig.end;
                uint64_t nsv, noff, nsz;
                if (hi <= seg_va) { nsv = seg_va; noff = orig.file_off;
                                    nsz = (fe > nsv) ? (fe - nsv) : 0; }
                else { nsv = hi; noff = orig.file_off + (hi - seg_va);
                       nsz = (fe > hi) ? (fe - hi) : 0; }
                pr2_add_vma(e, hi, orig.end, orig.prot,
                            static_cast<uint8_t>(VmaKind::File), orig.file_src,
                            noff, nsz, nsv,
                            orig.file_src != nullptr ? nullptr : orig.file_path);
            } else {
                pr2_add_vma(e, hi, orig.end, orig.prot,
                            static_cast<uint8_t>(orig.kind), nullptr, 0, 0, 0);
            }
        }
    }
    // Tear down already-mapped pages so the new mapping's permissions actually
    // apply on next access.
    for (uint64_t p = lo; p < hi; p += kPageSize) {
        const uint64_t pe = lookup_l3(e->ttbr0, p);
        if ((pe & 0b11ULL) != kPage) continue;
        uint64_t *l3e = ensure_l3_entry(e->ttbr0, p);
        if (l3e == nullptr) continue;
        const uint64_t pa = *l3e & 0x0000FFFFFFFFF000ULL;
        *l3e = 0;
        if (is_fcache_pa(pa)) pr2_fcache_unmap_pa(pa); // MAP_SHARED file page: deref + writeback
        page_unref(pa);
        asm volatile("dsb ish" ::: "memory");
        asm volatile("tlbi vaae1is, %0" ::"r"(p >> 12));
    }
    asm volatile("dsb ish; isb" ::: "memory");
}

// msync(addr, len): flush any file-backed MAP_SHARED (FileShared) pages in the
// range back to their files without unmapping them. Non-cache pages are no-ops.
void pr2_msync(Esper *e, uint64_t addr, uint64_t len) {
    if (e == nullptr || e->mm == nullptr || len == 0) return;
    Pr2Guard _g;
    const uint64_t lo = addr & ~kPageMask;
    const uint64_t hi = (addr + len + kPageMask) & ~kPageMask;
    for (uint64_t p = lo; p < hi; p += kPageSize) {
        const uint64_t pe = lookup_l3(e->ttbr0, p);
        if ((pe & 0b11ULL) != kPage) continue;
        const uint64_t pa = pe & 0x0000FFFFFFFFF000ULL;
        if (is_fcache_pa(pa)) pr2_fcache_writeback_pa(pa);
    }
}

void pr2_mprotect(Esper *e, uint64_t va, uint64_t len, uint8_t prot) {
    if (e == nullptr || e->mm == nullptr || len == 0) {
        return;
    }
    PersonalReality *mm = e->mm; // mprotect the shared address space (all threads see it)
    Pr2Guard _g;
    const uint64_t lo = va & ~kPageMask;
    const uint64_t hi = (va + len + kPageMask) & ~kPageMask;
    // Apply the new prot to EXACTLY [lo, hi). A VMA that straddles a boundary is
    // SPLIT so the parts outside the range keep their old prot. The old code did
    // a wholesale `v.prot = prot` on any overlapping VMA -- but GNU_RELRO
    // mprotects just the FRONT of the data segment to RO, which then turned the
    // segment's .bss read-only too. A later write to .bss faulted, pr2_handle_
    // fault re-applied the RO VMA prot and returned "handled", the eret re-ran
    // the store, it faulted again... a silent 100%-CPU permission-fault spin
    // (this is exactly what hung the OpenJDK JVM at thread startup). Splitting
    // matches Linux mprotect, which operates on page ranges, not whole regions.
    const uint32_t n = mm->vma_count;
    for (uint32_t i = 0; i < n; ++i) {
        const Vma orig = mm->vmas[i];
        if (orig.kind == VmaKind::Free || orig.start >= hi || orig.end <= lo) {
            continue;
        }
        if (orig.start >= lo && orig.end <= hi) {
            mm->vmas[i].prot = prot; // fully inside the range -- just change prot
            continue;
        }
        // Straddles a boundary: drop it, re-add up to 3 sub-ranges. For a
        // file-backed VMA each sub-range keeps the same file_src; a sub-range
        // that starts past the file-data origin rebases file_off so demand
        // faults still copy the right bytes (the fault handler reads
        // file_src[file_off + (va - seg_va)]).
        const uint64_t seg_va = orig.start + orig.seg_pad;
        const uint64_t seg_end = seg_va + orig.file_size;
        mm->vmas[i].kind = VmaKind::Free; // remove original (frees the slot for re-add)
        auto readd = [&](uint64_t s, uint64_t en, uint8_t pr) {
            if (en <= s) return;
            if (orig.kind == VmaKind::File && (orig.file_src != nullptr || orig.file_path[0] != '\0')) {
                uint64_t nsv, noff, nsz;
                const uint64_t fe = (seg_end < en) ? seg_end : en; // file-data end in [s,en)
                if (s <= seg_va) { nsv = seg_va; noff = orig.file_off;
                                   nsz = (fe > nsv) ? (fe - nsv) : 0; }
                else { nsv = s; noff = orig.file_off + (s - seg_va);
                       nsz = (fe > s) ? (fe - s) : 0; }
                // Preserve demand-paging: a split file VMA keeps file_src (resident
                // buffer = ELF) OR file_path (demand mmap) -- pass whichever it uses.
                pr2_add_vma(e, s, en, pr, static_cast<uint8_t>(VmaKind::File),
                            orig.file_src, noff, nsz, nsv,
                            orig.file_src != nullptr ? nullptr : orig.file_path);
            } else {
                pr2_add_vma(e, s, en, pr, static_cast<uint8_t>(orig.kind),
                            nullptr, 0, 0, 0);
            }
        };
        if (orig.start < lo) readd(orig.start, lo, orig.prot);                 // before: old prot
        readd(orig.start > lo ? orig.start : lo,
              orig.end < hi ? orig.end : hi, prot);                            // in-range: new prot
        if (orig.end > hi) readd(hi, orig.end, orig.prot);                     // after: old prot
    }
    // Rewrite already-mapped pages in range with the new permission bits.
    for (uint64_t p = lo; p < hi; p += kPageSize) {
        const uint64_t pe = lookup_l3(e->ttbr0, p);
        if ((pe & 0b11ULL) != kPage) {
            continue;
        }
        const uint64_t pa = pe & 0x0000FFFFFFFFF000ULL;
        uint64_t *l3e = ensure_l3_entry(e->ttbr0, p);
        if (l3e == nullptr) continue;
        // Do NOT grant direct write to a shared CoW page (refcount>1, left RO by
        // fork): mapping it writable in place lets this process mutate the page the
        // OTHER address space still shares -> cross-process corruption, breaking
        // fork isolation. Keep such a page RO so the first write faults into
        // pr2_handle_fault's CoW path, which copies it into a private page. The VMA
        // prot is already writable (set above), so that copy is authorised.
        // (shm/device pages report refcount<=1, so they stay writable+shared.)
        uint8_t pte_prot = prot;
        if ((prot & kVmaProtW) && page_refcount(pa) > 1) {
            pte_prot = static_cast<uint8_t>(prot & ~static_cast<uint8_t>(kVmaProtW));
        }
        *l3e = pa | kPage | page_attrs(pte_prot);
        asm volatile("dsb ish" ::: "memory");
        asm volatile("tlbi vaae1is, %0" ::"r"(p >> 12));
        if (pte_prot & kVmaProtX) {
            make_exec_coherent(pa); // broadcast I-cache invalidate (SMP)
        }
    }
    asm volatile("dsb ish; isb" ::: "memory");
}

uint64_t pr2_user_phys(Esper *e, uint64_t va) {
    if (e == nullptr) {
        return 0;
    }
    Pr2Guard _g; // span fault-in + walk so the L3 entry can't change between them
    if (!pr2_handle_fault(e, va)) {
        return 0;
    }
    const uint64_t pe = lookup_l3(e->ttbr0, va & ~kPageMask);
    if ((pe & 0b11ULL) != kPage) {
        return 0;
    }
    return (pe & 0x0000FFFFFFFFF000ULL) | (va & kPageMask);
}

bool pr2_range_free(const Esper *e, uint64_t lo, uint64_t hi) {
    if (e == nullptr || e->mm == nullptr || hi <= lo) {
        return false;
    }
    const PersonalReality *mm = e->mm;
    for (uint32_t i = 0; i < mm->vma_count; ++i) {
        const Vma &v = mm->vmas[i];
        if (v.kind == VmaKind::Free) continue;
        if (lo < v.end && v.start < hi) return false; // overlaps a live VMA
    }
    return true;
}

bool pr2_prefault_range(Esper *e, uint64_t va, uint64_t len) {
    if (e == nullptr || len == 0) {
        return true;
    }
    Pr2Guard _g;
    const uint64_t first = va & ~kPageMask;
    const uint64_t last = (va + len - 1) & ~kPageMask;
    for (uint64_t page = first; page <= last; page += kPageSize) {
        // If the page is already mapped, ensure_l3_entry would write the same
        // value -- harmless. If not, pr2_handle_fault installs it.
        if (!pr2_handle_fault(e, page)) {
            return false;
        }
    }
    return true;
}

bool pr2_handle_fault(Esper *e, uint64_t far) {
    if (e == nullptr) {
        return false;
    }
    Pr2Guard _g;
    const uint64_t page_va = far & ~kPageMask;
    const Vma *v = find_vma(e, page_va);
    if (v == nullptr) {
        return false;
    }
    // Make sure the L1/L2/L3 chain exists, then check the L3 entry: if it's
    // already a valid page we have nothing to do (this happens when
    // pr2_prefault_range walks a buffer whose first byte already faulted in
    // a page that also covers the second byte).
    uint64_t *l3e = ensure_l3_entry(e->ttbr0, page_va);
    if (l3e == nullptr) {
        return false;
    }
    if ((*l3e & 0b11ULL) == kPage) {
        // Page already present -- this is a permission fault. Two cases:
        //  - Copy-on-write: the VMA is writable but the page is a shared (RO)
        //    CoW page (refcount > 1, left by fork). Copy it into a private page
        //    so the write doesn't disturb the other address space.
        //  - Otherwise just re-derive the entry's permission bits from the
        //    VMA's current prot (e.g. mprotect raised it), so the access retries.
        const uint64_t pa = *l3e & 0x0000FFFFFFFFF000ULL;
        const bool want_write = (v->prot & kVmaProtW) != 0;
        if (want_write && page_refcount(pa) > 1) {
            // The CoW copy is a brand-new RSS page -- charge it to the cgroup, and
            // deny (fault the process) if that would exceed memory.max.
            if (!cgroup_charge_page(e)) return false;
            const uint64_t npa = alloc_page_zeroed();
            if (npa == 0) {
                return false;
            }
            const uint8_t *src = reinterpret_cast<const uint8_t *>(teleport_high_alias(pa));
            uint8_t *dst = reinterpret_cast<uint8_t *>(teleport_high_alias(npa));
            for (uint64_t b = 0; b < kPageSize; ++b) dst[b] = src[b];
            page_unref(pa);  // drop our share of the old page
            page_ref(npa);   // own the fresh private copy
            *l3e = npa | kPage | page_attrs(v->prot);
            if (v->prot & kVmaProtX) {
                make_exec_coherent(npa); // broadcast I-cache invalidate (SMP)
            }
        } else {
            *l3e = pa | kPage | page_attrs(v->prot);
        }
        asm volatile("dsb ish" ::: "memory");
        asm volatile("tlbi vaae1is, %0" ::"r"(page_va >> 12));
        asm volatile("dsb ish; isb" ::: "memory");
        return true;
    }
    // Device-backed VMA (/dev/fb0): map straight to the framebuffer's physical
    // memory (base PA in v->file_off) -- no allocation, no refcount (page_ref/
    // unref skip this PA range). Lets EL0 draw to the screen via mmap. Attrs come
    // from the VMA prot (RW for a MAP_SHARED fb0), so there's no later write fault.
    if (v->kind == VmaKind::Device) {
        const uint64_t dev_pa = v->file_off + (page_va - v->start);
        // SECURITY (CRITICAL): a Device VMA must only ever map the registered
        // framebuffer's own physical pages. v->file_off = fb_pa + the raw user mmap
        // offset, which is unbounded -- without this guard, mmap(/dev/fb0, ..., big
        // offset/len) would install an EL0-readable/writable PTE over ARBITRARY
        // kernel RAM (page tables, kernel .text/.data) = EL0->EL1 privilege
        // escalation + kernel info leak. Reject any page outside [g_devfb_lo,
        // g_devfb_hi): fault the process instead of mapping out-of-range memory.
        if (!is_devfb_pa(dev_pa)) return false;
        *l3e = dev_pa | kPage | page_attrs(v->prot);
        asm volatile("dsb ish; isb" ::: "memory");
        return true;
    }
    // Shared memory (SysV shm / MAP_SHARED): map straight to the segment's pool
    // page (base PA in v->file_off). Real RAM, mapped writable + SHARED across
    // every attaching process + across fork -- no zero-fill (the segment keeps
    // its contents), no refcount (is_shm_pa skips it), so writes are visible to
    // all sharers. Like Device but the backing is the shm pool.
    if (v->kind == VmaKind::Shared) {
        const uint64_t shm_pa = v->file_off + (page_va - v->start);
        *l3e = shm_pa | kPage | page_attrs(v->prot);
        asm volatile("dsb ish; isb" ::: "memory");
        return true;
    }
    // File-backed MAP_SHARED: fault the page in from the shared file page cache,
    // so every mapper of this (inode, file offset) maps ONE physical page --
    // writes are mutually visible and flushed to the file on msync / last-unmap.
    // Falls through to a private demand-paged copy if the cache is exhausted
    // (still functional, just unshared for that page).
    if (v->kind == VmaKind::FileShared) {
        uint32_t fino = v->file_ino;
        if (fino == 0 && v->file_path[0] != '\0') {
            fino = pr2_fcache_key_ino(v->file_path); // ext2 inode, or tmpfs inode | high bit
            if (fino != 0) const_cast<Vma *>(v)->file_ino = fino;
        }
        const uint64_t seg_va = v->start + v->seg_pad;
        const uint64_t off_page = v->file_off + (page_va - seg_va);
        const uint64_t cpa = pr2_fcache_map(fino, v->file_path, off_page);
        if (cpa != 0) {
            *l3e = cpa | kPage | page_attrs(v->prot);
            asm volatile("dsb ish" ::: "memory");
            asm volatile("tlbi vaae1is, %0" ::"r"(page_va >> 12));
            asm volatile("dsb ish; isb" ::: "memory");
            return true;
        }
        // else: cache full -> fall through to the generic private file page below.
    }
    // cgroup v2 memory controller: charge this RSS page; if it would exceed the
    // cgroup's memory.max, deny the fault (the over-limit process faults). Non-
    // cgroup processes return immediately (one field check).
    if (!cgroup_charge_page(e)) return false;
    const uint64_t page_pa = alloc_page_zeroed();
    if (page_pa == 0) {
        return false;
    }
    // Fill the page. Anon/Stack/Brk are already zero from alloc_page_zeroed.
    // File-backed: the segment's content lives in [seg_va, seg_va + file_size)
    // where seg_va = v->start + v->seg_pad. Compute the overlap of that range
    // with this 4 KiB page and memcpy just that slice; everything else in the
    // page stays zero (the .bss tail and any pre-segment padding from
    // page-aligning v->start down).
    if ((v->kind == VmaKind::File || v->kind == VmaKind::FileShared) &&
        (v->file_src != nullptr || v->file_path[0] != '\0')) {
        const uint64_t seg_va = v->start + v->seg_pad;
        const uint64_t seg_end = seg_va + v->file_size;
        const uint64_t pg_lo = page_va;
        const uint64_t pg_hi = page_va + kPageSize;
        const uint64_t lo = pg_lo > seg_va ? pg_lo : seg_va;
        const uint64_t hi = pg_hi < seg_end ? pg_hi : seg_end;
        if (lo < hi) {
            const uint64_t dst_off = lo - pg_lo;
            const uint64_t src_off = v->file_off + (lo - seg_va);
            const uint64_t copy = hi - lo;
            auto *dst = reinterpret_cast<uint8_t *>(teleport_high_alias(page_pa));
            if (v->file_src != nullptr) {
                const uint8_t *src = v->file_src + src_off; // resident buffer (ELF segments)
                for (uint64_t i = 0; i < copy; ++i) dst[dst_off + i] = src[i];
            } else {
                // Demand-paged file mmap: read this page's slice straight from the
                // filesystem (no whole-file kernel buffer). Bytes not read stay
                // zero from alloc_page_zeroed (.bss tail / short read at EOF).
                // Read by a CACHED ext2 inode rather than re-walking file_path
                // every fault. Re-resolution races with concurrent directory
                // writes (a sibling dpkg unpack) and transiently fails -> a zero
                // page was mapped -> SIGILL. Lazily resolve the inode on the first
                // fault for this VMA (process startup, no churn) and cache it; all
                // later faults (incl. the late waitpid page, faulted mid-unpack)
                // read by inode and are immune. file_ino stays 0 for tmpfs/9p.
                uint32_t fino = v->file_ino;
                if (fino == 0 && v->file_path[0] != '\0') {
                    fino = lateran_resolve_disk_ino(v->file_path);
                    if (fino != 0) const_cast<Vma *>(v)->file_ino = fino; // cache
                }
                const int64_t nr = (fino != 0)
                    ? lateran_pread_ino(fino, src_off,
                          reinterpret_cast<char *>(dst + dst_off), static_cast<uint32_t>(copy))
                    : lateran_pread(v->file_path, src_off,
                          reinterpret_cast<char *>(dst + dst_off), static_cast<uint32_t>(copy));
                // A transient read failure (-1) must NOT leave a zero page
                // mapped: an executable page of zeros decodes to an undefined
                // instruction. The inode is normally cached at VMA creation (calm
                // state), so this only fires if BOTH that and the lazy re-resolve
                // failed. Fail the fault ONLY for executable pages (where zeros are
                // lethal); for data pages a short/zero read is harmless and failing
                // would needlessly kill the process.
                if (nr < 0 && (v->prot & kVmaProtX)) {
                    tree_diagram_free_page(page_pa);
                    return false;
                }
            }
        }
        // Executable page just written via the data side: make it coherent for
        // the instruction fetcher on every PE (broadcast -- see the helper).
        if (v->prot & kVmaProtX) {
            make_exec_coherent(page_pa);
        }
    }
    *l3e = page_pa | kPage | page_attrs(v->prot);
    page_ref(page_pa); // first mapping of this fresh page
    // Make sure the table write is visible and the stale TLB entry (if any)
    // is gone before we return to EL0.
    asm volatile("dsb ish" ::: "memory");
    asm volatile("tlbi vaae1is, %0" ::"r"(page_va >> 12));
    asm volatile("dsb ish" ::: "memory");
    asm volatile("isb");
    return true;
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

// [JVMDIAG] dump ALL of e's VMAs (capped) -- to see if a thread's VMA list is
// missing a region another thread mapped (CLONE_VM copies the list, shares the
// page tables -> divergence).
void pr2_dump_all_vmas(Esper *e) {
    namespace d = imaginary_number_district;
    if (e == nullptr || e->mm == nullptr) { d::writeln("[pr2 vmas] (no mm)"); return; }
    const PersonalReality *mm = e->mm; // the shared address-space map
    d::write("[pr2 vmas] count="); d::dec(mm->vma_count);
    d::write(" is_thread="); d::dec(static_cast<uint64_t>(e->is_thread ? 1 : 0));
    d::writeln("");
    uint32_t shown = 0;
    for (uint32_t i = 0; i < mm->vma_count && shown < 40; ++i) {
        const Vma &v = mm->vmas[i];
        if (v.kind == VmaKind::Free) continue;
        ++shown;
        d::write("  ["); d::hex(v.start); d::write(","); d::hex(v.end);
        d::write(") p="); d::dec(static_cast<uint64_t>(v.prot));
        d::write(" k="); d::dec(static_cast<uint64_t>(v.kind)); d::writeln("");
    }
}

// [JVMDIAG] dump the VMA covering `va` (prot/kind/range) -- to see whether a
// faulting write hit a VMA that is read-only by design or wrongly mapped.
void pr2_dump_vma(Esper *e, uint64_t va) {
    namespace d = imaginary_number_district;
    const Vma *v = find_vma(e, va & ~kPageMask);
    if (v == nullptr) { d::write("[pr2 vma] none for "); d::hex(va); d::writeln(""); return; }
    d::write("[pr2 vma] va="); d::hex(va);
    d::write(" start="); d::hex(v->start); d::write(" end="); d::hex(v->end);
    d::write(" prot="); d::dec(static_cast<uint64_t>(v->prot));
    d::write("(R"); d::dec((v->prot & kVmaProtR) ? 1 : 0);
    d::write("W"); d::dec((v->prot & kVmaProtW) ? 1 : 0);
    d::write("X"); d::dec((v->prot & kVmaProtX) ? 1 : 0); d::write(")");
    d::write(" kind="); d::dec(static_cast<uint64_t>(v->kind));
    d::write(" filesz="); d::hex(v->file_size); d::writeln("");
}

} // namespace index
