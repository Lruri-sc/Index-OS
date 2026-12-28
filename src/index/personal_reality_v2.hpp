#pragma once

#include <stdint.h>

#include "index/shahon.hpp" // Touched

namespace index {

struct Esper;
struct Genten;
struct PersonalReality;
struct Vma;

// PersonalReality v2: a per-process address space backed by a VMA list and a
// demand-paged page-table walker. Unlike what the programs of the native ABI have
// (personal_reality.hpp: 28 KiB of code and 16 KiB of stack at hard-coded VAs) this can
// host arbitrary Linux-style layouts -- code at 0x400000, stack at the top of the 39-bit
// window, mmap regions in between. L1 lives in a TreeDiagram-allocated physical page;
// L2/L3 tables are lazily allocated on the first fault into their region.

// Address-space (PersonalReality / mm) lifecycle -- the Index analogue of
// Linux mm_struct refcounting. reality_alloc makes a new PersonalReality
// (refs=1, nothing mapped); reality_ref bumps the sharer count when a
// clone(CLONE_VM) thread joins; reality_unref drops e's reference and, if it
// was the last, has every core forget the space and reclaims all of it
// (pr2_destroy). reality_unref also clears e->mm.
// reality_alloc returns nullptr if there is no memory for one, or no number
// (teleport.hpp).
PersonalReality *reality_alloc();
void reality_ref(PersonalReality *mm);
void reality_unref(Esper *e);
// [SkillOut] Raw-mm variant of reality_unref for a reference already STRIPPED
// from its Esper (fortis931's fatal-kill capture nulls t->mm under g_esper_lock
// so a recycled slot can't be double-freed, then releases the captured pointer
// outside the lock through this). Identical drop/destroy semantics; must be
// called with g_esper_lock NOT held (takes it itself, and the SMP off-core
// barrier may spin up to a tick waiting for a core still executing the victim).
void reality_unref_mm(PersonalReality *mm);
uint32_t reality_active_count(); // diagnostics (procfs)

// Build a fresh address space into e->mm (which the caller must have already
// reality_alloc'd): an empty L1, whose physical address goes into both mm->ttbr0
// and the e->ttbr0 fast-path cache. Returns false on out-of-physical-memory.
bool pr2_create_addr_space(Esper *e);

// [AIM] What TTBR0 holds while it is in force (teleport.hpp).
uint64_t reality_space(const PersonalReality *mm);
// A number for an address space, whoever it is for; 0: all are in use. And it is free for the next
// one: every CPU has forgotten what it knew by it (teleport_forget()).
uint32_t pr2_take_number();
void pr2_give_number(uint32_t n);
// Instructions have been written into this page: no CPU goes on with what it had there before.
void pr2_make_exec_coherent(uint64_t pa);

// ---- [MovePoint] what the memory calls do to an address space -----------------
//
// Each is one hold of the VM lock, from its first look to its last change, and
// answers 0 or an address, or a negative error number. Lengths and addresses are
// whole pages (the system calls round and check them) unless it says otherwise.

// What pr2_map is to make of the address it is given.
enum class MapHow : uint8_t {
    anywhere, // nothing
    hint,     // the place, if it is free; else anywhere
    fixed,    // the place, and what is mapped there goes
    keep,     // the place, or -EEXIST when something is mapped there
};
// Maps `len` bytes and returns where. `what` says what they are: kind, prot, flags,
// contents, and the open file (not start and end; the mapping gets references of its
// own on the object and on the file). The pages come when they are touched. All that can
// be refused is refused before anything that was mapped there goes.
int64_t pr2_map(Esper *e, uint64_t addr, uint64_t len, MapHow how, const Vma &what);
// Holes in the range are fine. -EINVAL: it reaches beyond a user's addresses.
int64_t pr2_unmap(Esper *e, uint64_t lo, uint64_t len);
// mprotect. It goes from mapping to mapping and stops where it cannot go on: at a
// hole (-ENOMEM), at a shared mapping of a file that is not open for writing
// (-EACCES). `grows_down`: from the bottom of the stack that `lo` is in.
int64_t pr2_protect(Esper *e, uint64_t lo, uint64_t hi, uint8_t prot, bool grows_down);
// mremap; `how` are its flags, checked by the caller. The pages move, not their
// contents, and memory nobody has touched yet stays that way.
int64_t pr2_remap(Esper *e, uint64_t at, uint64_t old_len, uint64_t new_len, uint32_t how, uint64_t to);
// brk (any address): where the heap ends afterwards, which is where it ended before
// if the wish cannot be fulfilled. `*refused`: that was only for want of memory (the
// program is told of no reason, so the caller has to ask).
uint64_t pr2_brk(Esper *e, uint64_t want, bool *refused = nullptr);
// madvise; the caller has checked that `advice` is one of those there are. -ENOMEM:
// there were holes, and all the rest is done.
int64_t pr2_advise(Esper *e, uint64_t lo, uint64_t hi, int advice);
// mincore: one byte per page, 1 = in memory. -ENOMEM: not all of it is mapped.
int64_t pr2_resident(Esper *e, uint64_t lo, uint64_t hi, uint8_t *out);
// Sees to it that the pages of what is mapped in the range are present, for writing
// where that is allowed and nobody else would see it; at most `most` that were not.
// Returns how far it came (hi: all of it), or -ENOMEM when there was no memory for a
// page.
int64_t pr2_populate(Esper *e, uint64_t lo, uint64_t hi, uint32_t most);
// mlock, munlock, mlockall (`now`: all there is, `future`: PersonalReality::
// lock_future), munlockall (false, 0). Nothing is ever paged out here: a lock is
// what the caller may see of it, RLIMIT_MEMLOCK, MADV_DONTNEED's refusal, and with
// pr2_populate the pages being there.
int64_t pr2_lock(Esper *e, uint64_t lo, uint64_t hi, bool on);
int64_t pr2_lock_all(Esper *e, bool now, uint8_t future);
// A copy of the mapping that holds `va` (any address); false: there is none. (Its
// object may be gone by the time the caller looks at it.)
bool pr2_mapping_at(Esper *e, uint64_t va, Vma *out);
// msync: what was stored through shared mappings of files in [lo, hi) is written to
// them (`write`); `invalidate`: -EBUSY for what is locked. -ENOMEM: there were holes,
// and all the rest is done. A file that cannot be written ends it at once. `keep`: the call
// comes back when the disk has it (Esper::keeps).
int64_t pr2_msync(Esper *e, uint64_t lo, uint64_t hi, bool write, bool invalidate, bool keep);

// The address space of `e`, a new one, runs `program` from now on; it was opened as `open`, unless it
// is one of those in the kernel (PersonalReality::program and ::exe).
void pr2_set_program(Esper *e, Shahon *program, Genten *open);
// Where the memory of /dev/fb0 is: that much of the kernel's own may be mapped, and no
// more. Called once by ramfb.
void pr2_set_devfb_range(uint64_t pa, uint64_t size);

// System V shared memory (exterior.hpp).
int64_t pr2_shm_unmap(Esper *e, uint64_t at); // shmdt(at): 0, or -EINVAL when no segment was attached there

// ---- pages that address spaces have in their tables ----------------------------
// One for `e` to have, charged to its cgroup, with one reference. What it holds is
// what it held before. 0: there is no memory left, or none for this cgroup.
// (Without an `e` nobody pays.)
uint64_t new_user_page(const Esper *e);
void page_ref(uint64_t pa);
void page_unref(uint64_t pa); // the last one frees it
uint32_t page_refcount(uint64_t pa);
// What becomes of pages [from, to) of `o` wherever they are mapped. No CPU uses the old
// entries any more when this returns.
enum class Recall : uint8_t {
    notice, // the next store to them is to be noticed (make_present)
    pages,  // they are taken away
    idle,   // likewise, but not from a mapping that is locked, nor from under a system call (g_in_use)
    all,    // and with them the copies that private mappings have made of them
};
void pr2_recall(const Shahon *o, uint64_t from, uint64_t to, Recall what);

// ---- what an access finds --------------------------------------------------------
// An access from user mode at `far` that the CPU could not carry out (access: 0 read,
// 1 write, 2 execute), or one the kernel made on behalf of `e` while serving it.
//   present    it can be made now: try again
//   unmapped   nothing is mapped there (SIGSEGV, SEGV_MAPERR)
//   forbidden  the mapping does not allow it (SIGSEGV, SEGV_ACCERR)
//   beyond     the object behind the mapping ends before it (SIGBUS)
//   refused    there is no memory for it
// It may wait for the file system. Kernel code that is in the middle of something
// with the file system's lock or the VM lock gets `refused` for a page that would
// have to be read from a file: its access fails.
// *idle: the page was there and could be used so, nothing was changed.
Touched pr2_handle_fault(Esper *e, uint64_t far, int access, bool *idle = nullptr);
// For a system call about to read (write = false) or store into (write = true)
// [va, va+len): every byte must lie in a mapping the caller itself may read /
// write, and the pages are brought in (copy-on-write broken). False = EFAULT.
bool pr2_prepare_user_range(Esper *e, uint64_t va, uint64_t len, bool write);
// The same for whoever can do with less: how many bytes from `va` on are there like that.
uint64_t pr2_prepare_user_prefix(Esper *e, uint64_t va, uint64_t len, bool write);
// Zeros in [va, va+len), whatever the mapping allows the process itself (exec()).
bool pr2_clear_user(Esper *e, uint64_t va, uint64_t len);

// Record which address space (mm) this CPU's TTBR0 is loaded with right now.
// load_ctx calls it on every context switch; leave_user clears it (nullptr).
// reality_unref's teardown spins on these so it never frees page tables a
// sibling thread is still executing on another core (SMP mm use-after-free).
void pr2_note_active_mm(PersonalReality *mm);

// The VM lock for a caller outside personal_reality_v2.cpp that needs several of
// these under one hold, or a look at the list of mappings. Re-entrant with every
// pr2_* call. g_esper_lock and the file system's lock come BEFORE it: take
// descriptor leases first, and let them go after it; no call of the file system, and
// none that may need a page of a file, while it is held.
bool pr2_enter();
void pr2_leave(bool entered); // and pr2_settle()
bool pr2_held();              // does this CPU have it?
// What had to wait for the end of a hold: open files that went with their last mapping, and the
// copies of files that nobody maps any more (shahon_settle). While this CPU has one of the
// three locks that come first it does nothing, and whoever comes next finds it.
void pr2_settle();
struct Pr2Section {
    const bool entered = pr2_enter();
    Pr2Section() = default;
    ~Pr2Section() { pr2_leave(entered); }
    Pr2Section(const Pr2Section &) = delete;
    Pr2Section &operator=(const Pr2Section &) = delete;
};

// Copy `n` bytes from a kernel buffer into the Esper's user VA `va`, writing
// through each page's physical (high-half) alias so it works regardless of
// which TTBR0 is currently loaded. Linux pages are faulted through their VMAs
// and CoW-broken; Index-ABI pages are validated against the fixed V1 code/stack
// layout (whose fork is an eager copy). Returns false for any invalid page.
bool pr2_write_user(Esper *e, uint64_t va, const void *src, uint64_t n);

// Ordinary syscall copyout: require writable user VMAs for the whole range.
// Unlike ptrace's pr2_write_user this must never write through a read-only
// mapping. The whole range is looked at before the first byte is stored.
bool pr2_copy_to_user(Esper *e, uint64_t va, const void *src, uint64_t n);

// True when every byte of [va, va+n) lies in a mapping the process itself may
// write (the test pr2_copy_to_user applies before it writes). Lets a caller
// tell "this memory cannot take the data at all" from a write that merely
// failed to fault a page in.
bool pr2_user_range_writable(Esper *e, uint64_t va, uint64_t n);

// Read n bytes from e's user address space into kernel dst (mirror of
// pr2_write_user; used by ptrace PEEK to read a tracee's memory). False if any
// byte is unmapped.
bool pr2_read_user(Esper *e, uint64_t va, void *dst, uint64_t n);
bool pr2_copy_from_user(Esper *e, uint64_t va, void *dst, uint64_t n);
// The aligned word at `va`, which the process itself may write, becomes `to` if it is *is; in one step, whoever else
// writes there. 1: so it is. 0: it was something else, and that is in *is. -1: it cannot be written.
int pr2_swap_word(Esper *e, uint64_t va, uint32_t *is, uint32_t to);

// Resolve a user VA to its backing physical address (faulting the page in),
// or 0 if it isn't in any VMA.
uint64_t pr2_user_phys(Esper *e, uint64_t va);

// True when `va` lies in memory that several address spaces genuinely share:
// MAP_SHARED / SysV shm, a shared file mapping, or a device range. Everything
// else is private to its address space -- also while a fork has it mapped
// copy-on-write in two of them for a moment. Decides the futex key: what is mapped there
// (nullptr: a device), and which byte of it. (Not the page: a file's may be given back,
// and be another one the next time.)
bool pr2_user_shared(Esper *e, uint64_t va, const void **object, uint64_t *at);
// The running system call is over, or a new one begins: nothing has to stay where it is for it any more
// (pr2_prepare_user_range()).
void pr2_call_over();

// Tear down an address space (PersonalReality), returning every physical page
// to TreeDiagram: each leaf data page is page_unref'd (freed when its last
// sharer drops, so CoW-shared pages stay alive for the other process) and every
// page-table page (L1/L2/L3) is freed. Sets mm->ttbr0 = 0. Idempotent. Normally reached via
// reality_unref when the last sharer drops; callers must ensure no other Esper
// still references this PersonalReality.
void pr2_destroy(PersonalReality *mm);

// fork() for a VMA-backed Linux Esper: reality_alloc a brand-new PersonalReality
// for `child` that is an independent copy of `parent`'s. Copies the VMA list,
// brk/mmap bookkeeping, and every currently-mapped page into fresh child pages
// (so parent and child never share writable memory); unmapped file/anon pages
// fault in independently on first touch. The caller copies sig/elf bookkeeping
// and the saved EL0 context separately. Returns false when there is no memory for it.
bool pr2_fork(Esper *parent, Esper *child);

// [WD] Diagnostic: walk `l1_pa` (an Esper's ttbr0) for `va` and print the
// L1/L2/L3 descriptors. PA-bounds-checked so a corrupted descriptor cannot make
// the dumper itself fault. Called from the fatal EL0 fault path.
void pr2_dump_walk(uint64_t l1_pa, uint64_t va);

// [JVMDIAG] dump the VMA (prot/kind/range) covering `va`, for diagnosing a
// write fault that loops (is the VMA read-only by design or wrongly mapped?).
struct Esper;
void pr2_dump_vma(Esper *e, uint64_t va);

// How many mappings an address space may have: /proc/sys/vm/max_map_count, 65530 in the beginning.
uint32_t pr2_most_maps(const uint32_t *set = nullptr);

// ---- for /proc: what is in somebody's memory. `mm` is held by the caller. -----------
// Pages by what they are, and by who else has them.
struct PagesSeen {
    uint64_t anonymous = 0;  // its own
    uint64_t of_files = 0;   // a file's on a disk
    uint64_t of_memory = 0;  // a tmpfs file's, or of memory shared without a file
    uint64_t shared_clean = 0, shared_dirty = 0, private_clean = 0, private_dirty = 0;
    uint64_t share = 0;      // bytes, each page divided by the number of those who have it
    uint64_t tables = 0;     // PersonalReality::tables
};
// Adds what is there of `v`, one of its mappings, in [from, to). The VM lock is held.
void pr2_see(const PersonalReality *mm, const Vma &v, uint64_t from, uint64_t to, PagesSeen &seen);
// Copies the bytes from `va` on into the kernel's memory, up to the first page that is not
// there: how many. Takes the VM lock.
uint64_t pr2_peek(const PersonalReality *mm, uint64_t va, void *to, uint64_t n);

} // namespace index
