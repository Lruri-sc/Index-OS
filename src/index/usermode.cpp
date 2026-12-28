#include <stdint.h>

#include "arch/aarch64/cpu.hpp"
#include "drivers/misaka_mail.hpp"
#include "drivers/othinus.hpp"
#include "index/exterior.hpp"
#include "index/frenda.hpp"
#include "index/item.hpp"
#include "index/kazakiri.hpp"
#include "index/aiwass.hpp"
#include "index/anti_skill.hpp"
#include "index/artificial_heaven.hpp"
#include "index/antenna.hpp"
#include "index/goalkeeper.hpp"
#include "index/event_queue.hpp"
#include "index/imaginary_number_channel.hpp"
#include "index/sister_relay.hpp"
#include "index/bookshelf.hpp"
#include "index/book_of_the_law.hpp"
#include "index/capacity_down.hpp"
#include "index/cgroup.hpp"
#include "index/collar.hpp"
#include "index/dark_matter.hpp"
#include "index/esper.hpp"
#include "index/fortis931.hpp"
#include "index/grimoire_fs.hpp"
#include "index/hound_dog.hpp"
#include "index/imaginary_number_district.hpp"
#include "index/last_order.hpp"
#include "index/ledger.hpp"
#include "index/lateran.hpp"
#include "index/linux_abi.hpp"
#include "index/metamorphose.hpp"
#include "index/pilgrimage.hpp"
#include "index/procfs.hpp"
#include "index/shorthand.hpp"
#include "index/walking_church.hpp"
#include "index/misaka_network.hpp"
#include "index/orsola.hpp"
#include "index/perfect_memory.hpp"
#include "index/personal_reality.hpp"
#include "index/personal_reality_v2.hpp"
#include "index/shahon.hpp"
#include "index/teleport.hpp"
#include "index/usermode.hpp"
#include "index/jikanwari.hpp"
#include "index/windowless.hpp"

// Provided by user_switch.S.
// (enter_space() first, for this one as for the next.)
extern "C" void enter_user(uint64_t entry, uint64_t user_sp);
extern "C" [[noreturn]] void leave_user();
// Sibling of enter_user: rather than starting fresh, resume a previously-saved
// EL0 context. Caller MUST enter_space(e) before calling. Used by
// run_espers's loop to bring back a parked or preempted Esper after WFI /
// leave_user.
//
// NOT marked [[noreturn]] even though the asm eret never falls through: the
// effective return path is leave_user (called later from an EL0 syscall
// handler), which `ret`s to the LR saved by the asm's prologue stp -- i.e.,
// the instruction AFTER the bl in run_espers. If we mark this [[noreturn]],
// the compiler emits no continuation code and the "instruction after bl"
// ends up being the START of whatever function the linker placed next --
// e.g., run_user_fault, which then runs unexpectedly. Leaving this NOT
// noreturn forces the compiler to emit real loop continuation code at LR+0.
extern "C" void resume_user_eret(
    uint64_t *regs_ptr, uint64_t sp_el0, uint64_t elr,
    uint64_t spsr, uint64_t tpidr);

// FP/SIMD (NEON) save/restore for the EL0 context (user_switch.S). The kernel
// never uses FP (-mgeneral-regs-only), so these only need to run when switching
// between EL0 Espers -- saving the outgoing thread's q0..q31/FPSR/FPCR and
// restoring the incoming thread's -- so a thread preempted mid-NEON (OpenSSL
// crypto during the SSH KEX) doesn't resume with another thread's vectors.
extern "C" void fpsimd_save(void *area);
extern "C" void fpsimd_restore(const void *area);

// Embedded user entry points (in .user_text, EL0-executable via TTBR1).
extern "C" void user_entry();
extern "C" void user_fault_entry();

// Stack for the embedded users (high VA, EL0 RW via the kernel mapping).
extern "C" char __user_stack_end[];

namespace index {

uint32_t g_randomizes = 2;

int futex_wake_user(Esper *e, uint64_t uaddr, int count); // defined with linux_futex
void leaves_locks(Esper &t);                              // the robust ones

static int64_t size_of(const char *path); // of a file on /host or in the kernel itself; -1: there is none

namespace {

// Syscall numbers (x8).
constexpr uint64_t kSysPutc = 1;
constexpr uint64_t kSysGetpid = 2;
constexpr uint64_t kSysExit = 3;
constexpr uint64_t kSysYield = 4;
constexpr uint64_t kSysFork = 5;
constexpr uint64_t kSysExec = 6;
constexpr uint64_t kSysWait = 7;
constexpr uint64_t kSysWrite = 8;
constexpr uint64_t kSysRead = 9;
constexpr uint64_t kSysOpen = 10;
constexpr uint64_t kSysClose = 11;
constexpr uint64_t kSysPipe = 12;
constexpr uint64_t kSysDup = 13;
constexpr uint64_t kSysDup2 = 14;
constexpr uint64_t kSysKill = 15;

constexpr uint32_t kEsrEcShift = 26;
constexpr uint32_t kEcSvc64 = 0x15;
constexpr uint32_t kEcInstrAbortLowerEl = 0x20;
constexpr uint32_t kEcDataAbortLowerEl = 0x24;
constexpr uint32_t kEcSoftStepLowerEl = 0x32; // ptrace single-step debug exception
constexpr uint32_t kEcWfx = 0x01;              // WFI (WFE is allowed: teleport.cpp)
constexpr uint32_t kEcBrk = 0x3c;

constexpr uint64_t kSpsrEl0 = 0x340; // EL0t, IRQ enabled (preemptible), F/A/D masked

// IRQ-frame offsets (irq_entry): x0..x30 at [0..30], ELR at [32], SPSR at [33].
constexpr uint32_t kFrameElr = 32;
constexpr uint32_t kFrameSpsr = 33;

uint64_t g_last_user_el = 99;

// [Uaccess] Per-CPU shadow of ELR_EL1/SPSR_EL1 as the kernel last set them for
// the return to EL0 (see usermode.hpp).
constexpr uint32_t kUserRetCpus = 8;
uint64_t g_user_ret_elr[kUserRetCpus] = {};
uint64_t g_user_ret_spsr[kUserRetCpus] = {};

// Puts the address space of `e` in force on this core ([AIM], teleport.hpp). A Linux
// program that has lost its own gets nobody's: whatever it touches is not there.
void enter_space(const Esper *e) {
    if (e->mm != nullptr) teleport_enter(reality_space(e->mm));
    else if (e->abi == Abi::Linux) teleport_enter(teleport_nobody());
    else teleport_enter(teleport_space(e->ttbr0, e->space));
}

// --- ELF64 (AArch64) parser: lay a PIE program out into a flat image ---

uint16_t rd16(const uint8_t *p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t rd32(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t rd64(const uint8_t *p) {
    return static_cast<uint64_t>(rd32(p)) | (static_cast<uint64_t>(rd32(p + 4)) << 32);
}

// Parse a PIE ELF, copy its PT_LOAD segments into `img` (at their vaddrs), and
// report the in-memory span. Returns the entry offset (e_entry) or 0 on error.
uint64_t build_image(const uint8_t *file, int64_t len, uint8_t *img, uint64_t cap,
                     uint64_t *span) {
    namespace district = imaginary_number_district;
    if (len < 64 || file[0] != 0x7f || file[1] != 'E' || file[2] != 'L' || file[3] != 'F') {
        district::writeln("exec: not an ELF file.");
        return 0;
    }
    const uint16_t e_type = rd16(file + 16);
    if (file[4] != 2 || rd16(file + 18) != 183 /*EM_AARCH64*/ ||
        (e_type != 3 /*ET_DYN*/ && e_type != 2 /*ET_EXEC*/)) {
        district::writeln("exec: not an AArch64 ET_EXEC/ET_DYN executable.");
        return 0;
    }
    const uint64_t e_entry = rd64(file + 24);
    const uint64_t e_phoff = rd64(file + 32);
    const uint16_t e_phentsize = rd16(file + 54);
    const uint16_t e_phnum = rd16(file + 56);

    // Bound the program-header table against the file: a crafted ELF can set
    // e_phoff/e_phnum/e_phentsize so that `file + e_phoff + i*e_phentsize` reads
    // past the mapped file buffer (OOB read of adjacent kernel memory). All
    // arithmetic is done as no-wrap subtractions.
    const uint64_t ulen = static_cast<uint64_t>(len);
    if (e_phentsize < 56 || e_phnum == 0 || e_phoff > ulen ||
        static_cast<uint64_t>(e_phnum) * e_phentsize > ulen - e_phoff) {
        district::writeln("exec: bad phdr table.");
        return 0;
    }

    uint64_t max_end = 0;
    for (uint16_t i = 0; i < e_phnum; ++i) {
        const uint8_t *ph = file + e_phoff + static_cast<uint64_t>(i) * e_phentsize;
        if (rd32(ph) != 1) {
            continue;
        }
        const uint64_t vaddr = rd64(ph + 16);
        const uint64_t memsz = rd64(ph + 40);
        // Reject an overflowing vaddr+memsz (would wrap `end` small and let the
        // copy below write past the image) and anything beyond the image cap.
        if (vaddr > cap || memsz > cap - vaddr) {
            district::writeln("exec: image too large.");
            return 0;
        }
        const uint64_t end = vaddr + memsz;
        if (end > max_end) {
            max_end = end;
        }
    }
    if (max_end == 0 || max_end > cap) {
        district::writeln("exec: image too large.");
        return 0;
    }
    for (uint64_t b = 0; b < max_end; ++b) {
        img[b] = 0;
    }
    for (uint16_t i = 0; i < e_phnum; ++i) {
        const uint8_t *ph = file + e_phoff + static_cast<uint64_t>(i) * e_phentsize;
        if (rd32(ph) != 1) {
            continue;
        }
        const uint64_t off = rd64(ph + 8);
        const uint64_t vaddr = rd64(ph + 16);
        const uint64_t filesz = rd64(ph + 32);
        // Source bound (no-wrap): the copy reads file[off .. off+filesz).
        // Dest bound (no-wrap): it writes img[vaddr .. vaddr+filesz) into the
        // `cap`-byte image. Both were previously unchecked/wrap-prone -> a
        // filesz>memsz or wild p_offset segment overran the kernel-heap image.
        if (off > ulen || filesz > ulen - off ||
            vaddr > cap || filesz > cap - vaddr) {
            district::writeln("exec: bad segment.");
            return 0;
        }
        for (uint64_t b = 0; b < filesz; ++b) {
            img[vaddr + b] = file[off + b];
        }
    }
    *span = max_end;
    return e_entry;
}

// Copy a NUL-terminated string (from user or kernel memory) into a bounded
// kernel buffer. The user's address space is the live TTBR0 during a syscall and
// EL0 pages are RW at EL1, so reading a user pointer here is a direct load.
void copy_str(char *dst, const char *src, uint32_t cap) {
    uint32_t i = 0;
    if (src != nullptr) {
        for (; i + 1 < cap && src[i]; ++i) {
            dst[i] = src[i];
        }
    }
    dst[i] = 0;
}

// Bytes [off, off + n) of the file that is called so: Lateran's, or one that is in the kernel itself. How many there
// were; -1: there is none.
int64_t read_named_file(const char *name, uint64_t off, char *to, uint32_t n) {
    if (lateran_mounted()) {
        const int64_t got = lateran_pread(name, off, to, n);
        if (got >= 0) return got;
    }
    const BookshelfFile *const f = bookshelf_find(name);
    if (f == nullptr || f->data == nullptr) return -1;
    if (off >= f->size) return 0;
    if (n > f->size - off) n = static_cast<uint32_t>(f->size - off);
    __builtin_memcpy(to, f->data + off, n);
    return n;
}

// The path of a file that has no handle: it is in /proc or on /host, or in the kernel itself.
// (`room`: kLateranPath bytes.)
const char *fd_text(const Genten &f, char *room) {
    if (!f.place.layered && !f.place.numbered()) return f.place.text;
    LateranSection section;
    LateranEntry st;
    int overlay = -1;
    if (!place_look(f.place, &st, room, &overlay)) room[0] = 0;
    return room;
}

// Load PIE ELF `name` into Esper slot `slot`'s address space, (re)building it.
// Linux ABI ELF base address. PIE binaries have small p_vaddr (often 0) so
// we add this offset to every VA, putting the program well above the NULL
// trap and inside L1 entry 0 (0..1 GiB). The Linux toolchain's default
// static-linked layout also lives here, so heuristics catch it.
constexpr uint64_t kLinuxElfBase = 0x400000;
// User stack for Linux ABI Espers, just under the top of the 39-bit TTBR0 window.
// It begins with this much and grows downwards when it is used, up to
// RLIMIT_STACK (vma_touched in personal_reality_v2.cpp).
constexpr uint64_t kLinuxStackTop = 0x7FFFFFC000ULL;
constexpr uint64_t kLinuxStackSize = 0x100000; // 1 MiB
// mmap region: anonymous mappings bump up from here (well clear of the program
// and the heap, below the stack). 0x10_0000_0000 = 64 GiB.
constexpr uint64_t kLinuxMmapBase = 0x1000000000ULL;
// Dynamic-linker load base: where the PT_INTERP interpreter (ld-musl) is
// mapped. Clear of the program (~0x400000), the mmap region (64 GiB) and the
// stack (~512 GiB). 0x50_0000_0000 = 320 GiB.
// A program that names no linker and may lie anywhere goes there, too: it may be the linker
// itself, started by hand, and what that one loads may have an address of its own (0x400000
// or 0x1000000), which has to be free. The heap of such a program begins at 32 GiB, between
// those addresses and the mappings (Linux load_elf_binary()).
constexpr uint64_t kLinuxInterpBase = 0x5000000000ULL;
constexpr uint64_t kLinuxLoneHeap = 0x800000000ULL;

// The program execve() starts: the FILE, opened as open(2) would, from the first question about
// it on. (It used to be looked up by its path once for what is in it and once more for its mode
// bits, so a rename in between gave the set-user-ID bit of one file to the contents of another.)
// What is mapped of it holds the open file as well, and so does the address space, for
// /proc/<pid>/exe: who watches it hears of IN_CLOSE_NOWRITE when the last of them has gone.
struct Program {
    Genten *open = nullptr;   // with a reference; nullptr: one of those in the kernel itself
    LateranEntry meta = {};
    bool readable = true;     // for the one who starts it
    bool set_ids = false;     // its set-user-ID and set-group-ID bits count
    char path[kLateranPath];  // where Lateran has it

    Program() { path[0] = 0; }
    Program(const Program &) = delete;
    Program &operator=(const Program &) = delete;
    ~Program() { close(); }
    void close() { // (with no lock held)
        genten_drop(open);
        open = nullptr;
        path[0] = 0;
    }
    // The thing itself; none on a file system that has no such thing, nor of what is built in.
    LateranHandle file() const { return open != nullptr ? open->file : LateranHandle(); }
    const char *name() const { return open != nullptr ? open->place.text : path; }
};

// May `v` run the file that lies at `at`, and out->meta is what is known of it (Linux
// do_open_execat())? It has to be a regular one with an x bit for them, on a mount that programs
// are run from. Then it is opened, outside of `section`. 0 or the errno.
int64_t program_there(const Visitor &v, const Place &at, const LateranHandle &file, LateranSection &section, Program *out) {
    const LateranEntry &st = out->meta;
    const uint32_t mounted = mount_of(at.mount).flags;
    if (procfs_path(out->path) || (mounted & kMountNoExec) != 0 || st.is_dir) return -13; // -EACCES
    if (st.mode != 0 && ((st.mode & 0170000u) != 0100000u || !church_may(v, st, kMayExec))) return -13;
    out->readable = church_may(v, st, kMayRead);
    out->set_ids = (mounted & kMountNoSuid) == 0;
    Genten what;
    what.kind = FdKind::file;
    what.place = at;
    if (file.fs != 0 && lateran_handle_dup(file)) what.file = file;
    mount_use(at.mount, false, true);
    genten_opened(what, 0);
    section.leave();
    int64_t no = 0;
    out->open = genten_open(what, &no);
    if (out->open != nullptr) kazakiri_through(*out->open, IN_OPEN);
    return no;
}
// It is the file behind a descriptor.
int64_t program_of(const Esper *e, const Genten &f, LateranSection &section, Program *out) {
    if (f.kind != FdKind::file || f.is_dir || linux_file_in_proc(f)) return -13;
    if (f.file.fs == 0) {
        char room[kLateranPath];
        copy_str(out->path, fd_text(f, room), sizeof(out->path));
        if (!lateran_stat(out->path, &out->meta)) return -2;
        e = nullptr; // (what has no owner here is everybody's)
    } else {
        if (!lateran_handle_stat(f.file, &out->meta)) return -2;
        (void)lateran_anchor(out->path, f.file);
    }
    return program_there(visitor(e), f.place, f.file, section, out);
}
// What `way` leads to; every directory on it asks for an x bit too.
int64_t program_open(Esper *e, Route &way, Program *out, Last how = Last::follow) {
    Behind behind;
    Found found;
    LateranSection section;
    if (const int64_t no = walk_to(e, section, way, how, &found, nullptr, &behind); no != 0) return no;
    if (behind.any()) return program_of(e, behind.f(), section, out); // /dev/fd/<N>, if that has no file
    copy_str(out->path, found.abs, sizeof(out->path));
    if (!found.there) return -2;
    if ((found.st.mode & 0170000u) == 0120000u) return -40; // -ELOOP: execveat(AT_SYMLINK_NOFOLLOW)
    out->meta = found.st;
    return program_there(visitor(e), found.place, found.st.handle, section, out);
}

// ---- an ELF file, as exec() looks at it ----------------------------------------
// What its headers say, and the object (shahon.hpp) that its segments are mapped
// from. No program is ever read as a whole: a page of it comes when it is touched,
// and all who run it have the same one.
struct ElfFile {
    Shahon *object = nullptr; // with a reference
    uint8_t *phdrs = nullptr; // phnum of them
    uint64_t entry = 0, phoff = 0;
    uint16_t type = 0, phnum = 0, phentsize = 0;
    uint8_t osabi = 0;

    ElfFile() = default;
    ElfFile(const ElfFile &) = delete;
    ElfFile &operator=(const ElfFile &) = delete;
    ~ElfFile() {
        dark_matter_free(phdrs);
        if (object != nullptr) __atomic_fetch_sub(&object->running, 1, __ATOMIC_ACQ_REL);
        shahon_drop(object);
        shahon_settle();
    }
    const uint8_t *phdr(uint16_t i) const { return phdrs + static_cast<uint64_t>(i) * phentsize; }
};
constexpr uint32_t kPtLoad = 1, kPtInterp = 3;

// 0, or the error number that exec() is to answer with. (Whether `e` may run it:
// program_open.)
int64_t elf_open(const Esper *e, const Program &p, ElfFile &f) {
    int64_t missing = -12;
    f.object = p.file().fs != 0 ? shahon_of(p.file()) : file_snapshot(e, p.path, &missing);
    if (f.object == nullptr) return missing;
    // From here on it counts as a program that is being run, which nobody opens for
    // writing any more (install_file_fd). Whoever has it open for that already is not
    // done with it: ETXTBSY. In this order, so that two who do the one and the other at
    // the same moment do not both go ahead, and before anything of it is read.
    __atomic_fetch_add(&f.object->running, 1, __ATOMIC_ACQ_REL);
    if (lateran_handle_writers(f.object->file)) return -26;

    const auto error = [](Touched t) -> int64_t { return t == Touched::refused ? -12 : -8; };
    uint8_t head[64];
    Touched got = shahon_peek(e, f.object, 0, head, sizeof(head));
    if (got != Touched::present) return error(got);
    if (p.open != nullptr) kazakiri_through(*p.open, IN_ACCESS);
    // An ELF file of 64 bits, little endian, for AArch64; a program or a library.
    if (rd32(head) != 0x464C457Fu || head[4] != 2 || head[5] != 1 || rd16(head + 18) != 183) return -8;
    f.osabi = head[7];
    f.type = rd16(head + 16);
    f.entry = rd64(head + 24);
    f.phoff = rd64(head + 32);
    f.phentsize = rd16(head + 54);
    f.phnum = rd16(head + 56);
    if (f.type != 2 /*ET_EXEC*/ && f.type != 3 /*ET_DYN*/) return -8;
    const uint64_t bytes = static_cast<uint64_t>(f.phnum) * f.phentsize;
    if (f.phentsize < 56 || bytes == 0 || bytes > 65536 || f.phoff > ~bytes) return -8;
    f.phdrs = static_cast<uint8_t *>(dark_matter_alloc(bytes));
    if (f.phdrs == nullptr) return -12;
    got = shahon_peek(e, f.object, f.phoff, f.phdrs, bytes);
    return got == Touched::present ? 0 : error(got);
}

// Which system calls a program of the kernel's own speaks. Linux programs name a dynamic linker,
// carry the OS/ABI byte of Linux, or have fixed addresses; what is left are the native ones.
Abi sniff_abi(const ElfFile &f) {
    for (uint16_t i = 0; i < f.phnum; ++i)
        if (rd32(f.phdr(i)) == kPtInterp) return Abi::Linux;
    return f.osabi == 3 /*ELFOSABI_LINUX*/ || f.type == 2 /*ET_EXEC*/ || f.entry >= 0x400000 ? Abi::Linux : Abi::Index;
}

// Address-space refcounting now lives in PersonalReality (personal_reality_v2):
// reality_alloc / reality_ref / reality_unref replace the old as_ref/as_unref +
// g_as_refs table. The refcount is PersonalReality::refs; the page tables are
// reclaimed (pr2_destroy) when the last sharer drops, and reality_unref does the
// same switch-to-kernel-TTBR0 SMP use-after-free guard as_unref used to (a
// secondary core may still be fetching kernel code through this CPU's TTBR0 when
// the space is freed -- mirror Linux switching to init_mm before mmdrop).

// Translate an ELF p_flags (PF_R=4, PF_W=2, PF_X=1) into our Vma prot bits.
uint8_t elf_prot_to_vma_prot(uint32_t pflags) {
    uint8_t prot = 0;
    if (pflags & 4) prot |= kVmaProtR;
    if (pflags & 2) prot |= kVmaProtW | kVmaProtR; // as mmap: write and execute
    if (pflags & 1) prot |= kVmaProtX | kVmaProtR; // imply read
    return prot;
}

// Where a file's segments have come to lie.
struct Loaded {
    uint64_t end = 0;   // of the highest one; 0: there is none
    uint64_t phdrs = 0; // the program headers, 0 if they are not among them
    // As Linux has it: code is what can be run, and data begins with the highest one (PersonalReality).
    uint64_t code_start = ~uint64_t(0), code_end = 0, data_start = 0, data_end = 0;
};

// Maps every PT_LOAD of `f`, which was opened as `file`, into the address space of `e`, moved by
// `load_base` (0 for addresses that are fixed). 0 or an error number.
//
// All numbers in an ELF file are the word of whoever wrote it: nothing is mapped
// outside of the user's part of the address space, and what is behind a mapping is
// the file and never the kernel's memory.
int64_t map_elf_loads(Esper *e, const ElfFile &f, Genten *file, uint64_t load_base, Loaded *out) {
    constexpr uint64_t kUserCeiling = 0x8000000000ULL, kInPage = 0xFFF;
    *out = {};
    for (uint16_t i = 0; i < f.phnum; ++i) {
        const uint8_t *ph = f.phdr(i);
        if (rd32(ph) != kPtLoad) continue;
        const uint64_t offset = rd64(ph + 8), vaddr = rd64(ph + 16), filesz = rd64(ph + 32), memsz = rd64(ph + 40);
        if (memsz == 0) continue;
        const uint64_t start = load_base + vaddr;
        if (vaddr >= kUserCeiling || start >= kUserCeiling || memsz > kUserCeiling - start || filesz > memsz) return -8;
        // Whole pages are mapped: the first one begins with what the file has before
        // the segment, as with any mapping of a file.
        const uint64_t before = start & kInPage, data_end = start + filesz, end = start + memsz;
        if (filesz != 0 && ((offset & kInPage) != before || offset + filesz < offset)) return -8;
        const uint64_t pages_end = filesz == 0 ? start - before : (data_end + kInPage) & ~kInPage;
        Vma segment;
        segment.prot = elf_prot_to_vma_prot(rd32(ph + 4));
        if (filesz != 0) {
            segment.kind = VmaKind::File;
            segment.object = f.object;
            segment.file = file;
            segment.file_off = offset - before;
            const int64_t mapped = pr2_map(e, start - before, pages_end - (start - before), MapHow::fixed, segment);
            if (mapped < 0) return mapped == -12 ? -12 : -8;
            // .bss begins where the data ends, in the middle of a page.
            if (memsz > filesz && data_end < pages_end && !pr2_clear_user(e, data_end, pages_end - data_end)) return -12;
        }
        if (end > pages_end) {
            segment.kind = VmaKind::Anon;
            segment.object = nullptr;
            segment.file = nullptr;
            segment.file_off = 0;
            const int64_t mapped = pr2_map(e, pages_end, (end - pages_end + kInPage) & ~kInPage, MapHow::fixed, segment);
            if (mapped < 0) return mapped == -12 ? -12 : -8;
        }
        if (end > out->end) out->end = end;
        if (f.phoff >= offset && f.phoff - offset < filesz) out->phdrs = start + (f.phoff - offset);
        if ((rd32(ph + 4) & 1u) != 0) {
            if (start < out->code_start) out->code_start = start;
            if (data_end > out->code_end) out->code_end = data_end;
        }
        if (start > out->data_start) out->data_start = start;
        if (data_end > out->data_end) out->data_end = data_end;
    }
    return 0;
}

// The path of the dynamic linker that `f` wants to be started by: 1, or 0 if it
// wants none, or an error number.
int64_t elf_interp_path(const Esper *e, const ElfFile &f, char *out, uint32_t cap) {
    for (uint16_t i = 0; i < f.phnum; ++i) {
        const uint8_t *ph = f.phdr(i);
        if (rd32(ph) != kPtInterp) continue;
        const uint64_t size = rd64(ph + 32); // with the zero at its end
        if (size < 2 || size > cap) return -8;
        const Touched got = shahon_peek(e, f.object, rd64(ph + 8), out, size);
        if (got == Touched::refused) return -12;
        return got == Touched::present && out[size - 1] == '\0' ? 1 : -8;
    }
    return 0;
}

// The page with the code that a signal handler returns through. AArch64 programs may
// leave sa_restorer out (glibc does; the field then means nothing): the kernel has to
// have something for them. Every process maps the same page, and none can write to
// it. This is not an ELF vDSO/AT_SYSINFO_EHDR.
Shahon *sigreturn_page(const Esper *e) {
    static Shahon *page = nullptr;
    static const uint32_t code[] = {0xd2801168, 0xd4000001}; // mov x8,#139; svc #0
    Shahon *o = __atomic_load_n(&page, __ATOMIC_ACQUIRE);
    if (o != nullptr) return o;
    o = shahon_image(e, code, sizeof(code));
    Shahon *first = nullptr;
    if (o == nullptr || __atomic_compare_exchange_n(&page, &first, o, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return o;
    shahon_drop(o); // another CPU has made one in the meantime
    return first;
}

int64_t program_read(const Program &p, char *to, uint32_t cap) {
    if (p.file().fs == 0) return read_named_file(p.path, 0, to, cap);
    uint32_t done = 0;
    while (done < cap) {
        const int64_t n = lateran_handle_pread(p.file(), done, to + done, cap - done);
        if (n < 0 && done == 0) return -5; // -EIO
        if (n <= 0) break;
        done += static_cast<uint32_t>(n);
    }
    if (done != 0) kazakiri_through(*p.open, IN_ACCESS);
    return done;
}

// Do the set-user-ID and set-group-ID bits of this program count for `e`? Not in whose user namespace its owner or group is nobody
// (Linux bprm_fill_uid()): in there they are uid 0 by their own word, getuid() says so, and su asks no password of that one. It
// would have been root's shell out here.
bool sets_ids(const Esper *e, const Program &p) {
    const uint32_t mode = p.meta.mode;
    return p.file().fs != 0 && p.set_ids && (mode & 0170000u) == 0100000u && ((mode & 04000u) != 0 || (mode & 02010u) == 02010u) && !e->no_new_privs &&
           linux_ids_known(e, p.meta.uid, p.meta.gid);
}
// Whom the new program runs as (Linux bprm_fill_uid(), cap_bprm_creds_from_file()).
// One step with the question whether somebody traces it: a tracer that comes later is
// asked against the new ids (church_may_look).
void take_identity(Esper *e, const Program &p, bool readable) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const uint32_t was_euid = e->euid, was_egid = e->egid;
    const uint64_t had = e->cap_perm;
    if (sets_ids(e, p)) {
        if ((p.meta.mode & 04000u) != 0) e->euid = p.meta.uid;
        if ((p.meta.mode & 02010u) == 02010u) e->egid = p.meta.gid;
    }
    const bool raised = e->euid != e->uid || e->egid != e->gid;
    const bool may_be_anybody = ((e->cap_eff >> kCapSetuid) & 1u) != 0;
    metamorphose_exec(e, raised);
    // Whoever watches it with less than CAP_SYS_PTRACE would have in their hands what it
    // is allowed to do.
    const bool watched = e->tracer != nullptr && !e->puppet.cap;
    if ((raised || (e->cap_perm & ~had) != 0) && (e->no_new_privs || watched)) {
        if (e->no_new_privs || !may_be_anybody) {
            e->euid = e->uid;
            e->egid = e->gid;
        }
        e->cap_perm &= had;
        e->cap_eff &= e->cap_perm;
    }
    // Every exec takes the effective ids over into the saved ones and those for files.
    e->suid = e->euid;
    e->sgid = e->egid;
    e->fsuid = e->fsgid = -1;
    if (raised || e->euid != was_euid || e->egid != was_egid) e->pdeath_signal = 0;
    e->mm->sealed = !readable || was_euid != e->uid || was_egid != e->gid || e->euid != was_euid || e->egid != was_egid;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
}

// Makes `e` the process that runs `program`, which is what is in `file`: a new address
// space with the program, its dynamic linker and a stack in it, and the state it starts
// with. false: it is what it was before, and *error_out says why.
bool load_linux_elf_into_slot(Esper *e, const Program &file, const ElfFile &program, Shorthand &given,
                              int64_t *error_out = nullptr) {
    namespace district = imaginary_number_district;
    if (e == nullptr) {
        if (error_out != nullptr) *error_out = -8;
        return false;
    }
    ExecTables tables; // what it had in common with others becomes its own
    if (!tables.prepare(e)) {
        if (error_out != nullptr) *error_out = -12;
        return false;
    }
    // Where all of it lies nobody outside is to know: the program, if it may lie anywhere (its segments want to be aligned to up to 64 KiB),
    // the heap behind it, what the kernel places, and the stack, each somewhere within 1 GiB; the linker within 4 GiB.
    // (Linux arch_mmap_rnd(), arch_randomize_brk(), randomize_stack_top().) Always the same for whoever wants it so; but
    // where a program that is allowed more has its things is not for its caller to say.
    const uint32_t persona = e->persona & ~(sets_ids(e, file) ? kNotOverSetId : kReadImpliesExec);
    const uint32_t how = (persona & kNoRandomize) != 0 ? 0 : __atomic_load_n(&g_randomizes, __ATOMIC_RELAXED);
    uint64_t anywhere[5] = {};
    if (how != 0) law_random(anywhere, sizeof anywhere);
    const uint64_t pie_off = anywhere[0] % (1u << 14) << 16, linker_off = anywhere[1] % (1u << 16) << 16;
    const uint64_t mmap_off = anywhere[2] % (1u << 18) << 12, stk_off = anywhere[3] % (1u << 18) << 12;
    const uint64_t heap_off = how > 1 ? anywhere[4] % (1u << 18) << 12 : 0;
    const uint64_t stack_top_r = kLinuxStackTop - stk_off;

    // ET_DYN (PIE) segment vaddrs are relative to a load base we choose;
    // ET_EXEC vaddrs are absolute and must be honoured as-is. So the base
    // offset is (kLinuxElfBase + ASLR slide) for PIE and 0 for a fixed-address
    // executable.
    char interp_path[kCwdCap];
    const int64_t dynamic = elf_interp_path(e, program, interp_path, sizeof(interp_path));
    if (dynamic < 0) {
        if (error_out != nullptr) *error_out = dynamic;
        if (!folios_missed()) district::writeln("exec: bad PT_INTERP.");
        return false;
    }
    const bool alone = program.type != 2 /*ET_EXEC*/ && dynamic == 0;
    const uint64_t load_base = program.type == 2 ? 0 : alone ? kLinuxInterpBase + linker_off : kLinuxElfBase + pie_off;

    // ★execve "point of no return" fix. The old code released the old address
    // space (reality_unref) HERE, then reality_alloc()'d
    // the new space -- so a pool-exhausted alloc (heavy fork+exec churn) stranded
    // the process with mm==nullptr: it returned -errno to its now-FREED old text
    // and wild-faulted (the deterministic "mm==null / no-VMA EL0 fault re-running
    // old code" bug, reproduced on smp=1 AND smp=8). Build + commit the NEW space
    // FIRST while holding the old; only release the old once the new is
    // guaranteed, so an allocation failure leaves the process runnable on its
    // intact old space (exec cleanly returns the error and the shell retries).
    PersonalReality *old_mm = e->mm;
    PersonalReality *new_mm = reality_alloc();
    if (new_mm == nullptr) {
        if (error_out != nullptr) *error_out = -12;
        return false; // old space still installed -- process survives
    }
    e->mm = new_mm;
    if (!pr2_create_addr_space(e)) {
        if (error_out != nullptr) *error_out = -12;
        reality_unref(e);   // free the half-built new space
        e->mm = old_mm;     // restore the still-live old space
        return false;
    }
    // ★The point of no return now sits at the COMMIT below, not here. The old
    // code released the old address space at this
    // line, but SIX fallible steps still follow (map_elf_loads, the interpreter,
    // the stack VMA, the brk VMA). Any of them failing -- a
    // glibc binary whose PT_INTERP is absent is the everyday case -- returned
    // -ENOENT to a process whose old page tables were already gone: it resumed on
    // a freed mm (reality_unref had put TTBR0 on the kernel table) and died in the
    // TTBR0-MISMATCH fault loop instead of the shell simply printing "not found".
    // Build EVERYTHING into the new space first; only then release the old.
    auto restore_old_space = [&]() {
        e->mm = new_mm;
        reality_unref(e);   // frees the half-built new space, clears e->mm
        e->mm = old_mm;     // back on the intact old space
        if (old_mm != nullptr) e->ttbr0 = old_mm->ttbr0;
    };
    // (reality_alloc already set refs=1 -- this process owns its new space.)
    const auto give_up = [&](int64_t error, const char *why) {
        if (error_out != nullptr) *error_out = error;
        if (error != -12 && !folios_missed()) { // (else there is nothing wrong with the program)
            district::write("exec: ");
            district::writeln(why);
        }
        restore_old_space();
        return false;
    };

    pr2_set_program(e, program.object, file.open);

    // Map the main program's PT_LOADs.
    Loaded main;
    const int64_t loaded = map_elf_loads(e, program, file.open, load_base, &main);
    if (loaded < 0) return give_up(loaded, "bad PT_LOAD, or no room for it.");

    // (With nothing of it in memory the interpreter was started all the same, and the
    // heap lay at address 0.)
    if (main.end == 0) {
        if (error_out != nullptr) *error_out = -8; // -ENOEXEC
        restore_old_space();
        return false;
    }

    // Dynamically linked? If the binary names a PT_INTERP, load that
    // interpreter (the musl dynamic linker) and start execution there instead
    // of at the program's own entry. The interpreter self-relocates, wires up
    // the program via its phdrs (AT_PHDR), then jumps to AT_ENTRY.
    uint64_t start_pc = load_base + program.entry;
    uint64_t interp_base = 0;
    bool readable = file.readable;
    if (dynamic != 0) {
        // Resolve the PT_INTERP path THROUGH the chroot, exactly like every other
        // path syscall. A chrooted binary (e.g. apt's /apt-debian = Ubuntu glibc
        // 2.35) MUST load the dynamic linker from INSIDE the jail, not the base
        // system's ld-linux (Debian glibc 2.43). Loading the wrong-version
        // ld-linux lays out the thread's TLS with the WRONG sizeof(struct
        // pthread) (2.43=0x740 vs 2.35=0x7c0) -> the jail's libc then reads
        // struct pthread fields 0x80 below the TLS block -> SIGSEGV. dpkg crashed
        // exactly here, in getrandom (ldr w2,[TP-0x7c0]). The shared libraries
        // are already fine: ld-linux opens them via openat, which resolves through
        // the chroot.
        // (It is run by the caller too, so they have to be let at it.) Fall back to the
        // flat-FS name LD-MUSL.SO so the legacy FAT image still works.
        Program interp, flat;
        ElfFile linker;
        Route way(e, interp_path);
        int64_t opened = program_open(e, way, &interp);
        if (opened == 0) {
            opened = elf_open(e, interp, linker);
            readable = readable && interp.readable;
        } else if (opened == -2) {
            copy_str(flat.path, "LD-MUSL.SO", sizeof(flat.path));
            opened = elf_open(e, flat, linker);
        }
        if (opened == -2) {
            district::write("exec: interpreter not found (");
            district::write(interp_path);
            district::writeln(").");
            if (error_out != nullptr) *error_out = -2;
            restore_old_space();
            return false;
        }
        if (opened == -8) opened = -80; // ELIBBAD: it is there, and no dynamic linker
        if (opened < 0) return give_up(opened, "could not open the interpreter.");
        interp_base = kLinuxInterpBase + linker_off;
        Loaded its;
        const int64_t mapped = map_elf_loads(e, linker, interp.open, interp_base, &its);
        if (mapped < 0) return give_up(mapped, "could not map the interpreter.");
        start_pc = interp_base + linker.entry;
    }

    // The stack: for what the program is given, and some room below that.
    Vma stack;
    stack.kind = VmaKind::Stack;
    stack.prot = kVmaProtR | kVmaProtW;
    uint64_t stack_size = (given.size(kStartupPairs) + 128 * 1024 + 0xFFF) & ~uint64_t(0xFFF);
    if (stack_size < kLinuxStackSize) stack_size = kLinuxStackSize;
    if (pr2_map(e, stack_top_r - stack_size, stack_size, MapHow::fixed, stack) < 0)
        return give_up(-12, "stack VMA failed.");

    // The heap begins just past the program, with nothing in it: brk() maps and
    // unmaps. What the kernel places goes into the area above mmap_next and stays
    // below mmap_top; the rest is left to the stack: as much as it may grow to,
    // but between 128 MiB and five sixths of the address space (Linux mmap_base).
    e->mm->brk_start = e->mm->brk_cur = (alone ? kLinuxLoneHeap : (main.end + 0xFFF) & ~uint64_t(0xFFF)) + heap_off;
    e->mm->mmap_next = kLinuxMmapBase + mmap_off;
    constexpr uint64_t kLeastRoom = 128ULL << 20, kMostRoom = kLinuxStackTop / 6 * 5;
    const uint64_t stack_limit = e->group->rlimits[3 /*RLIMIT_STACK*/].cur;
    const uint64_t room = stack_limit == ~uint64_t(0) || stack_limit < kLeastRoom ? kLeastRoom
                          : stack_limit > kMostRoom                              ? kMostRoom
                                                                                 : stack_limit;
    e->mm->mmap_top = (stack_top_r - room - 0x100000) & ~uint64_t(0xFFF); // and the gap between the two

    Vma sigreturn;
    sigreturn.kind = VmaKind::File;
    sigreturn.prot = kVmaProtR | kVmaProtX;
    sigreturn.object = sigreturn_page(e);
    const int64_t sigreturn_va = sigreturn.object == nullptr ? -12 : pr2_map(e, 0, 0x1000, MapHow::anywhere, sigreturn);
    if (sigreturn_va < 0) return give_up(-12, "no room for the signal return page.");
    e->mm->sigreturn_va = static_cast<uint64_t>(sigreturn_va);
    if (main.code_end != 0) e->mm->code_start = main.code_start;
    e->mm->code_end = main.code_end;
    e->mm->data_start = main.data_start;
    e->mm->data_end = main.data_end;

    // Stage the scalar image metadata while the old image is still intact, so
    // startup-stack or prefault failure can restore every externally visible
    // exec field together with the old mm.
    const uint64_t old_entry = e->entry;
    const uint64_t old_stack_top = e->stack_top;
    const bool old_started = e->started;
    const Abi old_abi = e->abi;
    const uint64_t old_phdr_va = e->elf_phdr_va;
    const uint16_t old_phnum = e->elf_phnum;
    const uint16_t old_phentsize = e->elf_phentsize;
    const uint64_t old_elf_base = e->elf_base;
    const uint64_t old_elf_entry = e->elf_entry;
    const uint32_t old_euid = e->euid, old_suid = e->suid;
    const uint32_t old_egid = e->egid, old_sgid = e->sgid;
    const int64_t old_fsuid = e->fsuid, old_fsgid = e->fsgid;
    const uint64_t old_cap_eff = e->cap_eff, old_cap_perm = e->cap_perm, old_cap_amb = e->cap_amb;
    const uint8_t old_securebits = e->securebits;
    auto restore_exec_meta = [&]() {
        e->cap_eff = old_cap_eff; e->cap_perm = old_cap_perm; e->cap_amb = old_cap_amb;
        e->securebits = old_securebits;
        e->entry = old_entry;
        e->stack_top = old_stack_top;
        e->started = old_started;
        e->abi = old_abi;
        e->elf_phdr_va = old_phdr_va;
        e->elf_phnum = old_phnum;
        e->elf_phentsize = old_phentsize;
        e->elf_base = old_elf_base;
        e->elf_entry = old_elf_entry;
        e->euid = old_euid; e->suid = old_suid;
        e->egid = old_egid; e->sgid = old_sgid;
        e->fsuid = old_fsuid; e->fsgid = old_fsgid;
    };
    e->entry = start_pc;
    e->stack_top = stack_top_r;
    e->started = false;
    e->abi = Abi::Linux;
    e->elf_phdr_va = main.phdrs != 0 ? main.phdrs : (load_base + program.phoff);
    e->elf_phnum = program.phnum;
    e->elf_phentsize = program.phentsize;
    e->elf_entry = load_base + program.entry;
    e->elf_base = interp_base;

    // Credentials are an input to the initial auxv (AT_EUID/AT_EGID and
    // AT_SECURE), so apply set-id mode bits before constructing the stack.
    // restore_exec_meta rolls them back on every pre-commit failure.
    // (The new program's capabilities come from who it runs as, not from what the old
    // program held.)
    take_identity(e, file, readable);

    const uint64_t sp = linux_startup_stack(e, given);
    if (sp == 0) {
        if (error_out != nullptr) *error_out = -12;
        restore_exec_meta();
        restore_old_space();
        return false;
    }
    e->stack_top = e->mm->stack_start = sp;
    if (pr2_handle_fault(e, e->entry, 2) == Touched::refused ||
        !pr2_prepare_user_range(e, e->stack_top - 0x1000, 0x1000, true) || folios_missed()) {
        if (error_out != nullptr) *error_out = -12;
        restore_exec_meta();
        restore_old_space();
        return false;
    }

    // From here on nothing can fail any more.
    orsola_ends(true);
    tables.commit(e);
    e->persona = persona;
    {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        // [Group] Past the last fallible step: this task is the process now.
        // (A task buried by a concurrent group death -- or by a sibling's exec
        // that got here first -- just finishes loading an image nobody will
        // run; it must not take its siblings' places.)
        if (esper_task_alive(*e) && group_exec_locked(*e)) {
            jikanwari_drop_process_locked(*e->group); // [Jikanwari] POSIX timers do not survive exec
            e->group->has_run = true;
        }
        e->lent.on = false; // (whatever call its tracer has made this from)
        scan_memory_gone_locked(*e, old_mm);
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
    linux_forget_io_vector(e);

    // Linux mm_release on exec: the task leaves its old address space. If it
    // had a tid word registered (set_tid_address / CLONE_CHILD_CLEARTID) and
    // somebody else still lives in that space -- a vfork parent, a CLONE_VM
    // process -- the word is zeroed and its futex woken there, as at exit. The
    // new image starts with no tid word. It used to inherit the old program's
    // pointer, and the kernel then zeroed 4 bytes at exit at an address the
    // new program never chose.
    // And the locks that the thread still has are locks of a program that is gone.
    if (const uint64_t ctid = e->clear_child_tid; (ctid != 0 || e->robust_list != 0) && old_mm != nullptr) {
        const uint64_t new_ttbr0 = e->ttbr0;
        e->mm = old_mm;
        e->ttbr0 = old_mm->ttbr0;
        leaves_locks(*e);
        const uint32_t zero = 0;
        if (ctid != 0 && old_mm->refs > 1 && pr2_copy_to_user(e, ctid, &zero, 4)) futex_wake_user(e, ctid, 1);
        e->mm = new_mm;
        e->ttbr0 = new_ttbr0;
    }
    e->clear_child_tid = e->robust_list = 0;

    // ★COMMIT -- the point of no return. Every fallible step above succeeded, so
    // the new image is guaranteed; only now is it safe to drop the old address
    // space. (reality_unref operates on e->mm, so point it at the old space for the
    // drop, then restore the new.)
    if (old_mm != nullptr) {
        e->mm = old_mm;
        reality_unref(e);   // drop the old space's ref (frees if last sharer)
        e->mm = new_mm;
    }

    return true;
}

// Makes the task in `slot` run `program`: 0, or an error number, and then it still is what it
// was. `ours`: the kernel starts it by itself, and it may speak the native system calls (see
// below why nobody else's may).
int64_t start_program(uint32_t slot, const Program &program, Shorthand *given, bool ours) {
    namespace district = imaginary_number_district;
    Esper *e = esper_at(slot);
    ElfFile elf;
    if (const int64_t no = elf_open(e, program, elf); no != 0) return no;
    // Which system calls it gets. What a program has the kernel run is a Linux program, whatever its headers look like:
    // the dynamic linker run by hand, or a static program without fixed addresses, looks just like a native one.
    // Only what the kernel starts by itself may have the native calls. They take pointers as they come (kSysRead
    // writes to frame[1], in the kernel or not), so whoever could choose them would own the machine.
    const Abi abi = ours ? sniff_abi(elf) : Abi::Linux;

    if (abi == Abi::Linux) {
        int64_t error = -2;
        const uint64_t was = e->ttbr0; // (if it has been a native one until now)
        if (given == nullptr || !load_linux_elf_into_slot(e, program, elf, *given, &error)) return error;
        personal_reality_drop(was, e->space);
        e->space = 0;
        if (ours) { // (a program that another one starts is no news for whoever sits at the console)
            district::write("  loaded ");
            district::writeln(program.name());
        }
        return 0;
    }

    // A native one is copied into pages of its own, from the whole file.
    uint64_t len = 0;
    if (program.file().fs != 0) (void)lateran_handle_size(program.file(), &len);
    else if (const int64_t size = size_of(program.path); size > 0) len = static_cast<uint64_t>(size);
    auto *file = static_cast<uint8_t *>(dark_matter_alloc(len));
    auto *img = static_cast<uint8_t *>(dark_matter_alloc(32 * 1024));
    if (file == nullptr || img == nullptr || shahon_peek(e, elf.object, 0, file, len) != Touched::present) {
        district::writeln("exec: out of heap.");
        dark_matter_free(file);
        dark_matter_free(img);
        return -12;
    }
    uint64_t span = 0;
    const uint64_t e_entry = build_image(file, static_cast<int64_t>(len), img, 32 * 1024, &span);
    bool ok = e_entry != 0 || span != 0;
    if (ok && !(ok = personal_reality_build(*e, img, span))) district::writeln("exec: could not build address space.");
    dark_matter_free(file);
    dark_matter_free(img);
    if (!ok) {
        return -8;
    }

    e->entry = kUserCodeBase + e_entry;
    e->stack_top = kUserStackTop;
    e->started = false;
    e->abi = abi;

    district::write("  loaded ");
    district::write(program.path);
    district::write(" at VA ");
    district::hex(kUserCodeBase);
    district::writeln(" (private)");
    return 0;
}

// Starts what the kernel names by itself: init, the programs of the native shell, those of
// `linuxrun`. It may be built in. `argv`: none, then the name is the only argument.
bool load_elf_into_slot(uint32_t slot, const char *name, bool ours, const char *const *argv = nullptr, uint32_t argc = 0,
                        const char *const *envp = nullptr, uint32_t envc = 0) {
    namespace district = imaginary_number_district;
    Program program;
    Route way(nullptr, name);
    if (program_open(nullptr, way, &program) != 0) copy_str(program.path, name, sizeof(program.path));
    Shorthand given(esper_at(slot));
    int64_t no = argv != nullptr ? given.take(argv, argc, envp, envc, name) : given.take(&name, 1, nullptr, 0, name);
    if (no == 0) no = start_program(slot, program, &given, ours);
    if (no != 0) {
        district::write(no == -2 ? "exec: no such file: " : no == -12 ? "exec: no memory for " : "exec: not a program: ");
        district::writeln(name);
    }
    return no == 0;
}

} // namespace

// (Its FP/SIMD registers are still what they were at the trap: the kernel does not touch them.)
void save_ctx(Esper *e, const uint64_t *frame) {
    for (uint32_t i = 0; i < 31; ++i) {
        e->regs[i] = frame[i];
    }
    asm volatile("mrs %0, sp_el0" : "=r"(e->sp_el0));
    asm volatile("mrs %0, elr_el1" : "=r"(e->elr));
    asm volatile("mrs %0, spsr_el1" : "=r"(e->spsr));
    // Preserve a user-set TLS base: musl sets TPIDR_EL0 directly in user space
    // (no syscall), so we must capture it here or it would be lost when load_ctx
    // restores e->tpidr on the way back in.
    asm volatile("mrs %0, tpidr_el0" : "=r"(e->tpidr));
    fpsimd_save(e->fpsimd);
}

namespace {

// How its child has ended is told to a program of the native ABI when its own address space is there
// again: its wait() has slept, and has the child's number for a result already. Call right after
// enter_space.
void deliver_pending_status(Esper *e) {
    if (!e->has_pending_status) return;
    e->has_pending_status = false;
    const uint64_t to = e->wait_status_ptr;
    e->wait_status_ptr = 0;
    if (to != 0 && !pr2_copy_to_user(e, to, &e->pending_status, sizeof(e->pending_status))) e->regs[0] = static_cast<uint64_t>(-14);
}

// What a child, or a new thread, has from whoever makes it: all but what the two share or what is
// copied for it (esper_tables_clone()), and what its process has (group_joins_locked()).
void inherit(Esper *c, const Esper *p) {
    c->abi = p->abi;
    c->uid = p->uid; c->euid = p->euid; c->suid = p->suid;
    c->gid = p->gid; c->egid = p->egid; c->sgid = p->sgid;
    c->fsuid = p->fsuid; c->fsgid = p->fsgid;
    c->group_count = p->group_count;
    for (uint32_t i = 0; i < Esper::kMaxGroups; ++i) c->groups[i] = p->groups[i];
    c->cap_eff = p->cap_eff; c->cap_perm = p->cap_perm; c->cap_inh = p->cap_inh;
    c->cap_bnd = p->cap_bnd; c->cap_amb = p->cap_amb;
    c->securebits = p->securebits;
    c->no_new_privs = p->no_new_privs;
    c->timer_slack = c->timer_slack_usual = p->timer_slack;
    c->persona = p->persona;
    c->uts_ns = p->uts_ns;
    c->user_ns = p->user_ns;
    c->mount_ns = p->mount_ns;
    c->ipc_ns = p->ipc_ns;
    c->net_ns = p->net_ns;
    c->time_ns = p->time_ns;
    c->time_shift = p->time_shift;
    c->sig_mask = p->sig_mask;
    // The program that runs in both.
    c->entry = p->entry;
    c->stack_top = p->stack_top;
    c->elf_phdr_va = p->elf_phdr_va;
    c->elf_phnum = p->elf_phnum;
    c->elf_phentsize = p->elf_phentsize;
    c->elf_base = p->elf_base;
    c->elf_entry = p->elf_entry;
}
// The child goes on where the parent is, with the same registers, and x0 is 0. (The kernel does not
// use the FP registers: they are still the parent's.)
void begins_like(Esper *c, const uint64_t *frame) {
    for (uint32_t i = 0; i < 31; ++i) c->regs[i] = frame[i];
    c->regs[0] = 0;
    asm volatile("mrs %0, sp_el0" : "=r"(c->sp_el0));
    asm volatile("mrs %0, elr_el1" : "=r"(c->elr));
    asm volatile("mrs %0, spsr_el1" : "=r"(c->spsr));
    asm volatile("mrs %0, tpidr_el0" : "=r"(c->tpidr)); // (the parent's own copy may be an old one)
    fpsimd_save(c->fpsimd);
    c->started = true;
}

// Write a minimal ELF core dump for a process about to die from a fatal signal:
// ELF header + PT_NOTE (NT_PRSTATUS with the fault-time registers) + PT_LOAD (the
// top of the stack) -- enough for gdb to show a backtrace. Best-effort.
// Only if RLIMIT_CORE lets it (0 unless somebody raises it) and nothing in that memory is
// to be kept from the user (PersonalReality::sealed). It goes where Linux puts it, see
// linux_core_file(). It used to be written to /tmp/core as root, every time, for everybody
// to read, and through a symbolic link if somebody had put one there: whoever let a
// program of theirs crash wrote what was on its stack into a file of root's.
// True: there is one now.
bool write_core_dump(Esper *bad, uint64_t *frame, int sig) {
    // SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV, SIGXCPU, SIGXFSZ, SIGSYS
    constexpr uint64_t kWithCore = 0x3full << 3 | 1ull << 11 | 3ull << 24 | 1ull << 31;
    if (bad == nullptr || bad->abi != Abi::Linux || bad->mm == nullptr || !bad->started || sig <= 0 || sig > 31 ||
        ((kWithCore >> sig) & 1u) == 0) return false;
    const uint64_t limit = bad->group->rlimits[4 /*RLIMIT_CORE*/].cur;
    if (limit < 4096 || bad->mm->sealed) return false;
    constexpr uint32_t kRoom = 80 * 1024;
    uint8_t *buf;
    while ((buf = static_cast<uint8_t *>(dark_matter_alloc(kRoom))) == nullptr) if (!hound_hunts()) return false;
    struct Free { uint8_t *p; ~Free() { dark_matter_free(p); } } const owner{buf};
    uint64_t sp, pc, pstate;
    asm volatile("mrs %0, sp_el0" : "=r"(sp));
    asm volatile("mrs %0, elr_el1" : "=r"(pc));
    asm volatile("mrs %0, spsr_el1" : "=r"(pstate));
    Vma stack = {};
    if (!pr2_mapping_at(bad, sp, &stack)) return false;
    const uint64_t stk_start = sp & ~0xFFFull;
    uint64_t stk_size = stack.end - stk_start;
    if (stk_size > 64 * 1024) stk_size = 64 * 1024;

    auto w16 = [&](uint32_t off, uint16_t v) { buf[off] = v & 0xff; buf[off + 1] = (v >> 8) & 0xff; };
    auto w32 = [&](uint32_t off, uint32_t v) { for (int i = 0; i < 4; ++i) buf[off + i] = (v >> (i * 8)) & 0xff; };
    auto w64 = [&](uint32_t off, uint64_t v) { for (int i = 0; i < 8; ++i) buf[off + i] = (v >> (i * 8)) & 0xff; };

    const uint32_t kEhdr = 64, kPhdr = 56;
    const uint32_t note_off = kEhdr + 2 * kPhdr;       // 176
    const uint32_t note_size = 12 + 8 + 392;           // namesz/descsz/type + "CORE\0\0\0\0" + prstatus
    const uint32_t data_off = note_off + note_size;
    uint32_t total = data_off + static_cast<uint32_t>(stk_size);
    if (total > kRoom) { stk_size = kRoom - data_off; total = kRoom; }
    for (uint32_t i = 0; i < total; ++i) buf[i] = 0;

    buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = 2; buf[5] = 1; buf[6] = 1;                // ELFCLASS64, LSB, EV_CURRENT
    w16(16, 4); w16(18, 183); w32(20, 1);             // ET_CORE, EM_AARCH64, version
    w64(32, kEhdr); w16(52, kEhdr); w16(54, kPhdr); w16(56, 2); // phoff/ehsize/phentsize/phnum
    uint32_t p = kEhdr;                                // phdr[0] PT_NOTE
    w32(p + 0, 4); w64(p + 8, note_off); w64(p + 32, note_size);
    p = kEhdr + kPhdr;                                 // phdr[1] PT_LOAD (stack)
    w32(p + 0, 1); w32(p + 4, 6); w64(p + 8, data_off);
    w64(p + 16, stk_start); w64(p + 32, stk_size); w64(p + 40, stk_size); w64(p + 48, 4096);
    w32(note_off + 0, 5); w32(note_off + 4, 392); w32(note_off + 8, 1); // NT_PRSTATUS note hdr
    buf[note_off + 12] = 'C'; buf[note_off + 13] = 'O'; buf[note_off + 14] = 'R'; buf[note_off + 15] = 'E';
    w16(note_off + 20 + 12, static_cast<uint16_t>(sig)); // pr_cursig (desc off 12)
    w32(note_off + 20 + 32, number_seen(bad->number, bad)); // pr_pid (desc off 32)
    const uint32_t reg_off = note_off + 20 + 112;        // pr_reg (desc off 112)
    for (uint32_t i = 0; i < 31; ++i) w64(reg_off + i * 8, frame[i]); // x0..x30
    w64(reg_off + 31 * 8, sp); w64(reg_off + 32 * 8, pc); w64(reg_off + 33 * 8, pstate);
    pr2_read_user(bad, stk_start, buf + data_off, stk_size);
    for (;;) {
        if (linux_core_file(bad, reinterpret_cast<const char *>(buf), total < limit ? total : static_cast<uint32_t>(limit))) return true;
        if (!hound_hunts()) return false;
    }
}

// Forward decl so park_on_pipe can hand the CPU to the next Esper.
void load_ctx(Esper *e, uint64_t *frame);

// Something has come through a pipe: whoever reads there. Something has been taken out: whoever
// writes. (One end of it is there no more: genten.cpp.)
void wake_pipe_readers(int pipe_idx) { (void)item_ring(Thing::pipe, pipe_idx, kHearIn); }
void wake_pipe_writers(int pipe_idx) { (void)item_ring(Thing::pipe, pipe_idx, kHearOut); }

} // namespace

namespace { bool linux_leave_if_dead(int idx, uint64_t *frame); }

// ---- [Genten] the open file that a call works with (usermode.hpp) ----------------
constexpr uint32_t kNoNumberYet = UINT32_MAX; // Esper::Call::fd: it is one that is being opened

Genten *linux_file(Esper *me, uint32_t fd) {
    Esper::Call &c = me->call;
    if (c.file != nullptr && c.fd == fd) return c.file;
    Genten *const other = c.file; // (nobody asks for two of them)
    c.file = mokuroku_get(*me->files, fd);
    c.fd = fd;
    genten_drop(other);
    return c.file;
}
void linux_file_keep(Esper *me, Genten *f) {
    Esper::Call &c = me->call;
    Genten *const other = c.file;
    c.file = f;
    c.fd = kNoNumberYet;
    genten_drop(other);
}
Genten *linux_file_kept(const Esper *me) { return me->call.fd == kNoNumberYet ? me->call.file : nullptr; }
int linux_number(Esper *me) {
    Esper::Call &c = me->call;
    if (c.number < 0) {
        const int n = mokuroku_reserve(*me->files, 0, linux_fd_limit(me));
        if (n < 0) return n;
        c.number = n;
    }
    int64_t no = 0;
    if (c.blank == nullptr && (c.blank = genten_blank(&no)) == nullptr) return static_cast<int>(no);
    return c.number;
}
Genten *linux_opened(Esper *me, const Genten &what, int64_t *no) {
    Genten *const blank = me->call.blank;
    me->call.blank = nullptr;
    return genten_open(what, no, blank);
}
int linux_lead(Esper *me, Genten *f, bool shut) {
    const int n = me->call.number;
    me->call.number = -1;
    mokuroku_lead(*me->files, static_cast<uint32_t>(n), f, shut);
    return n;
}
void linux_call_over(Esper *me) {
    Genten *const f = me->call.file;
    Parcel *const p = me->call.parcel; // (there is none without its socket)
    Genten *const blank = me->call.blank;
    const int n = me->call.number;
    if (f == nullptr && n < 0 && blank == nullptr) return;
    Genten *const source = me->call.source; // (there is none without the other one, nor a room)
    uint8_t *const room = me->call.room;
    // (The file's place is where a read() would have ended that has not got so far.)
    if (me->call.ahead) f->seek_from(me->call.goal, me->call.from + me->call.got);
    me->call = {};
    if (room != nullptr) dark_matter_free(room);
    if (source != nullptr) genten_drop(source);
    if (n >= 0) mokuroku_give_back(*me->files, static_cast<uint32_t>(n));
    genten_spare(blank);
    inc_message_drop(p);
    genten_drop(f);
}

uint32_t linux_fd_limit(const Esper *e) {
    const uint64_t most = e->group->rlimits[7 /*RLIMIT_NOFILE*/].cur;
    return most < kFilesMost ? static_cast<uint32_t>(most) : kFilesMost;
}

int linux_install_fd(Esper *e, const Genten &what, bool shut) {
    const int aside = e->call.number;
    const int n = aside >= 0 ? aside : mokuroku_reserve(*e->files, 0, linux_fd_limit(e));
    if (n < 0) {
        genten_let_go(what);
        return n;
    }
    int64_t no = 0;
    Genten *const f = linux_opened(e, what, &no);
    if (f == nullptr) {
        if (aside < 0) mokuroku_give_back(*e->files, static_cast<uint32_t>(n));
        return static_cast<int>(no);
    }
    e->call.number = -1;
    mokuroku_lead(*e->files, static_cast<uint32_t>(n), f, shut);
    return n;
}

int linux_give_fd(Esper *e, Genten *f, bool shut) {
    const int n = mokuroku_reserve(*e->files, 0, linux_fd_limit(e));
    if (n < 0) genten_drop(f);
    else mokuroku_lead(*e->files, static_cast<uint32_t>(n), f, shut);
    return n;
}

int64_t linux_install_pair(Esper *e, const Genten &a, const Genten &b, bool shut, uint64_t to) {
    int64_t no = 0;
    Genten *files[2] = {genten_open(a, &no), nullptr};
    if (files[0] != nullptr) files[1] = genten_open(b, &no);
    else genten_let_go(b);
    int numbers[2] = {-1, -1};
    for (int i = 0; i < 2 && no == 0; ++i) {
        numbers[i] = mokuroku_reserve(*e->files, 0, linux_fd_limit(e));
        if (numbers[i] < 0) no = numbers[i];
    }
    if (no == 0 && !pr2_copy_to_user(e, to, numbers, sizeof numbers)) no = -14;
    for (int i = 0; i < 2; ++i) {
        if (no == 0) {
            mokuroku_lead(*e->files, static_cast<uint32_t>(numbers[i]), files[i], shut);
            continue;
        }
        if (numbers[i] >= 0) mokuroku_give_back(*e->files, static_cast<uint32_t>(numbers[i]));
        genten_drop(files[i]);
    }
    return no;
}

int linux_ns_of(const Esper &e, uint32_t kind) {
    switch (kind) {
    case kNsUts: return e.uts_ns;
    case kNsNet: return e.net_ns;
    case kNsUser: return e.user_ns;
    case kNsMnt: return e.mount_ns;
    case kNsPid: return static_cast<int>(esper_space(e).id);
    case kNsPidForChildren: return static_cast<int>(e.births->id);
    case kNsIpc: return e.ipc_ns;
    case kNsTime: case kNsTimeForChildren: return e.time_ns;
    default: return 0; // (of cgroup namespaces there is one)
    }
}

int64_t Behind::find(Esper *me, const ProcLink &link) {
    drop();
    int64_t no = 0;
    FsState *fs = nullptr;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    Esper *e = procfs_task_locked(link.pid);
    if (e != nullptr && link.of != 0) { // task/<tid> of somebody else's
        const Esper *process = procfs_task_locked(link.of);
        if (process == nullptr || process->group != e->group) e = nullptr;
    }
    if (e == nullptr || (link.what == ProcLink::exe && (e->mm == nullptr || e->mm->exe == nullptr)) ||
        // (The namespace that its children are to be in is not there before the first of them.)
        (link.what == ProcLink::ns && link.n == kNsPidForChildren && e->births->first == nullptr && !e->births->closed)) {
        no = -2;
    } else if (!church_may_look(me, e, /*attach=*/false)) {
        no = -13;
    } else if (link.what == ProcLink::fd) {
        file = e->files != nullptr ? mokuroku_get(*e->files, link.n) : nullptr;
        if (file == nullptr) no = -2;
    } else if (link.what == ProcLink::exe) {
        file = genten_hold(e->mm->exe);
    } else if (link.what == ProcLink::ns) {
        made.kind = FdKind::nsfd;
        made.pipe_idx = static_cast<int>(link.n);
        made.sock_idx = linux_ns_of(*e, link.n);
    } else {
        made.kind = FdKind::file;
        made.is_dir = true;
        fs = esper_fs_get_locked(e);
        if (fs == nullptr) no = -2;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    // (`made` has hold of these as an open file would.)
    if (fs != nullptr) {
        {
            LateranSection section;
            const Place &p = link.what == ProcLink::cwd ? fs->cwd : fs->root;
            if (p.mount != 0 && place_hold(p)) made.place = p;
            else no = -2;
        }
        esper_fs_put(fs);
    }
    if (no != 0) made = Genten();
    return no;
}
void Behind::take(Behind &other) {
    drop();
    file = other.file;
    made = other.made;
    other.file = nullptr;
    other.made = Genten();
}
void Behind::drop() {
    genten_drop(file);
    file = nullptr;
    if (made.kind == FdKind::closed) return;
    genten_let_go(made);
    made = Genten();
}

// ---- Linux pipe2/dup/dup3 / nanosleep / execve helpers --------------------
// These live here because they touch the scheduler (save_ctx/pick_ready/load_ctx).

static void file_closed(const Esper *e, Genten *f);
PipeMaker linux_pipe_maker(const Esper *e) {
    return {e->fsuid_eff(), e->fsgid_eff(), e->uid, (e->cap_eff & (1ull << 24 /*CAP_SYS_RESOURCE*/ | 1ull << 21 /*CAP_SYS_ADMIN*/)) != 0};
}

int64_t linux_pipe2(Esper *e, uint64_t to, uint64_t flags) {
    // O_CLOEXEC and O_NONBLOCK are for both ends (Linux do_pipe2()). O_DIRECT would make packets
    // of what is written: there is no such mode, and whoever asks is told, as by older
    // kernels. (It used to be accepted, and then the packets ran together.)
    if ((flags & ~uint64_t{kOpenCloexec | kOpenNonblock}) != 0) return -22; // -EINVAL
    const int pi = aiwass_create(linux_pipe_maker(e));
    if (pi < 0) return pi;
    Genten read_end, write_end; // (two open files: each has status flags of its own)
    read_end.kind = FdKind::pipe_read;
    write_end.kind = FdKind::pipe_write;
    write_end.writable = true;
    read_end.pipe_idx = write_end.pipe_idx = pi;
    read_end.flags = write_end.flags = static_cast<uint32_t>(flags) & kOpenNonblock;
    return linux_install_pair(e, read_end, write_end, (flags & kOpenCloexec) != 0, to);
}

// FD_CLOEXEC belongs to the number, not to the open file: a duplicate begins without it.
// (It used to be copied, and exec closed the very descriptor that a program had just
// duplicated for what it was about to run.)
int linux_dup_fd(Esper *e, uint32_t fd, uint32_t from, bool shut) {
    Genten *const f = mokuroku_get(*e->files, fd);
    if (f == nullptr) return -9; // -EBADF
    const int n = mokuroku_reserve(*e->files, from, linux_fd_limit(e));
    if (n < 0) genten_drop(f);
    else mokuroku_lead(*e->files, static_cast<uint32_t>(n), f, shut);
    return n;
}

int linux_dup3_fd(Esper *e, uint32_t from, uint32_t to, uint64_t flags) {
    if ((flags & ~uint64_t{kOpenCloexec}) != 0 || from == to) return -22;
    if (to >= linux_fd_limit(e)) return -9;
    Genten *const f = mokuroku_get(*e->files, from), *was = nullptr;
    if (f == nullptr) return -9;
    if (const int no = mokuroku_replace(*e->files, to, f, (flags & kOpenCloexec) != 0, &was); no != 0) {
        genten_drop(f);
        return no;
    }
    if (was != nullptr) file_closed(e, was);
    return static_cast<int>(to);
}

namespace {

// The first line of a script: `#!`, the interpreter, and all that is left of the line as ONE
// argument, or none (Linux load_script()). The line may be cut off behind that name, but not
// in it. `head`: the first 256 bytes of the file, zeros behind its end, and one more.
bool script_line(char *head, char **interpreter, char **argument) {
    constexpr uint32_t kHead = 256;
    const auto blank = [](char c) { return c == ' ' || c == '\t'; };
    uint32_t name = 2, end = 0;
    while (end < kHead && head[end] != '\n') ++end;
    if (end == kHead) {
        end = kHead - 1;
        while (name < kHead && blank(head[name])) ++name;
        uint32_t behind = name;
        while (behind < kHead && !blank(head[behind]) && head[behind] != 0) ++behind;
        if (behind == kHead) return false;
    }
    while (end > 2 && blank(head[end - 1])) --end;
    head[end] = 0;
    for (name = 2; blank(head[name]);) ++name;
    if (head[name] == 0) return false;
    uint32_t p = name;
    while (head[p] != 0 && !blank(head[p])) ++p;
    *interpreter = head + name;
    *argument = nullptr;
    if (head[p] == 0) return true;
    head[p++] = 0;
    while (blank(head[p])) ++p;
    *argument = head + p;
    return true;
}

} // namespace

int64_t linux_exec(int idx, const ExecAsked &asked, uint64_t *frame) {
    Esper *e = esper_at(static_cast<uint32_t>(idx));
    // setuid() to somebody who has as many tasks as they may have already succeeds, for too many
    // programs do not look at what it returns. This is where it is found out, unless there is
    // room by now (Linux do_execveat_common()).
    if (e->too_many && ledger_has(e->uid, Good::tasks) > e->group->rlimits[6 /*RLIMIT_NPROC*/].cur) return -11;
    e->too_many = false;
    Program program;
    int64_t no;
    if (asked.file != nullptr) {
        LateranSection section;
        no = program_of(e, *asked.file, section, &program);
    } else {
        no = program_open(e, *asked.way, &program, asked.stay ? Last::stay : Last::follow);
    }
    if (no != 0) return no;
    char name[sizeof(e->name)]; // what `ps` shows: the last part of what was called, for a script too
    {
        const char *from = asked.file != nullptr ? program.name() : asked.called, *last = from;
        for (const char *p = from; *p != 0; ++p) if (*p == '/') last = p + 1;
        uint32_t n = 0;
        for (; last[n] != 0 && n + 1 < 16 && n + 1 < sizeof(name); ++n) name[n] = last[n];
        name[n] = 0;
    }
    Shorthand given(e);
    if (no = given.take(asked.argv, asked.envp, asked.called); no != 0) return no;

    // Is it a script? Then its interpreter is the program, which may be a script again.
    char head[257], called[257];
    for (uint32_t depth = 0;; ++depth) {
        if (program.file().fs != 0 && lateran_handle_writers(program.file())) return -26; // -ETXTBSY: somebody writes to it
        for (char &c : head) c = 0;
        if (no = program_read(program, head, sizeof(head) - 1); no < 0) return no;
        if (head[0] != '#' || head[1] != '!') break;
        char *interpreter = nullptr, *argument = nullptr;
        if (!script_line(head, &interpreter, &argument)) return -8;
        if (asked.shut) return -2; // the interpreter would not find the script any more
        if (no = given.script(interpreter, argument, depth == 0 ? asked.called : called); no != 0) return no;
        copy_str(called, interpreter, sizeof(called));
        program.close();
        Route way(e, interpreter);
        if (no = program_open(e, way, &program); no != 0) return no;
        if (depth == 5) return -40; // -ELOOP
    }
    uint32_t was = 0; // what its tracer calls this thread, which becomes the leader of its process
    {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        if (e->tracer != nullptr) was = number_seen(e->number, e->tracer);
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
    }
    if (no = start_program(static_cast<uint32_t>(idx), program, &given, /*ours=*/false); no != 0) return no;
    copy_str(e->name, name, sizeof(e->name));
    // FD_CLOEXEC: now that nothing can fail any more those are closed. (A terminal's master that
    // sshd had marked used to stay open in what it ran, and no session ever came to an end.)
    for (int64_t fd = 0; fd >= 0;) {
        {
            const MokurokuLook open(e->files);
            for (bool shut = false; (fd = open.next(static_cast<uint32_t>(fd))) >= 0; ++fd) {
                (void)open.at(static_cast<uint32_t>(fd), &shut);
                if (shut) break;
            }
        }
        if (fd >= 0) (void)linux_fd_close(e, static_cast<uint32_t>(fd));
    }
    // execve resets CAUGHT signal handlers to SIG_DFL (Linux semantics): the new
    // image must NOT inherit the old program's handler addresses, which now point
    // into the replaced image. This was the worker-shutdown fault: java -version's
    // worker thread inherited sh's SIGCHLD handler 0x44a654 -- an address in sh's
    // code that became java brk heap after exec -- and on signal delivery the
    // kernel set ELR=that handler, so the worker took an instruction-abort blr'ing
    // into non-exec brk (JVMRC=139). SIG_DFL(0)/SIG_IGN(1) are preserved, caught
    // handlers (>1) reset. (Mirrors Linux flush_signal_handlers on exec.)
    {
        const uint64_t lock_flags = anti_skill_lock_irqsave(g_esper_lock);
        SighandTable *actions = esper_sigh(e);
        for (uint32_t s = 1; s <= kSignals; ++s) {
            if (actions->sig_handler[s] > 1) actions->sig_handler[s] = 0; // -> SIG_DFL
            // (All else that sigaction() was told is forgotten for every signal: SA_NOCLDWAIT, too.)
            actions->sig_restorer[s] = 0;
            actions->sig_flags[s] = 0;
            actions->sig_act_mask[s] = 0;
        }
        anti_skill_unlock_irqrestore(g_esper_lock, lock_flags);
    }
    // execve also drops the alternate signal stack: ss_sp pointed into the now-
    // replaced address space (Linux clears it in the exec path too).
    e->ss_sp = 0;
    e->ss_size = 0;
    e->ss_flags = 2; // SS_DISABLE
    // CLONE_VFORK: the child has now replaced its address space (load_elf_into_
    // slot gave it a fresh ttbr0), so the parent can safely resume on the old
    // shared stack.
    const uint64_t vfork_flags = anti_skill_lock_irqsave(g_esper_lock);
    esper_vfork_over_locked(*e);
    if (mental_out_wants(*e, kEventExec)) {
        e->out = {};
        e->out.on = true;
        e->out.event = kEventExec;
        e->out.message = was;
    }
    anti_skill_unlock_irqrestore(g_esper_lock, vfork_flags);
    esper_kick_secondaries();
    load_ctx(e, frame);
    return 0;
}

// --- file helpers shared with the Linux ABI (declared in usermode.hpp) -----

// open(2) with these flags: may it be written?
static bool opens_to_write(uint32_t how) {
    const uint32_t access = how & 3u; // (3: neither for reading nor for writing)
    return (access == 1 || access == 2) && (how & kOpenPath) == 0;
}

// A file or a directory is opened. It is taken by the THING, `file` or opened.place.at: the open
// file holds it as long as it is there itself, so nothing that happens to the name afterwards --
// unlink, a rename over it, a rename of it -- changes what is read and written. The mount it was
// found in is in use for as long.
// (`section`: what was asked and answered about the path still holds in it. From here on it is
// the file itself, and the table of descriptors has a lock that comes first.)
// (O_TRUNC: if the file cannot be emptied it is not opened, either. The descriptor cannot fail after that:
// linux_number().)
static int install_file(Esper *e, Genten &opened, const LateranHandle &file, uint32_t how, LateranSection *section) {
    const bool empty = (how & kOpenTrunc) != 0;
    opened.kind = FdKind::file;
    opened.writable = opens_to_write(how);
    genten_opened(opened, how);
    {
        LateranSection held;
        if (opened.is_dir ? !place_hold(opened.place) : file.fs != 0 && !lateran_handle_dup(file)) return -12;
        if (!opened.is_dir) {
            opened.file = file;
            mount_use(opened.place.mount, opened.writable, true);
            // Whoever may change it counts from now on, and from then on nobody starts to run it
            // any more (elf_open). Only then is it asked whether somebody does already.
            const bool changes = opened.writable || empty;
            lateran_handle_writer(file, changes, true);
            if (changes && shahon_running(file)) {
                if (!opened.writable) lateran_handle_writer(file, true, false);
                genten_let_go(opened);
                return -26; // -ETXTBSY
            }
        }
    }
    if (section != nullptr) section->leave();
    if (empty) {
        int64_t no = 0;
        if (file.fs != 0) {
            no = hound_tried([&] { return lateran_handle_truncate(file, 0); });
            lateran_handle_writer(file, !opened.writable, false);
        } else if (!linux_file_in_proc(opened)) { // (there is nothing to empty in /proc)
            char room[kLateranPath];
            no = lateran_write_file(fd_text(opened, room), "", 0);
        }
        if (no < 0) {
            genten_let_go(opened);
            return static_cast<int>(no);
        }
    }
    if (folios_missed()) { // (whatever it was: it is opened when all of it can be looked at)
        genten_let_go(opened);
        return -5;
    }
    return linux_install_fd(e, opened, (how & kOpenCloexec) != 0);
}

// What is mapped of a file that has no handle (/host, the files baked into the
// kernel): its bytes as they are now. nullptr: *error says why.
Shahon *file_snapshot(const Esper *e, const char *path, int64_t *error) {
    const int64_t size = size_of(path);
    constexpr uint32_t kAtOnce = 64 * 1024;
    *error = size < 0 ? -2 : -12;
    auto *const some = size < 0 ? nullptr : static_cast<char *>(dark_matter_alloc(kAtOnce));
    Shahon *o = some == nullptr ? nullptr : shahon_memory((static_cast<uint64_t>(size) + 4095) / 4096); // (nobody else knows of it)
    for (int64_t off = 0, n = 0; o != nullptr && off < size; off += n) {
        n = read_named_file(path, static_cast<uint64_t>(off), some, size - off < kAtOnce ? static_cast<uint32_t>(size - off) : kAtOnce);
        if (n == 0) break; // it has become shorter
        if (n > 0 && shahon_store(e, o, static_cast<uint64_t>(off), some, static_cast<uint64_t>(n)) == n) continue;
        if (n < 0) *error = -5; // -EIO
        shahon_drop(o);
        o = nullptr;
    }
    dark_matter_free(some);
    return o;
}

int linux_open_found(Esper *e, const Found &at, uint32_t how, LateranSection *section) {
    Genten opened;
    opened.is_dir = at.st.is_dir;
    opened.place = at.place;
    // (A link: O_PATH|O_NOFOLLOW, a descriptor that is only a name for it.)
    // (Of a FIFO and of a socket's file, too.)
    return install_file(e, opened, at.st.is_dir ? LateranHandle() : at.st.handle, how, section);
}

// One of the files that are in the kernel itself.
static int open_built_in(Esper *e, const char *name) {
    if (bookshelf_find(name) == nullptr) return -2;
    Genten opened;
    copy_str(opened.place.text, name, sizeof(opened.place.text));
    return install_file(e, opened, LateranHandle(), 0, nullptr);
}

// Contents that change take the set-id bits of a program with them, unless whoever changes
// them may keep those (CAP_FSETID) -- Linux file_remove_privs().
// Why nothing could be written: no space, too long, no memory; all else is an I/O error.
static int64_t not_written(const Genten &f, int64_t no) {
    return no == -28 || no == -27 || no == -12 || (no == -1 && f.file.fs == kLateranHandleTmpfs /* it is sealed */) ? no : -5;
}

static void drop_set_ids(const Esper *e, const Genten &f) {
    if (f.file.fs == 0 || visitor(e).can(kCapFsetid)) return;
    LateranSection section;
    LateranEntry st = {};
    if (!lateran_handle_stat(f.file, &st)) return;
    const uint32_t left = church_mode_touched(st);
    if (left != (st.mode & 07777u) && lateran_handle_chmod(f.file, left).good()) kazakiri_through(f, IN_ATTRIB);
}

int linux_file_reopen(Esper *e, const Genten &of, uint32_t how, LateranSection *section) {
    Genten opened;
    opened.place = of.place;
    if ((how & kOpenTrunc) != 0) drop_set_ids(e, of);
    return install_file(e, opened, of.file, how, section);
}

// `cap` bytes of a file from `off` on, a piece at a time: there is one lock for all files, and others want something in between.
static int64_t read_in_pieces(const LateranHandle &file, uint64_t off, char *buf, uint64_t cap) {
    constexpr uint64_t kPiece = 128 * 1024;
    for (uint64_t done = 0;;) {
        const uint64_t end = kPiece - (off + done) % kPiece, some = cap - done < end ? cap - done : end;
        const int64_t n = lateran_handle_pread(file, off + done, buf + done, static_cast<uint32_t>(some));
        if (n > 0) done += static_cast<uint64_t>(n);
        if (n < 0 && done == 0) return -5; // -EIO
        if (n != static_cast<int64_t>(some) || done == cap) return static_cast<int64_t>(done);
    }
}

int64_t linux_file_read(Genten &f, char *buf, uint64_t cap) {
    if (f.kind != FdKind::file || f.unreadable) return -9; // -EBADF: not opened for reading
    const uint64_t off = f.tell();
    int64_t n;
    if (f.file.fs != 0) { // the file itself, whatever has become of its name
        if (cap == 0) return 0;
        n = read_in_pieces(f.file, off, buf, cap);
    } else if (f.is_dir) {
        return -21; // -EISDIR
    } else if (linux_file_in_proc(f)) { // [Bank] one text for the whole of a reading, in whatever pieces
        n = procfs_read_on(f.place.text, f.reading, off, buf, cap);
    } else {
        if (cap == 0) return 0;
        char room[kLateranPath];
        n = read_named_file(fd_text(f, room), off, buf, cap > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<uint32_t>(cap));
        if (n < 0) n = -5; // it is not there any more, or cannot be read
    }
    if (n > 0) f.seek(off + static_cast<uint64_t>(n));
    return n;
}

int64_t linux_file_pread(const Genten &f, char *buf, uint64_t cap, uint64_t offset) {
    if (f.kind != FdKind::file || f.unreadable) return -9;
    if (cap > 0xffffffffULL) cap = 0xffffffffULL;
    if (f.file.fs != 0) return cap != 0 ? read_in_pieces(f.file, offset, buf, cap) : 0;
    if (linux_file_in_proc(f)) return procfs_read(f.place.text, offset, buf, cap);
    char room[kLateranPath];
    const int64_t n = read_named_file(fd_text(f, room), offset, buf, static_cast<uint32_t>(cap));
    return n >= 0 ? n : -5;
}

// Writes these pieces, one behind the other, at `off`, or behind the end (O_APPEND): where that is now, wherever the
// position may be, for somebody else may have written there; it is looked up again under the
// file system's lock (lateran_handle_append()), and that is held until the last of them: it is one write, and what two
// processes append does not get mixed up. *landed: where it went.
static int64_t write_at(Esper *e, const Genten &f, const IoVec *them, uint64_t count, uint64_t off, bool append, bool *hit_limit, uint64_t *landed) {
    uint64_t len = 0;
    for (uint64_t i = 0; i < count; ++i) len += them[i].len;
    if (append) {
        const int64_t size = linux_file_size(f);
        if (size >= 0) off = static_cast<uint64_t>(size);
        else if (folios_missed()) return -5; // (where the end is comes from the disk yet)
    }
    if (len > 0xffffffffULL) len = 0xffffffffULL;
    // [SystemScan] RLIMIT_FSIZE, as in Linux's generic_write_checks(): a write that begins at the
    // limit or behind it is -EFBIG, one that crosses it goes as far as that. The signal is sent
    // by the call itself when all of its result is known (linux_raise_sigxfsz()).
    const uint64_t most = e->group->rlimits[1 /*RLIMIT_FSIZE*/].cur;
    if (most != ~uint64_t(0)) {
        if (off >= most) {
            if (hit_limit != nullptr) *hit_limit = true;
            return -27;
        }
        if (len > most - off) len = most - off;
    }
    drop_set_ids(e, f);
    *landed = off;
    for (uint64_t done = 0, before = 0, i = 0;;) { // (piece i begins with byte `before`)
        int64_t n = 0;
        for (LateranSection section; done < len;) {
            for (; done - before >= them[i].len; ++i) before += them[i].len;
            const char *const buf = reinterpret_cast<const char *>(them[i].base + (done - before));
            const uint64_t end = before + them[i].len < len ? before + them[i].len : len;
            const uint32_t left = static_cast<uint32_t>(end - done);
            uint64_t at = off + done;
            if (f.file.fs != 0) {
                // The file itself: one without a name, or with another, is written where it is now, and
                // nothing is ever made under the old name.
                n = append ? lateran_handle_append(f.file, buf, left, &at) : lateran_handle_pwrite(f.file, at, buf, left);
            } else {
                char room[kLateranPath];
                const char *const path = fd_text(f, room);
                n = append ? lateran_pwrite_append(path, buf, left, &at) : lateran_pwrite(path, at, buf, left);
            }
            if (n <= 0) break;
            *landed = at - done; // (where all of it would begin that ends there)
            done += static_cast<uint64_t>(n);
            if (static_cast<uint64_t>(n) < left) break;
        }
        // (If it is not all, because there was no memory: some is got, and the rest is written.)
        if (done == len || !hound_hunts()) return done != 0 || n >= 0 ? static_cast<int64_t>(done) : not_written(f, n);
    }
}

int64_t linux_file_write(Esper *e, Genten &f, const char *buf, uint64_t len, bool *hit_limit) {
    if (f.kind != FdKind::file || !f.writable) return -9; // -EBADF
    if (len == 0) return 0; // (and the position stays where it is)
    const uint64_t off = f.tell();
    if (linux_file_in_proc(f)) {
        const int64_t told = procfs_write(f.place.text, off, buf, len);
        if (told > 0) f.seek(off + static_cast<uint64_t>(told));
        return told;
    }
    const IoVec all{reinterpret_cast<uint64_t>(buf), len};
    return linux_file_write_vector(e, f, &all, 1, nullptr, f.append(), hit_limit);
}

int64_t linux_file_write_vector(Esper *e, Genten &f, const IoVec *them, uint64_t count, const uint64_t *at, bool append, bool *hit_limit) {
    if (f.kind != FdKind::file || !f.writable) return -9;
    uint64_t landed = 0;
    const int64_t n = write_at(e, f, them, count, at != nullptr ? *at : f.tell(), append, hit_limit, &landed);
    if (n >= 0 && at == nullptr) f.seek(landed + static_cast<uint64_t>(n));
    return n;
}

// (With O_APPEND Linux appends whatever offset pwrite() is given: pwrite(2), BUGS.)
int64_t linux_file_pwrite(Esper *e, const Genten &f, const char *buf, uint64_t len, uint64_t offset, bool *hit_limit) {
    if (f.kind != FdKind::file || !f.writable) return -9;
    if (len == 0) return 0;
    if (linux_file_in_proc(f)) return procfs_write(f.place.text, offset, buf, len);
    const IoVec all{reinterpret_cast<uint64_t>(buf), len};
    uint64_t landed;
    return write_at(e, f, &all, 1, offset, f.append(), hit_limit, &landed);
}

static int64_t size_of(const char *path) {
    LateranEntry entry;
    if (lateran_stat(path, &entry)) return static_cast<int64_t>(entry.size);
    const BookshelfFile *const own = bookshelf_find(path); // (one that is in the kernel itself)
    return own != nullptr ? static_cast<int64_t>(own->size) : -1;
}
int64_t linux_file_size(const Genten &f) {
    if (f.kind != FdKind::file) return -1;
    if (f.file.fs != 0) {
        LateranEntry st = {};
        return lateran_handle_stat(f.file, &st) ? static_cast<int64_t>(st.size) : -1;
    }
    char room[kLateranPath];
    return size_of(fd_text(f, room));
}

bool linux_file_in_proc(const Genten &f) {
    return f.kind == FdKind::file && f.file.fs == 0 && !f.place.layered && !f.place.numbered() && procfs_path(f.place.text);
}
bool linux_file_place(const Genten &f, char *abs, int *overlay) {
    int in = -1;
    LateranEntry st;
    const bool there = place_look(f.place, &st, abs, &in);
    if (overlay != nullptr) *overlay = in;
    return there;
}
bool linux_file_stat(const Genten &f, LateranEntry *out, LateranSection *held) {
    if (f.kind != FdKind::file) return false;
    if (f.file.fs != 0) return lateran_handle_stat(f.file, out);
    if (linux_file_in_proc(f)) {
        if (held != nullptr) held->leave();
        return lateran_stat(f.place.text, out);
    }
    char abs[kLateranPath];
    int overlay = -1;
    return place_look(f.place, out, abs, &overlay) || (!f.place.layered && !f.place.numbered() && lateran_stat(f.place.text, out));
}

int64_t linux_file_truncate(Esper *e, const Genten &f, uint64_t new_size) {
    if (f.file.fs == 0) {
        char room[kLateranPath];
        return lateran_truncate(fd_text(f, room), new_size);
    }
    drop_set_ids(e, f);
    return lateran_handle_truncate(f.file, new_size);
}

// What is open and has no handle: see above. (Of an overlay it is the upper layer's directory
// that is changed.)
static int64_t place_to_change(const Genten &f, char *abs) {
    int overlay = -1;
    if (!linux_file_place(f, abs, &overlay)) return -2; // -ENOENT
    return procfs_path(abs) ? -30 : overlay_raise(overlay, abs, /*itself=*/true); // -EROFS
}
int64_t linux_file_chmod(const Genten &f, uint32_t mode) {
    if (f.kind != FdKind::file) return -9;
    if (f.file.fs != 0) return lateran_handle_chmod(f.file, mode).no;
    char abs[kLateranPath];
    LateranSection section;
    if (const int64_t no = place_to_change(f, abs); no != 0) return no;
    return lateran_chmod(abs, mode).no;
}
int64_t linux_file_utime(const Genten &f, const LateranTime &atime, const LateranTime &mtime) {
    if (f.kind != FdKind::file) return -9;
    if (f.file.fs != 0) return lateran_handle_utime(f.file, atime, mtime).no;
    char abs[kLateranPath];
    LateranSection section;
    if (const int64_t no = place_to_change(f, abs); no != 0) return no;
    return lateran_utime(abs, atime, mtime).no;
}
int64_t linux_file_chown(const Genten &f, uint32_t uid, uint32_t gid) {
    if (f.kind != FdKind::file) return -9;
    if (f.file.fs != 0) return lateran_handle_chown(f.file, uid, gid).no;
    char abs[kLateranPath];
    LateranSection section;
    if (const int64_t no = place_to_change(f, abs); no != 0) return no;
    return lateran_chown(abs, uid, gid).no;
}

LateranHandle linux_lock_on(const Genten &f) {
    if (f.kind != FdKind::file) return {};
    return f.file.fs != 0 ? f.file : f.is_dir ? f.place.at : LateranHandle{};
}

// [Collar] A number of `e`'s has led to `f` until now, whose reference goes along. When a process
// closes ANY descriptor of a file, all the record locks it has on that file go, whichever one
// they were made through: that is POSIX, and what makes "open, read, close" of a lock file by
// the lock's own holder a way to lose the lock. (O_PATH is no open file: filp_close().)
static void file_closed(const Esper *e, Genten *f) {
    if (!f->name_only()) collar_drop_posix(linux_lock_on(*f), e->tgid);
    genten_drop(f);
}

bool linux_fd_close(Esper *e, uint32_t fd, Genten **taken) {
    Genten *const f = mokuroku_take(*e->files, fd);
    if (f == nullptr) return false;
    if (taken == nullptr) {
        file_closed(e, f);
        return true;
    }
    if (!f->name_only()) collar_drop_posix(linux_lock_on(*f), e->tgid);
    *taken = f;
    return true;
}

// The number of address spaces in use, for /proc/index_resources (leak monitoring).
uint32_t as_ref_active_count() {
    return reality_active_count(); // address-space count now lives in the reality pool
}

// ---- the locks of whoever ends (set_robust_list(); Linux exit_robust_list()) ---
//
// The C library keeps, for each thread and in the memory of the program, a list of the robust locks that this thread has: each is a
// word with the number of its owner. When the thread is gone the word says so (FUTEX_OWNER_DIED), and one of those who sleep there
// wakes up and has it: with EOWNERDEAD. The lock may lie in memory that other processes have, too.
namespace {
constexpr uint32_t kLockAwaited = 0x80000000u, kLockOwnerDied = 0x40000000u, kLockOwner = 0x3fffffffu;
// `begun`: it was about to take this one, or to let go of it. False: that is no word that it can write, and what comes after it is worth as little.
bool leaves_lock(Esper &t, uint64_t word, uint32_t number, bool begun) {
    uint32_t is = 0;
    if (word % 4 != 0 || !pr2_copy_from_user(&t, word, &is, sizeof is)) return false;
    for (;;) {
        if (begun && (is & kLockOwner) == 0) { // it has let go of it, and not told anybody any more; or has been told, and not taken it any more
            futex_wake_user(&t, word, 1);
            return true;
        }
        if ((is & kLockOwner) != number) return true;
        const uint32_t awaited = is & kLockAwaited;
        const int done = pr2_swap_word(&t, word, &is, awaited | kLockOwnerDied);
        if (done < 0) return false;
        if (done == 0) continue;
        if (awaited != 0) futex_wake_user(&t, word, 1);
        return true;
    }
}
} // namespace
void leaves_locks(Esper &t) {
    const struct { uint64_t next, offset, begun; } none = {};
    auto head = none;
    const uint64_t at = t.robust_list;
    t.robust_list = 0;
    if (at == 0 || t.mm == nullptr || !pr2_copy_from_user(&t, at, &head, sizeof head)) return;
    // (The lowest bit of an address says that it is a lock with inheritance of priority. There are none here.)
    const uint32_t number = number_seen(t.number, &t);
    const uint64_t begun = head.begun & ~1ull;
    uint64_t entry = head.next & ~1ull;
    for (uint32_t most = 2048; entry != at && most != 0; --most) { // (it may be a circle, or anything)
        uint64_t next = 0;
        const bool more = pr2_copy_from_user(&t, entry, &next, sizeof next);
        if (entry != begun && !leaves_lock(t, entry + head.offset, number, false)) return;
        if (!more) return;
        entry = next & ~1ull;
    }
    if (begun != 0) (void)leaves_lock(t, begun + head.offset, number, true);
}

// ---- [SkillOut] letting go of what a dead task had (usermode.hpp) ------------
// `t` is this CPU's alone (Esper::Remains::leaving); no lock is held.
static void let_go(Esper &t) {
    leaves_locks(t);
    // Who waits for the end of a thread waits for this word to become 0. Nobody can when
    // the memory goes with it (Linux mm_release()).
    if (t.clear_child_tid != 0 && t.mm != nullptr && t.mm->refs > 1) {
        const uint32_t zero = 0;
        (void)pr2_copy_to_user(&t, t.clear_child_tid, &zero, 4);
        futex_wake_user(&t, t.clear_child_tid, 1); // (also if that could not be written)
    }
    t.clear_child_tid = 0;
    exterior_gone(t);
    linux_call_over(&t); // (it may have died in the middle of one)
    uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const EsperTables tables = esper_tables_take_locked(&t);
    PersonalReality *const mm = t.mm;
    void *const io_iov = t.io_iov;
    scan_memory_gone_locked(t, mm);
    t.mm = nullptr;
    t.io_iov = nullptr;
    Ear *const ears = t.ears; // (they are down since it died, and stay down)
    t.ears = nullptr;
    t.ears_room = 0;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    dark_matter_free(io_iov);
    dark_matter_free(ears);
    esper_tables_put(tables);
    collar_process_over(*t.group);
    esper_goes_on(); // (who has heard of that does not wait until the memory is gone)
    exterior_for(&t); // (who detaches from a segment now)
    reality_unref_mm(mm);
    exterior_for(nullptr);
    personal_reality_drop(t.ttbr0, t.space); // (that of a program of the native ABI)
    t.space = 0;
    // With the last one in it a mount namespace goes, and what the files on its tmpfs hold.
    mounts_left(t.mount_ns);
    exterior_left(t.ipc_ns);
    kazakiri_ring(); // (of the files it had open, and of those that went with it)
}

// The word that a thread leaves behind may lie in a page that has to be copied first. If there is none to be had it is looked
// for from in there (hound_hunts()), and that comes here again: only so often, each time takes some of the stack.
constexpr uint8_t kReapsDeep = 8;
static uint8_t g_reaps[kMaxCpus];

bool skill_out_reap() {
    uint8_t &deep = g_reaps[arch::this_cpu_id()]; // (interrupts are off)
    if (!esper_remains() || deep >= kReapsDeep) return false;
    ++deep;
    const FoliosOnTheSpot here; // (what they leave behind has nothing to do with what the caller is at)
    const uint64_t begun = arch::counter();
    bool any = false;
    for (Esper *t = nullptr;;) {
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        if (t != nullptr) esper_settle_locked(*t); // (it may be gone after this)
        else esper_sweep_locked();
        // Interrupts are off: after a tick's time the rest is left for the next occasion.
        t = any && arch::counter() - begun >= last_order_interval_cycles() ? nullptr : esper_take_remains_locked();
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        if (t == nullptr) break;
        if (!any) esper_rests(false);
        any = true;
        esper_goes_on();
        let_go(*t);
    }
    --deep;
    return any;
}

int skill_out_leave(int idx) {
    teleport_enter(teleport_nobody());
    pr2_note_active_mm(nullptr);
    esper_left(*esper_at(static_cast<uint32_t>(idx)));
    (void)skill_out_reap();
    const int next = esper_pick_and_claim();
    esper_kick_secondaries();
    return next;
}

void leave_dead(int idx, uint64_t *frame) {
    const int next = skill_out_leave(idx);
    if (next < 0) leave_user();
    load_ctx(esper_at(static_cast<uint32_t>(next)), frame);
}

// Tear the running Esper down with the given exit code and hand the CPU to
// the next ready Esper. Shared by Index SYS_exit and Linux exit.
void exit_and_schedule(int idx, int64_t code, uint64_t *frame) {
    esper_exit_task(*esper_at(static_cast<uint32_t>(idx)), static_cast<int32_t>(code));
    leave_dead(idx, frame);
}

// ---- [Accelerator] a transfer that sleeps part way -------------------------
// A blocking write to a pipe or a connected stream socket goes on until
// everything is written, and recv(MSG_WAITALL) until everything has arrived
// (Linux pipe_write, unix_stream_sendmsg, tcp_sendmsg, the MSG_WAITALL loops).
// Index returned as soon as part of the request had been transferred: 65536
// of 200000 bytes into a pipe, 8192 into a unix socket, 1400 into a TCP
// connection -- and a program that takes a blocking write for complete, the
// usual way to write one, lost the rest without a word.
//
// A call that sleeps is made again from its svc, so the count transferred before is kept in the task, and it goes on
// from there. The system-call layer notes it before every attempt that may sleep. Whatever ends the call before
// it is through ends it with that count, and then it is never made again, SA_RESTART or not: call_cut_short(), and
// the places that have a reason of their own (linux_xfer_cut_short()). A signal that runs no handler and a stop
// leave the call where it is.
uint64_t linux_xfer_progress(const Esper *e) {
    if (!e->xfer_active) return 0;
    if (e->svc.nr != 243 /*recvmmsg*/ && e->svc.nr != 269 /*sendmmsg*/) return e->xfer_done;
    return e->xfer_messages + (e->xfer_done != 0 ? 1 : 0); // a message cut short counts
}
uint64_t linux_xfer_resume(const Esper *e) { return e->xfer_active ? e->xfer_done : 0; }
void linux_xfer_note(Esper *e, uint64_t done, uint32_t messages, uint64_t until) {
    e->xfer_active = done != 0 || messages != 0 || until != 0;
    e->xfer_done = done;
    e->xfer_messages = messages;
    e->xfer_until = until;
}
void linux_xfer_end(Esper *e) {
    e->xfer_active = e->xfer_knows = false;
    e->xfer_done = e->xfer_control = e->xfer_until = 0;
    e->xfer_messages = 0;
    e->xfer_writer = {};
}
uint64_t linux_xfer_cut_short(Esper *e, int64_t otherwise) {
    const uint64_t done = linux_xfer_progress(e);
    linux_xfer_end(e);
    return done != 0 ? done : static_cast<uint64_t>(otherwise);
}

namespace {

// Sleeps until there is something in the pipe, or room for a write of `write_len`: that is what
// the write itself asks, and any other question would either go round and round here or sleep
// beside a pipe that has room (must_wait() in aiwass.cpp). False: try again, in a loop.
// Nothing has been written to the frame: a caller that just returned gave user space its own x0
// back. The programs of the native ABI did, and `lastorder` hung now and then.
uint64_t g_write_len[kMaxCpus];
bool pipe_takes_it(int pipe_idx) { return aiwass_write_ready(pipe_idx, g_write_len[arch::this_cpu_id()]); }
bool park_on_pipe(int idx, int pipe_idx, bool is_write, uint64_t write_len, uint64_t *frame) {
    g_write_len[arch::this_cpu_id()] = write_len;
    return ipc_park_unless_ready(idx, rest_for(Thing::pipe, pipe_idx, (is_write ? kHearOut : kHearIn) | kHearEnd), frame,
                                 is_write ? pipe_takes_it : aiwass_readable);
}

// One line typed at the console, for a program of the kernel's own: without its newline.
// false: asleep, the svc runs again. (It used to look for it again and again with interrupts
// off. The byte comes by interrupt: with one CPU it never did.)
bool native_console_read(int idx, char *buf, uint64_t len, uint64_t *frame, uint64_t *got) {
    for (;;) {
        uint8_t line[256];
        bool finished = false;
        const uint32_t cap = len < sizeof line ? static_cast<uint32_t>(len) : static_cast<uint32_t>(sizeof line);
        const int64_t n = sr_slave_try_read(kConsoleRelay, line, cap, &finished, nullptr);
        if (n > 0 || finished || cap == 0) {
            uint64_t end = n > 0 ? static_cast<uint64_t>(n) : 0;
            if (end != 0 && line[end - 1] == '\n') --end;
            for (uint64_t i = 0; i < end; ++i) buf[i] = static_cast<char>(line[i]);
            *got = end;
            return true;
        }
        if (ipc_park_unless_ready(idx, rest_for(Thing::slave, kConsoleRelay, kHearIn | kHearEnd), frame, sr_slave_has_input)) return false;
    }
}

// Make `e` the context the pending eret will resume (from a synchronous trap):
// switch to its address space, then load its registers/SP/ELR/SPSR.
void load_ctx(Esper *e, uint64_t *frame) {
    enter_space(e);
    pr2_note_active_mm(e->mm); // this CPU is now executing in e's address space
    esper_set_active_esper(e); // [HWEXEC] hardware-execution truth
    deliver_pending_status(e);
    asm volatile("msr tpidr_el0, %0" ::"r"(e->tpidr)); // per-thread TLS base
    if (e->started) {
        for (uint32_t i = 0; i < 31; ++i) {
            frame[i] = e->regs[i];
        }
        asm volatile("msr sp_el0, %0" ::"r"(e->sp_el0));
        user_ret_set_elr(e->elr);
        user_ret_set_spsr(e->spsr);
    } else {
        for (uint32_t i = 0; i < 31; ++i) {
            frame[i] = 0;
        }
        asm volatile("msr sp_el0, %0" ::"r"(e->stack_top));
        user_ret_set_elr(e->entry);
        user_ret_set_spsr(kSpsrEl0);
        e->started = true;
    }
    mental_out_steps_here(e->puppet.steps);
    // Restore e's NEON state (zeroed for a fresh Esper). The caller erets via
    // the trap frame; nothing in between touches FP (-mgeneral-regs-only).
    fpsimd_restore(e->fpsimd);
}

// resume_user_eret's asm assumes Esper::regs[i] is at byte offset 8*i. Catch a
// future Esper-struct rearrangement before it silently corrupts EL0 context.
static_assert(sizeof(reinterpret_cast<Esper*>(0)->regs) == 31 * 8,
              "Esper::regs must be 31 contiguous uint64_t for resume_user_eret");

// Preempt the running Esper from IRQ context: its EL0 state is in the IRQ frame
// (x0..x30, ELR at [32], SPSR at [33]) plus the live SP_EL0. Swap it (and the
// address space) for the next ready Esper so the pending eret resumes it.
void esper_preempt(uint64_t *frame, bool charge) {
    // Only preempt+save when this timer IRQ interrupted genuine EL0 user code.
    // We read the interrupted SPSR_EL1 mode bits (frame[kFrameSpsr], saved by
    // irq_entry): EL0t (==0) -> a user process; anything else -> kernel, skip.
    //
    // ★INVARIANT this trusts (root cause of the 2026-06-08 "resume_user_eret
    // x0=0 / 内核野写" HVF crash): frame[kFrameSpsr] is a RELIABLE EL0/EL1
    // discriminator ONLY because every kernel path that installs a *user*
    // SPSR_EL1 before its eret runs with IRQs masked -- so a timer IRQ can never
    // observe SPSR_EL1=EL0t while the CPU is actually still at EL1. The two paths
    // driven by the IRQ-ENABLED scheduler loop, resume_user_eret + enter_user,
    // mask IRQs across their install->eret window precisely for this (msr
    // daifset,#2 after the guard in user_switch.S; eret unmasks via the user
    // SPSR). Every other user-SPSR install (load_ctx, signal_enter_locked,
    // rt_sigreturn) runs in the synchronous-trap / IRQ-handler path, which is
    // IRQ-masked end to end (el0_sync_entry never re-enables IRQs). Before the
    // fix, an IRQ in the resume_user_eret window saw SPSR_EL1=EL0t (already
    // installed for the upcoming eret) -> this check passed -> esper_preempt
    // saved the EL1 *kernel* frame as the resuming Esper's user context,
    // corrupting cur->regs/elr (looked like a random cross-core wild write).
    // ⚠ If you ever enable IRQs around any user-SPSR install, you MUST mask them
    // across its install->eret window too, or this check will be fooled again.
    const bool from_user = ((frame[kFrameSpsr] >> 2) & 0x3) == 0;
    // (CPU time is not counted here: system_scan.hpp. But for cpu.max, which goes by beats; an
    // interrupt between two of them still runs preemption and checks for a dead current task,
    // and charges nobody.)
    if (!from_user) {
        return; // interrupted the kernel (EL1), not a user process -- don't save
    }
    const int idx = esper_running_index();
    if (idx < 0) {
        return;
    }

    // Pre-save cur's EL0 context into the Esper struct WHILE cur is still
    // state=running on this CPU. No other CPU can pick a running Esper, so
    // these writes don't race. The atomic [cur->state=ready + pick + claim]
    // happens inside esper_preempt_and_pick under g_esper_lock; once the
    // lock is released, cur's regs are visible to whichever CPU resumes
    // cur later (lock release-acquire ordering).
    Esper *cur = esper_at(idx);
    for (uint32_t i = 0; i < 31; ++i) {
        cur->regs[i] = frame[i];
    }
    cur->elr = frame[kFrameElr];
    cur->spsr = frame[kFrameSpsr];
    asm volatile("mrs %0, sp_el0" : "=r"(cur->sp_el0));
    asm volatile("mrs %0, tpidr_el0" : "=r"(cur->tpidr)); // preserve user-set TLS
    fpsimd_save(cur->fpsimd); // vectors still hold cur's values (kernel uses none)

    int next = esper_preempt_and_pick(idx, charge);

    if (next == kEsperCurDead) {
        // Another CPU has ended cur: NEVER go back to it. (The GIC's EOI is done -- this
        // runs as aleister's after-EOI hook.)
        next = skill_out_leave(idx);
        if (next < 0) {
            leave_user();
            __builtin_unreachable();
        }
    }

    // Its cgroup has had its share (cpu.max, io.max), and nobody else is there: the CPU has
    // nothing to do rather than give away what nobody else wants.
    if (next == kEsperCurRests) {
        leave_user();
        __builtin_unreachable();
    }
    // Delivery belongs to the actual EL0 return, after the final pick.
    // cur may already be running on another CPU when next >= 0.
    if (next < 0) return; // cur goes on

    Esper *n = esper_at(next);
    enter_space(n);
    pr2_note_active_mm(n->mm); // [SkillOut] this CPU now executes n's address
    // space -- without this note a preempt switch left g_cpu_active_mm stale at
    // the OLD Esper's mm, so a reality_unref of that mm spun its release
    // barrier against a core that had long moved on (until the safety valve).
    // Mirrors load_ctx's enter_space -> note -> set_active ordering.
    esper_set_active_esper(n); // [HWEXEC] hardware-execution truth
    deliver_pending_status(n);
    asm volatile("msr tpidr_el0, %0" ::"r"(n->tpidr)); // per-thread TLS base
    if (n->started) {
        for (uint32_t i = 0; i < 31; ++i) {
            frame[i] = n->regs[i];
        }
        frame[kFrameElr] = n->elr;
        frame[kFrameSpsr] = n->spsr;
        asm volatile("msr sp_el0, %0" ::"r"(n->sp_el0));
    } else {
        for (uint32_t i = 0; i < 31; ++i) {
            frame[i] = 0;
        }
        frame[kFrameElr] = n->entry;
        frame[kFrameSpsr] = kSpsrEl0;
        asm volatile("msr sp_el0, %0" ::"r"(n->stack_top));
        n->started = true;
    }
    mental_out_steps_here(n->puppet.steps); // (on every way back to EL0: here, in load_ctx() and in run_one_esper())
    // Load n's vectors so it resumes with its own NEON state. Safe to do now:
    // nothing between here and the irq_entry eret touches FP (-mgeneral-regs-only).
    fpsimd_restore(n->fpsimd);
}

} // namespace [anonymous]

// Schedule a previously claimed Esper (`next` already has state=running and
// g_running[cpu]=next via esper_pick_and_claim) onto the current CPU.
// Switches address space, then either enters fresh or resumes saved context.
// Returns via leave_user when the Esper parks / exits. Used by run_espers
// (boot core) and by el0_try_run_one (secondary cores in SMP EL0 mode).
// Tear down an Esper whose saved EL0 context was found corrupt (PC or SP
// outside the 39-bit EL0 VA range). The residual SMP wild-write occasionally
// smashes a parked Esper's saved e->elr/e->sp_el0 to a kernel high-half
// address; eret'ing there faults EL0 on a UXN kernel page. Ends it WITHOUT
// picking a successor -- the scheduler loop lets go of what it had and
// re-picks a clean Esper. Shared by run_one_esper's C-side guard and
// resume_user_eret's asm-side guard (resume_user_elr_corrupt).
static void kill_corrupt_esper(int next, const char *where) {
    namespace district = imaginary_number_district;
    Esper *e = (next >= 0) ? esper_at(static_cast<uint32_t>(next)) : nullptr;
    district::write("\n[ELRGUARD");
    district::write(where);
    district::write("] corrupt resume ctx");
    if (e != nullptr) {
        district::write(" pid "); district::dec(e->pid);
        district::write(" elr="); district::hex(e->elr);
        district::write(" sp_el0="); district::hex(e->sp_el0);
        district::write(" name "); district::write(e->name);
    }
    district::writeln(" -> esper killed (kernel survives)");
    // [HeavenCanceller] SIGSEGV: Linux force_sigsegv()s a task whose user
    // context cannot be restored (e.g. a bad sigreturn frame), so the waiting
    // parent sees WIFSIGNALED(SIGSEGV) -- not a stale WIFEXITED, and not a hang.
    if (e != nullptr) esper_fault_current(*e, 11 /*SIGSEGV*/);
}

// Asm-side ELRGUARD fallback, called from resume_user_eret right before `eret`
// when the PC/SP about to be installed into EL0 is not a canonical EL0 VA. This
// closes the SMP window between run_one_esper's C-side check (below) and the
// actual resume: a concurrent wild-write can smash this Esper's saved e->elr to
// a kernel address after the C check but before the value is reloaded for the
// resume call. We fault THIS CPU's running Esper; the asm then unwinds via
// leave_user back into the scheduler.
extern "C" void resume_user_elr_corrupt() {
    kill_corrupt_esper(esper_running_index(), "-asm");
}

void run_one_esper(int next) {
    namespace district = imaginary_number_district;
    Esper *e = esper_at(static_cast<uint32_t>(next));
    esper_set_active_esper(e); // [HWEXEC] hardware-execution truth (both branches eret into `next`)
    if (e->started) {
        // [MMGUARD] A resumable (started) Esper MUST own a live address space.
        // Under heavy fork/exec churn an Esper was observed resumed with
        // mm==nullptr -- its PersonalReality was torn down (page table freed +
        // zeroed) yet the Esper stayed schedulable, so the eret ran EL0 on a
        // stale/freed ttbr0 whose L3 reads 0 -> translation fault at a "valid"
        // VA (the [EL0 FAULT] mm==null / no-VMA signature). Catch it here:
        // killing it cleanly stops the wild run; the log exposes the state the
        // teardown left it in so the lifecycle race can be root-fixed.
        if (e->abi == Abi::Linux && e->mm == nullptr) {
            district::write("\n[MMGUARD] pid="); district::dec(e->pid);
            district::write(" name "); district::write(e->name);
            district::write(" state="); district::dec(static_cast<uint32_t>(e->state));
            district::write(" ttbr0="); district::hex(e->ttbr0);
            district::write(" elr="); district::hex(e->elr);
            district::writeln(" resumed with mm==null -> killing (lifecycle race)");
            kill_corrupt_esper(next, "");
            return;
        }
        // SPSR sanity check: M[4:0] == 0 means EL0t (only valid target).
        if ((e->spsr & 0x1F) != 0) {
            district::write("resume BAD SPSR=");
            district::hex(e->spsr);
            district::writeln("");
            for (;;) asm volatile("wfi");
        }
        // Corrupt-context guard. A resumed Esper's PC and SP must be canonical
        // EL0 VAs (below the 39-bit user ceiling 0x80_0000_0000). The residual
        // SMP wild-write occasionally smashes a parked Esper's saved e->elr to a
        // KERNEL high-half address (observed on HVF: resume_user_eret itself) --
        // eret'ing there faults EL0 on a UXN kernel page and looks like a random
        // crash. Catch it deterministically (this check is free and prints ONLY
        // on corruption, so it doesn't perturb timing / hide the Heisenbug) and
        // kill THIS Esper cleanly instead of wild-jumping; kernel + peers live.
        constexpr uint64_t kUserCeiling = 0x8000000000ULL; // 39-bit EL0 VA ceiling
        if (e->elr >= kUserCeiling || e->sp_el0 >= kUserCeiling) {
            // C-side catch. resume_user_eret's asm guard closes the remaining
            // window between here and the actual eret (see kill_corrupt_esper).
            kill_corrupt_esper(next, "");
            return;
        }
        enter_space(e);
        // [SkillOut] Hardware-truth note, mirroring load_ctx: without it a
        // secondary core resuming an Esper via this path ran EL0 with
        // g_cpu_active_mm[cpu]==nullptr, so a concurrent teardown's release
        // barrier saw "no core on this mm" and freed the page tables under
        // the executing core. Placed after the guards so an early corrupt-kill
        // return never leaves a stale claim.
        pr2_note_active_mm(e->mm);
        deliver_pending_status(e);
        fpsimd_restore(e->fpsimd); // resume this Esper's NEON state before eret
        // (This one had been left out: a tracee that an idle CPU picked up ran on freely, and
        // the tracer waited for its next stop until it ended.)
        mental_out_steps_here(e->puppet.steps);
        resume_user_eret(e->regs, e->sp_el0, e->elr, e->spsr, e->tpidr);
    } else {
        e->started = true;
        mental_out_steps_here(e->puppet.steps);
        enter_space(e);
        pr2_note_active_mm(e->mm); // [SkillOut] hardware-truth note (see above)
        fpsimd_restore(e->fpsimd); // zeroed for a fresh Esper: a clean FP slate
        enter_user(e->entry, e->stack_top);
    }
    // enter_user / resume_user_eret return only via leave_user. Control
    // lands here on this CPU; caller decides what to do next.
}

// Try to run one EL0 Esper on the current CPU. Returns true if one ran (and
// has since exited / parked). Returns false if no Esper was ready. Idle
// Sisters call this each loop so secondary cores participate in EL0
// scheduling (SMP). The pick + claim is atomic so two CPUs cannot both
// resume the same Esper -- the bug that motivated the SMP locking pass.
bool el0_try_run_one() {
    if (!misaka_network_user_mode_active()) return false;
    (void)skill_out_reap();
    // From here on it is called if there is something for it: interrupts are masked, and stay so
    // until it sleeps. CPU 0 must always check deadlines under the lock.
    esper_rests(true);
    const int next = arch::this_cpu_id() != 0 && esper_no_ready_observed() ? -1 : esper_pick_and_claim();
    if (next < 0) {
        esper_leaves_to_others();
        return false;
    }
    run_one_esper(next);
    genten_position_reap(); // (nothing may be held once the task has left)
    orsola_ends(true);
    kazakiri_ring();
    return true;
}

namespace { // re-enter anon for the rest (run_espers, spawn_elf, etc.)

// Is there any program that has not come to its end?
bool somebody_lives() {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const Esper *e = esper_next_locked(0);
    while (e != nullptr && !esper_task_alive(*e)) e = esper_next_locked(e->slot + 1);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    return e != nullptr;
}

void run_espers() {
    namespace district = imaginary_number_district;

    // Boot core's primary EL0 scheduler loop. Other CPUs participate via
    // idle_entry calling el0_try_run_one() once misaka_network_set_user_mode
    // has been activated by us below. With per-CPU g_running + g_user_kctx
    // (see esper.cpp + user_switch.S) any CPU can hold a different Esper.
    if (arch::this_cpu_id() != 0) {
        district::writeln("run_espers: not on boot core, returning.");
        return;
    }

    if (!somebody_lives()) {
        district::writeln("no runnable Esper.");
        return;
    }

    district::writeln("Scheduling Esper(s) at EL0...");
    district::typed_to_terminal(true); // until the kernel's own shell reads again
    misaka_network_set_user_tick(&esper_preempt);
    misaka_network_set_user_mode(true);

    for (;;) {
        // (As in look_for_work(): what comes after this look ends the sleep below.)
        arch::disable_irq();
        esper_rests(true);
        const int next = esper_pick_and_claim();
        if (next < 0) {
            esper_leaves_to_others(); // (whose time has come, for one)
            if (skill_out_reap()) continue;
            // Nobody is ready. If nobody sleeps either, every program has come to its end, and
            // the kernel's own shell goes on.
            if (!somebody_lives()) break;

            // What the network has to do comes first: somebody may be ready then.
            if (drivers::misaka_mail_stirs() || net_next_due() <= arch::counter()) {
                esper_rests(false);
                esper_goes_on();
                net_beat();
                continue;
            }
            if (pen_stirs()) { // the same for the disk
                esper_rests(false);
                esper_goes_on();
                pen_beat();
                continue;
            }

            // Nothing to do: the timer is set for whoever wants to be woken next, and not for a
            // hundred beats a second. (After a second somebody looks in any case. What is typed, and
            // what the network brings, comes with an interrupt of its own.)
            uint64_t cap;
            asm volatile("mrs %0, cntfrq_el0" : "=r"(cap));
            if (cap == 0) cap = last_order_interval_cycles(); // shouldn't happen
            // The card calls when it has something (misaka_mail_calls()). As long as it has not
            // shown that it does, somebody has to look there 100 times a second.
            const bool look = drivers::misaka_mail_status().present && !drivers::misaka_mail_calls();
            const uint64_t idle_flags = anti_skill_lock_irqsave(g_esper_lock);
            const uint64_t now = arch::counter();
            // While anybody runs on another CPU, or waits for one, this one keeps the beat: it is
            // the one that notices deadlines, and a task can set one at any time.
            if (look || esper_able_locked() != 0) cap = last_order_interval_cycles(); // ~10 ms (100 Hz)
            uint64_t delta = cap;
            if (const uint64_t due = esper_next_due_locked(); due != 0 && (due <= now || due - now < delta))
                delta = due > now ? due - now : 1;
            // Publish the same check that the timer code selected. A remote
            // deadline earlier than this check needs to interrupt CPU 0.
            const uint64_t check = last_order_idle_deadline(now + delta);
            esper_cpu0_sleeps_until_locked(check);
            anti_skill_unlock_irqrestore(g_esper_lock, idle_flags);

            drivers::othinus_cpu_suspend();
            esper_rests(false);
            arch::enable_irq();
            arch::isb(); // (what is pending is taken here)
            continue;
        }

        run_one_esper(next);
        // enter_user / resume_user_eret return only via leave_user, which
        // restores run_espers's saved kernel context (callee-saved regs + SP).
        // Control lands here; the loop re-picks the next ready Esper.
        genten_position_reap(); // (nothing may be held once the task has left)
        orsola_ends(true);
        kazakiri_ring();
    }

    misaka_network_set_user_mode(false);
    esper_rests(false);
    district::typed_to_terminal(false);
    district::write("All Espers finished; back in kernel (EL");
    district::dec(arch::current_el());
    district::writeln(").");
    arch::enable_irq();
}

// Embedded program: runs from .user_text at its high VA, with a shared high-VA stack,
// and has nothing in the low half.
void spawn_embedded(const char *name, void (*fn)()) {
    const int slot = esper_create(name);
    if (slot < 0) {
        imaginary_number_district::writeln("process table full.");
        return;
    }
    Esper *e = esper_at(slot);
    if (!esper_tables_begin(e)) {
        esper_abort_create(slot);
        imaginary_number_district::writeln("no memory for its descriptors.");
        return;
    }
    e->entry = reinterpret_cast<uint64_t>(fn);
    e->stack_top = reinterpret_cast<uint64_t>(__user_stack_end);
    e->ttbr0 = teleport_nobody();
    e->started = false;
    (void)esper_born(slot); // the scheduler can pick it from now on
}

// Disk program: create an Esper and load a PIE ELF into its private address space.
bool spawn_elf(const char *name) {
    const int slot = esper_create(name);
    if (slot < 0) {
        imaginary_number_district::writeln("process table full.");
        return false;
    }
    if (!esper_tables_begin(esper_at(slot)) || !load_elf_into_slot(static_cast<uint32_t>(slot), name, /*ours=*/true)) {
        esper_abort_create(slot);
        return false;
    }
    return esper_born(slot) == 0;
}

} // namespace

// Current task only. A killed peer may still be inside its syscall, so
// only SkillOut may take its buffer, once its last CPU reference is gone.
void linux_forget_io_vector(Esper *e) {
    void *copy = e->io_iov;
    e->io_iov = nullptr;
    dark_matter_free(copy);
}

// (When the call is over it is forgotten.)
void linux_begin_io_wait(Esper *e, const Genten &f) {
    e->io_wait = {};
    e->io_wait.identity = f.identity;
}

// Under g_esper_lock, after the operation and the final readiness check
// both said "would block". Only the task's own call has a deadline. An
// alias changing the option cannot extend an already timed call.
static bool socket_wait_expired(Esper *e, const Genten &f) {
    if (f.kind != FdKind::socket && f.kind != FdKind::unix_sock && f.kind != FdKind::netlink) return false;
    if (e->abi != Abi::Linux) return false;
    const auto direction = linux_socket_wait_direction(e->svc.nr);
    if (direction == SocketWaitDirection::None) return false;
    auto &w = e->io_wait;
    const uint64_t now = arch::counter();
    if (w.identity != 0 && w.identity == f.identity) return w.deadline != 0 && now >= w.deadline;
    // Record an unlimited wait too. Changing the option through an alias
    // while this call sleeps affects the next call, even after a short read.
    const int64_t us = __atomic_load_n(direction == SocketWaitDirection::Send ? &f.sndtimeo_us : &f.rcvtimeo_us, __ATOMIC_RELAXED);
    if (us < 0) return true;
    linux_begin_io_wait(e, f);
    w.timed_socket = us > 0;
    w.deadline = us ? linux_relative_counter_deadline(now, us / 1000000, (us % 1000000) * 1000) : 0;
    return false;
}

bool ipc_park_unless_ready(int idx, const Rest &rest, uint64_t *frame, bool (*ready)(int)) {
    Esper &me = *esper_at(static_cast<uint32_t>(idx));
    const Genten *const file = me.call.file; // what the call works with; nullptr: it is no call of that kind
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (!esper_task_alive(me)) { // (another CPU has ended it: it neither sleeps nor looks again)
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        leave_dead(idx, frame);
        return true;
    }
    if (rest.bell != 0) {
        me.ear.alone = rest.alone;
        (void)item_hang_locked(me.ear, rest.bell, rest.what);
    }
    item_barrier(); // (the ears of a poll have been hung before)
    const bool there = ready != nullptr && ready(rest.id);
    const bool late = !there && file != nullptr && socket_wait_expired(&me, *file);
    const bool deep = thing_is_deep(thing_of(rest.bell)); // (esper_sleeps_deep(): a stop, or a signal, has time)
    // Whoever sends it something puts that down under this lock: either it is here already, or the
    // sender finds it asleep. (Linux signal_pending_state() in schedule().)
    const bool away = !there && !late && !deep && me.abi == Abi::Linux && called_away_locked(me);
    if (there || late || away) {
        item_take_down_locked(me.ear);
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        if (there) return false; // it has come just now: once more
        if (late) { // (A TCP handshake goes on; a unix connect() has not begun.)
            me.io_wait = {};
            frame[0] = linux_xfer_cut_short(&me, me.svc.nr == 203 && file->kind != FdKind::unix_sock ? -115 : -11);
            return true;
        }
        // A poll has something to write yet, and who waits for a semaphore or the like has no file: they
        // see to it at the top of their loops.
        if (file == nullptr || me.poll_armed) return false;
        frame[0] = static_cast<uint64_t>(call_cut_short(me, frame));
        return true;
    }
    if (!deep && me.job_pending_stop != 0) {
        item_take_down_locked(me.ear);
        return stops_in_call_locked(me, frame, flags);
    }
    sleeps_in_call(me, frame);
    me.ipc_wait_kind = rest.bell != 0 ? Esper::IpcWaitKind::Thing : Esper::IpcWaitKind::Poll;
    // Whatever has a deadline takes it along: wake_sleepers_locked() puts the task back on a CPU
    // when the time is up (and the idle loop wakes for it), the call is made again, and finds
    // that. It is armed HERE, where the sleep is certain, and nowhere earlier: whoever does not
    // sleep after all must leave none behind. (One left on a task that then stops, or sleeps in
    // a futex without a timeout, would wake it.) A socket's follows the file, any other the call.
    me.wake_cntpct = file != nullptr && me.io_wait.identity == file->identity ? me.io_wait.deadline : me.svc.until;
    esper_deadline_armed_locked(me.wake_cntpct);
    lies_down(idx, frame, flags);
    return true;
}

int64_t linux_pipe_write(int idx, const Genten &f, const char *buf, uint64_t len, uint64_t *frame, bool waits) {
    if (f.kind != FdKind::pipe_write && !(f.kind == FdKind::pipe_read && f.pipe_both)) return -9; // -EBADF
    // Nothing to write is nothing to wait for, however full the pipe (Linux pipe_write()).
    if (len == 0) return 0;
    // What there is room for arrives whole, however long it takes to find the memory for it: a reader may count on that, as
    // on Linux, where the pipe is locked meanwhile. In parts only if nobody can give any.
    bool part = false;
    for (uint64_t done = 0;;) {
        const int64_t n = aiwass_write(f.pipe_idx, buf + done, len - done, part);
        if (n > 0) {
            wake_pipe_readers(f.pipe_idx);
            done += static_cast<uint64_t>(n);
        }
        if (n != kAiwassBrokenPipe && n != kAiwassWouldBlock) {
            if (done < len && hound_hunts()) continue; // (there was no memory for all of it)
            if (n < 0 && !part) {
                part = true;
                continue;
            }
            return done != 0 ? static_cast<int64_t>(done) : n;
        }
        if (done != 0) return static_cast<int64_t>(done);
        if (n == kAiwassBrokenPipe) return -32; // -EPIPE
        if (f.nonblock() || !waits) return -11; // -EAGAIN
        if (park_on_pipe(idx, f.pipe_idx, /*is_write=*/true, len, frame)) return kFdParked;
    }
}

int64_t linux_pipe_read(int idx, const Genten &f, char *buf, uint64_t len, uint64_t *frame) {
    if (f.kind != FdKind::pipe_read) return -9;
    // A read of nothing takes nothing out of the pipe, and does not wait (Linux pipe_read()).
    if (len == 0) return 0;
    Esper *e = esper_at(static_cast<uint32_t>(idx));
    const int pi = f.pipe_idx;
    for (;;) {
        // No more of the buffer is looked at than there is to put into it: a reader with a large
        // one for small messages does not pay for all of it, and one that has to wait not at all.
        int64_t n = 0; // (the end: no writer is left)
        for (;;) {
            const uint64_t there = aiwass_waiting(pi), want = there < len ? there : len;
            if (want != 0) {
                const uint64_t good = pr2_prepare_user_prefix(e, reinterpret_cast<uint64_t>(buf), want, true);
                n = good != 0 ? aiwass_read(pi, buf, good) : -14;
            } else if (!aiwass_readable(pi)) {
                n = kAiwassWouldBlock;
            } else if (aiwass_waiting(pi) != 0) {
                continue; // it has come just now
            }
            break;
        }
        if (n == kAiwassBrokenPipe) return 0; // the end: all writers have closed it
        if (n != kAiwassWouldBlock) {
            if (n > 0) wake_pipe_writers(pi); // there is room again
            return n;
        }
        if (f.nonblock()) return -11;
        if (park_on_pipe(idx, pi, /*is_write=*/false, 0, frame)) return kFdParked;
    }
}

// The Index-ABI pipe calls: the same shape as the two above.
// Try; when the call has to wait, park -- and when park_on_pipe answers "the
// other side acted before you could sleep", try again. The three call sites
// used to ignore that answer and return: x0 still held the descriptor number
// (the character, for putc), so read() / write() "returned" it with nothing
// transferred and putc dropped its byte. It takes the peer acting on another
// CPU between the first try and the scheduler lock; it is what hung
// `lastorder` about once in forty boots (the killer's one-byte read of its
// "ready" token came back as the descriptor number, the killer took that for
// an error and left without sending the kill). Test: native `pipewin`.
//
// true: the call is finished and *result is its value. false: parked or
// switched away -- `frame` now belongs to whoever runs next, so the caller
// must return without touching it.
// The open file of a native process. (It has one thread and a table of its own, so the file
// stays as long as the call does.)
Genten *native_file(const Esper *e, uint64_t fd) {
    if (fd >= kFilesMost || e->files == nullptr) return nullptr;
    const MokurokuLook open(e->files);
    return open.at(static_cast<uint32_t>(fd));
}
bool native_pipe_write(int idx, int pi, const char *buf, uint64_t len,
                       uint64_t *frame, int64_t *result) {
    for (;;) {
        const int64_t n = aiwass_write(pi, buf, len);
        if (n == kAiwassWouldBlock) {
            if (park_on_pipe(idx, pi, /*is_write=*/true, len, frame)) return false;
            continue;
        }
        if (n != kAiwassBrokenPipe) wake_pipe_readers(pi); // data arrived; let readers retry
        *result = n; // kAiwassBrokenPipe is -1, the Index-ABI "failed"
        return true;
    }
}

bool native_pipe_read(int idx, int pi, char *buf, uint64_t len,
                      uint64_t *frame, int64_t *result) {
    for (;;) {
        const int64_t n = aiwass_read(pi, buf, len);
        if (n == kAiwassWouldBlock) {
            if (park_on_pipe(idx, pi, /*is_write=*/false, 0, frame)) return false;
            continue;
        }
        if (n > 0) wake_pipe_writers(pi); // space freed; writers retry
        *result = n; // 0 is the end of the stream; bytes otherwise
        return true;
    }
}

void run_user() {
    spawn_embedded("user", &user_entry);
    run_espers();
}

void run_user_fault() {
    spawn_embedded("userfault", &user_fault_entry);
    run_espers();
}

void run_elf(const char *name) {
    if (spawn_elf(name)) {
        run_espers();
    }
}

// Spawn a Linux ELF with a real argv (and optional envp), then run. Used by
// the Necessarius `linuxrun` shell command -- the equivalent of `run_elf` but
// passing argv so e.g. busybox can pick its applet from argv[0]. argv strings
// are copied into a kernel buffer so the caller can reuse its own line buffer.
void run_elf_argv(const char *name, const char *const *argv, uint32_t argc,
                  const char *const *envp, uint32_t envc) {
    namespace district = imaginary_number_district;
    const int slot = esper_create(name);
    if (slot < 0) {
        district::writeln("linuxrun: there is no room for another program.");
        return;
    }
    if (!esper_tables_begin(esper_at(slot)) ||
        !load_elf_into_slot(static_cast<uint32_t>(slot), name, /*ours=*/true, argv, argc, envp, envc)) {
        esper_abort_create(slot);
        return;
    }
    (void)esper_born(slot);
    run_espers();
}

void run_coexec(const char *names) {
    char name[32];
    uint32_t spawned = 0;
    while (*names) {
        while (*names == ' ') {
            ++names;
        }
        uint32_t n = 0;
        while (*names && *names != ' ' && n + 1 < sizeof(name)) {
            name[n++] = *names++;
        }
        name[n] = 0;
        if (n > 0 && spawn_elf(name)) {
            ++spawned;
        }
    }
    if (spawned > 0) {
        run_espers();
    } else {
        imaginary_number_district::writeln("coexec: nothing to run.");
    }
}

// Who waits for a futex hangs its ear on the bell of the word, looks at the word, and sleeps, all
// of it under g_esper_lock (Linux: under the lock of the hash bucket). Who wakes has changed the
// word before: either the one sees that, or the other finds the ear.

// What identifies a futex word. Linux get_futex_key: a word in memory that
// address spaces genuinely share is the same futex for all of them, so it is
// keyed by what is mapped there and the offset in that; a word in private memory belongs to one
// address space and is keyed by (address space, virtual address). The second
// kind used to be keyed by its physical page too -- which fork() breaks: the
// page turns copy-on-write, the next write moves the word to a fresh page, and
// a thread already waiting stayed listed under the old one. A worker thread's
// fork() followed by its exit left pthread_join waiting forever.
struct FutexKey {
    const void *mm; // the address space, or the object that is shared; nullptr: `word` is a physical address
    uint64_t word;
};
// false: there is nothing at that address (or it is no word of the program's).
bool futex_key(Esper *e, uint64_t uaddr, bool to_itself, FutexKey *key) {
    constexpr uint64_t kUserEnd = 0x8000000000ull;
    if (uaddr > kUserEnd - 4) return false;
    *key = {static_cast<const void *>(e->mm), uaddr};
    // FUTEX_PRIVATE_FLAG: nobody else waits there, so nobody has to ask what kind of memory it is.
    if (to_itself && e->mm != nullptr) return true;
    const uint64_t phys = pr2_user_phys(e, uaddr);
    if (phys == 0) return false;
    if (e->mm == nullptr) *key = {nullptr, phys};
    else if (pr2_user_shared(e, uaddr, &key->mm, &key->word) && key->mm == nullptr) key->word = phys;
    return true;
}
// (Two words may have the same bell. Who rings compares the key as well.)
uint64_t futex_bell(const FutexKey &key) {
    const uint64_t x = (key.word ^ reinterpret_cast<uint64_t>(key.mm) * 0x9E3779B97F4A7C15ull) * 0xD6E8FEB86659FD93ull;
    return bell_of(Thing::futex, x ^ x >> 32);
}
bool sleeps_at(const Esper &e, const FutexKey &key) {
    return e.ipc_wait_kind == Esper::IpcWaitKind::Futex && e.wait_futex_key == key.word && e.wait_futex_mm == key.mm;
}
// They are called together first: whoever is woken takes its ear out of the circle.
struct Sleepers {
    Esper *first = nullptr, **last = &first;
    void add(Esper &e) {
        e.rung_next = nullptr;
        *last = &e;
        last = &e.rung_next;
    }
    void wake_locked() {
        for (Esper *e = first; e != nullptr;) {
            Esper *const next = e->rung_next;
            call_answers_locked(*e, 0);
            e = next;
        }
    }
};
// Wakes `count` of those who sleep there, in the order in which they came. At least one, as
// Linux does, whatever number it is told. How many it was.
int futex_wake_key(const FutexKey &key, int count, uint32_t bitset = 0xffffffffu) {
    const uint64_t bell = futex_bell(key);
    item_barrier();
    if (!item_heard(bell)) return 0; // as good as always, for a lock that nobody fights for
    int woken = 0;
    Sleepers them;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    for (Ear *ear = item_first_locked(bell); ear != nullptr; ear = item_next_locked(*ear)) {
        Esper &e = *ear->who;
        if (!sleeps_at(e, key) || (e.wait_futex_bitset & bitset) == 0) continue;
        them.add(e);
        if (++woken >= count) break;
    }
    them.wake_locked();
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (woken > 0) esper_kick_secondaries(); // futex wake (mutex/join) -> spread
    return woken;
}
// FUTEX_REQUEUE, FUTEX_CMP_REQUEUE: `wake` of them wake up, and of the others up to `move` sleep
// on at another word from now on. (pthread_cond_broadcast(): all are to have the mutex, and only
// one can.) `expect`: only if this is still in the word. How many that were, both together.
int64_t futex_requeue(Esper *me, uint64_t uaddr, const FutexKey &from, const FutexKey &to, int wake, int move, const uint32_t *expect) {
    const uint64_t bell = futex_bell(from), goal = futex_bell(to);
    int count = 0;
    if (expect != nullptr && !pr2_prepare_user_range(me, uaddr, sizeof(uint32_t), /*write=*/false)) return -14;
    Sleepers them;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (uint32_t is = 0; expect != nullptr) {
        const int64_t no = !pr2_copy_from_user(me, uaddr, &is, sizeof is) ? -14 : is != *expect ? -11 : 0;
        if (no != 0) {
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            return no;
        }
    }
    for (Ear *ear = item_first_locked(bell), *next; ear != nullptr && count - wake < move; ear = next) {
        next = item_next_locked(*ear);
        Esper &e = *ear->who;
        if (!sleeps_at(e, from)) continue;
        if (++count <= wake) {
            them.add(e);
            continue;
        }
        e.wait_futex_key = to.word;
        e.wait_futex_mm = to.mm;
        if (goal != bell) (void)item_hang_locked(e.ear, goal, kHearIn);
    }
    them.wake_locked();
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (them.first != nullptr) esper_kick_secondaries();
    return count;
}
// Wake waiters on the word at `uaddr` of e's address space (thread exit's
// clear_child_tid). Resolves the key only now, after any write to the word.
int futex_wake_user(Esper *e, uint64_t uaddr, int count) {
    FutexKey key;
    return futex_key(e, uaddr, false, &key) ? futex_wake_key(key, count) : 0;
}

int64_t futex_waits(Esper &me, uint64_t *frame, uint64_t uaddr, uint32_t op, uint32_t val, uint32_t bitset) {
    SystemCall &c = me.svc;
    if (c.wall.on) c.until = linux_absolute_counter_deadline(&me, 0, c.wall.sec, c.wall.nsec) | 1u; // (0 would be no limit)
    const auto up = [&c] { return c.until != 0 && arch::counter() >= c.until; };
    const auto cut = [&]() -> int64_t {
        if (c.until == 0) return kRestart;
        me.later = Later{98, {uaddr, op, val, bitset}, c.until, c.wall};
        return kRestartLater;
    };
    // It has slept, and been called away from that: what is in the word now does not matter.
    if (c.struck && !up() && called_away(me)) return cut();
    FutexKey key;
    if (!futex_key(&me, uaddr, (op & 0x80) != 0, &key)) return -14;
    // (The first look is made without the lock: the page may have to be fetched, and stays then
    // until the second one; and the word may have changed already.)
    uint32_t is = 0;
    if (!pr2_prepare_user_range(&me, uaddr, sizeof is, /*write=*/false) || !pr2_copy_from_user(&me, uaddr, &is, sizeof is)) return -14;
    if (is != val) return -11;
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (!esper_task_alive(me)) {
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        leave_dead(static_cast<int>(me.slot), frame);
        return kFdParked;
    }
    (void)item_hang_locked(me.ear, futex_bell(key), kHearIn);
    item_barrier();
    // The word is read at the program's address, and now: it may lie in another page than a
    // moment ago. (The first write after a fork() moves it. Read where it had been, it still
    // had the old value, and a wake that had come in between was lost.)
    const bool there = pr2_copy_from_user(&me, uaddr, &is, sizeof is);
    // Already out of time (a zero timeout, a deadline in the past, or one that passed while
    // this task was stopped): ETIMEDOUT, ahead of any signal, as in Linux's futex_wait.
    const int64_t no = !there ? -14 : is != val ? -11 : up() ? -110 : 0;
    const bool away = no == 0 && called_away_locked(me);
    if (no != 0 || away || me.job_pending_stop != 0) item_take_down_locked(me.ear);
    if (no != 0 || away) {
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        return away ? cut() : no;
    }
    if (stops_in_call_locked(me, frame, flags)) return kFdParked;
    sleeps_in_call(me, frame);
    me.ipc_wait_kind = Esper::IpcWaitKind::Futex;
    me.wait_futex_key = key.word;
    me.wait_futex_mm = key.mm;
    me.wait_futex_bitset = bitset;
    me.wake_cntpct = c.until;
    esper_deadline_armed_locked(c.until);
    lies_down(static_cast<int>(me.slot), frame, flags);
    return kFdParked;
}

// Linux futex(uaddr, op, val, timeout, uaddr2, val3): FUTEX_WAIT, FUTEX_WAKE and
// their _BITSET forms, plus REQUEUE / CMP_REQUEUE. The order of the checks follows Linux
// (kernel/futex/syscalls.c): the timeout is read and validated first, then the clock flag, the bitset,
// the word's alignment and address, and only then the value.
int64_t linux_futex(Esper &me, uint64_t *frame) {
    const uint64_t uaddr = frame[0];
    const uint32_t flags = static_cast<uint32_t>(frame[1]), op = flags & 0x7f;
    const bool to_itself = (flags & 0x80) != 0; // FUTEX_PRIVATE_FLAG
    const uint32_t val = static_cast<uint32_t>(frame[2]);
    const bool waits = op == 0 /*FUTEX_WAIT*/ || op == 9 /*FUTEX_WAIT_BITSET*/;
    const bool by_the_wall = (flags & 256 /*FUTEX_CLOCK_REALTIME*/) != 0;
    if (waits && frame[3] != 0 && !me.svc.begun) {
        int64_t ts[2];
        if (!pr2_copy_from_user(&me, frame[3], ts, sizeof ts)) return -14;
        const uint64_t sec = static_cast<uint64_t>(ts[0]), nsec = static_cast<uint64_t>(ts[1]);
        if (poll_timespec_invalid(sec, nsec)) return -22;
        // FUTEX_WAIT: for so long. FUTEX_WAIT_BITSET: until then.
        if (op == 9 && by_the_wall) me.svc.wall = {true, ts[0], nsec};
        else me.svc.until = (op == 0 ? linux_relative_counter_deadline(arch::counter(), sec, nsec) : linux_absolute_counter_deadline(&me, 1, ts[0], nsec)) | 1u;
    }
    // FUTEX_CLOCK_REALTIME belongs to FUTEX_WAIT_BITSET (and to PI operations
    // that do not exist here).
    if (by_the_wall && op != 9) return -38;                                             // -ENOSYS
    if (op != 0 && op != 1 && op != 3 && op != 4 && op != 9 && op != 10) return -38;
    uint32_t bitset = 0xffffffffu; // FUTEX_WAIT / FUTEX_WAKE: FUTEX_BITSET_MATCH_ANY
    if (op == 9 || op == 10) bitset = static_cast<uint32_t>(frame[5]);
    // A futex is an aligned 32-bit word (Linux get_futex_key).
    if (bitset == 0 || (uaddr & 3) != 0) return -22;
    if (waits) return futex_waits(me, frame, uaddr, flags, val, bitset);
    // FUTEX_REQUEUE (3), FUTEX_CMP_REQUEUE (4): `val` wake up, and of the others up to frame[3]
    // sleep on at the word frame[4].
    const bool moves = op == 3 || op == 4;
    const int wake = static_cast<int>(val), move = static_cast<int>(static_cast<uint32_t>(frame[3]));
    if (moves && (wake < 0 || move < 0)) return -22;
    FutexKey key; // what waiters and wakers meet on
    if (!futex_key(&me, uaddr, to_itself, &key)) return -14;
    if (!moves) return futex_wake_key(key, wake, bitset);
    const uint32_t expect = static_cast<uint32_t>(frame[5]);
    if ((frame[4] & 3) != 0) return -22;
    FutexKey to;
    return futex_key(&me, frame[4], to_itself, &to) ? futex_requeue(&me, uaddr, key, to, wake, move, op == 4 ? &expect : nullptr) : -14;
}

// clone(flags, stack, parent_tid, tls, child_tid): fork(), vfork(), pthread_create().
//
// Only CLONE_THREAD puts the new task into the caller's process. Whether the two have their memory,
// their descriptors or what they do about signals in common are questions of their own.
int64_t linux_clone(Esper &me, uint64_t *frame) {
    Esper *const p = &me;
    const uint64_t flags = frame[0], stack = frame[1], parent_tid = frame[2], tls = frame[3], child_tid = frame[4];
    constexpr uint64_t kVm = 0x100, kFs = 0x200, kFiles = 0x400, kSighand = 0x800, kPidfd = 0x1000, kPtrace = 0x2000, kVfork = 0x4000,
                       kNewns = 0x20000, kSysvsem = 0x40000, kSettls = 0x80000, kParentSettid = 0x100000,
                       kChildCleartid = 0x200000, kDetached = 0x400000, kUntraced = 0x800000, kChildSettid = 0x1000000, kNewipc = 0x8000000,
                       kNewuser = 0x10000000;
    const bool thread = (flags & kCloneThread) != 0;
    // (The children of one that has called unshare(CLONE_NEWPID) go to a namespace that it is not in itself.)
    const bool away = p->births != &esper_space(*p);
    if ((flags & (kNewns | kFs)) == (kNewns | kFs) || (flags & (kNewuser | kFs)) == (kNewuser | kFs) ||
        (thread && !(flags & kSighand)) || ((flags & kSighand) && !(flags & kVm)) ||
        // The first process of a pid namespace does not hand a child to a father outside of it.
        ((flags & kCloneParent) && signal_guarded(*p)) ||
        (thread && ((flags & (kNewuser | kCloneNewPid)) || away)) || ((flags & kPidfd) && (flags & kDetached)) ||
        // Whoever goes to another IPC namespace leaves the semaphores behind, and what is to be
        // undone to them.
        (flags & (kNewipc | kSysvsem)) == (kNewipc | kSysvsem) || ((flags & kCloneNewPid) && away))
        return -22; // -EINVAL
    // (As unshare() asks for: UTS, IPC, PID, network, mounts, cgroups.)
    if ((flags & 0x6e020000u) != 0 && ((p->cap_eff >> kCapSysAdmin) & 1u) == 0) return -1; // -EPERM

    int slot;
    for (bool again = false; (slot = esper_create(p->name, p, flags)) < 0;) {
        if (slot != kSignalFirst) {
            // (The dead that nobody has seen to yet may still have what there is no room for.)
            if (again || !skill_out_reap()) return slot;
            again = true;
            continue;
        }
        // Something has come for this process that it sees to first, and then the call is made.
        const uint64_t irq = anti_skill_lock_irqsave(g_esper_lock);
        const bool alive = esper_task_alive(me), called = alive && called_away_locked(me);
        if (alive && !called && stops_in_call_locked(me, frame, irq)) return kFdParked;
        anti_skill_unlock_irqrestore(g_esper_lock, irq);
        if (called) return kRestartAlways;
        if (alive) continue; // (it was nothing)
        leave_dead(static_cast<int>(me.slot), frame);
        return kFdParked;
    }
    Esper *const c = esper_at(static_cast<uint32_t>(slot));
    const auto not_to_be = [slot](int64_t no) {
        esper_abort_create(slot);
        return no;
    };

    inherit(c, p);
    if ((flags & kVm) != 0) { // one memory for both, until the last one has left it
        c->mm = p->mm;
        reality_ref(c->mm);
        c->ttbr0 = p->ttbr0;
    } else if (!pr2_fork(p, c)) { // its own: each page is copied when one of the two writes to it
        return not_to_be(-12);
    }
    if (const int no = esper_tables_clone(p, c, (flags & kFiles) != 0, (flags & kSighand) != 0, (flags & kFs) != 0); no < 0)
        return not_to_be(no);
    // Namespaces of its own, but for the one of the numbers (esper_create()). They used to be asked
    // for, granted and not there: what a container mounted everybody saw.
    if (const int64_t no = linux_new_namespaces(c, flags & 0x5e020000u); no != 0) return not_to_be(no);
    if (!exterior_cloned(*c, *p, (flags & kSysvsem) != 0)) return not_to_be(-12);
    // The other stack for signals: a thread does not get that of the one that has made it, for
    // two cannot be on it. While a vfork() child has the memory its parent sleeps, and the
    // stack is the child's, too.
    if ((flags & (kVm | kVfork)) != kVm) {
        c->ss_sp = p->ss_sp;
        c->ss_size = p->ss_size;
        c->ss_flags = p->ss_flags;
    }

    begins_like(c, frame);
    if (me.lent.on) { // (what its tracer has put there when this call began)
        c->elr = me.lent.pc;
        c->regs[8] = me.lent.x8;
    }
    // Any stack that is given is the child's, whether the memory is shared or not (Linux
    // copy_thread()). It used to be honoured only with CLONE_VM, so clone(fn, stack, SIGCHLD) --
    // musl's clone() -- started the child on a copy of the parent's stack pointer.
    if (stack != 0) c->sp_el0 = stack;
    if ((flags & kSettls) != 0) c->tpidr = tls;
    // Each hears the number by which it knows the new task itself: in a pid namespace of its own the
    // child is 1, and to its parent it is somebody else.
    const uint32_t told = number_seen(c->number, p), own = number_seen(c->number, c);
    if ((flags & kChildCleartid) != 0) c->clear_child_tid = child_tid; // 0 and a wake-up when it ends (pthread_join())
    if ((flags & kChildSettid) != 0 && child_tid != 0) (void)pr2_copy_to_user(c, child_tid, &own, 4);
    // (musl's mutexes know their owner by this word: it has to be there before the thread runs.)
    if ((flags & kParentSettid) != 0 && parent_tid != 0) (void)pr2_copy_to_user(p, parent_tid, &told, 4);

    // Now it can run. The parent of a vfork() sleeps until the child has another program, or is
    // over: up to then they may have the same memory, and the same stack. That is on its way out
    // (way_out()): its tracer hears before that whom it has made, and after it that it goes on.
    const bool vfork = (flags & kVfork) != 0;
    const uint32_t event = vfork ? kEventVfork : (flags & 0xff /*CSIGNAL*/) != 17 ? kEventClone : kEventFork;
    const uint64_t irq = anti_skill_lock_irqsave(g_esper_lock);
    const int no = esper_born_locked(*c, p, flags);
    if (no == 0) {
        const bool tells = (flags & kUntraced) == 0 && mental_out_wants(me, event);
        if (tells || ((flags & kPtrace) != 0 && me.tracer != nullptr)) mental_out_born_locked(*c, me);
        if (vfork) {
            c->vfork_parent = p;
            p->vfork_child = c;
            p->vfork_number = number_hold(c->number);
        }
        if (tells || vfork) {
            me.out = {};
            me.out.on = true;
            me.out.vfork = vfork;
            me.out.result = told;
            if (me.tracer != nullptr) me.out.message = number_seen(c->number, me.tracer);
            if (tells) me.out.event = event;
        }
    }
    anti_skill_unlock_irqrestore(g_esper_lock, irq);
    if (no != 0) return not_to_be(no); // (-4: this process has been ended meanwhile, and nobody sees it)
    esper_kick_secondaries();
    return told;
}

// What a wait4() or waitid() asks for, and what it has found.
struct Waits {
    // (options)
    static constexpr uint32_t kNoHang = 1, kStopped = 2, kExited = 4, kContinued = 8, kNoWait = 0x01000000, kNoThread = 0x20000000,
                              kAll = 0x40000000, kClone = 0x80000000;
    uint32_t options = 0;
    enum class Of : uint8_t { any, one, group } of = Of::any;
    const Number *who = nullptr; // `one`, `group`; nullptr: there is nobody

    bool somebody = false;       // there is one that can still bring what is asked for
    uint32_t pid = 0, uid = 0;   // by the caller's numbers. 0: nothing has happened yet
    int32_t code = 0, status = 0;
    Usage usage;                 // of that process, with the children that it has waited for
    bool asks(uint32_t what) const { return (options & what) != 0; }
};
// Is this what has happened? Then the caller hears of it, and unless it only looks nobody does again.
bool wait_found_locked(Waits &w, const Esper &me, const Esper &t, int32_t code, int32_t status) {
    w.pid = number_seen(t.number, &me);
    w.uid = linux_id_seen(&me, t.uid, false);
    w.code = code;
    w.status = status;
    w.usage = scan_process_locked(*t.group);
    w.usage.add(t.group->waited);
    return true;
}
bool wait_ended_locked(Waits &w, const Esper &me, const Esper &t) {
    const uint32_t how = group_ended_how_locked(t), sig = how & 0x7f;
    return wait_found_locked(w, me, t, sig == 0 ? 1 : (how & 0x80) != 0 ? 3 : 2, // CLD_EXITED, _DUMPED, _KILLED
                             static_cast<int32_t>(sig == 0 ? how >> 8 : sig));
}
bool wait_goes_on_locked(Waits &w, const Esper &me, const Esper &t) {
    Group &g = *t.group;
    if (!w.asks(Waits::kContinued) || !g.continued) return false;
    if (!w.asks(Waits::kNoWait)) g.continued = false;
    return wait_found_locked(w, me, t, 6 /*CLD_CONTINUED*/, 18 /*SIGCONT*/);
}
// One that a thread of the caller's process traces. Its stops are told whatever the options are, and also
// to whoever is not its father; and so is its end, if it is a thread among others. (Linux wait_consider_task()
// for a tracer.)
bool wait_tracee_locked(Waits &w, const Esper &me, Esper &t) {
    Group &g = *t.group;
    Puppet &p = t.puppet;
    if (w.of == Waits::Of::group && g.pgrp != w.who) return false;
    const bool alive = esper_task_alive(t);
    if (alive || w.asks(Waits::kExited | Waits::kContinued)) w.somebody = true;
    if (p.over || (g.leader == &t && g.over)) {
        if (!w.asks(Waits::kExited)) return false;
        (void)wait_ended_locked(w, me, t);
        if (w.asks(Waits::kNoWait)) return true;
        if (p.over) group_tracer_has_asked_locked(t);
        else group_reap_locked(g, me.group);
        return true;
    }
    if (alive && p.stopped && !p.listens && !p.heard) {
        if (!w.asks(Waits::kNoWait)) p.heard = true;
        return wait_found_locked(w, me, t, 4 /*CLD_TRAPPED*/, static_cast<int32_t>(p.told));
    }
    return wait_goes_on_locked(w, me, t);
}
// A child of the caller's process: one that is over is gone after this. (Linux wait_consider_task())
bool wait_child_locked(Waits &w, const Esper &me, Group &g) {
    if (g.adopted || (w.of == Waits::Of::group && g.pgrp != w.who)) return false; // (init's, that nobody asks about)
    // Those that say so with another signal than SIGCHLD are looked for with __WCLONE, and only they.
    if (!w.asks(Waits::kAll) && (g.exit_signal != 17) != w.asks(Waits::kClone)) return false;
    Esper &leader = *g.leader;
    // If this process traces it as well, it hears of that as a tracer does, and of nothing twice.
    if (leader.tracer != nullptr && leader.tracer->group == me.group) return wait_tracee_locked(w, me, leader);
    if (!g.over || w.asks(Waits::kExited)) w.somebody = true;
    if (g.over) {
        if (leader.puppet.over) { // (whoever traces it hears first)
            w.somebody = true;
            return false;
        }
        if (!w.asks(Waits::kExited)) return false;
        (void)wait_ended_locked(w, me, leader);
        if (!w.asks(Waits::kNoWait)) group_reap_locked(g, me.group);
        return true;
    }
    if (!group_alive(g)) return false; // (it ends just now)
    if (w.asks(Waits::kStopped) && g.all_stopped && !g.stop_reported) {
        if (!w.asks(Waits::kNoWait)) g.stop_reported = true;
        return wait_found_locked(w, me, leader, 5 /*CLD_STOPPED*/, g.stop_signal);
    }
    return wait_goes_on_locked(w, me, leader);
}
// Children and tracees belong to the process: any thread may wait for what another one has made or
// attached to, but with __WNOTHREAD only for its own. (Linux __do_wait())
bool wait_look_locked(Waits &w, const Esper &me) {
    const auto ours = [&](const Esper *t) {
        return t == &me || (t != nullptr && !w.asks(Waits::kNoThread) && t->group == me.group);
    };
    if (w.of != Waits::Of::any && w.who == nullptr) return false;
    if (w.of == Waits::Of::one) {
        if (Group *const g = w.who->process; g != nullptr && ours(g->father) && wait_child_locked(w, me, *g)) return true;
        Esper *const t = w.who->task;
        return t != nullptr && ours(t->tracer) && wait_tracee_locked(w, me, *t);
    }
    const auto of = [&](const Esper &t) {
        for (Group *g = t.children.first, *next; g != nullptr; g = next) {
            next = g->sibling.after;
            if (wait_child_locked(w, me, *g)) return true;
        }
        for (Esper *x = t.tracees.first; x != nullptr; x = x->traced.after)
            if (wait_tracee_locked(w, me, *x)) return true;
        return false;
    };
    if (of(me)) return true;
    if (w.asks(Waits::kNoThread)) return false;
    for (const Esper *t = me.group->tasks.first; t != nullptr; t = t->in_group.after)
        if (t != &me && of(*t)) return true;
    return false;
}

int64_t linux_child_wait(Esper &me, uint64_t *frame, bool is_waitid) {
    const uint32_t options = static_cast<uint32_t>(frame[is_waitid ? 3 : 2]);
    const uint32_t allowed = (is_waitid ? Waits::kNoHang | Waits::kStopped | Waits::kExited | Waits::kContinued | Waits::kNoWait
                                        : Waits::kNoHang | Waits::kStopped | Waits::kContinued) |
                             Waits::kNoThread | Waits::kAll | Waits::kClone;
    const int32_t idtype = is_waitid ? static_cast<int32_t>(frame[0]) : 0;
    const int32_t id = static_cast<int32_t>(frame[is_waitid ? 1 : 0]);
    if ((options & ~allowed) || (is_waitid &&
        (!(options & (Waits::kStopped | Waits::kExited | Waits::kContinued)) || idtype < 0 || idtype > 2 ||
         (idtype == 1 && id <= 0) || (idtype == 2 && id < 0)))) return -22;
    if (!is_waitid && id == static_cast<int32_t>(0x80000000u)) return -3;
    Waits w;
    w.options = is_waitid ? options : options | Waits::kExited;
    if (is_waitid) w.of = idtype == 0 ? Waits::Of::any : idtype == 1 ? Waits::Of::one : Waits::Of::group;
    else w.of = id == -1 ? Waits::Of::any : id > 0 ? Waits::Of::one : Waits::Of::group;
    const uint64_t output = frame[is_waitid ? 2 : 1];
    const uint64_t record = frame[is_waitid ? 4 : 3]; // struct rusage

    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    if (!esper_task_alive(me)) { // (its process has been ended meanwhile)
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        leave_dead(static_cast<int>(me.slot), frame);
        return kFdParked;
    }
    // Which one that is, or which process group, is found out once: when the call goes on after a
    // sleep or a stop somebody else may have the number, or the caller be in another group.
    if (!me.svc.begun && w.of != Waits::Of::any) {
        const int64_t n = id < 0 ? -static_cast<int64_t>(id) : id;
        me.childwait_for = number_hold(n == 0 ? me.group->pgrp : number_meant_locked(&me, n));
    }
    w.who = me.childwait_for;
    int64_t r;
    if (wait_look_locked(w, me)) r = is_waitid ? 0 : static_cast<int64_t>(w.pid);
    else if (!w.somebody) r = -10; // -ECHILD
    else if ((options & Waits::kNoHang) != 0) r = 0;
    else if (called_away_locked(me)) r = kRestart; // (what has happened comes before that)
    else {
        if (stops_in_call_locked(me, frame, flags)) return kFdParked;
        sleeps_in_call(me, frame);
        me.ipc_wait_kind = Esper::IpcWaitKind::ChildWait;
        lies_down(static_cast<int>(me.slot), frame, flags);
        return kFdParked;
    }
    number_drop(me.childwait_for);
    me.childwait_for = nullptr;
    anti_skill_unlock_irqrestore(g_esper_lock, flags);

    if (record != 0 && w.pid != 0) {
        uint64_t usage[18];
        scan_rusage(w.usage, usage);
        if (!pr2_copy_to_user(&me, record, usage, sizeof usage)) return -14;
    }
    if (output == 0 || r < 0 || (!is_waitid && w.pid == 0)) return r;
    if (is_waitid) {
        const struct { int32_t signo, no, code, pad; uint32_t pid, uid; int32_t status; uint32_t rest[25]; } si = {
            w.pid != 0 ? 17 : 0, 0, w.code, 0, w.pid, w.uid, w.status, {}};
        static_assert(sizeof si == 128);
        return pr2_copy_to_user(&me, output, &si, sizeof si) ? r : -14;
    }
    const int32_t st = w.code == 1 ? w.status << 8 : w.code == 2 ? w.status : w.code == 3 ? w.status | 0x80 :
                       w.code == 6 ? 0xffff : w.status << 8 | 0x7f;
    return pr2_copy_to_user(&me, output, &st, sizeof st) ? r : -14;
}

// The running task lies down -- what for is written in it, and its context is saved -- and this CPU
// goes on with another one: the caller just returns. The lock is held, and let go of here.
void lies_down(int idx, uint64_t *frame, uint64_t flags) {
    const int next = esper_park_and_pick_locked(idx);
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    esper_kick_secondaries();
    if (next < 0) {
        leave_user();
        __builtin_unreachable();
    }
    load_ctx(esper_at(static_cast<uint32_t>(next)), frame);
}

namespace {

// [Group][HeavenCanceller] A task can die inside its own kernel entry: its
// thread group was ended from the outside in (a worker's kill() whose fatal
// signal a sibling took, a tgkill at a sibling), or a signal frame could not
// be set up and SIGSEGV was forced. The whole group was buried under the
// scheduler lock -- this task included -- so it must not go back to EL0 (it
// used to ghost-run until its core's next tick, free to issue more syscalls as
// a dead task). If this CPU still claims `idx` and it is dead, leave it.
// Returns true when it did (frame now belongs to another task).
bool linux_leave_if_dead(int idx, uint64_t *frame) {
    if (idx < 0 || esper_running_index() != idx) return false;
    Esper *self = esper_at(static_cast<uint32_t>(idx));
    if (self == nullptr || esper_task_alive(*self)) return false;
    leave_dead(idx, frame);
    return true;
}

} // namespace

void user_ret_set_elr(uint64_t value) {
    asm volatile("msr elr_el1, %0" ::"r"(value));
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu < kUserRetCpus) g_user_ret_elr[cpu] = value;
}
void user_ret_set_spsr(uint64_t value) {
    asm volatile("msr spsr_el1, %0" ::"r"(value));
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu < kUserRetCpus) g_user_ret_spsr[cpu] = value;
}
void user_ret_refresh() {
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu >= kUserRetCpus) return;
    asm volatile("mrs %0, elr_el1" : "=r"(g_user_ret_elr[cpu]));
    asm volatile("mrs %0, spsr_el1" : "=r"(g_user_ret_spsr[cpu]));
}

namespace {

// One load or store, as far as skipping it needs to know it.
struct UaccessInsn {
    bool load = false, pair = false, writeback = false;
    uint32_t rt = 31, rt2 = 31, rn = 31;
    int64_t wb_delta = 0;
};

// Decode the general-purpose-register loads and stores the compiler emits for
// ordinary memory access: LDR/STR and their byte/half/sign-extending forms
// with an immediate, unscaled, pre-/post-indexed or register offset, and
// LDP/STP. Anything else (exclusives, atomics, SIMD, literals, prefetch) is
// not something to step over: false.
bool uaccess_decode(uint32_t insn, UaccessInsn *d) {
    if ((insn & 0x3a000000u) == 0x28000000u) { // load/store pair
        if (insn & (1u << 26)) return false;   // SIMD&FP
        const uint32_t opc = insn >> 30, mode = (insn >> 23) & 3;
        if (opc == 3) return false;
        int64_t imm7 = (insn >> 15) & 0x7f;
        if (imm7 & 0x40) imm7 -= 0x80;
        d->load = ((insn >> 22) & 1) != 0;
        if (opc == 1 && !d->load) return false; // STGP
        d->pair = true;
        d->rt = insn & 31;
        d->rt2 = (insn >> 10) & 31;
        d->rn = (insn >> 5) & 31;
        d->writeback = mode == 1 || mode == 3; // post- / pre-index
        d->wb_delta = imm7 * ((opc & 2) ? 8 : 4);
        return true;
    }
    if ((insn & 0x3a000000u) == 0x38000000u) { // load/store register
        if (insn & (1u << 26)) return false;   // SIMD&FP
        const uint32_t size = insn >> 30, opc = (insn >> 22) & 3;
        if (size == 3 && opc == 2) return false; // PRFM
        d->load = opc != 0;
        d->pair = false;
        d->rt = insn & 31;
        d->rn = (insn >> 5) & 31;
        d->writeback = false;
        d->wb_delta = 0;
        if (insn & (1u << 24)) return true;                      // unsigned immediate
        if (insn & (1u << 21)) return ((insn >> 10) & 3) == 2;   // register offset
        const uint32_t mode = (insn >> 10) & 3; // 0 unscaled, 1 post, 2 unprivileged, 3 pre
        int64_t imm9 = (insn >> 12) & 0x1ff;
        if (imm9 & 0x100) imm9 -= 0x200;
        d->writeback = mode == 1 || mode == 3;
        d->wb_delta = imm9;
        return true;
    }
    return false;
}

// Guard against a fault that keeps coming back although there was nothing to put right.
uint64_t g_uaccess_last_pc[kUserRetCpus] = {};
uint64_t g_uaccess_last_far[kUserRetCpus] = {};
uint32_t g_uaccess_repeat[kUserRetCpus] = {};

} // namespace

// [Uaccess] Called by el1_sync_entry with the interrupted KERNEL context in
// `frame` (x0..x30, ELR at [32], SPSR at [33]). True = continue at frame's ELR.
//
// System calls reach user memory through plain pointers, so the hardware is
// what catches an access the caller's mapping does not allow -- and it used to
// catch it as a fatal kernel exception: read(fd, <read-only memory>, n) from
// any process halted the machine, and so did a thread's fork() (which
// write-protects every private page for copy-on-write) or mprotect/munmap
// landing under a sibling thread's system call on another core. Now:
//  1. if the mapping permits the access, the page is fixed up exactly as for a
//     fault from EL0 and the instruction runs again;
//  2. otherwise the one load or store is stepped over (a load reads 0) and the
//     task is marked: its system call returns EFAULT (el0_sync_dispatch).
// Path 2 takes no lock at all. Path 1 takes the VM lock, which comes after the
// scheduler's lock and the file system's (shahon.hpp): the interrupted code may hold
// either. A page that is still to be read from a file is another matter. It is
// fetched when that code holds neither the file system's lock nor the VM lock; if it
// does, the access is not made (path 2). System calls have their buffers brought in
// before they take a lock (ensure_user, ensure_user_write), so that is left to those
// whose memory another thread is taking away at the same moment.
extern "C" bool el1_sync_fixup(uint64_t *frame) {
    uint64_t esr, far;
    asm volatile("mrs %0, esr_el1" : "=r"(esr));
    asm volatile("mrs %0, far_el1" : "=r"(far));
    if ((esr >> kEsrEcShift) != 0x25) return false; // a data abort taken at EL1 only
    const uint32_t dfsc = static_cast<uint32_t>(esr) & 0x3f;
    if (dfsc < 4 || dfsc > 15) return false; // translation, access-flag or permission fault
    // User memory proper. The first 64 KiB stay a kernel-bug signature (a null
    // pointer plus a field offset).
    if (far < 0x10000 || far >= 0x8000000000ULL) return false;
    const uint32_t cpu = arch::this_cpu_id();
    if (cpu >= kUserRetCpus) return false;
    const int idx = esper_running_index();
    Esper *e = idx >= 0 ? esper_at(static_cast<uint32_t>(idx)) : nullptr;
    if (e == nullptr) return false; // no task's request is being served on this core
    const FoliosOnTheSpot here; // (the instruction is in the middle of something)
    const bool write = ((esr >> 6) & 1) != 0; // WnR
    const uint64_t pc = frame[kFrameElr];

    // (Once is a stale TLB entry of this CPU's, or another thread was faster. Good ones do
    // not count: a thread that forks and forks takes the page away from the same instruction
    // as often as it likes. For ever is a bug in here, and the machine would stand still.)
    bool idle = false;
    bool resolved = pr2_handle_fault(e, far, write ? 1 : 0, &idle) == Touched::present;
    if (!idle) {
        g_uaccess_repeat[cpu] = 0;
    } else if (g_uaccess_last_pc[cpu] != pc || g_uaccess_last_far[cpu] != far) {
        g_uaccess_last_pc[cpu] = pc;
        g_uaccess_last_far[cpu] = far;
        g_uaccess_repeat[cpu] = 0;
    } else if (++g_uaccess_repeat[cpu] == 4000) {
        g_uaccess_repeat[cpu] = 0;
        resolved = false;
    }
    if (!resolved) {
        UaccessInsn d;
        if (!uaccess_decode(*reinterpret_cast<const uint32_t *>(pc), &d)) return false;
        if (d.writeback && d.rn == 31) return false; // SP as the base: not a user buffer
        if (d.load) {
            if (d.rt != 31) frame[d.rt] = 0;
            if (d.pair && d.rt2 != 31) frame[d.rt2] = 0;
        }
        if (d.writeback) frame[d.rn] += static_cast<uint64_t>(d.wb_delta);
        frame[kFrameElr] = pc + 4;
        if (!e->uaccess_fault) {
            e->uaccess_fault = true;
            e->uaccess_write = write;
            e->uaccess_pc = pc;
            e->uaccess_far = far;
        }
        ++e->uaccess_count;
    }
    // This exception overwrote the EL0 return state: put it back.
    asm volatile("msr elr_el1, %0" ::"r"(g_user_ret_elr[cpu]));
    asm volatile("msr spsr_el1, %0" ::"r"(g_user_ret_spsr[cpu]));
    return true;
}

// The scheduler enters with IRQs masked and its kernel unwind context
// installed. A private frame lets a fatal signal or stop switch tasks here,
// just as on a syscall return. Never expose a kernel register on fresh exec.
extern "C" void el0_schedule_frame(uint64_t *frame, const uint64_t *saved) {
    for (unsigned i = 0; i < 31; ++i) frame[i] = saved ? saved[i] : 0;
}

// The task that this CPU was about to go on with leaves it before that: somebody more urgent waits for the CPU, or it may not be
// on this one any more. (Whoever has the CPU then has not gone the way out yet.)
constexpr uint32_t kMostLooks = 8;
static void makes_way(uint64_t *frame) {
    const int idx = esper_running_index();
    save_ctx(esper_at(static_cast<uint32_t>(idx)), frame);
    const int next = esper_preempt_and_pick(idx, false);
    if (next == kEsperCurDead) {
        leave_dead(idx, frame);
    } else if (next == kEsperCurRests) {
        leave_user();
        __builtin_unreachable();
    } else if (next >= 0) {
        load_ctx(esper_at(static_cast<uint32_t>(next)), frame);
    }
}

// Last step before restoring the EL0 registers, on this task's own CPU.
// All three paths (sync, IRQ and the idle loop) have installed this task's
// TTBR0, FP state, SP, PC and PSTATE.
extern "C" void el0_return_to_user(uint64_t *frame) {
    pr2_call_over();
    if (pen_news()) pen_tells(); // [JohannsPen] (this CPU has got on with the disk's work, and others wait for it)
    // (Each time somebody with more right has the CPU, or whoever had it lies down on the way, so this does not go on for long. If it did all
    // the same, whoever has it now would go on until the next beat.)
    uint64_t shifts = 0;
    for (uint32_t n = 0;; ++n) {
        way_out(frame);
        if (!esper_calls()) break;
        if (esper_shifts() != shifts) n = 0;
        if (n == kMostLooks) break;
        makes_way(frame);
        shifts = esper_shifts();
    }
    (void)scan_now(Doing::user);
}

static void el0_sync_dispatch_body(uint32_t ec, uint64_t esr, uint64_t *frame);

// [Uaccess] While this call was made, or this exception seen to, the kernel has come upon memory that the
// program may not reach (el1_sync_fixup()): the call fails.
static void refused_access(Esper &me, bool svc, uint64_t what, uint64_t *frame) {
    namespace district = imaginary_number_district;
    if (!esper_task_alive(me)) return;
    // Said here, not in the handler (which may have interrupted the console
    // driver), and by one core at a time: the console interleaves concurrent
    // writers character by character, and the test harness looks for the tag.
    // The wording avoids the harness's generic kernel-failure signatures.
    static volatile uint32_t printing = 0;
    if (me.uaccess_logged < 2 && __atomic_exchange_n(&printing, 1u, __ATOMIC_ACQUIRE) == 0) {
        ++me.uaccess_logged;
        district::write("[UACCESS] pid ");
        district::dec(me.pid);
        district::write(svc ? " syscall " : " exception ");
        district::dec(what);
        district::write(me.uaccess_write ? ": kernel store to " : ": kernel load from ");
        district::hex(me.uaccess_far);
        district::write(" refused at pc ");
        district::hex(me.uaccess_pc);
        district::write(" (");
        district::dec(me.uaccess_count);
        district::writeln(" skipped); the call fails");
        __atomic_store_n(&printing, 0u, __ATOMIC_RELEASE);
    }
    // Not execve (a new image is running: x0 is its start-up argument) and not rt_sigreturn (x0
    // belongs to the restored context).
    if (!svc || me.abi != Abi::Linux || me.svc.nr == 221 || me.svc.nr == 139) return;
    if (me.svc.todo != SystemCall::Todo::none) { // (it was to go on)
        call_given_up(me, frame);
        user_ret_set_elr(me.svc.pc + 4);
    }
    frame[0] = static_cast<uint64_t>(-14); // -EFAULT
    if (me.out.on) me.out.result = frame[0];
}

extern "C" void el0_sync_dispatch(uint64_t esr, uint64_t *frame) {
    namespace district = imaginary_number_district;
    (void)scan_now(Doing::kernel);
    user_ret_refresh();
    Esper *const me = esper_running();
    uint32_t ec = static_cast<uint32_t>(esr >> kEsrEcShift);
    const bool linux = me != nullptr && me->abi == Abi::Linux;
    if (linux && ec == kEcBrk && me->svc.todo != SystemCall::Todo::none) {
        // While it has slept in its call a debugger has put a breakpoint where the svc is. It goes on with
        // that call: on Linux it would not come by here once more.
        uint64_t pc;
        asm volatile("mrs %0, elr_el1" : "=r"(pc));
        if (pc == me->svc.pc) {
            user_ret_set_elr(pc + 4);
            ec = kEcSvc64;
        }
    }
    const bool svc = ec == kEcSvc64;
    const uint64_t asked = frame[8];
    if (me != nullptr) {
        me->uaccess_fault = false;
        me->uaccess_count = 0;
    }
    hound_begins();
    const uint64_t shifts = esper_shifts();
    el0_sync_dispatch_body(ec, esr, frame);
    // Still this task, about to return to its own EL0 context? (If not, there may be nothing left of it.)
    if (me == nullptr || esper_shifts() != shifts) return;
    if (me->uaccess_fault) {
        me->uaccess_fault = false;
        refused_access(*me, svc, svc ? asked : ec, frame);
    }
    if (!linux || !svc) return;
    call_ends(*me, frame);
    // sched_yield(): it resumes behind its svc. (It used to be a no-op, so a loop waiting for a
    // peer burned the CPU until the next beat.)
    if (asked != 124 || me->svc.nr != 124 || !esper_task_alive(*me)) return;
    const int idx = static_cast<int>(me->slot);
    save_ctx(me, frame);
    const int next = esper_yield_and_pick(idx);
    if (next == kEsperCurDead) leave_dead(idx, frame);
    else if (next >= 0) load_ctx(esper_at(static_cast<uint32_t>(next)), frame);
}
// [SpellIntercept] 強制詠唱: an instruction is stopped on its way, and the program is told
// what it was. The signal, si_code and si_addr that Linux makes of an exception (its
// el0t_64_sync_handler()); of a page that could not be had the caller knows more. All but
// SIGSEGV and SIGBUS used to be missing, and no handler and no debugger ever heard of the
// others: a program with an undefined instruction, or with a breakpoint in it, just died.
struct Trap {
    int sig;
    int32_t code;
    uint64_t addr;
};
static Trap trap_of(uint32_t ec, uint64_t esr, uint64_t pc, uint64_t far) {
    switch (ec) {
    case kEcInstrAbortLowerEl:
    case kEcDataAbortLowerEl: return {11 /*SIGSEGV*/, 1 /*SEGV_MAPERR*/, far};
    case kEcBrk: return {5 /*SIGTRAP*/, 1 /*TRAP_BRKPT*/, pc}; // the pc stays on it
    case 0x30: return {5 /*SIGTRAP*/, 4 /*TRAP_HWBKPT*/, pc};
    case 0x34: return {5 /*SIGTRAP*/, 4 /*TRAP_HWBKPT*/, far}; // a watchpoint
    case 0x22: return {7 /*SIGBUS*/, 1 /*BUS_ADRALN*/, far};   // a jump to an address that is no multiple of 4
    case 0x26: {                                               // a stack pointer that is none of 16
        uint64_t sp = 0;
        asm volatile("mrs %0, sp_el0" : "=r"(sp));
        return {7 /*SIGBUS*/, 1 /*BUS_ADRALN*/, sp};
    }
    case 0x2c: { // a floating-point exception the program asked for (FPCR), if the CPU has them
        int32_t code = 14 /*FPE_FLTUNK*/;
        if (esr & (1u << 23)) {
            if (esr & 1) code = 7 /*FPE_FLTINV*/;
            else if (esr & 2) code = 3 /*FPE_FLTDIV*/;
            else if (esr & 4) code = 4 /*FPE_FLTOVF*/;
            else if (esr & 8) code = 5 /*FPE_FLTUND*/;
            else if (esr & 16) code = 6 /*FPE_FLTRES*/;
        }
        return {8 /*SIGFPE*/, code, pc};
    }
    default: return {4 /*SIGILL*/, 1 /*ILL_ILLOPC*/, pc};      // there is no such instruction, or not for programs
    }
}

// It ends, alone or with its whole process: by exit(), exit_group() or a signal. If its tracer wants to hear of
// that, it does so on its way out (way_out()): then this comes back, and it is there still.
static void ends(Esper &me, uint64_t *frame, int32_t code, int32_t signal, bool whole) {
    const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
    const bool tells = esper_task_alive(me) && mental_out_wants(me, kEventExit);
    if (tells) {
        me.out = {};
        me.out.on = me.out.dies = true;
        me.out.whole = whole;
        me.out.code = code;
        me.out.signal = signal;
        me.out.event = kEventExit;
        me.out.message = static_cast<uint32_t>(signal != 0 ? signal & 0xff : (code & 0xff) << 8);
        if (whole) group_ends_locked(me, code, signal);
    }
    anti_skill_unlock_irqrestore(g_esper_lock, flags);
    if (tells) return;
    if (whole) esper_group_exit(me, code, signal);
    else esper_exit_task(me, code);
    leave_dead(static_cast<int>(me.slot), frame);
}

// One svc of a program with Linux's system calls: a call that begins, or one that goes on.
static void linux_call(Esper &me, uint64_t *frame) {
    using Todo = SystemCall::Todo;
    const int idx = static_cast<int>(me.slot);
    // [Group] A task whose group was ended from another core (a
    // sibling's exec or exit_group, a fatal signal) while it ran
    // at EL0 reaches the kernel here before any interrupt did. It
    // must not perform one more system call as a dead task.
    if (linux_leave_if_dead(idx, frame)) return;
    SystemCall &c = me.svc;
    uint64_t behind;
    asm volatile("mrs %0, elr_el1" : "=r"(behind));
    const Todo todo = c.todo;
    const bool this_one = todo != Todo::none && c.pc == behind - 4;
    c.todo = Todo::none;
    if (todo == Todo::again && !this_one) call_given_up(me, frame);
    c.begun = todo == Todo::again && this_one;
    if (!c.begun) {
        c.struck = c.wall.on = false;
        c.until = 0;
        c.naps = 0;
    }
    if (!this_one) {
        c.pc = behind - 4;
        c.nr = frame[8];
        c.x0 = frame[0];
        me.out.cut = 0;
        if (frame[8] != kRestartSyscall) {
            me.later.nr = 0;
            me.lent.on = false;
        }
        if (call_begins(me, frame)) return;
    }
    const uint64_t nr = c.nr = frame[8];
    c.made_with = frame[0];
    // What has to do with the scheduler itself (it saves and loads contexts) is made here, everything else in
    // linux_abi.cpp.
    const uint64_t shifts = esper_shifts(); // (from before: the task may end in there)
    int64_t r = 0;
    switch (nr) {
    // exit_group() ends the whole THREAD GROUP -- not the set of mm sharers: a
    // CLONE_VM process of its own (vfork/posix_spawn child, clone(CLONE_VM|
    // SIGCHLD)) is untouched by its creator's, and its own ends only itself.
    // exit() ends this thread.
    case 93: case 94: return ends(me, frame, static_cast<int32_t>(frame[0]), 0, nr == 94);
    case 95: r = linux_child_wait(me, frame, /*is_waitid=*/true); break;
    case 98: r = linux_futex(me, frame); break;
    case 101: case 115: case 128: case 133: case 137: r = sleep_call(me, frame); break;
    case 117: r = linux_ptrace(me, frame); break;
    case 220: r = linux_clone(me, frame); break;
    case 260: r = linux_child_wait(me, frame, /*is_waitid=*/false); break;
    default:
        linux_syscall_dispatch(frame);
        r = kFdParked;
        break;
    }
    // It sleeps, and `frame` is another task's. (For a traced one this used to go on: the other
    // one's registers were taken for its own at the end of its call, and that one was lost.)
    if (esper_shifts() != shifts) return;
    // (While its tracer hears of a new task x0 is what it was: Esper::out has the answer.)
    if (r != kFdParked && !me.out.on) frame[0] = static_cast<uint64_t>(r);
    // It has failed because there was no memory, and has changed nothing: it is made once more as soon as
    // somebody has given some. (Its tracer hears only of that one's end.)
    if (nr != 139 /*rt_sigreturn*/ && c.todo == Todo::none && !me.out.on && hound_asked(static_cast<int64_t>(frame[0])) && hound_hunts())
        call_made_again(me, frame);
}

static void el0_sync_dispatch_body(uint32_t ec, uint64_t esr, uint64_t *frame) {
    namespace district = imaginary_number_district;

    uint64_t spsr = 0;
    asm volatile("mrs %0, spsr_el1" : "=r"(spsr));
    g_last_user_el = (spsr >> 2) & 0x3;

    // The one step that its tracer has asked for has been made. (A stray one just disarms.)
    if (ec == kEcSoftStepLowerEl) {
        mental_out_steps_here(false);
        Esper *const me = esper_running();
        if (me == nullptr) return;
        uint64_t pc;
        asm volatile("mrs %0, elr_el1" : "=r"(pc));
        const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
        const bool one = me->puppet.steps && me->tracer != nullptr && esper_task_alive(*me);
        me->puppet.steps = me->puppet.of_all = false;
        if (one && mental_out_signal(*me, 5 /*SIGTRAP*/, fault_origin(2 /*TRAP_TRACE*/, pc), frame, flags)) return;
        anti_skill_unlock_irqrestore(g_esper_lock, flags);
        return;
    }

    if (ec == kEcSvc64) {
        const int idx = esper_running_index();

        // ABI dispatch: a Linux-ABI Esper uses an entirely separate syscall
        // table (Linux AArch64 numbers; see linux_abi.cpp). The two tables
        // never share a number, so cross-ABI calls are impossible by
        // construction. Index callers continue into the switch below.
        if (idx >= 0) {
            Esper &me = *esper_at(static_cast<uint32_t>(idx));
            if (me.abi == Abi::Linux) return linux_call(me, frame);
        }

        const uint64_t number = frame[8];
        switch (number) {
        case kSysPutc: {
            // putc is syntactic sugar for "write one byte to fd 1": route it
            // through fd 1 so Komoe-style redirection (dup2 fd1 -> pipe_write)
            // captures it. Without this, older user programs that still call
            // SYS_putc would bypass the pipe and print directly to the console
            // (so `INIT.ELF | WC.ELF` would land 0 bytes in WC).
            const char c = static_cast<char>(frame[0] & 0xff);
            if (idx < 0) {
                district::put_text(&c, 1);
                frame[0] = 0;
                return;
            }
            const Genten *const f = native_file(esper_at(idx), 1);
            if (f != nullptr && esper_at_console(*f)) {
                district::put_text(&c, 1);
                frame[0] = 0;
            } else if (f != nullptr && f->kind == FdKind::pipe_write) {
                int64_t n = 0;
                if (!native_pipe_write(idx, f->pipe_idx, &c, 1, frame, &n)) {
                    return; // parked: the svc runs again when there is room
                }
                frame[0] = n < 0 ? static_cast<uint64_t>(-1) : 0;
            } else {
                frame[0] = static_cast<uint64_t>(-1);
            }
            return;
        }
        case kSysGetpid:
            frame[0] = idx >= 0 ? esper_at(static_cast<uint32_t>(idx))->tgid : 0;
            return;
        case kSysYield: {
            frame[0] = 0;
            // Guard idx like every sibling case does: esper_at(uint32_t(-1))
            // returns nullptr and save_ctx would then write through it, taking
            // an EL1 null store -- and exception_common has no fixup.
            if (idx < 0) { return; }
            save_ctx(esper_at(idx), frame);
            // If another Esper is ready, atomically flip cur -> ready + pick +
            // claim it -- also one that has run as much as cur or more (see
            // esper_yield_and_pick); otherwise cur keeps running.
            const int next = esper_yield_and_pick(idx);
            if (next == kEsperCurDead) leave_dead(idx, frame);
            else if (next >= 0) load_ctx(esper_at(static_cast<uint32_t>(next)), frame);
            return;
        }
        case kSysFork: {
            if (idx < 0) {
                frame[0] = static_cast<uint64_t>(-1);
                return;
            }
            Esper *p = esper_at(idx);
            const int child = esper_create(p->name, p);
            if (child < 0) {
                frame[0] = static_cast<uint64_t>(-1);
                return;
            }
            Esper *c = esper_at(child);
            inherit(c, p);
            begins_like(c, frame);
            const uint32_t told = number_seen(c->number, p);
            if (!personal_reality_fork(*p, *c) || esper_tables_clone(p, c, false, false, false) < 0 || esper_born(child, p, 17 /*SIGCHLD*/) != 0) {
                esper_abort_create(child);
                frame[0] = static_cast<uint64_t>(-1);
                return;
            }
            frame[0] = told;
            return;
        }
        case kSysExec: {
            if (idx < 0) {
                frame[0] = static_cast<uint64_t>(-1);
                return;
            }
            char path[24];
            copy_str(path, reinterpret_cast<const char *>(frame[0]), sizeof(path));
            if (!load_elf_into_slot(static_cast<uint32_t>(idx), path, /*ours=*/false)) {
                frame[0] = static_cast<uint64_t>(-1); // failed; old image intact
                return;
            }
            load_ctx(esper_at(idx), frame); // resume at the new program's entry
            return;
        }
        case kSysWait: {
            if (idx < 0) {
                frame[0] = static_cast<uint64_t>(-1);
                return;
            }
            const uint64_t status_ptr = frame[0];
            // [LastOrder] To look and to lie down are one step. (A child that ended between the two woke
            // nobody, and a caller that was killed there got up again as a dead one.)
            const uint64_t lock_flags = anti_skill_lock_irqsave(g_esper_lock);
            Esper *p = esper_at(static_cast<uint32_t>(idx));
            if (!esper_task_alive(*p)) {
                anti_skill_unlock_irqrestore(g_esper_lock, lock_flags);
                leave_dead(idx, frame);
                return;
            }
            bool any = false;
            Group *over = nullptr;
            for (Group *c = p->children.first; c != nullptr && over == nullptr; c = c->sibling.after) {
                if (c->adopted) continue;
                any = true;
                if (c->over) over = c;
            }
            if (over != nullptr || !any) {
                const uint32_t pid = over != nullptr ? number_seen(over->number, p) : 0;
                const int64_t code = over != nullptr ? over->exit_code : 0;
                if (over != nullptr) group_reap_locked(*over, p->group);
                anti_skill_unlock_irqrestore(g_esper_lock, lock_flags);
                if (over != nullptr && status_ptr != 0) pr2_write_user(p, status_ptr, &code, sizeof(code));
                frame[0] = over != nullptr ? pid : static_cast<uint64_t>(-1);
                return;
            }
            // (The child tells how it has ended when it does: group_tell_father_locked().)
            save_ctx(p, frame);
            p->wait_status_ptr = status_ptr;
            lies_down(idx, frame, lock_flags);
            return;
        }
        case kSysWrite: {
            const uint64_t fd = frame[0];
            const char *buf = reinterpret_cast<const char *>(frame[1]);
            const uint64_t len = frame[2];
            const Genten *const f = buf != nullptr && idx >= 0 ? native_file(esper_at(idx), fd) : nullptr;
            if (f != nullptr && esper_at_console(*f)) {
                district::put_text(buf, len);
                frame[0] = len;
            } else if (f != nullptr && f->kind == FdKind::pipe_write) {
                int64_t n = 0;
                if (!native_pipe_write(idx, f->pipe_idx, buf, len, frame, &n)) {
                    return; // parked: the svc runs again when there is room
                }
                frame[0] = static_cast<uint64_t>(n);
            } else {
                frame[0] = static_cast<uint64_t>(-1);
            }
            return;
        }
        case kSysRead: {
            const uint64_t fd = frame[0];
            char *buf = reinterpret_cast<char *>(frame[1]);
            const uint64_t len = frame[2];
            Genten *const f = buf != nullptr && idx >= 0 ? native_file(esper_at(idx), fd) : nullptr;
            if (f != nullptr && esper_at_console(*f)) {
                uint64_t n = 0;
                if (!native_console_read(idx, buf, len, frame, &n)) return; // parked
                frame[0] = n;
            } else if (f != nullptr && f->kind == FdKind::pipe_read) {
                int64_t n = 0;
                if (!native_pipe_read(idx, f->pipe_idx, buf, len, frame, &n)) {
                    return; // parked: the svc runs again when there is data
                }
                frame[0] = static_cast<uint64_t>(n); // 0 (EOF) or bytes
            } else if (f != nullptr && f->kind == FdKind::file) {
                FilePosGuard position(*f); // (what /proc has put together for it belongs to one reader at a time)
                frame[0] = static_cast<uint64_t>(linux_file_read(*f, buf, len));
            } else {
                frame[0] = static_cast<uint64_t>(-1);
            }
            return;
        }
        case kSysOpen: {
            if (idx < 0) {
                frame[0] = static_cast<uint64_t>(-1);
                return;
            }
            Esper *e = esper_at(idx);
            char path[24];
            copy_str(path, reinterpret_cast<const char *>(frame[0]), sizeof(path));
            Route way(e, path);
            Found found;
            LateranSection section;
            int fd = walk_to(e, section, way, Last::follow, &found) == 0 && found.there && !found.st.is_dir
                         ? linux_open_found(e, found, 0, &section) : -2;
            section.leave();
            if (fd < 0) fd = open_built_in(e, path);
            frame[0] = static_cast<uint64_t>(fd >= 0 ? fd : -1);
            return;
        }
        case kSysClose: {
            const uint64_t fd = frame[0];
            const bool closed = idx >= 0 && fd < kFilesMost && linux_fd_close(esper_at(idx), static_cast<uint32_t>(fd));
            frame[0] = closed ? 0 : static_cast<uint64_t>(-1);
            return;
        }
        case kSysPipe: {
            if (idx < 0) {
                frame[0] = static_cast<uint64_t>(-1);
                return;
            }
            frame[0] = linux_pipe2(esper_at(idx), frame[0], 0) == 0 ? 0 : static_cast<uint64_t>(-1);
            return;
        }
        case kSysDup: {
            if (idx < 0) {
                frame[0] = static_cast<uint64_t>(-1);
                return;
            }
            const int newfd = linux_dup_fd(esper_at(idx), static_cast<uint32_t>(frame[0]), 0, false);
            frame[0] = static_cast<uint64_t>(newfd >= 0 ? newfd : -1);
            return;
        }
        case kSysDup2: {
            if (idx < 0) {
                frame[0] = static_cast<uint64_t>(-1);
                return;
            }
            const int got = frame[0] != frame[1]
                                ? linux_dup3_fd(esper_at(idx), static_cast<uint32_t>(frame[0]), static_cast<uint32_t>(frame[1]), 0)
                                : native_file(esper_at(idx), frame[0]) != nullptr ? static_cast<int>(frame[0]) : -1;
            frame[0] = static_cast<uint64_t>(got >= 0 ? got : -1);
            return;
        }
        case kSysKill: {
            // kill(pid, sig): name an Esper by pid and have Fortis931 end it.
            // MVP only supports default termination; signal handlers are TBD.
            const uint64_t pid = frame[0];
            const uint64_t sig = frame[1];
            if (pid == 0) {
                frame[0] = static_cast<uint64_t>(-1); // pid 0 reserved
                return;
            }
            // Process-directed, like kill(2): the named task's whole group.
            bool done = false;
            const uint64_t flags = anti_skill_lock_irqsave(g_esper_lock);
            const Esper *const me = idx >= 0 ? esper_at(static_cast<uint32_t>(idx)) : nullptr;
            Esper *const to = me != nullptr && sig <= kSignals ? esper_meant_locked(me, static_cast<int64_t>(pid)) : nullptr;
            if (to != nullptr && esper_task_alive(*to)) {
                const SigOrigin from = signal_from(me, to, 0);
                done = fortis931_kill_process_locked(*to->group, static_cast<int>(sig), to, &from);
            }
            anti_skill_unlock_irqrestore(g_esper_lock, flags);
            esper_kick_secondaries();
            if (linux_leave_if_dead(idx, frame)) return; // it was our own
            frame[0] = done ? 0 : static_cast<uint64_t>(-1);
            return;
        }
        case kSysExit: {
            const int64_t code = static_cast<int64_t>(frame[0]);
            exit_and_schedule(idx, code, frame); // shared with Linux exit/exit_group
            return;
        }
        default:
            frame[0] = static_cast<uint64_t>(-1);
            return;
        }
    }

    const int idx = esper_running_index();
    uint64_t elr = 0;
    uint64_t far = 0;
    asm volatile("mrs %0, elr_el1" : "=r"(elr));
    asm volatile("mrs %0, far_el1" : "=r"(far));

    // Phase B: data/instruction aborts from EL0 first get a chance at the
    // VMA-driven page-fault handler. If the faulting VA falls inside a VMA,
    // pr2_handle_fault installs the missing page and we return -- the eret
    // re-runs the original instruction and it succeeds. Only a miss falls
    // through to the existing "terminate the Esper" path.
    if (ec == kEcWfx) { // WFI: a program is not let sleep like that, and goes on (as on Linux)
        user_ret_set_elr(elr + 4);
        return;
    }
    Trap trap = trap_of(ec, esr, elr, far);
    if (idx >= 0 && (ec == kEcDataAbortLowerEl || ec == kEcInstrAbortLowerEl)) {
        Esper *cur = esper_at(static_cast<uint32_t>(idx));
        if (cur != nullptr && cur->abi == Abi::Linux) {
            // [Fault] What the access finds decides: the page can be there after all
            // (it was never touched, or is to be copied now that it is stored to), or
            // it is a signal, with si_code / si_addr saying which -- a store to
            // read-only memory, a jump into data, anything touching PROT_NONE, an
            // address with no mapping, a page behind the end of a mapped file.
            const uint32_t fsc = static_cast<uint32_t>(esr) & 0x3f;
            if (fsc >= 4 && fsc <= 15) { // translation / access-flag / permission fault
                const bool exec = ec == kEcInstrAbortLowerEl;
                // WnR; a cache-maintenance instruction (CM) reports WnR = 1 but
                // only needs the page to be there.
                const bool store = !exec && ((esr >> 6) & 1) != 0 && ((esr >> 8) & 1) == 0;
                bool idle = false;
                folios_patient(cur->page_naps < kOrsolaNaps);
                const Touched found = pr2_handle_fault(cur, far, exec ? 2 : store ? 1 : 0, &idle);
                const int awaited = folios_awaited();
                folios_patient(false);
                // [Orsola] It is still to come from the disk: once more when it has.
                if (found == Touched::refused && awaited != 0) return orsola_waits_for_page(*cur, frame, awaited);
                cur->page_naps = 0;
                switch (found) {
                case Touched::present: {
                    if (!idle) return; // retry on eret
                    // Fault-loop guard: a fault for which there was nothing to change is
                    // taken again after the eret. Once that is a stale TLB entry of this
                    // CPU's, invalidated just now; for ever it is a bug in here, and the
                    // task would spin silently at 100% CPU: diagnose the ESR once and
                    // terminate. (Good faults do not count, however often the same page
                    // is given back and touched again.)
                    static uint64_t lf = 0; static uint32_t ln = 0;
                    ln = far == lf ? ln + 1 : 0;
                    lf = far;
                    if (ln < 4000) return;
                    ln = 0;
                    district::write("\n[FAULTLOOP] far="); district::hex(far);
                    district::write(" esr="); district::hex(esr);
                    district::write(" elr="); district::hex(elr); district::writeln("");
                    break; // the [EL0 FAULT] terminate path below breaks the spin
                }
                case Touched::beyond:
                    trap = {7 /*SIGBUS*/, 2 /*BUS_ADRERR*/, far};
                    break;
                case Touched::forbidden:
                    trap.code = 2 /*SEGV_ACCERR*/;
                    break;
                case Touched::unmapped:
                    trap.code = 1 /*SEGV_MAPERR*/;
                    break;
                default: // refused; `absent` never comes out
                    // Once more, if it has not had to go itself; if nobody could be found who gives any,
                    // for as long as it takes (as on Linux: only who asks with a system call is told).
                    (void)hound_hunts();
                    linux_leave_if_dead(idx, frame);
                    return;
                }
            } else if (fsc == 0x21) {
                trap = {7 /*SIGBUS*/, 1 /*BUS_ADRALN*/, far};
            } else {
                trap = {7 /*SIGBUS*/, 3 /*BUS_OBJERR*/, far}; // the bus had no answer
            }
        }
    }

    // A tracer hears of it first, then a handler of the program's own (on the alternate stack
    // if it asked for that: this is how a stack that ran over is noticed); without either the
    // program dies of it.
    if (idx >= 0) {
        Esper *cur = esper_at(static_cast<uint32_t>(idx));
        if (cur != nullptr && cur->abi == Abi::Linux) {
            if (trap.addr == far) cur->fault_address = far;
            if (cur->svc.todo != SystemCall::Todo::none) call_given_up(*cur, frame); // (somebody has taken its svc away meanwhile)
            if (linux_force_signal(cur, trap.sig, fault_origin(trap.code, trap.addr))) return;
            if (linux_leave_if_dead(idx, frame)) return; // (another CPU has ended it just now)
        }
    }

    district::write("\n[EL0 FAULT] ESR ");
    district::hex(esr);
    district::write(" ELR ");
    district::hex(elr);
    district::write(" FAR ");
    district::hex(far);
    if (idx >= 0) {
        Esper *bad = esper_at(static_cast<uint32_t>(idx));
        if (bad != nullptr) {
            district::write(" pid ");
            district::dec(bad->pid);
            district::write(" name ");
            district::write(bad->name);
            district::write(" abi="); district::dec(static_cast<uint32_t>(bad->abi));
            district::write(" started="); district::dec(bad->started ? 1u : 0u);
            district::write(" mmnull="); district::dec(bad->mm == nullptr ? 1u : 0u);
            // (What it has now. What the Esper keeps is from its last sleep.)
            uint64_t sp = 0;
            asm volatile("mrs %0, sp_el0" : "=r"(sp));
            district::write(" x30="); district::hex(frame[30]);
            district::write(" x29="); district::hex(frame[29]);
            district::write(" x0="); district::hex(frame[0]);
            district::write(" sp="); district::hex(sp);
            // [TTBRDIAG] The FAULTLOOP signature (valid L3 in e->ttbr0 but the
            // fetch keeps translation-faulting) means the CPU's ACTIVE TTBR0 isn't
            // the one pr2_handle_fault maps into. Dump both: a mismatch is the root
            // (apt runs on a stale/foreign page table -> its real pages look
            // unmapped -> infinite demand-fault on a legit PLT call).
            {
                uint64_t cpu_ttbr0 = 0; asm volatile("mrs %0, ttbr0_el1" : "=r"(cpu_ttbr0));
                district::write(" TTBR0cpu="); district::hex(cpu_ttbr0 & 0x0000FFFFFFFFF000ULL);
                district::write(" e->ttbr0="); district::hex(bad->ttbr0);
                if (bad->mm != nullptr) { district::write(" mm->ttbr0="); district::hex(bad->mm->ttbr0); }
                if ((cpu_ttbr0 & 0x0000FFFFFFFFF000ULL) != (bad->ttbr0 & 0x0000FFFFFFFFF000ULL)) {
                    district::write(" TTBR0-MISMATCH!");
                }
            }
            // [gap12 diag] regs at fault: x30(LR)==ELR ⇒ ret to a smashed return
            // address (stack wild-write); else a bad branch register. Localizes
            // the HVF-SMP clone-thread wild-write source.
            district::write("\n [x1..x28]");
            for (uint32_t i = 1; i < 29; ++i) {
                district::write(" ");
                district::hex(frame[i]);
            }
            // [WD] Walk the faulting VA to expose page-table corruption: a
            // level-1 perm fault whose L1 entry is garbage / a reused page is
            // the signature of a use-after-free of a table page under SMP.
            if (ec == kEcInstrAbortLowerEl || ec == kEcDataAbortLowerEl) {
                district::writeln("");
                pr2_dump_walk(bad->ttbr0, far);
                pr2_dump_vma(bad, far); // [JVMDIAG] VMA prot for the faulting va
            }
        }
    }
    district::writeln("\n  Esper terminated; kernel survives.");
    if (idx < 0) leave_user();
    // The parent hears of the same signal. A fatal fault in one thread takes the whole group with it,
    // like exit_group().
    linux_exit_running(*esper_at(static_cast<uint32_t>(idx)), 128 + trap.sig, trap.sig, frame);
}

void linux_exit_running(Esper &me, int32_t code, int32_t term_signal, uint64_t *frame) {
    // Before anything is taken away from it, so that a debugger finds the crash as it was, if the limit asks
    // for that; and the parent is told that there is one: WCOREDUMP().
    if (esper_task_alive(me) && write_core_dump(&me, frame, term_signal & 0x7f)) term_signal |= 0x80;
    ends(me, frame, code, term_signal, /*whole=*/true);
}

} // namespace index
