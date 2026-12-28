#pragma once

#include <stdint.h>

namespace index {

struct Genten;
struct PersonalReality;
struct Shahon;

// [ElevenDimensions] 十一次元: where everything lies in an address space. (What somebody has to
// work out who moves things from one place to another.)
//
// The mappings of one address space: as many as are needed (/proc/sys/vm/max_map_count), none of
// them empty, no two overlapping. Each knows its neighbours, and all of them hang in a balanced
// tree in the order of their addresses: what hangs below one of them on its two sides differs in
// height by one level at most (AVL). So the mapping that an address lies in is found in as many
// steps as there are levels, 23 at the most among 65530. And as each knows the widest gap below
// any of those that hang from it, so is the lowest gap that is wide enough for something new.
//
// A mapping stays where it is in the kernel's memory for as long as it lasts. Everything in here
// is under the VM lock (personal_reality_v2.cpp).

enum class VmaKind : uint8_t {
    Free = 0,
    Anon,       // zeros when it is first touched
    File,       // the bytes of an object (shahon.hpp) until the process stores to them, then a page of its own
    Stack,      // like Anon, and grows downwards
    Device,     // memory at a fixed place; file_off is its physical address (/dev/fb0)
    Shared,     // an object without a file, which everybody who maps it stores to (MAP_SHARED | MAP_ANONYMOUS, shmat)
    FileShared, // the object of a file, likewise: what is stored gets into the file
};

constexpr uint8_t kVmaProtR = 1; // readable from EL0
constexpr uint8_t kVmaProtW = 2; // writable from EL0
constexpr uint8_t kVmaProtX = 4; // executable from EL0
constexpr uint8_t kVmaProtMayX = 0x80; // (pr2_protect(): that too, where the mapping allows it)
constexpr uint8_t kVmaProtAny = kVmaProtR | kVmaProtW | kVmaProtX;

// Vma::flags.
constexpr uint8_t kVmaNoWrite = 2;    // shared, of a descriptor not open for writing: never writable
constexpr uint8_t kVmaDontFork = 4;   // madvise(MADV_DONTFORK): a child does not get it
constexpr uint8_t kVmaWipeOnFork = 8; // madvise(MADV_WIPEONFORK): a child gets it empty
constexpr uint8_t kVmaLocked = 16;    // mlock
constexpr uint8_t kVmaNoReserve = 32; // MAP_NORESERVE: may be larger than all memory
constexpr uint8_t kVmaNoExec = 64;    // of a file on a mount with noexec: never executable

// What stays free below a stack.
constexpr uint64_t kStackGap = 256 * 4096;

struct Vma {
    uint64_t start = 0;       // inclusive, whole pages
    uint64_t end = 0;         // exclusive
    // What it shows, and from which byte on (whole pages): File, FileShared, Shared.
    Shahon *object = nullptr;
    uint64_t file_off = 0;
    // The open file that it was made from. The descriptor may be closed long since: the file is
    // open for as long as this is there (its locks, who writes to it, what its mount is busy with).
    Genten *file = nullptr;
    VmaKind kind = VmaKind::Free;
    uint8_t prot = 0;         // kVmaProt...
    uint8_t flags = 0;
    // Its place among the others.
    uint8_t height = 0;       // of the tree that hangs from it, with itself
    PersonalReality *mm = nullptr;
    Vma *before = nullptr, *after = nullptr; // its neighbours
    Vma *up = nullptr, *below[2] = {};       // the tree: what hangs from it is lower [0] or higher [1]
    uint64_t room = 0;        // the widest gap below any of those
    Vma *alike = nullptr, *alike_before = nullptr; // the others that show the same object (Shahon::shown)
};
// Is what is stored there stored for everybody who maps it?
inline bool vma_is_shared(const Vma &v) {
    return v.kind == VmaKind::Shared || v.kind == VmaKind::FileShared || v.kind == VmaKind::Device;
}
// Private, writable and not a stack: that is data (RLIMIT_DATA).
inline bool vma_is_data(VmaKind kind, uint8_t prot) {
    return (prot & kVmaProtW) != 0 && (kind == VmaKind::Anon || kind == VmaKind::File);
}

struct Mappings {
    Vma *root = nullptr, *first = nullptr, *last = nullptr;
    mutable Vma *seen = nullptr; // the one that was asked for last
    uint32_t count = 0;
    // Bytes: all of them; of what is data, a stack, or code (what can be run and not be written);
    // and of what is locked.
    uint64_t bytes = 0, data = 0, stack = 0, code = 0, locked = 0;
    uint64_t most = 0; // how many bytes they have been at most

    // The first mapping that ends above `va`; nullptr when none does.
    Vma *at(uint64_t va) const;
    // The one that `va` lies in.
    Vma *holding(uint64_t va) const {
        Vma *const v = at(va);
        return v != nullptr && v->start <= va ? v : nullptr;
    }
    // The lowest place from `from` on with `len` free bytes that end at `top` or before. 0: there is none.
    uint64_t gap(uint64_t from, uint64_t len, uint64_t top) const;

    void put(Vma *v);  // where it lies nothing is
    void take(Vma *v);
    void resize(Vma *v, uint64_t start, uint64_t end); // without getting into the way of its neighbours
    void change(Vma *v, VmaKind kind, uint8_t prot, uint8_t flags);

    // For fork(), which has them in order: `v` comes behind all others. It is only found after grow().
    void append(Vma *v);
    void grow();

private:
    Vma *&link(Vma *v);
    void neighbours(Vma *v, Vma *before, Vma *after);
    void weight(const Vma &v, uint64_t sign);
    void turn(Vma *v, int side);
    void mend(Vma *v);
};

} // namespace index
