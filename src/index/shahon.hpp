#pragma once

#include <stdint.h>

#include "index/lateran.hpp" // LateranHandle

namespace index {

struct Esper;

// Shahon (写本): the copy in memory that everybody who maps a thing has in common.
//
// An open file description is the original (原典, Genten). This is the file as the
// address spaces see it: one for every file that is mapped anywhere, and every
// mapping of the file takes its pages from it.
//
//   - A shared mapping maps them as they are, so all who share the file see one
//     another's stores at once.
//   - A private one maps them read-only and gets a page of its own when it writes.
//     What nobody writes -- the code of a program, of a library -- is in memory
//     once, however many processes run it.
//
// Of a file on the DISK this is a copy, there for as long as somebody maps it. read(),
// write() and truncate() know about it (lateran.cpp calls shahon_newer, shahon_written,
// shahon_resized), so a file holds the same bytes whichever way one looks at it.
//
// A file of a TMPFS is nowhere else: its bytes are the pages of one of these, mapped or
// not (testament.cpp reads and writes them with shahon_load and shahon_store). What was
// never written has no page, and reads as zeros. Memory that processes share without a file
// (MAP_SHARED | MAP_ANONYMOUS, a System V segment) is the same thing with nobody who
// could give it a name.
//
// [Locks] g_esper_lock, then the file system's lock (LateranSection), then the VM
// lock (Pr2Section). NOBODY WAITS FOR THE FILE SYSTEM WITH THE VM LOCK IN HIS HAND:
// a read() that copies a file into memory which has just become read-only is in the
// file system, and its fault needs the VM lock. A page fault that finds its page
// not in memory therefore lets go of the VM lock, has the page fetched, and looks
// again. (With what is in memory only there is nothing to fetch: the fault makes the
// page.)
//
// A tree leads from the number of a page to the page. It can be read under either
// of the two locks:
//   - a page is added to the tree of a file ON THE DISK under the file system's lock and
//     appears in it in one piece; to any other tree under the VM lock;
//   - it is taken out of the tree of a file, of either kind, under both, or when nobody
//     has the thing any more;
//   - memory without a file is the VM lock's alone.
// Whoever holds only the file system's lock and looks at a tmpfs file asks for the VALUE
// of an entry (shahon_page), not for its place: the tree may grow while he looks.

// How many pages the files of one tmpfs may have altogether, and have. The tmpfs has a
// reference, and so has every file of it: one that is mapped may be there longest.
struct ShahonRoom {
    uint64_t most = 0; // 0: as many as there is memory
    uint64_t used = 0;
    uint64_t gone = 0; // files without a name that nobody has open: somebody still has them mapped
    int32_t refs = 0;
};
ShahonRoom *shahon_room(uint64_t most); // nullptr: no memory
void shahon_room_drop(ShahonRoom *room);

// fcntl(F_ADD_SEALS): what nobody can do any more to a file that is only in memory, whoever has it open. So one
// program can give another one a file, and that one need not fear that it changes, or becomes shorter, while it reads.
constexpr uint32_t kSealSeal = 1, kSealShrink = 2, kSealGrow = 4, kSealWrite = 8, kSealNewWrite = 0x10, kSealExec = 0x20;
constexpr uint32_t kSealsAll = 0x3f;

struct Shahon {
    LateranHandle file;      // on the disk: this holds on to it. Of a tmpfs: who has it, 0 when that is gone
    uint32_t number = 0;     // no other one has it: what /proc/<pid>/maps shows of memory without a file as its st_ino
    int32_t refs = 0;        // mappings, and whoever else needs it to stay
    int32_t running = 0;     // address spaces that this is the program of (ETXTBSY)
    bool lost = false;       // its last mapping is gone, and what was stored could not be written
    bool gone = false;       // a tmpfs file of which only the mappings are left (ShahonRoom::gone)
    struct Segment *segment = nullptr; // the System V segment that this is the memory of (exterior.cpp)
    struct Vma *shown = nullptr; // the mappings that show it, one after the other (Vma::alike)
    uint64_t pages = 0;      // how long it is, when it is not on the disk
    uint64_t present = 0;    // how many pages of it are in memory
    ShahonRoom *room = nullptr; // of a tmpfs file: from where its pages come
    uint32_t seals = kSealSeal; // and what is sealed: nothing, but that nobody can, unless memfd_create() has allowed it. (Both locks)
    uint64_t tree = 0;       // see shahon.cpp
    Shahon *next = nullptr;  // the next one with the same hash

    // Is there a file system that its pages are fetched from and written back to?
    bool on_disk() const { return file.fs == kLateranHandleExt2; }
};

// An entry of the tree: the address of a page, and what is known about it. The
// marks are changed by atomic operations only.
constexpr uint64_t kShahonThere = 1; // in every entry that is not empty
constexpr uint64_t kShahonDirty = 2; // stored to through a mapping since it was last written to the file
constexpr uint64_t kShahonCode = 4;  // the instruction caches agree with what is in it
constexpr uint64_t kShahonPage = 0x0000FFFFFFFFF000ULL;

// What became of a page that somebody needs.
enum class Touched : uint8_t {
    present,
    absent,    // it is a file's and not in memory: shahon_fetch() gets it
    refused,   // there is no memory left, or none for this cgroup
    beyond,    // the file ends before it, cannot be read there, or may not have more (SIGBUS)
    unmapped,  // nothing is mapped at that address (SIGSEGV)
    forbidden, // or something that does not allow the access
};

// The copy of `file`, made now if nobody maps the file yet, with a reference for
// the caller. nullptr: there is no memory for it. The VM lock is not held.
Shahon *shahon_of(const LateranHandle &file);
// Memory without a file: `pages` pages of zeros.
Shahon *shahon_memory(uint64_t pages);
// The same, holding `len` bytes to begin with: what is mapped of files that have no
// handle (/host, /proc), and the programs among them.
Shahon *shahon_image(const Esper *e, const void *bytes, uint64_t len);
void shahon_hold(Shahon *o);
// What is in memory only goes with its last reference. A file's copy may have to be
// written first, and the file system is not for those who hold the VM lock: it is
// left to shahon_settle().
void shahon_drop(Shahon *o);
// Writes and lets go of the copies that nobody maps any more. For the end of every
// operation that removes mappings, with none of the locks held; does nothing if this
// CPU holds one of them.
void shahon_settle();

// The entry of page `index`, nullptr when the page is not in memory. The lock that this
// tree is changed under.
uint64_t *shahon_entry(const Shahon *o, uint64_t index);
// What is in it; 0: nothing. Either lock.
uint64_t shahon_page(const Shahon *o, uint64_t index);
// The first page from `index` on that is; `index` becomes its number. (Of a tmpfs file only
// that number is good without the VM lock.)
uint64_t *shahon_next(const Shahon *o, uint64_t &index);
// What is not on the disk gets a page of zeros at `index`, for which the cgroup of `e` pays
// (nullptr: nobody). VM lock. nullptr: *why says `refused` or `beyond`, there is no room for it.
uint64_t *shahon_blank(const Esper *e, Shahon *o, uint64_t index, Touched *why);
// Reads page `index` of the file, on behalf of `e`, whose cgroup pays for it. The
// caller has a reference, and not the VM lock.
Touched shahon_fetch(const Esper *e, Shahon *o, uint64_t index);
// Bytes [off, off + n) of what `o` holds, for the kernel (behind the end of a file,
// in its last page, there are zeros). `beyond`: they are not all there. The caller
// has a reference, and not the VM lock.
Touched shahon_peek(const Esper *e, Shahon *o, uint64_t off, void *to, uint64_t n);
// Is somebody running this file as a program? Then it is not to be written.
bool shahon_running(const LateranHandle &file);
// Memory is short: up to `n` pages of files are given back, which the disk has as well (cgroup >= 0: only such as
// that one pays for). Two hands go around all of them, one some way behind the other. What the first one meets is
// taken out of everybody's tables (and written before that, if it has been stored to); what the second one meets and
// nobody has needed in between is given back. What is locked stays, and what a system call is just working with. How
// many it were; 0: there is nothing to be had. (Of the machine's memory the files keep some megabytes, as on Linux:
// with less the programs would do nothing but read their own code again.) None of the locks is held.
uint32_t shahon_spare(int cgroup, uint32_t n);
struct ShahonSpared {
    uint64_t looked, given; // pages, all in all
};
ShahonSpared shahon_spared();
uint64_t shahon_keeps(); // so many pages the files keep (Linux min_free_kbytes)

// How many of these there are, for /proc/index_resources (leak monitoring).
uint32_t shahon_live();
// The pages they have in memory: of files on the disk, and all others (Linux "Shmem").
void shahon_pages(uint64_t *files, uint64_t *memory);

// Writes what has been stored in pages [from, to) through mappings to the file
// (msync). 0, or the first error number: the rest is written all the same. The
// caller has a reference, and not the VM lock.
int64_t shahon_flush(Shahon *o, uint64_t from, uint64_t to);
// All of one file (fsync), and of all files (sync).
int64_t shahon_flush_file(const LateranHandle &file);
void shahon_flush_all();

// ---- for lateran.cpp, with the file system's lock held -------------------------
// The copy of `file`, which is on the disk, without a reference; nullptr: nobody maps it.
Shahon *shahon_find(const LateranHandle &file);
// Where byte `off` of the file is, if it was stored to through a mapping and is not
// in the file yet; `n` is cut to what follows it in the same page. nullptr: the
// file has it, and `n` is cut to what lies before the next such page.
const uint8_t *shahon_newer(const Shahon *o, uint64_t off, uint32_t &n);
// [off, off + n) was written to the file, which was `old_size` long before.
void shahon_written(Shahon *o, uint64_t old_size, uint64_t off, uint64_t n);
// The file was given a new length. Pages behind its new end are gone for everybody
// when this returns.
void shahon_resized(Shahon *o, uint64_t old_size, uint64_t new_size);

// ---- for testament.cpp, with the file system's lock held -----------------------
// What is in the file `file` of a tmpfs, `size` bytes of zeros to begin with.
Shahon *shahon_file(const LateranHandle &file, ShahonRoom *room, uint64_t size);
// The file is gone. Whoever has it mapped keeps what was in it.
void shahon_leave(Shahon *o);
bool shahon_mapped(const Shahon *o); // has anybody but the file itself a reference?
// Seals it, too. False: it was to be never written again, and somebody has it mapped, shared, and may do so.
bool shahon_seal(Shahon *o, uint32_t seals);
uint64_t shahon_present(const Shahon *o);
// Bytes [off, off + n), zeros where there is no page. `to` may be the memory of a process.
void shahon_load(const Shahon *o, uint64_t off, char *to, uint64_t n);
// Puts `n` bytes at `off`, for which the cgroup of `e` pays. (How long the file is does not
// change.) Returns how many; none: -28 (ENOSPC), the tmpfs may have no more, or -12 (ENOMEM).
int64_t shahon_store(const Esper *e, Shahon *o, uint64_t off, const char *from, uint64_t n);
// Behind the end of a file of that size there are zeros in its last page: a mapping may have
// left something else.
void shahon_tail(Shahon *o, uint64_t size);
// The file was `old_size` long and is `new_size` long now. What is behind the shorter of the
// two is gone for everybody, or zeros, when this returns.
void shahon_length(Shahon *o, uint64_t old_size, uint64_t new_size);
void shahon_longer(Shahon *o, uint64_t size); // after shahon_store() has gone over the end
// fallocate(): pages for [off, off + len). Returns how many bytes of it have theirs now: one call
// makes only so many. -28 or -12: there is no room for all of it, and none has been made.
int64_t shahon_reserve(const Esper *e, Shahon *o, uint64_t off, uint64_t len);
// [off, off + len) is zeros again, and its pages are given back. (Who has a copy of his own of
// one of them keeps it.)
void shahon_hole(Shahon *o, uint64_t off, uint64_t len);
// The first byte from `off` on that has a page (`data`), or that has none. ~0: there is none.
uint64_t shahon_seek(const Shahon *o, uint64_t off, bool data);

} // namespace index
