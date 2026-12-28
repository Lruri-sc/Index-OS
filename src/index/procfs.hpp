#pragma once

#include <stdint.h>

#include "index/lateran.hpp" // LateranEntry

namespace index {

struct Esper;
struct PersonalReality;

// [Bank] 書庫: the data banks of Academy City, in which everything about everybody who lives
// there is on record. Here: /proc and /sys. They are on no disk; what a file in them says is
// put together out of what the kernel knows, when somebody begins to read it. Whoever reads
// is told the truth or nothing: there is no file here for what the kernel does not know.
//
// Most of these take g_esper_lock, some of them the file system's lock and the VM lock too:
// they are not for those who hold one of them. (Two take no lock at all, and say so.)

bool procfs_owns_path(const char *path); // no lock
// What is at `path`, as stat() says it, but for a link: that is described itself. false:
// there is nothing.
bool procfs_stat(const char *path, LateranEntry *out);
bool procfs_is_dir(const char *path);
uint32_t procfs_names(const char *path, uint64_t *at, LateranEntry *out, uint32_t max); // see lateran_names()
// /proc/self, /proc/thread-self, /proc/mounts and /proc/net are links like any other, with a
// text to go on along. Its length; 0: it is none of them. No lock: the walk asks.
// (/proc/<pid>/fd/<N> and its kind are not: proc_link().)
uint32_t procfs_text_link(const char *path, char *out, uint32_t cap);

// Up to `n` bytes of a file, from `offset` on, made for this one time (pread()). Or an errno.
int64_t procfs_read(const char *path, uint64_t offset, char *buf, uint64_t n);
// For somebody who reads one piece after the other, each from where the last one ended: the
// text is made when they begin, and stays as it is until they have had the end of it. (A
// shell's `read` takes one byte at a time. Made anew for every piece, the pieces would not
// fit together.) An open file description has one of these, for whose turn it is.
struct ProcReading {
    uint64_t pages = 0;  // Report::keep(); 0: there is none
    uint64_t length = 0; // of this text, or of the last one
    bool ended = false;  // that one was read to its end
};
int64_t procfs_read_on(const char *path, ProcReading &reading, uint64_t offset, char *buf, uint64_t n);
void procfs_let_go(ProcReading &reading);
// How many bytes it took, or an errno. `text` is in the kernel's memory or in the caller's. (Where they are to go only
// /proc/<pid>/mem wants to know, which is no text: there the position is an address.)
int64_t procfs_write(const char *path, uint64_t offset, const char *text, uint64_t n);
// A setting of /proc/sys that nobody can change, whatever they are allowed. No lock.
bool procfs_fixed(const char *path);

// What is in that address space, in kB: all that is mapped; of it in memory its own pages, those of files, those of
// memory without a file that others share; and its page tables. None of the locks is held.
void bank_memory_of(const PersonalReality *mm, uint64_t (&kb)[5]);

// The task with that number, as the one who runs here counts them; 0: that one itself.
// g_esper_lock is held.
Esper *procfs_task_locked(uint32_t pid);

} // namespace index
