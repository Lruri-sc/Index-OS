#pragma once

#include "index/esper.hpp"
#include "index/genten.hpp"
#include "index/mokuroku.hpp"
#include "index/walking_church.hpp"
#include "index/way_out.hpp"

namespace index {

// /proc/sys/kernel/randomize_va_space. 0: a program and what it has always lie in the same places; 1: somewhere else
// each time, but the heap right behind the program; 2: the heap, too.
extern uint32_t g_randomizes;

// The current task goes to sleep in the middle of its call, until what it lies down for rings
// (item.hpp). Under g_esper_lock its ear is hung first, and then `ready(rest.id)` asks once
// more whether there is still something to wait for: whoever changes that at this moment on
// another CPU either has done so before the look or finds the ear. (The probe takes nothing
// away and must not take g_esper_lock itself. It has to be the same question that the
// operation asks: one that says yes while the operation says "not yet" would go round and
// round here with interrupts masked; one that says no too often sleeps beside what is there.)
//
// True: it sleeps, or its call has ended in here. `frame` is another task's, or says already
// what the call returns: the caller returns kFdParked and touches nothing. When it wakes, the
// call is made again from the top, with the same arguments and with the same file
// (linux_file()). False: it has not slept, and the caller tries again.
//
// A signal, or what else calls a task away from its wait (called_away()), keeps it from
// sleeping, and that is asked under the lock that a sender takes (Linux signal_pending_state()). The
// call ends in here then, if it has a file; a poll, and whoever has none, see to it at the top
// of their loops. (Not if the sleep is deep, nor for one of the kernel's own programs.)
bool ipc_park_unless_ready(int idx, const Rest &rest, uint64_t *frame, bool (*ready)(int));

// ---- [Genten] the open file that a call works with ---------------------------------------
//
// A number can be closed by another thread at any moment, or lead somewhere else. So a call
// looks its descriptor up once, and what it gets is its own until it is over (Linux fdget()):
// also while it sleeps, and when it is made again from its svc. The reference is kept with the
// task (Esper::call), not on the kernel stack, which a call that sleeps may never see again.
// linux_call_over() lets go of it, however the call has ended; nobody else has to.
Genten *linux_file(Esper *me, uint32_t fd); // nullptr: -EBADF
// Likewise one that has no number yet: the end of a FIFO, with which open() waits for the other.
void linux_file_keep(Esper *me, Genten *f);
Genten *linux_file_kept(const Esper *me); // nullptr: there is none, the call has just begun
// The number for what a call is going to open: the lowest one that is free (Linux
// get_unused_fd_flags()). It is put aside before anything is made or taken out of a queue, and
// nobody else gets it meanwhile. If the call fails it is given back. -24 (-EMFILE), -12. (Room for
// the open file itself is put aside with it, for linux_opened(): -23 (-ENFILE).)
int linux_number(Esper *me);
Genten *linux_opened(Esper *me, const Genten &what, int64_t *no); // genten_open()
int linux_lead(Esper *me, Genten *f, bool shut); // it leads to `f` from now on, whose reference goes along
void linux_call_over(Esper *me);

// Another one than that, or in a call that never sleeps: held as long as this is there. (Declare
// it before a LateranSection: letting go of a file has locks of its own.)
struct ScopedFdLease {
    Genten *file = nullptr;
    ScopedFdLease() = default;
    ScopedFdLease(const ScopedFdLease &) = delete;
    ScopedFdLease &operator=(const ScopedFdLease &) = delete;
    ~ScopedFdLease() { drop(); }
    bool acquire(const Esper *e, uint32_t fd) {
        drop();
        file = mokuroku_get(*e->files, fd);
        return file != nullptr;
    }
    void drop() {
        Genten *const had = file;
        file = nullptr;
        genten_drop(had);
    }
};

// `what` becomes an open file with a number: the one put aside for this call, else the lowest that
// is free. All that it has goes along; if it cannot be, that has been let go of. -EMFILE, -ENFILE, -ENOMEM.
int linux_install_fd(Esper *e, const Genten &what, bool shut = false);
int linux_give_fd(Esper *e, Genten *f, bool shut); // one more number for an open file (its reference goes along)
// Two at once, whose numbers are told at `to` in the caller's memory before anybody can use them.
int64_t linux_install_pair(Esper *e, const Genten &a, const Genten &b, bool shut, uint64_t to);
uint32_t linux_fd_limit(const Esper *e);           // no number from here on (RLIMIT_NOFILE)
int linux_dup_fd(Esper *e, uint32_t fd, uint32_t from, bool shut); // dup(), fcntl(F_DUPFD)
int linux_dup3_fd(Esper *e, uint32_t from, uint32_t to, uint64_t flags);
int64_t linux_pipe2(Esper *e, uint64_t to, uint64_t flags);
// close(). False: it was not open. `taken`: it is the caller's now to let go of.
bool linux_fd_close(Esper *e, uint32_t fd, Genten **taken = nullptr);

// [SkillOut] (スキルアウト: those without powers.) The second half of a death, see "[Lethe]"
// in esper.hpp: letting go of what dead tasks had -- descriptors, address space, everything
// that is released by name with the process.
//
// Does that for every dead task no CPU refers to any more, and tells those who waited for it.
// Costs one look at a flag when there is none. Called without any lock and with interrupts
// masked: on every way back to user mode, in the idle loops and at the tick. True: something was
// done, somebody may be ready now.
bool skill_out_reap();
// This CPU's task `idx` is dead: leave it, let go of what it had, and pick another one.
// Returns that, or -1 (the caller goes on with leave_user()).
int skill_out_leave(int idx);

// ---- files --------------------------------------------------------------------------------
// open(2) with the flags `how` of what the way has led to, a file or a directory: the number.
// (O_CREAT and O_EXCL have been seen to; O_TRUNC: nothing is left in it.) The section that it was found
// in is left. -EMFILE, -ENFILE, -ETXTBSY.
int linux_open_found(Esper *e, const Found &at, uint32_t how, LateranSection *section);
// The same of a file that is open, under whatever name, or none: another open file.
int linux_file_reopen(Esper *e, const Genten &of, uint32_t how, LateranSection *section);

// Read and write where its position is, and move that on (FilePosGuard).
int64_t linux_file_read(Genten &f, char *buf, uint64_t cap); // 0: the end, or -errno
// hit_limit: is set if that is why it is -EFBIG, or if nothing more fits below RLIMIT_FSIZE. (The
// file system's own limit sends no SIGXFSZ.)
int64_t linux_file_write(Esper *e, Genten &f, const char *buf, uint64_t len, bool *hit_limit = nullptr);
int64_t linux_file_pread(const Genten &f, char *buf, uint64_t len, uint64_t offset);
int64_t linux_file_pwrite(Esper *e, const Genten &f, const char *buf, uint64_t len, uint64_t offset, bool *hit_limit = nullptr);
// Several pieces as one write: nobody else's comes in between. `at` nullptr: at the file's own place, which moves on.
struct IoVec;
int64_t linux_file_write_vector(Esper *e, Genten &f, const IoVec *them, uint64_t count, const uint64_t *at, bool append, bool *hit_limit);
bool linux_file_in_proc(const Genten &f); // a file of /proc or /sys: its place.text is the path
// Where Lateran has the directory it is open on, or the file, if that has no handle. (In one
// LateranSection with what is done to it. `abs`: kLateranPath bytes.) False: it is no more.
bool linux_file_place(const Genten &f, char *abs, int *overlay = nullptr);
// (`held`: the caller's section. It is left for a file of /proc, whose locks come first.)
bool linux_file_stat(const Genten &f, LateranEntry *out, LateranSection *held = nullptr);
int64_t linux_file_size(const Genten &f); // -1: it has none
// (May it be done? is not asked.)
int64_t linux_file_truncate(Esper *e, const Genten &f, uint64_t new_size);
int64_t linux_file_chmod(const Genten &f, uint32_t mode);
int64_t linux_file_chown(const Genten &f, uint32_t uid, uint32_t gid);
int64_t linux_file_utime(const Genten &f, const LateranTime &atime, const LateranTime &mtime);
// [Collar] What a file lock made through this one is on: the file or the directory. (fs 0: on
// anything else it is granted, and keeps nobody out.)
LateranHandle linux_lock_on(const Genten &f);
// What /proc/<pid>/maps says of a file that is mapped, to somebody whose root is `root`: its st_dev and
// st_ino, and what it is called now. false: it has no name. (The VM lock is not held.)
bool linux_mapped(const Esper *reader, const Genten &f, const Place &root, uint32_t *dev, uint64_t *ino, char *name, uint32_t cap);
// What is mapped of a file that has no handle (/host, the files that are in the kernel): its
// bytes as they are now. nullptr: *error says why.
Shahon *file_snapshot(const Esper *e, const char *path, int64_t *error);

// The running task dies of this signal, and its whole process with it, not just the thread that has
// met it. There is a core file afterwards, if there is to be one, and this CPU has another task:
// `frame` is that one's.
void linux_exit_running(Esper &me, int32_t code, int32_t term_signal, uint64_t *frame);

struct PipeMaker;
PipeMaker linux_pipe_maker(const Esper *e); // whose a pipe is that `e` makes, and what they may have
// Write to, or read from, a pipe's end: the bytes, -errno (-EPIPE: nobody reads there any more;
// the caller sends the signal), 0 at the end of what there will ever be, or kFdParked: asleep.
// (`waits`: false: -EAGAIN rather than a sleep, whatever the open file says.)
int64_t linux_pipe_write(int idx, const Genten &f, const char *buf, uint64_t len, uint64_t *frame, bool waits = true);
int64_t linux_pipe_read(int idx, const Genten &f, char *buf, uint64_t len, uint64_t *frame);

// [Accelerator] What a call has transferred before it went to sleep is kept for the time that it is made
// again (Esper::xfer_*).
//   progress   what it would return if it ended now: the bytes (sendmmsg, recvmmsg: the messages); 0: none
//   resume     the bytes (of the message at hand)
//   note       remember `done` before an attempt that may sleep
//   end        the call is over
//   cut_short  it ends for a reason of its own (EINTR, EBADF, ...): what it returns, that is as much as it
//              has transferred if there is something, else `otherwise`; and the record ends
uint64_t linux_xfer_progress(const Esper *e);
uint64_t linux_xfer_resume(const Esper *e);
void linux_xfer_note(Esper *e, uint64_t done, uint32_t messages = 0, uint64_t until = 0);
void linux_xfer_end(Esper *e);
uint64_t linux_xfer_cut_short(Esper *e, int64_t otherwise);

void linux_forget_io_vector(Esper *e);
// The call works with `f`, and may wait: what Esper::io_wait says of it begins here.
void linux_begin_io_wait(Esper *e, const Genten &f);

// ---- what way_out.cpp and mental_out.cpp do with the task that runs on this CPU ------------
// Its registers, as it would go back to user mode with them now, into its task.
void save_ctx(Esper *e, const uint64_t *frame);
// It has gone to sleep (`flags`: g_esper_lock's, which it lets go of), or is dead: this CPU goes on to another
// one, whose `frame` is then. If there is none, neither comes back.
void lies_down(int idx, uint64_t *frame, uint64_t flags);
void leave_dead(int idx, uint64_t *frame);
// Until somebody rings at that word, which is `val` still: what the wait returns, or kFdParked.
int64_t futex_waits(Esper &me, uint64_t *frame, uint64_t uaddr, uint32_t op, uint32_t val, uint32_t bitset);

// Which namespace of that kind (NsKind) `e` is in.
int linux_ns_of(const Esper &e, uint32_t kind);

// execve() and execveat(). The caller (task `idx`) runs another program from here on, and
// `frame` is that one's: 0. Or an error number, and nothing has changed.
struct ExecAsked {
    Route *way;          // where the program is; or, with `file`,
    const Genten *file;  // it is this open file
    const char *called;  // what the caller calls it: a script's interpreter is told that name,
    bool shut;           // which leads nowhere once the program runs (its descriptor is close-on-exec)
    uint64_t argv, envp; // in the caller's memory
    bool stay = false;   // a link is no program (AT_SYMLINK_NOFOLLOW)
};
int64_t linux_exec(int idx, const ExecAsked &asked, uint64_t *frame);

// Run the embedded EL0 user program (prints via syscalls, then exits).
void run_user();

// Run a user program that violates the EL0/EL1 boundary, to show the kernel
// catching the fault and surviving.
void run_user_fault();

// Load a position-independent ELF from the Lateran disk and run it at EL0.
void run_elf(const char *name);

// Like run_elf, but passes a real argv/envp into the new process's SysV
// initial stack. Used by Necessarius `linuxrun` so busybox can pick the
// applet from argv[0].
void run_elf_argv(const char *name, const char *const *argv, uint32_t argc,
                  const char *const *envp, uint32_t envc);

// Load several ELF programs (space-separated names) and run them concurrently
// (cooperatively, switching on yield) as separate Espers.
void run_coexec(const char *names);

// EL0 SMP scheduling helpers. run_one_esper switches the current CPU into a
// chosen Esper; returns when the Esper parks / exits via leave_user. The
// idle Sister on each CPU calls el0_try_run_one in its loop to participate.
void run_one_esper(int next);
bool el0_try_run_one();

// Active address-space / image refcount-table entries (leak monitoring via
// /proc/index_resources). Should plateau across repeated fork/exec/exit.
uint32_t as_ref_active_count();

// [Uaccess] The EL0 return state lives in ELR_EL1/SPSR_EL1 for the whole of a
// kernel entry -- nothing keeps a copy -- and a fault the kernel takes on user
// memory overwrites both. Every write of the two goes through these, which
// also record the value per CPU, so el1_sync_fixup can put it back.
void user_ret_set_elr(uint64_t value);
void user_ret_set_spsr(uint64_t value);
void user_ret_refresh(); // record what the hardware just set (kernel entry)

} // namespace index
