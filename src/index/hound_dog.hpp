#pragma once

#include <stdint.h>

namespace index {

struct Group;

// HoundDog 猟犬部隊: Kihara Amata's men, who are sent out when somebody has to go. Here: what is done when
// there is no memory left.
//
// A program that needs memory and gets none has done nothing wrong, and neither has the kernel when it needs
// some for what a program asks of it. So nobody fails for want of memory as long as there is somebody who can
// give. Asked are, one after the other:
//
//   - the dead, who have not let go of theirs yet;
//   - mapped files: what the disk has as well is given back, and read again when it is needed (shahon_spare());
//   - what has been written to files, and is kept only until the disk has it (pen_relieves());
//   - and if none of them has any, the process that has most is ended (Linux mm/oom_kill.c).
//
// None of this can be done where the memory is missing: there are locks held. Whoever refuses says so
// (hound_refused()). The operation gives up without having changed anything, and where nothing is held any more
// hound_hunts() answers whether it is worth trying again: at the end of a page fault, and of a system call that
// has failed for that reason, which is then made once more from its svc. The program sees neither.

// Memory has been refused on this CPU: `pages` of it next to one another. With a cgroup: that one may have no more.
void hound_refused(uint32_t pages, int cgroup = -1);
// A system call or an exception begins: whatever was refused before that is of no importance for it.
void hound_begins();
// Has anybody been refused since? Then memory is got, or somebody is ended for it, who may be the running task
// itself. True: it is worth trying again. False: that was not the reason, or there is nobody left who could give any,
// or what is missing is a long run of pages, which the program has to do without. (No lock is held, except such as
// are taken before g_esper_lock.)
bool hound_hunts();
// Does the system call that says this fail for want of memory? Then hound_hunts() is to be asked.
bool hound_asked(int64_t result);
// What fails for want of memory, and has changed nothing then: again, for as long as that helps.
template <typename F> auto hound_tried(F &&act) {
    for (;;)
        if (const auto r = act(); r >= 0 || !hound_asked(r) || !hound_hunts()) return r;
}
// The memory of a process that was ended for it (PersonalReality::prey) has been given back.
void hound_has_it();

// How much would be gained by ending this process, in pages, with what its father and root have wished added
// (/proc/<pid>/oom_score_adj; Linux oom_badness()). kHoundNever: it is not to be ended for that. g_esper_lock.
constexpr int64_t kHoundNever = INT64_MIN;
int64_t hound_points_locked(const Group &g);

struct HoundState {
    uint64_t killed;  // processes that have been ended for their memory
    uint64_t stalls;  // how many times somebody had to look for memory himself
};
HoundState hound_state();
// vm.oom_kill_allocating_task: whoever needs the memory is ended, not whoever has most of it. nullptr: only asked.
bool hound_takes_the_caller(const bool *set);

// For the tests: the `n`th time from now on that the running task's system calls ask for memory they get none. 0: that
// is over. Answers how often they have asked since the last time that this was called.
int64_t hound_trial(uint32_t n);
bool hound_tries(); // is it this time?
extern bool g_hound_trial; // is there such a trial at all?
inline bool hound_is_tried() { return __builtin_expect(__atomic_load_n(&g_hound_trial, __ATOMIC_RELAXED), false) && hound_tries(); } // (what the allocators ask first)

} // namespace index
