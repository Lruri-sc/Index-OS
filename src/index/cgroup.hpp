#pragma once

#include <stdint.h>

namespace index {

// Control groups (cgroup v2). One goes by its directory below /sys/fs/cgroup, and what is written
// into the files there arrives here (cgroup_intercept_write(), linux_abi.cpp). A process is in
// one, or in none, with all its threads, and so are the children it makes from then on
// (Group::cgroup). There can be 32, and one that has been made stays.
//
// What has to do with tasks and time is g_esper_lock's; pages are counted without a lock.

struct Esper;
struct Group;

int cgroup_find_or_create(const char *path); // -1: there are too many
const char *cgroup_path_for(int idx);        // "/": it is in none

// pids.max (below 0: as many as one likes). A task counts from when it begins to be made until
// nobody can ask about it any more.
void cgroup_set_pids_max(int idx, int64_t max);
bool cgroup_task_comes_locked(Esper &e, int idx, bool must); // false: that would be one too many, unless it `must`
void cgroup_task_goes_locked(Esper &e);
// cgroup.procs: the whole process has moved in, however full it is there (as on Linux).
void cgroup_moves_locked(Group &g, int idx);

// cpu.max: so many microseconds of time on a CPU in every period; `quota` below 0: no limit.
// A task that has used that up rests until the period is over (cgroup_rests_until_locked()).
// It is noticed at a beat of the timer: what was too much by then the next period has less of.
void cgroup_set_cpu_max(int idx, int64_t quota_us, int64_t period_us);
void cgroup_has_run_locked(int idx, uint64_t cycles);
// io.max: bytes in a second that are read from files, or written to them; below 0: no limit.
void cgroup_set_io_max(int idx, int64_t rbps, int64_t wbps);
void cgroup_io_charge(const Esper *e, uint64_t bytes, bool is_write);
// When whoever is in there may go on, on the counter. 0: now. (cpu.max is for those who share the CPUs: MeasureHeart.)
uint64_t cgroup_rests_until_locked(int idx, uint64_t now, bool shares);

// memory.max, in bytes (below 0: no limit). A page is charged to the cgroup that its process is in
// when it gets the page (false: that would be too much), and until nobody has the page any
// more -- not until the process ends, or moves to another cgroup.
void cgroup_set_memory_max(int idx, int64_t max);
bool cgroup_charge_page(int idx);
void cgroup_uncharge_page(int idx);
bool cgroup_has_room(int idx, uint64_t pages); // for so many more, just now

} // namespace index
