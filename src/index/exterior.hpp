#pragma once

#include <stdint.h>

namespace index {

struct Esper;
struct Shahon;
struct Asked;
class Report;

// [Exterior] 外装代脳, the brain that is kept outside of the head: what processes keep
// outside of themselves and have in common. System V's shared memory, semaphores and
// message queues belong to nobody. They are found by a key or a number, they have an
// owner and a mode as files have, and they stay when the process that made them ends.
//
// The rules and the limits are those of Linux 6.12 (ipc/). Each IPC namespace has a shelf
// for every kind, and they are made as they are needed.
//
// [Locks] The segments are the VM lock's: whether a segment is mapped is a matter of the
// address spaces. The sets, the queues, who waits at them and what is to be undone have a
// lock of their own. g_esper_lock and the heap's come behind it, none before.
//
// [Sleep] Who has to wait in semop(), msgsnd() or msgrcv() leaves a Link behind that says
// for what, in a line at the set or the queue. Whoever changes something carries the waiting
// operations out FOR those who wait, in the order in which they came, and wakes them; they
// find how it went in their link. So nobody can be overtaken between being woken and
// running, and a woken program never finds nothing.

void exterior_shm(Esper *me, uint64_t *frame);              // shmget, shmctl, shmat, shmdt (194 to 197)
void exterior_ipc(int slot, Esper *me, uint64_t *frame);    // the calls of the other two (186 to 193)

// A mapping of a segment's memory has come (by 1) or is about to go (-1). VM lock.
void exterior_mapped(const Shahon *memory, int by);
// The key and the number of the segment that this is the memory of. VM lock.
void exterior_known(const Shahon *memory, int32_t *key, int32_t *id);
// While this CPU lets go of what a dead task had, that task does it. nullptr: it is done.
void exterior_for(const Esper *who);

// A task has been made; `share`: what is to be undone is undone when both have ended
// (CLONE_SYSVSEM). false: there is no memory for it.
bool exterior_cloned(Esper &child, Esper &parent, bool share);
// A task has ended, or has nothing in common with those of before (unshare): it waits for
// nothing, and what it wanted undone is undone, unless others share it. No lock is held.
void exterior_gone(Esper &e);
// IPC namespace `ns` may have lost its last task: what is in it goes then. No lock is held.
void exterior_left(int ns);

// The call that the running task has waited in does not go on: it waits for nothing any more. No lock is held.
void exterior_given_up(Esper &me);

// How many things there are, of all kinds and in all namespaces.
uint32_t exterior_live();
// /proc/sysvipc/shm, sem and msg.
enum ExteriorKind : uint64_t { kExteriorShm, kExteriorSem, kExteriorMsg };
int64_t exterior_tell(Report &r, const Asked &a);
constexpr uint32_t kShmMost = 4096, kSemMost = 32000, kMsgMost = 32000; // of each kind in a namespace
constexpr uint32_t kSemPerSet = 32000, kSemPerCall = 500, kSemMax = 32767, kMsgMax = 8192, kMsgRoom = 16384;
constexpr uint64_t kShmMax = ~0ull - (1ull << 24);

} // namespace index
