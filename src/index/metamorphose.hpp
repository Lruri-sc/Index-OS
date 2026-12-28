#pragma once

#include <stdint.h>

#include "index/esper.hpp"

namespace index {

// [Metamorphose] 肉体変化, to take another's shape: who a task is, and whether it may become
// somebody else. The ids, the groups, the capabilities and what rules them, the rest of what
// prctl() keeps about a task, and the user namespaces, in which everybody may have another
// number. By the rules of Linux 6.12 (kernel/sys.c, security/commoncap.c,
// kernel/user_namespace.c).
//
// In the kernel an id is always the one of the first namespace. What a program says is
// translated as it comes in (linux_id_meant), what it is told as it goes out
// (linux_id_seen). What a task may do is asked of its capabilities and of nothing else: uid 0
// alone is no right. set*id() used to want both, and whoever gives up uid 0 first and keeps
// CAP_SETGID (setpriv, a daemon with PR_SET_KEEPCAPS) could not change the group any more.
//
// (The capabilities are those of the first namespace, also for a task in another one: root
// in a namespace of one's own may do there what is asked of userns_root_over(), and nothing
// that asks for a capability.)

// What rules the capabilities (PR_SET_SECUREBITS); the bit above each one locks it.
constexpr uint8_t kNoRoot = 1u << 0;         // a program that uid 0 starts gets nothing for that
constexpr uint8_t kNoSetuidFixup = 1u << 2;  // the capabilities do not follow the ids
constexpr uint8_t kKeepCaps = 1u << 4;       // what is permitted outlives the last root id, until exec
constexpr uint8_t kNoAmbientRaise = 1u << 6; // none becomes ambient any more

// personality(2): habits of other systems and of older ones that a task may take on. Threads, children and new programs have
// them from it. It can be any number, and is given back as it is; what is seen to here:
constexpr uint32_t kUname26 = 0x0020000;         // uname() tells of a version before 3.0
constexpr uint32_t kNoRandomize = 0x0040000;     // a new program finds everything where it was the last time: gdb, setarch -R
constexpr uint32_t kReadImpliesExec = 0x0400000; // what is mapped to be read can be executed; until the next program
constexpr uint32_t kStickyTimeouts = 0x4000000;  // poll() and select() do not say how much time is left
constexpr uint32_t kNotOverSetId = kNoRandomize | kReadImpliesExec | 0x0200000 /*ADDR_COMPAT_LAYOUT*/ | 0x0100000 /*MMAP_PAGE_ZERO*/;

// capget, capset (90, 91), personality (92), set*id (143 to 147, 149, 151, 152), get*id (148, 150, 174 to 177),
// getgroups, setgroups (158, 159), prctl (167): the result or an errno.
int64_t metamorphose_call(uint64_t nr, const uint64_t *arg, Esper *me);

// The ids of `e` are those of the program it starts: what that may. `other`: they are not
// the real ones of whoever started it (a set-user-ID program).
void metamorphose_exec(Esper *e, bool other);

// `e` in a new user namespace, where nobody is anybody until somebody has written its maps
// (/proc/<pid>/uid_map, gid_map). false: there are no more of them.
bool metamorphose_apart(Esper *e);

} // namespace index
