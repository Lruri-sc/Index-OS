#pragma once

#include <stdint.h>

namespace index {

struct Esper;

// PersonalReality (パーソナルリアリティ), as the programs of the native ABI have it: a few pages, all
// of them there from the beginning, for the code and data of the program (28 KiB at most, at
// kUserCodeBase) and its stack (16 KiB below kUserStackTop), and never any more. Nobody else has them,
// not even a child: fork() copies them. (The Linux programs' is personal_reality_v2.hpp.)
//
// They are Esper::ttbr0, the table that leads to them, and Esper::space, the number by which the TLB
// knows them (teleport.hpp).
constexpr uint64_t kUserCodeBase = 0x10000;   // where a process's image loads
constexpr uint64_t kUserStackTop = 0x40000;   // initial SP_EL0 (grows down)

// `e` has this program from now on, `size` bytes as they lie from kUserCodeBase on, and an empty stack.
// false: it is too large, or there is no memory; then nothing has changed.
bool personal_reality_build(Esper &e, const uint8_t *image, uint64_t size);
// fork(): `child` has copies of the pages of `parent`, at the same addresses. false: there is no
// memory for all of them. (Those that there are go with the child.)
bool personal_reality_fork(const Esper &parent, Esper &child);
// Where the byte at `va` lies. 0: there is nothing.
uint64_t personal_reality_at(const Esper &e, uint64_t va);
// The pages behind this table go, and the number; no other CPU uses them any more. (Nothing, if
// the number is 0.)
void personal_reality_drop(uint64_t ttbr0, uint32_t space);

} // namespace index
