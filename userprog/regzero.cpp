// regzero: a fresh process must enter EL0 with EVERY general-purpose register
// zero -- no kernel values may ride along on the first eret.
//
// enter_user (the scheduler loop's first-run path) used to clear only x0/x1.
// x2..x30 kept whatever the kernel had in them: x30 a kernel return address,
// x29 a kernel frame pointer, x2 the TTBR0 physical address, x9 the per-CPU
// kctx pointer, x19..x28 kernel callee-saved values. It was first noticed in a
// fault dump of a forked Index-ABI child ("x30=0xffffff80400e478c"). Linux
// start_thread() zeroes the whole register file at exec; so must we.
//
// _start is hand-written assembly because the capture has to happen before a
// single compiler-generated instruction runs: it spills x0..x30 to the stack
// and only then calls into C++.

#include "usys.h"

namespace {

void uputhex(unsigned long v) {
    uputs("0x");
    for (int shift = 60; shift >= 0; shift -= 4) {
        const unsigned d = static_cast<unsigned>((v >> shift) & 0xF);
        sys_putc(static_cast<char>(d < 10 ? '0' + d : 'a' + (d - 10)));
    }
}

} // namespace

// regs[0..28] = x2..x30, regs[29] = x1, regs[30] = x0 (see _start below).
extern "C" [[noreturn]] void regzero_main(const unsigned long *regs) {
    uputs("regzero: start\n");
    int bad = 0;
    for (int i = 0; i < 31; ++i) {
        if (regs[i] == 0) continue;
        const int xn = (i < 29) ? i + 2 : (i == 29 ? 1 : 0);
        uputs("  x"); uputdec(xn); uputs(" = "); uputhex(regs[i]); uputs("\n");
        ++bad;
    }
    if (bad == 0) {
        uputs("REGZERO PASS\n");
        sys_exit(0);
    }
    uputs("  "); uputdec(bad); uputs(" register(s) carried a value into EL0\n");
    uputs("REGZERO FAIL\n");
    sys_exit(1);
}

asm(R"(
    .text
    .global _start
    .type _start, %function
_start:
    sub  sp, sp, #256
    stp  x2,  x3,  [sp, #0]
    stp  x4,  x5,  [sp, #16]
    stp  x6,  x7,  [sp, #32]
    stp  x8,  x9,  [sp, #48]
    stp  x10, x11, [sp, #64]
    stp  x12, x13, [sp, #80]
    stp  x14, x15, [sp, #96]
    stp  x16, x17, [sp, #112]
    stp  x18, x19, [sp, #128]
    stp  x20, x21, [sp, #144]
    stp  x22, x23, [sp, #160]
    stp  x24, x25, [sp, #176]
    stp  x26, x27, [sp, #192]
    stp  x28, x29, [sp, #208]
    str  x30,      [sp, #224]
    str  x1,       [sp, #232]
    str  x0,       [sp, #240]
    mov  x0, sp
    b    regzero_main
)");
