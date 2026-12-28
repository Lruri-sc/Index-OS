.section .text.exceptions, "ax"
.align 11
.global exception_vectors
.type exception_vectors, %function

.macro VENTRY label, kind
.align 7
\label:
    mov     x0, #\kind
    b       exception_common
    .space  128 - (. - \label)
.endm

.macro VIRQ label
.align 7
\label:
    b       irq_entry
    .space  128 - (. - \label)
.endm

exception_vectors:
    VENTRY sync_current_sp0,       0
    VIRQ   irq_current_sp0
    VENTRY fiq_current_sp0,        2
    VENTRY serror_current_sp0,     3
.align 7
sync_current_spx:
    b       el1_sync_entry
    .space  128 - (. - sync_current_spx)
    VIRQ   irq_current_spx
    VENTRY fiq_current_spx,        6
    VENTRY serror_current_spx,     7
.align 7
sync_lower_aarch64:
    b       el0_sync_entry
    .space  128 - (. - sync_lower_aarch64)
    VIRQ   irq_lower_aarch64
    VENTRY fiq_lower_aarch64,      10
    VENTRY serror_lower_aarch64,   11
    VENTRY sync_lower_aarch32,     12
    VIRQ   irq_lower_aarch32
    VENTRY fiq_lower_aarch32,      14
    VENTRY serror_lower_aarch32,   15

exception_common:
    mrs     x5, CurrentEL
    cmp     x5, #(2 << 2)
    b.eq    1f
    cmp     x5, #(3 << 2)
    b.eq    2f

    mrs     x1, esr_el1
    mrs     x2, elr_el1
    mrs     x3, far_el1
    mrs     x4, spsr_el1
    b       3f

1:
    mrs     x1, esr_el2
    mrs     x2, elr_el2
    mrs     x3, far_el2
    mrs     x4, spsr_el2
    b       3f

2:
    mrs     x1, esr_el3
    mrs     x2, elr_el3
    mrs     x3, far_el3
    mrs     x4, spsr_el3

3:
    mov     x5, x30            // pass faulting LR (helps pinpoint null/indirect calls)
    mov     x6, x29            // frame pointer -> FP-chain backtrace in exception_report
    mov     x7, sp             // stack pointer -> raw stack scan fallback
    bl      exception_report
4:
    wfe
    b       4b

/*
 * Synchronous exception taken IN the kernel (EL1h). Almost always that is the
 * kernel's own bug and ends in exception_report. One case is not: a data abort
 * on USER memory while a system call is being served -- a buffer the caller
 * may not write, or one a sibling thread remapped, write-protected (fork's
 * copy-on-write) or unmapped under the call. el1_sync_fixup resolves or skips
 * that access; then execution continues where it was.
 *
 * The return is not an eret. This exception overwrote ELR_EL1/SPSR_EL1, which
 * still held the EL0 return state the system call path erets with (it does not
 * keep a copy). el1_sync_fixup puts that state back from its per-CPU shadow,
 * so the two registers must not be used again here: NZCV and DAIF are restored
 * by hand and the jump goes through x18, which no compiled kernel code uses
 * (-ffixed-x18).
 */
.global el1_sync_entry
.type el1_sync_entry, %function
el1_sync_entry:
    sub     sp, sp, #272
    stp     x0, x1,   [sp, #16 * 0]
    stp     x2, x3,   [sp, #16 * 1]
    stp     x4, x5,   [sp, #16 * 2]
    stp     x6, x7,   [sp, #16 * 3]
    stp     x8, x9,   [sp, #16 * 4]
    stp     x10, x11, [sp, #16 * 5]
    stp     x12, x13, [sp, #16 * 6]
    stp     x14, x15, [sp, #16 * 7]
    stp     x16, x17, [sp, #16 * 8]
    stp     x18, x19, [sp, #16 * 9]
    stp     x20, x21, [sp, #16 * 10]
    stp     x22, x23, [sp, #16 * 11]
    stp     x24, x25, [sp, #16 * 12]
    stp     x26, x27, [sp, #16 * 13]
    stp     x28, x29, [sp, #16 * 14]
    str     x30,      [sp, #16 * 15]
    mrs     x0, elr_el1
    mrs     x1, spsr_el1
    stp     x0, x1,   [sp, #256]

    mov     x0, sp
    bl      el1_sync_fixup
    cbz     w0, .Lel1_sync_fatal

    ldp     x18, x0,  [sp, #256]       // x18 = where to continue, x0 = interrupted PSTATE
    msr     nzcv, x0
    msr     daif, x0
    ldp     x0, x1,   [sp, #16 * 0]
    ldp     x2, x3,   [sp, #16 * 1]
    ldp     x4, x5,   [sp, #16 * 2]
    ldp     x6, x7,   [sp, #16 * 3]
    ldp     x8, x9,   [sp, #16 * 4]
    ldp     x10, x11, [sp, #16 * 5]
    ldp     x12, x13, [sp, #16 * 6]
    ldp     x14, x15, [sp, #16 * 7]
    ldp     x16, x17, [sp, #16 * 8]
    ldr     x19,      [sp, #16 * 9 + 8]
    ldp     x20, x21, [sp, #16 * 10]
    ldp     x22, x23, [sp, #16 * 11]
    ldp     x24, x25, [sp, #16 * 12]
    ldp     x26, x27, [sp, #16 * 13]
    ldp     x28, x29, [sp, #16 * 14]
    ldr     x30,      [sp, #16 * 15]
    add     sp, sp, #272
    br      x18

.Lel1_sync_fatal:
    // Not recoverable: put everything back and report it as before (ELR_EL1,
    // SPSR_EL1, ESR_EL1 and FAR_EL1 still describe this exception).
    ldp     x0, x1,   [sp, #16 * 0]
    ldp     x2, x3,   [sp, #16 * 1]
    ldp     x4, x5,   [sp, #16 * 2]
    ldp     x6, x7,   [sp, #16 * 3]
    ldp     x8, x9,   [sp, #16 * 4]
    ldp     x10, x11, [sp, #16 * 5]
    ldp     x12, x13, [sp, #16 * 6]
    ldp     x14, x15, [sp, #16 * 7]
    ldp     x16, x17, [sp, #16 * 8]
    ldp     x18, x19, [sp, #16 * 9]
    ldp     x20, x21, [sp, #16 * 10]
    ldp     x22, x23, [sp, #16 * 11]
    ldp     x24, x25, [sp, #16 * 12]
    ldp     x26, x27, [sp, #16 * 13]
    ldp     x28, x29, [sp, #16 * 14]
    ldr     x30,      [sp, #16 * 15]
    add     sp, sp, #272
    mov     x0, #4
    b       exception_common

.global install_exception_vectors
.type install_exception_vectors, %function
install_exception_vectors:
    adrp    x0, exception_vectors
    add     x0, x0, :lo12:exception_vectors
    mrs     x1, CurrentEL

    cmp     x1, #(2 << 2)
    b.eq    1f
    cmp     x1, #(3 << 2)
    b.eq    2f

    msr     vbar_el1, x0
    isb
    ret

1:
    msr     vbar_el2, x0
    isb
    ret

2:
    msr     vbar_el3, x0
    isb
    ret

/*
 * IRQ entry: save the full general-purpose context plus ELR_EL1/SPSR_EL1 on
 * the *current thread's* stack, hand control to Aleister's C dispatcher, then
 * restore and return. Saving ELR/SPSR per-thread is what lets MisakaNetwork
 * preempt one Sister and resume another with the correct PC and PSTATE: each
 * frozen IRQ frame carries its own thread's return state.
 */
.global irq_entry
.type irq_entry, %function
irq_entry:
    sub     sp, sp, #272
    stp     x0, x1,   [sp, #16 * 0]
    stp     x2, x3,   [sp, #16 * 1]
    stp     x4, x5,   [sp, #16 * 2]
    stp     x6, x7,   [sp, #16 * 3]
    stp     x8, x9,   [sp, #16 * 4]
    stp     x10, x11, [sp, #16 * 5]
    stp     x12, x13, [sp, #16 * 6]
    stp     x14, x15, [sp, #16 * 7]
    stp     x16, x17, [sp, #16 * 8]
    stp     x18, x19, [sp, #16 * 9]
    stp     x20, x21, [sp, #16 * 10]
    stp     x22, x23, [sp, #16 * 11]
    stp     x24, x25, [sp, #16 * 12]
    stp     x26, x27, [sp, #16 * 13]
    stp     x28, x29, [sp, #16 * 14]
    str     x30,      [sp, #16 * 15]
    mrs     x0, elr_el1
    mrs     x1, spsr_el1
    stp     x0, x1,   [sp, #256]

    mov     x0, sp          // pass the saved frame so the tick hook can preempt EL0
    bl      irq_dispatch

    ldp     x0, x1,   [sp, #256]
    // [ELRGUARD] If this IRQ is about to return to EL0 (saved SPSR M[3:0]==0)
    // with a kernel-range PC, the interrupted EL0 context is corrupt (the
    // residual SMP wild-write that lands a secondary core in resume_user_eret).
    // Don't eret into kernel text at EL0: fault this CPU's Esper,
    // and unwind to the scheduler via leave_user (the Esper was resumed via
    // enter_user/resume_user_eret so the per-CPU kctx slot unwinds cleanly --
    // identical divert to resume_user_eret). EL1-interrupt returns (M!=0, a
    // legitimate kernel PC) skip the check. x2/x3 are restored below.
    and     x2, x1, #0xf
    cbnz    x2, .Lirq_eret_ok          // returning to EL1 -> kernel PC is fine
    // The signal builder reads/writes the live PC and PSTATE. Start with
    // the selected task's, then use its possibly changed values for eret.
    msr     elr_el1, x0
    msr     spsr_el1, x1
    mov     x0, sp
    bl      el0_return_to_user
    mrs     x0, elr_el1
    mrs     x1, spsr_el1
    movz    x2, #0x80, lsl #32         // 0x80_0000_0000 = 39-bit EL0 VA ceiling
    cmp     x0, x2
    blo     .Lirq_eret_ok              // EL0 PC is a user VA -> normal return
    bl      resume_user_elr_corrupt    // fault the corrupt Esper (logs [ELRGUARD-asm])
    b       leave_user                 // unwind to scheduler; re-pick a clean Esper
.Lirq_eret_ok:
    msr     elr_el1, x0
    msr     spsr_el1, x1
    ldp     x0, x1,   [sp, #16 * 0]
    ldp     x2, x3,   [sp, #16 * 1]
    ldp     x4, x5,   [sp, #16 * 2]
    ldp     x6, x7,   [sp, #16 * 3]
    ldp     x8, x9,   [sp, #16 * 4]
    ldp     x10, x11, [sp, #16 * 5]
    ldp     x12, x13, [sp, #16 * 6]
    ldp     x14, x15, [sp, #16 * 7]
    ldp     x16, x17, [sp, #16 * 8]
    ldp     x18, x19, [sp, #16 * 9]
    ldp     x20, x21, [sp, #16 * 10]
    ldp     x22, x23, [sp, #16 * 11]
    ldp     x24, x25, [sp, #16 * 12]
    ldp     x26, x27, [sp, #16 * 13]
    ldp     x28, x29, [sp, #16 * 14]
    ldr     x30,      [sp, #16 * 15]
    add     sp, sp, #272
    eret

/*
 * Synchronous exceptions from EL0 (lower AArch64): system calls and user
 * faults. Save the user's GP registers to a frame on SP_EL1, hand ESR + frame
 * to the C dispatcher, then restore (x0 may now hold a syscall result) and
 * eret back to EL0. SYS_exit / a fatal user fault never returns here -- the
 * dispatcher calls leave_user() to unwind straight back to the kernel.
 */
.global el0_sync_entry
.type el0_sync_entry, %function
el0_sync_entry:
    sub     sp, sp, #256
    stp     x0, x1,   [sp, #16 * 0]
    stp     x2, x3,   [sp, #16 * 1]
    stp     x4, x5,   [sp, #16 * 2]
    stp     x6, x7,   [sp, #16 * 3]
    stp     x8, x9,   [sp, #16 * 4]
    stp     x10, x11, [sp, #16 * 5]
    stp     x12, x13, [sp, #16 * 6]
    stp     x14, x15, [sp, #16 * 7]
    stp     x16, x17, [sp, #16 * 8]
    stp     x18, x19, [sp, #16 * 9]
    stp     x20, x21, [sp, #16 * 10]
    stp     x22, x23, [sp, #16 * 11]
    stp     x24, x25, [sp, #16 * 12]
    stp     x26, x27, [sp, #16 * 13]
    stp     x28, x29, [sp, #16 * 14]
    str     x30,      [sp, #16 * 15]

    mrs     x0, esr_el1
    mov     x1, sp
    bl      el0_sync_dispatch

    // Scheduled and synchronous returns share the 256-byte frame. The
    // dispatcher may have selected a completely different process.
.global el0_user_return
el0_user_return:
    mov     x0, sp
    bl      el0_return_to_user

    // [ELRGUARD] el0_sync_entry erets to EL0 via the LIVE elr_el1 (svc+4, or a
    // signal-handler entry the dispatcher MSR'd). If that is a kernel-range PC,
    // the EL0 return context is corrupt (the residual SMP wild-write) -- don't
    // eret into kernel text: fault this CPU's Esper, and unwind via
    // leave_user (same divert as resume_user_eret). Always an EL0 return here so
    // no SPSR check is needed. x9/x10 are restored from the frame below.
    mrs     x9, elr_el1
    movz    x10, #0x80, lsl #32        // 0x80_0000_0000 = 39-bit EL0 VA ceiling
    cmp     x9, x10
    blo     .Lel0_sync_ok             // EL0 PC is a user VA -> normal return
    bl      resume_user_elr_corrupt    // fault the corrupt Esper (logs [ELRGUARD-asm])
    b       leave_user                 // unwind to scheduler; re-pick a clean Esper
.Lel0_sync_ok:
    ldp     x0, x1,   [sp, #16 * 0]
    ldp     x2, x3,   [sp, #16 * 1]
    ldp     x4, x5,   [sp, #16 * 2]
    ldp     x6, x7,   [sp, #16 * 3]
    ldp     x8, x9,   [sp, #16 * 4]
    ldp     x10, x11, [sp, #16 * 5]
    ldp     x12, x13, [sp, #16 * 6]
    ldp     x14, x15, [sp, #16 * 7]
    ldp     x16, x17, [sp, #16 * 8]
    ldp     x18, x19, [sp, #16 * 9]
    ldp     x20, x21, [sp, #16 * 10]
    ldp     x22, x23, [sp, #16 * 11]
    ldp     x24, x25, [sp, #16 * 12]
    ldp     x26, x27, [sp, #16 * 13]
    ldp     x28, x29, [sp, #16 * 14]
    ldr     x30,      [sp, #16 * 15]
    add     sp, sp, #256
    eret
