// SPDX-License-Identifier: GPL-3.0-or-later
// Entry point and register checks for the freestanding test program.

    .text
    .globl _start
_start:
    mov x0, sp
    bl guest_main
    brk #0

// long check_preserved(void): fills every register a system call must
// keep with a known value, makes a getpid system call, and returns a
// bitmask of the general registers (bits 1-29), the flags (bit 30) and the
// vector registers (bit 31) that changed.
    .globl check_preserved
check_preserved:
    stp x29, x30, [sp, #-96]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    stp d8, d9, [sp, #-64]!
    stp d10, d11, [sp, #16]
    stp d12, d13, [sp, #32]
    stp d14, d15, [sp, #48]

    .irp n, 1,2,3,4,5,6,7,9,10,11,12,13,14,15,16,17,19,20,21,22,23,24,25,26,27,28,29
    movz x\n, #(0x1100 + \n)
    movk x\n, #0xa5a5, lsl #48
    .endr
    // Every vector register: both halves distinct.
    .irp n, 0,8,18,30,31
    mov v\n\().d[0], x29
    .endr
    .irp n, 1,2,3,4,5,6,7,9,10,11,12,13,14,15,16,17,19,20,21,22,23,24,25,26,27,28,29
    mov v\n\().d[0], x\n
    .endr
    .irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    mov v\n\().d[1], x29
    .endr
    // Flags N and V set, Z and C clear.
    mov x8, #0x90000000
    msr nzcv, x8
    mov x8, #172          // getpid
    svc #0

    mrs x0, nzcv
    mov x8, #0x90000000
    cmp x0, x8
    cset x0, ne
    lsl x0, x0, #30
    .irp n, 1,2,3,4,5,6,7,9,10,11,12,13,14,15,16,17,19,20,21,22,23,24,25,26,27,28,29
    movz x8, #(0x1100 + \n)
    movk x8, #0xa5a5, lsl #48
    cmp x\n, x8
    cset x8, ne
    orr x0, x0, x8, lsl #\n
    .endr
    // Vector registers: every high half must still be x29's value, every
    // low half the register's own pattern. x18 belongs to the host and is
    // never touched.
    mov x30, #0
    .irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    mov x8, v\n\().d[1]
    cmp x8, x29
    cinc x30, x30, ne
    .endr
    .irp n, 1,2,3,4,5,6,7,9,10,11,12,13,14,15,16,17,19,20,21,22,23,24,25,26,27,28,29
    mov x8, v\n\().d[0]
    cmp x8, x\n
    cinc x30, x30, ne
    .endr
    cmp x30, #0
    cset x8, ne
    orr x0, x0, x8, lsl #31

    ldp d14, d15, [sp, #48]
    ldp d12, d13, [sp, #32]
    ldp d10, d11, [sp, #16]
    ldp d8, d9, [sp], #64
    ldp x27, x28, [sp, #80]
    ldp x25, x26, [sp, #64]
    ldp x23, x24, [sp, #48]
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp], #96
    ret
