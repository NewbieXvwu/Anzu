// SPDX-License-Identifier: Apache-2.0
// Static test-only C ABI caller. No generated executable memory/closures.
.text
.p2align 2
.globl _ArtAppleCallNativeFixture
_ArtAppleCallNativeFixture:
.cfi_startproc
 stp x29, x30, [sp, #-64]!
 .cfi_def_cfa_offset 64
 .cfi_offset x29, -64
 .cfi_offset x30, -56
 stp x19, x20, [sp, #16]
 stp x21, x22, [sp, #32]
 .cfi_offset x19, -48
 .cfi_offset x20, -40
 .cfi_offset x21, -32
 .cfi_offset x22, -24
 mov x29, sp
 .cfi_def_cfa_register x29
 mov x19, x0
 mov x20, x1
 mov x21, x2
 mov x22, sp
 add x9, x4, #15
 and x9, x9, #-16
 sub sp, sp, x9
 mov x9, #0
Lcopy:
 cmp x9, x4
 b.eq Lcall
 ldrb w10, [x3, x9]
 strb w10, [sp, x9]
 add x9, x9, #1
 b Lcopy
Lcall:
 ldp x0, x1, [x20]
 ldp x2, x3, [x20, #16]
 ldp x4, x5, [x20, #32]
 ldp x6, x7, [x20, #48]
 ldp d0, d1, [x21]
 ldp d2, d3, [x21, #16]
 ldp d4, d5, [x21, #32]
 ldp d6, d7, [x21, #48]
 blr x19
 mov sp, x22
 ldp x19, x20, [sp, #16]
 ldp x21, x22, [sp, #32]
 ldp x29, x30, [sp], #64
 .cfi_def_cfa sp, 0
 .cfi_restore x19
 .cfi_restore x20
 .cfi_restore x21
 .cfi_restore x22
 .cfi_restore x29
 .cfi_restore x30
 ret
.cfi_endproc
