// Calls arrive here from the patched C library: stub (saves x29,x30) -> common (saves x16,x17) -> rt_entry. Everything but x0 is kept.
.text
// rt_entry stays the first thing in the text: the stubs made by Firmware.kt know its address
.global rt_entry
rt_entry:
  sub sp,sp,#176
  stp x0,x1,[sp]
  stp x2,x3,[sp,#16]
  stp x4,x5,[sp,#32]
  stp x6,x7,[sp,#48]
  stp x8,x9,[sp,#64]
  stp x10,x11,[sp,#80]
  stp x12,x13,[sp,#96]
  stp x14,x15,[sp,#112]
  stp x18,x30,[sp,#144]
  mrs x9,nzcv
  str x9,[sp,#160]
  mov x0,sp
  bl rt_sys
  ldr x9,[sp,#160]
  msr nzcv,x9
  ldr x1,[sp,#8]
  ldp x2,x3,[sp,#16]
  ldp x4,x5,[sp,#32]
  ldp x6,x7,[sp,#48]
  ldp x8,x9,[sp,#64]
  ldp x10,x11,[sp,#80]
  ldp x12,x13,[sp,#96]
  ldp x14,x15,[sp,#112]
  ldp x18,x30,[sp,#144]
  add sp,sp,#176
  ldp x16,x17,[sp],#16
  ret
.global _start
_start: mov x29,#0
  mov x30,#0
  mov x0,sp
  and sp,x0,#-16
  b rt_main
.global rt_jump
rt_jump: mov sp,x0
  mov x16,x1
  mov x0,#0
  mov x1,#0
  mov x2,#0
  mov x29,#0
  mov x30,#0
  br x16
.global rt_sigreturn
rt_sigreturn: mov x8,#139
  svc #0
