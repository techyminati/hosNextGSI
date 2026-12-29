// The kernel reads the 32-bit program's code here. A fault goes on at pn_guest_access_failed (engine.cpp).
    .text
    .balign 16
    .globl pn_guest_access
    .globl pn_guest_read32
    .globl pn_guest_access_end
    .globl pn_guest_access_failed
pn_guest_access:
pn_guest_read32:            // u32 (u64 address)
    ldr w0, [x0]
pn_guest_access_end:
    ret
pn_guest_access_failed:
    mov x0, #0
    ret
