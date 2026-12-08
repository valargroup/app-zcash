// RFC 7693 section 3.2, BLAKE2s only. AAPCS, no calls.
// r0-r7 hold rows a,b. r8-r10 hold three c words. r11 walks the
// public schedule. Scratch holds m, row d, c3, v pointer and end pointer.
.syntax unified
.thumb
.section .text.b2s_rounds,"ax",%progbits
.p2align 2
.global b2s_rounds
.type b2s_rounds,%function
.thumb_func
b2s_rounds:
    push.w {r4-r11,lr}
    sub sp, #100
    str r0, [sp,#84]
    mov r11, r2
    add.w r2, r2, #160
    str r2, [sp,#88]
    ldm r1!, {r2-r9}
    mov r10, sp
    stm r10!, {r2-r9}
    ldm r1!, {r2-r9}
    stm r10!, {r2-r9}
    add.w r1, r0, #44
    ldm r1, {r2-r6}
    str r2, [sp,#80]
    stm r10, {r3-r6}
    ldm r0, {r0-r10}

.macro mix a,b,c,d
    ldrb lr, [r11], #1
    ldr r12, [sp,#\d]
    add \a, \b
    ldr lr, [sp,lr]
    add \a, lr
    eor r12, r12, \a
    ror r12, r12, #16
    ldrb lr, [r11], #1
    add \c, r12
    eor \b, \b, \c
    ldr lr, [sp,lr]
    ror \b, \b, #12
    add \a, \b
    add \a, lr
    eor r12, r12, \a
    ror r12, r12, #8
    add \c, r12
    str r12, [sp,#\d]
    eor \b, \b, \c
    ror \b, \b, #7
.endm
.Lround:
    mix r0,r4,r8,64
    mix r1,r5,r9,68
    mix r2,r6,r10,72
    // c0 is idle for the three mixes that straddle the diagonal.
    str r8, [sp,#92]
    ldr r8, [sp,#80]
    mix r3,r7,r8,76
    mix r0,r5,r10,76
    mix r1,r6,r8,64
    str r8, [sp,#80]
    ldr r8, [sp,#92]
    mix r2,r7,r8,68
    mix r3,r4,r9,72
    ldr lr, [sp,#88]
    cmp r11, lr
    bne .Lround
    ldr r11, [sp,#84]
    stm r11!, {r0-r10}
    ldr r0, [sp,#80]
    str r0, [r11],#4
    add r0, sp, #64
    ldm r0, {r1-r4}
    stm r11, {r1-r4}
    // Erase the message and spilled state before restoring the caller.
    movs r0, #0
    movs r1, #96
.Lclear:
    subs r1, #4
    str r0, [sp,r1]
    bne .Lclear
    mov r2, r0
    mov r3, r0
    mov r12, r0
    add sp, #100
    pop.w {r4-r11,pc}
.size b2s_rounds, .-b2s_rounds
