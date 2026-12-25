# SPDX-License-Identifier: MIT
# Linux x86-64, no interpreter or libc. Read four independent little-endian lanes.
.global _start
.text
_start:
    sub $16, %rsp
    xor %eax, %eax
    xor %edi, %edi
    mov %rsp, %rsi
    mov $16, %edx
    syscall
    cmp $16, %rax
    jne fail
    movdqu (%rsp), %xmm0
    mov (%rsp), %eax
    mov $31, %ecx
round:
    imul $1664525, %eax, %eax
    add $1013904223, %eax
    rol $7, %eax
    movd %eax, %xmm1
    pshufd $0, %xmm1, %xmm1
    paddd %xmm1, %xmm0
    pshufd $0x39, %xmm0, %xmm2
    pslld $5, %xmm2
    pxor %xmm2, %xmm0
    dec %ecx
    jne round
    movdqu %xmm0, (%rsp)
    mov $1, %edi
    mov $1, %eax
    syscall
    cmp $16, %rax
    jne fail
    mov (%rsp), %edi
    and $31, %edi
    add $64, %edi
    jmp exit
fail:
    mov $111, %edi
exit:
    mov $60, %eax
    syscall
