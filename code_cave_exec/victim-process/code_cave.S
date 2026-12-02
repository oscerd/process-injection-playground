    .section .text.code_cave,"ax",@progbits
    .balign 64
    .globl code_cave_start
    .hidden code_cave_start
    .type code_cave_start,@object
code_cave_start:
    .rept 64
    .byte 0x90
    .endr
    .globl code_cave_end
    .hidden code_cave_end
    .type code_cave_end,@object
code_cave_end:
    .size code_cave_start, code_cave_end-code_cave_start

    .section .note.GNU-stack,"",@progbits
