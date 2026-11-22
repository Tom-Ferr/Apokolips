BITS 64
default rel

extern decrypt
global _start

%define CODE_DELTA    0x11111111
%define BLOB_OFF      0x22222222
%define BLOB_LEN      0x33333333
%define ORIGIN_LEN    0x44444444
%define RLE_LEN       0x66666666
%define OEP_DELTA     0xDEADBEEF

section .text
_start:
    mov rbx, rdx
    cld

    ; --- check ptrace
    mov rax, 101      ; sys_ptrace
    mov rdi, 0        ; PTRACE_TRACEME
    mov rsi, 0        ; pid (0 for self)
    mov rdx, 0        ; addr
    mov r10, 0        ; data
    syscall

    test rax, rax
    js _exit

    ; --- decrypt in place at &blob ---
    lea r13, [rel _start]
    add r13, BLOB_OFF           ; r13 = &blob
    mov rdi, r13
    mov rsi, BLOB_LEN
    lea rdx, [rel key]
    lea rcx, [rel iv]
    call decrypt                ; plaintext written IN PLACE at [r13]
    mov r12, r13                ; r12 = plaintext src

    ; --- RW code page ---
    lea rdi, [rel _start]
    sub rdi, CODE_DELTA
    mov esi, ORIGIN_LEN
    mov edx, 3
    mov eax, 10
    syscall

    ; --- RLE decompress from r12 into rdi ---
    mov rsi, r12
    lea r10, [rsi + RLE_LEN]
.decode_loop:
    cmp rsi, r10
    jae .decode_done
    lodsb
    cmp al, 128
    jb .literal
    je .decode_loop
    movzx ecx, al
    mov edx, 257
    sub edx, ecx
    mov ecx, edx
    lodsb
    rep stosb
    jmp .decode_loop
.literal:
    movzx ecx, al
    inc ecx
    rep movsb
    jmp .decode_loop
.decode_done:

    ; --- RX code page ---
    lea rdi, [rel _start]
    sub rdi, CODE_DELTA
    mov esi, ORIGIN_LEN
    mov edx, 5
    mov eax, 10
    syscall

    ; --- restore rdx, jmp OEP ---
    mov rdx, rbx
    db 0xE9
    dd OEP_DELTA
_exit:
; --- Exit with error code (e.g., 1)
    mov rax, 60       ; sys_exit
    mov rdi, 1        ; error status
    syscall

section .rodata
key:
    dd 0x4B45594B
    dd 0x4B45594B
    dd 0x4B45594B
    dd 0x4B45594B
iv:
    dd 0x49564956
    dd 0x49564956
    dd 0x49564956
    dd 0x49564956