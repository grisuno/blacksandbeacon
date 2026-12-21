	.text
	.globl bw_elf_jump
	.type bw_elf_jump, @function
bw_elf_jump:
	movq %rsi, %rsp
	xorq %rbp, %rbp
	jmpq *%rdi
	.size bw_elf_jump, .-bw_elf_jump
	.section .note.GNU-stack,"",@progbits
