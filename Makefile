FILES			=	stub.c utils.c elf64_parser.c elf32_parser.c \
					infect.c file_handler.c daemonize.c check_processes.c \
					add_padding.c buffer_operations.c anti_debug.c compression.c\
					encrypt.c genkey.c hmac.c pbdkf2.c sha256.c
					
SRCDIR			= 	src/

SRCS			= 	${addprefix ${SRCDIR}, ${FILES}} main.c

OBJS			= 	${SRCS:.c=.o}

HEADS			=	ft_pestilence.h

INC				= 	./include/

DEPS			= 	${addprefix ${INC}, ${HEADS}}

NAME			= 	Pestilence

CXX				=	clang

CXXFLAGS		= 	-Wall -Wextra -Werror -fPIE -O3 -fomit-frame-pointer

LDFLAGS   		= 	-Wl,-s 

INCLUDE 		= 	-I${INC}

SANITIZE 		= 	#-fsanitize=address

ASM				= 	-S -masm=intel
ASM32			= 	-S

STUB_ASM64  	= 	${SRCDIR}stub64.asm
STUB_OBJ64  	= 	${SRCDIR}stub64.o
STUB_ELF64  	= 	${SRCDIR}stub64.elf
STUB_BIN64  	= 	${SRCDIR}stub64.bin
STUB_HDR64  	= 	${INC}stub_code64.h

STUB_ASM32  	= 	${SRCDIR}stub32.asm
STUB_OBJ32  	= 	${SRCDIR}stub32.o
STUB_ELF32  	= 	${SRCDIR}stub32.elf
STUB_BIN32  	= 	${SRCDIR}stub32.bin
STUB_HDR32  	= 	${INC}stub_code32.h

STUB_ASMPOLY  	= 	${SRCDIR}stubPOLY.asm
STUB_OBJPOLY  	= 	${SRCDIR}stubPOLY.o
STUB_ELFPOLY  	= 	${SRCDIR}stubPOLY.elf
STUB_BINPOLY  	= 	${SRCDIR}stubPOLY.bin
STUB_HDRPOLY  	= 	${INC}stub_codePOLY.h

DECRYPT_SRC		= 	${SRCDIR}decrypt.c
DECRYPT64_S   	= 	${SRCDIR}decrypt64.s
DECRYPT64_O   	= 	${SRCDIR}decrypt64.o

%.o: %.c
	${CXX} ${CXXFLAGS} ${SANITIZE} ${INCLUDE} -c $< -o $@

${NAME}: ${STUB_HDR64} ${STUB_HDR32} ${STUB_HDRPOLY} ${OBJS} ${DEPS} ${DECRYPT64_O}
	${CXX} ${CXXFLAGS} ${SANITIZE} ${LDFLAGS} ${OBJS} ${DECRYPT64_O} ${INCLUDE} -o ${NAME}
	@INIT_PEST=1 ./${NAME} -p

${DECRYPT64_S}: ${DECRYPT_SRC}
	${CXX} ${ASM} -O2 -fPIC -fno-builtin -fno-stack-protector \
	       -fno-asynchronous-unwind-tables -fno-ident -mno-red-zone \
	      ${DECRYPT_SRC} -o ${DECRYPT64_S}

${DECRYPT64_O}: ${DECRYPT64_S}
	${CXX} -c ${DECRYPT64_S} -o ${DECRYPT64_O}

${STUB_OBJ64}: ${STUB_ASM64}
	nasm -f elf64 ${STUB_ASM64} -o ${STUB_OBJ64}

${STUB_ELF64}: ${STUB_OBJ64}
	ld -o ${STUB_ELF64} ${STUB_OBJ64} \
	   -static -nostdlib -e _start

${STUB_BIN64}: ${STUB_ELF64}
	objcopy -O binary ${STUB_ELF64} ${STUB_BIN64}

${STUB_HDR64}: ${STUB_BIN64}
	@echo "unsigned char stub_code64[] = {" > ${STUB_HDR64}
	@xxd -i < ${STUB_BIN64} >> ${STUB_HDR64}
	@echo "};" >> ${STUB_HDR64}
	@echo "unsigned int stub_code_len64 = sizeof(stub_code64);" >> ${STUB_HDR64}
	@echo "Stub64 assembled and embedded."

${STUB_OBJ32}: ${STUB_ASM32}
	nasm -f elf32 ${STUB_ASM32} -o ${STUB_OBJ32}

${STUB_ELF32}: ${STUB_OBJ32}
	ld -m elf_i386 -o ${STUB_ELF32} ${STUB_OBJ32} \
	   -static -nostdlib -e _start

${STUB_BIN32}: ${STUB_ELF32}
	objcopy -O binary ${STUB_ELF32} ${STUB_BIN32}

${STUB_HDR32}: ${STUB_BIN32}
	@echo "unsigned char stub_code32[] = {" > ${STUB_HDR32}
	@xxd -i < ${STUB_BIN32} >> ${STUB_HDR32}
	@echo "};" >> ${STUB_HDR32}
	@echo "unsigned int stub_code_len32 = sizeof(stub_code32);" >> ${STUB_HDR32}
	@echo "Stub32 assembled and embedded."

${STUB_OBJPOLY}: ${STUB_ASMPOLY}
	nasm -f elf64 ${STUB_ASMPOLY} -o ${STUB_OBJPOLY}

${STUB_ELFPOLY}: ${STUB_OBJPOLY} ${DECRYPT64_O}
	ld -o ${STUB_ELFPOLY} ${STUB_OBJPOLY} ${DECRYPT64_O} \
	   -static -nostdlib -e _start

${STUB_BINPOLY}: ${STUB_ELFPOLY}
	objcopy -O binary ${STUB_ELFPOLY} ${STUB_BINPOLY}

${STUB_HDRPOLY}: ${STUB_BINPOLY}
	@echo "unsigned char stub_codePOLY[] = {" > ${STUB_HDRPOLY}
	@xxd -i < ${STUB_BINPOLY} >> ${STUB_HDRPOLY}
	@echo "};" >> ${STUB_HDRPOLY}
	@echo "unsigned int stub_code_lenPOLY = sizeof(stub_codePOLY);" >> ${STUB_HDRPOLY}
	@echo "Stub64 assembled and embedded."

${SRCDIR}infect.o: ${STUB_HDR64} ${STUB_HDR32} ${STUB_HDRPOLY}

all: ${NAME}

asm64: ${STUB_HDR64}
asm32: ${STUB_HDR32}
asm:   ${STUB_HDR64} ${STUB_HDR32}

test: ${NAME}
	@mkdir -p /tmp/test
	@mkdir -p /tmp/test2
	@cp /usr/bin/ls /tmp/test
	@cp /usr/bin/htop /tmp/test2
	@printf '#include <stdio.h>\nint main(void) { printf("hello\\n"); return 0; }' > sample32.c
	@gcc -m32 sample32.c -o sample32
	@cp sample32 /tmp/test

clean:
	rm -f ${OBJS} \
	      ${STUB_OBJ64} ${STUB_ELF64} ${STUB_BIN64} \
	      ${STUB_OBJ32} ${STUB_ELF32} ${STUB_BIN32} \
		  ${STUB_OBJPOLY} ${STUB_ELFPOLY} ${STUB_BINPOLY} \
		  ${DECRYPT64_O}

fclean: clean
	rm -f ${NAME} ${STUB_HDR64} ${STUB_HDR32} ${STUB_HDRPOLY} ${DECRYPT64_S} sample32 sample32.c

re: fclean test all

.PHONY: all asm asm32 asm64 clean fclean re