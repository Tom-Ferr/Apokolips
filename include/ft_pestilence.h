#ifndef FT_PESTILENCE
# define FT_PESTILENCE
# define _GNU_SOURCE

# define PAGE 0x1000
# define ENTRY_N 6

#define JMP_MKR 0xDEADBEEF
#define PESTILENCE "Sfpwjofm`f#ufqpjlm#2-3#+`*lgfg#az#?wgf.`bnb=.?hmfqjmj="

# include <stdio.h>
# include <stdlib.h>
# include <string.h>
# include <stdint.h>
# include <fcntl.h>
# include <unistd.h>
# include <sys/syscall.h>
# include <sys/mman.h>
# include <sys/stat.h>
# include <sys/types.h>
# include <elf.h>
# include <stdbool.h>
# include <dirent.h>
# include <sys/ptrace.h>

typedef enum e_arch
{
    UNKNOWN_ARCH,
    ARCH64,
    ARCH32,
    ARCHSH
} t_arch;

typedef struct s_binary
{
    unsigned char   *buffer;
    off_t           file_size;
    t_arch          arch;
}   t_binary;

typedef struct s_derived_key
{
    uint8_t*        key;
    uint8_t*        iv;
}   t_derived_key;

typedef struct s_pestilence
{
    t_binary*   binary;
	uint64_t    entry;
    size_t      entry_off;
    int         ptnote_pos;
    size_t      payload_offset;
    uint64_t    payload_va;
    uint8_t*    payload;
    size_t      payload_size;
    uint64_t    text_va;
    size_t      text_off;
    size_t      text_size;
    uint8_t*    original_entry;
    uint8_t*    target_file;           // output image (allocated)
    size_t      target_size;
}   t_pestilence;

void    *ft_memcpy(void *dest, const void *src, size_t n);
int     ft_memcmp(const void *str1, const void *str2, size_t n);
void    *ft_memset(void *str, int c, size_t n);
int     ft_strcmp(const char *s1, const char *s2);
bool    elf64_parser(t_pestilence *p);
bool    elf32_parser(t_pestilence *p);
uint8_t *read_file(const char *path, size_t *size_out);
void    free_binary(t_binary *binary);
int     free_packer(t_pestilence *p, int ret);
bool    check_file_arch(t_binary *binary);
void    open_binary_in_memory(const char *binary_file, t_binary *binary);
void    *ft_calloc(size_t nb, size_t mem);
int     infects_64(t_binary *binary, char *full_path);
int     infects_32(t_binary *binary, char *full_path);
bool    build_stub(t_pestilence *p, const unsigned char *stub, size_t stub_len);
int     file_handler(char *path, bool recursive);
char    *build_path(char *path, char *filename);
void    daemonize(void);
bool    check_process_by_name(const char *name);
bool    check_script_format(t_binary *binary);
int     infects_script(t_binary *binary, char *full_path);
char    *str_decrypt(const char *str);
bool    check_ptrace(void);
bool    check_tracer_pid(void);
bool    check_ld_preload(void);
int     polymorphy(void);
#endif