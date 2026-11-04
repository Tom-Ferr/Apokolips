#include <ft_pestilence.h>

void	*ft_memcpy(void *dest, const void *src, size_t n)
{
	uint8_t		*tcdest;
	const uint8_t	*tcsrc;

	tcdest = (uint8_t*)dest;
	tcsrc = (const uint8_t*)src;
	if (!dest && !src)
		return (0);
	while (n--)
		*(tcdest++) = *(tcsrc++);
	return (dest);
}

int	ft_memcmp(const void *str1, const void *str2, size_t n)
{
	unsigned char *tcstr1;
	unsigned char *tcstr2;

	tcstr1 = (unsigned char*)str1;
	tcstr2 = (unsigned char*)str2;
	while (n--)
	{
		if (*tcstr1 != *tcstr2)
			return (*tcstr1 - *tcstr2);
		tcstr1++;
		tcstr2++;
	}
	return (0);
}

void	*ft_memset(void *str, int c, size_t n)
{
	uint8_t *tcstr;

	tcstr = (uint8_t*)str;
	while (n--)
		*(tcstr++) = c;
	return (str);
}

uint8_t *read_file(const char *path, size_t *size_out)
{
    long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY);
    if (fd < 0)
        return NULL;

    off_t size = lseek(fd, 0, SEEK_END);
    if (size < 0)
    {
        syscall(SYS_close, fd);
        return NULL;
    }
    lseek(fd, 0, SEEK_SET);

    uint8_t *buffer = malloc(size);
    if (!buffer)
    { 
        syscall(SYS_close, fd); 
        return NULL; 
    }

    if (syscall(SYS_read, fd, buffer, size) != size) {
        syscall(SYS_close, fd);
        free(buffer);
        return NULL;
    }
    syscall(SYS_close, fd);

    *size_out = (size_t)size;
    return buffer;
}

int	ft_strcmp(const char *s1, const char *s2)
{
	uint8_t *tcstr1;
	uint8_t *tcstr2;

	tcstr1 = (uint8_t*)s1;
	tcstr2 = (uint8_t*)s2;
	while (tcstr1 != 0x0 && tcstr2 != 0x0)
	{
		if (!*tcstr1 || !*tcstr2 || *tcstr1 != *tcstr2)
			return (*tcstr1 - *tcstr2);
		tcstr1++;
		tcstr2++;
	}
	return (0);
}

void *ft_calloc(size_t nb, size_t mem)
{
    void *ptr = malloc(nb * mem);
    if (!ptr)
        return(NULL);
    ft_memset(ptr, 0, (nb * mem));
    return(ptr);
}

void open_binary_in_memory(const char *binary_file, t_binary *binary)
{
    long fd = syscall(SYS_openat, AT_FDCWD, binary_file, O_RDONLY);
    if(fd == -1)
    {
        return;
    }

    binary->file_size = lseek(fd, 0, SEEK_END);
    if(binary->file_size == 0)
    {
        syscall(SYS_close, fd);
        return;
    }

    binary->buffer = mmap(NULL, binary->file_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if(binary->buffer == MAP_FAILED)
    {
        binary->buffer = NULL;
        syscall(SYS_close, fd);
        return;
    }
    syscall(SYS_close, fd);
}

bool check_file_arch(t_binary *binary)
{
    if(binary->file_size < EI_NIDENT
    || (!binary->buffer[EI_MAG0] || binary->buffer[EI_MAG0] != ELFMAG0)
    || (!binary->buffer[EI_MAG1] || binary->buffer[EI_MAG1] != ELFMAG1)
    || (!binary->buffer[EI_MAG2] || binary->buffer[EI_MAG2] != ELFMAG2)
    || (!binary->buffer[EI_MAG3] || binary->buffer[EI_MAG3] != ELFMAG3)
    || (!binary->buffer[EI_CLASS] || (binary->buffer[EI_CLASS] != ELFCLASS32 && binary->buffer[EI_CLASS] != ELFCLASS64))
    || (!binary->buffer[EI_VERSION] || binary->buffer[EI_VERSION] != EV_CURRENT))
        return false;
    if(binary->buffer[EI_CLASS] == ELFCLASS32)
        binary->arch = ARCH32;
    else
        binary->arch = ARCH64;
    return true;
}

bool check_script_format(t_binary *binary)
{
    if(binary->file_size > 2 && binary->buffer[0] == '#' && binary->buffer[1] == '!')
    {
        binary->arch = ARCHSH;
        return true;
    }
    return false;
}

int free_packer(t_pestilence *p, int ret)
{
    if(p->payload)
        free(p->payload);
    if(p->target_file)
        free(p->target_file);
    if(p->original_entry)
        free(p->original_entry);
    if(p->blob)
        free(p->blob);
    if(p->DK.key)
    {
        free(p->DK.key);
        free(p->DK.iv);
    }
    return ret;
}

void free_binary(t_binary *binary)
{
    if(binary)
    {
        if(binary->buffer)
            munmap(binary->buffer, binary->file_size);
        free(binary);
    }
}

char *build_path(char *path, char *filename)
{
    char *full_path = NULL;
    asprintf(&full_path, "%s/%s", path, filename);
    return full_path;
}

char *str_decrypt(const char *str)
{
    int     key     = 3;
    size_t  len     = strlen(str);
    char    *res    = ft_calloc(1, len + 1);

    if(!res)
        return NULL;
    for(int i = 0; str[i]; i++)
        res[i] = str[i] ^ key;
    return res;
}

double ft_ceil(double n)
{
    long m;
    double o;

    m = (long)n;
    o = (double)m;
    if(n > 0 && n != o)
        m++;
    return((double)m);
}

size_t	ft_veclen(const uint8_t *vec)
{
	size_t i;

	i = 0;
	if(vec == NULL)
		return(i);
	while (*vec++)
		i++;
	return (i);
}

uint64_t ft_urand(void)
{
	long fd;
	uint64_t buff;

	fd = syscall(SYS_openat, AT_FDCWD, "/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return 0;
    }
	buff = 0;
    syscall(SYS_read, fd, &buff, 8);

	syscall(SYS_close, fd);

	return(buff);
}

uint8_t* i64tov8(uint64_t stack)
{
    uint8_t* heap = (uint8_t*)malloc(9);
    if (heap == NULL || stack == 0)
        return NULL;
    for (size_t i = 0; i < 8; i++)
    {
        heap[i] = 0;
        heap[i] |= stack >> (64 - (8 * (i+1)));
    }
    heap[8] = 0;
    return(heap);
    
}