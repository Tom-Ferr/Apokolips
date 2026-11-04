# include <stdlib.h>
# include <stdint.h>
# include <stdbool.h>

#if defined(__x86_64__)

static void *ft_malloc(size_t n)
{
    long ret;
    register long rax __asm__("rax") = 9;
    register long rdi __asm__("rdi") = 0;
    register long rsi __asm__("rsi") = (long)((n + 4095) & ~4095UL);
    register long rdx __asm__("rdx") = 3;
    register long r10 __asm__("r10") = 0x22;
    register long r8  __asm__("r8")  = -1;
    register long r9  __asm__("r9")  = 0;
    __asm__ volatile("syscall"
        : "+r"(rax)
        : "r"(rdi), "r"(rsi), "r"(rdx), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    ret = rax;
    return (void *)ret;
}

static void ft_free(void *p)
{
    register long rax __asm__("rax") = 11;
    register long rdi __asm__("rdi") = (long)p;
    register long rsi __asm__("rsi") = 4096;
    if (!p)
        return;
    __asm__ volatile("syscall"
        : "+r"(rax)
        : "r"(rdi), "r"(rsi)
        : "rcx", "r11", "memory");
}

#elif defined(__i386__)

/* 32-bit: one anonymous mmap per allocation, like the 64-bit path. We keep no
 * static state so the injected stub stays position-independent: a static
 * variable would land in .bss, which (filesz == memsz in the payload segment)
 * is not zero-filled at runtime and would overlap the appended blob.
 * old_mmap (syscall 90) takes a pointer to its 6 args, avoiding the 6-register
 * calling convention (ebp) that is awkward under -fPIC. */

static void *ft_malloc(size_t n)
{
    unsigned long args[6];
    long ret;

    if (n == 0)
        return NULL;
    args[0] = 0;                              /* addr  */
    args[1] = (n + 4095) & ~(unsigned long)4095; /* len */
    args[2] = 0x3;                            /* PROT_READ | PROT_WRITE */
    args[3] = 0x22;                           /* MAP_PRIVATE | MAP_ANONYMOUS */
    args[4] = (unsigned long)-1;              /* fd    */
    args[5] = 0;                              /* offset */
    __asm__ volatile(
        "int $0x80"
        : "=a"(ret)
        : "0"(90), "b"(args)
        : "memory"
    );
    if (ret < 0 && ret > -4096)
        return NULL;
    return (void *)ret;
}

static void ft_free(void *p)
{
    long ret;

    if (!p)
        return;
    __asm__ volatile(
        "int $0x80"
        : "=a"(ret)
        : "0"(91), "b"(p), "c"(4096)
        : "memory"
    );
    (void)ret;
}

#else
# error "unsupported architecture"
#endif

static void	*ft_memcpy(void *dest, const void *src, size_t n)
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

static void	*ft_memset(void *str, int c, size_t n)
{
	uint8_t *tcstr;

	tcstr = (uint8_t*)str;
	while (n--)
		*(tcstr++) = c;
	return (str);
}

#define memcpy ft_memcpy
#define memset ft_memset

#define malloc ft_malloc
#define free  ft_free

static uint32_t SB[16][16] = 
{
    {0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76},
	{0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0},
	{0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15},
	{0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75},
	{0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84},
	{0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf},
	{0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8},
	{0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2},
	{0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73},
	{0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb},
	{0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79},
	{0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08},
	{0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a},
	{0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e},
	{0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf},
	{0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16},
};

static uint32_t C[4] =
{
    0x02030101,
    0x01020301,
    0x01010203,
    0x03010102,
};

static uint32_t ft_bswap32(uint32_t value) {
    uint32_t result = ((value & 0x000000FFU) << 24) |
                      ((value & 0x0000FF00U) << 8) |
                      ((value & 0x00FF0000U) >> 8) |
                      ((value & 0xFF000000U) >> 24);
    return(result);
}

static void	free_star(uint32_t **me)
{
	int	i;

	i = 0;
	while (me[i])
	{
		free(me[i]);
		i++;
	}
	free(me[i]);
	free(me);
}

static uint32_t heap8_stack32(uint8_t* heap)
{
    if(!heap)
        return(0);
    uint32_t stack = 0;
    for(int i = 0; i < 4; i++)
    {
        stack <<= 8;
        stack |= heap[i];
    }
    return(stack);
}

static uint32_t left_rotation(uint32_t x,uint32_t y)
{
    return( (x << y) | (x >> (32 - y)));
}

static uint32_t* add_key(uint32_t* plain, uint32_t* key)
{
    uint32_t* ret = (uint32_t*)malloc(sizeof(uint32_t) * 4);

    for (size_t i = 0; i < 4; i++)
        ret[i] = plain[i] ^ key[i];
    return(ret);
}

static uint32_t* substitute_bytes(uint32_t* plain, uint32_t sb[16][16])
{
    uint32_t* ret = (uint32_t*)malloc(sizeof(uint32_t) * 4);

    for (size_t i = 0; i < 4; i++)
    {
        ret[i] = 0;
        for (int j = 3; j >= 0; j--)
        {
            ret[i] <<= 8;
            uint8_t b = plain[i] >> (j * 8);
            uint8_t row = b >> 4;
            uint8_t col = b & 0xf;
            ret[i] |= sb[row][col];
        }
    }
    return(ret);
}

static uint32_t* shift_rows(uint32_t* plain, int dir)
{
    uint32_t* ret = (uint32_t*)malloc(sizeof(uint32_t) * 8);
    uint32_t k = 0xffUL << 24;

    for (size_t i = 0; i < 4; i++)
        ret[i] = 0;
    
    for (int i = 0; i < 4; i++)
    {
        ret[0] |= plain[(0x4 + (i * dir)) % 4] & (k >> (i*8));
        ret[1] |= plain[(0x5 + (i * dir)) % 4] & (k >> (i*8));
        ret[2] |= plain[(0x6 + (i * dir)) % 4] & (k >> (i*8));
        ret[3] |= plain[(0x7 + (i * dir)) % 4] & (k >> (i*8));
    }
    return(ret);
}

static uint8_t GMul(uint8_t a, uint8_t b)
{
    uint8_t p;
    bool lmbit;

    p = 0;
    for (int i = 0; i < 8; i++)
    {
        if(b & 1)
            p ^= a;

        lmbit = a & 0x80;
        a <<= 1;
        if(lmbit)
            a ^= 0x11B;
        b >>= 1;
    }
    return(p);
}

static uint32_t* mix_columns(uint32_t* m_in, uint32_t c[4])
{
    uint32_t* ret = (uint32_t*)malloc(sizeof(uint32_t) * 4);

    for (size_t i = 0; i < 4; i++)
    {
        ret[i] = 0;
        for (int j = 0; j < 4; j++)
        {
            ret[i] <<= 8;
            ret[i] |= GMul(m_in[i] >> 24, c[j] >> 24) ^ GMul(m_in[i] >> 16, c[j] >> 16) ^ GMul(m_in[i] >> 8, c[j] >> 8) ^ GMul(m_in[i], c[j]);
        }
    }
    return(ret);
}

static uint32_t sub_word(uint32_t r_v)
{
    uint32_t s_v = 0;
    for (int i = 3; i >= 0; i--)
    {
        s_v <<= 8;
        uint8_t b = r_v >> (i * 8);
        uint8_t row = b >> 4;
        uint8_t col = b & 0xf;
        s_v |= SB[row][col];
    }

    return(s_v);
}

static void round_function(uint64_t* rc)
{
    if(*rc == 0x0)
        *rc = 0x1000000;
    else
        *rc *= 2;
    if(*rc >> 24 > 0x80)
    {
        *rc = (*rc >> 24) ^ 0x11b;
        *rc <<= 24;
    }
}

static uint32_t* key_expansion(uint32_t* key_in, uint64_t* rc)
{
    uint32_t* ret = (uint32_t*)malloc(sizeof(uint32_t) * 4);

    uint32_t r_v = left_rotation(key_in[3], 8);
    uint32_t s_v = sub_word(r_v);

    round_function(rc);
    uint32_t x_v = s_v ^ *rc;
    for (int i = 0; i < 4; i++)
        ret[i] = x_v ^= key_in[i];
    return(ret);
}

static uint32_t** create_subkeys(uint32_t* key)
{
    uint64_t rc = 0x0;
    uint32_t** k = (uint32_t**)malloc(sizeof(uint32_t*) * 12);
    k[0] = key;
    for (size_t i = 1; i <= 10; i++)
        k[i] = key_expansion(k[i-1], &rc);
    k[11] = 0;
    return(k);
}

static uint32_t* rimjdael(uint32_t* aes_in, uint32_t** key)
{
    uint32_t* aes_out = add_key(aes_in, key[0]);
    for (size_t r = 1; r <= 10; r++)
    {
        uint32_t* c0 = substitute_bytes(aes_out, SB);
        uint32_t* c1 = shift_rows(c0, 1);
        free(c0);
        if(r < 10)
        {
            uint32_t* c2 = mix_columns(c1, C);
            free(c1);
            c1 = c2;
        }
        free(aes_out);
        aes_out = add_key(c1, key[r]);
        free(c1);
    }
    return(aes_out);
}

static uint32_t* to_matrix(uint8_t* text)
{
    uint32_t* ret = (uint32_t*)malloc(sizeof(uint32_t) * 4);

    for (size_t i = 0; i < 4; i++)
    {
        ret[i] = heap8_stack32(text);
        if(text)
            text += 4;
    }
    return(ret);
    
}

uint32_t* aes_128d(uint8_t* text, size_t len, uint8_t* key, uint8_t* initial_vector)
{
  uint32_t* plain;
  uint32_t* cypher;
  uint32_t* o_plain;
  uint32_t* o_cypher;
  uint32_t* key_m;
  uint32_t* ret;
  uint32_t* ret_0;
  uint32_t* null_m;
  uint32_t* iv_out;

    ret = (uint32_t*)malloc(len * sizeof(uint32_t));
    if(!ret)
        return(NULL);

    key_m = to_matrix(key);
    uint32_t** sub_keys = create_subkeys(key_m);

    ret_0 = ret;
    null_m = to_matrix(NULL);
    plain = to_matrix(initial_vector);
    while (len)
    {
        o_plain = plain;
        o_cypher = rimjdael(plain, sub_keys);

        iv_out = to_matrix(text);

        
        plain = add_key(o_cypher, null_m);
        cypher = add_key(o_cypher, iv_out);
        

        text += 16;
        len -= 16;
        for (size_t i = 0; i < 4; i++)
        {
            *ret = ft_bswap32(cypher[i]);
            ret++;
        }
        free(o_plain);
        free(iv_out);
        free(cypher);
        free(o_cypher);

    }
        free(plain);
        free(null_m);
        free_star(sub_keys);
        return(ret_0);
}

static size_t pkcss5_padding(uint8_t** dest, uint8_t* src, const size_t o_len, int target)
{
    size_t p_len;
    uint8_t pad;

    p_len = o_len + 1;

    while (p_len % target)
        p_len++;
    *dest = (uint8_t*)malloc(p_len);

    pad = '\0';
    for (size_t i = 0; i < o_len; i++)
        (*dest)[i] = src[i];
    for (size_t i = o_len; i < p_len; i++)
        (*dest)[i] = pad;
    
    return(p_len);
}

void decrypt(uint8_t* text, size_t len, uint8_t* key, uint8_t* initial_vector)
{
    uint8_t* padded = NULL; 
    size_t new_size = pkcss5_padding(&padded, (uint8_t*)text, len, 16);
    uint32_t* plain = aes_128d(padded, new_size, key, initial_vector);
    free(padded);
    ft_memcpy(text, plain, len);
    free(plain);
}