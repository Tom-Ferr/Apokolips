#include "ft_pestilence.h"

#define MAX_RUN 128
#define MIN_REPEAT 3

// -----------------------------------------------------------------------------
// Binary compression: PackBits-style run-length encoding (RLE).
//
// The byte stream is a sequence of packets, each starting with one header byte:
//   header 0..127   -> literal run: the next (header + 1) bytes are copied as-is
//   header 128      -> reserved / no-op (never emitted here)
//   header 129..255 -> repeat run: the following single byte is repeated
//                      (257 - header) times
// Runs are capped at MAX_RUN (128) bytes; a repeat is only worth encoding from
// MIN_REPEAT (3) identical bytes, otherwise the bytes go into a literal run.
//
// Binary-safe (any byte value is handled) and bounded: the worst-case expansion
// is one extra header byte per 128 input bytes.
//
// Pipeline once wired into transform_original():
//   packer side: compress_rle THEN encrypt (teammate)
//   stub side:   decrypt (teammate) THEN decompress_rle
// decompress_rle is the reference implementation that will later be ported to
// ASM inside the stub.
//
// Contract: both functions return a heap buffer the caller must free() (or NULL
// on failure) and set *out_len to the number of bytes produced.
// -----------------------------------------------------------------------------

// Count the bytes equal to src[i] starting at index i, without reading past len
// and without exceeding cap. Returns the run length (>= 1 while i < len).
static size_t calc_repeat(const unsigned char *src, const size_t i, const size_t len, const size_t cap)
{
    size_t repeat_len = i;
    while((repeat_len < len && (repeat_len - i) < cap) && src[i] == src[repeat_len])
        repeat_len++;
    return(repeat_len - i);
}

// Compress src into a freshly allocated PackBits stream.
// At each position, a run of >= MIN_REPEAT identical bytes is emitted as a repeat
// packet [257 - n][byte]; otherwise the bytes are gathered into a literal packet
// [n - 1][n bytes], the literal ending as soon as a worthwhile run starts, at
// MAX_RUN bytes, or at end of input. The output never exceeds src_len * 2 + 1
// bytes. Sets *out_len; returns NULL on allocation failure.
unsigned char *compress_rle(const unsigned char *src, const size_t src_len, size_t *out_len)
{
    unsigned char *dst = ft_calloc(1, src_len *2 + 1);
    if(!dst)
        return NULL;
    size_t i = 0;
    size_t j = 0;
    while(i < src_len)
    {
        size_t repeat_len = calc_repeat(src, i, src_len, MAX_RUN);
        // Enough repeats to compress it = "AAAAA" -> "252A" ==> The next 257 - 252 chars are 'A'
        if(repeat_len >= MIN_REPEAT)
        {
            dst[j++] = 257 - repeat_len;
            dst[j++] = src[i];
            i       += repeat_len;
        }
        // Not enough repeats to compress it = "XYYZ" -> "3XYYZ" ==> From 0 to 3 next chars are 'XYYZ' 
        else
        {
            size_t literal_start    = i;
            i                       += 1;
            while( i < src_len && (i - literal_start < MAX_RUN))
            {
                if(calc_repeat(src, i, src_len, MIN_REPEAT) >= MIN_REPEAT)
                    break;
                i += 1;
            }
            size_t literal_len  = i - literal_start;
            dst[j++]            = literal_len - 1;
            for(size_t k = 0; k < literal_len; k++)
                dst[j++] = src[literal_start + k];
        }
    }
    *out_len = j;
    return dst;
}

// Reverse compress_rle. Two passes over the PackBits stream: the first sums the
// decompressed size (reading headers only), the second allocates that buffer and
// writes the bytes. Sets *out_len; returns NULL on a truncated/corrupt stream or
// on allocation failure.
unsigned char *decompress_rle(const unsigned char *src, const size_t src_len, size_t *out_len)
{
    size_t p    = 0;
    size_t size = 0;
    // First passage : calculate the decompressed size
    while(p < src_len)
    {
        unsigned char c = src[p++];
        // Uncompressed data
        if(c <= 127)
        {
            size_t n = c + 1;
            if(p + n > src_len)
                return NULL;
            size    += n;
            p       += n;
        }
        else if(c == 128)
            continue;
        // Compressed data
        else
        {
            size_t n = 257 - c;
            if(p >= src_len)
                return NULL;
            size    += n;
            p       += 1;
        }
    }
    unsigned char *dst = ft_calloc(1, size + 1);
    if(!dst)
        return NULL;
    p           = 0;
    size_t j    = 0;
    // Second passage to decompress the data
    while(p < src_len)
    {
        unsigned char c = src[p++];
        // Uncompressed data "3XYYZ" : c = 3 <= 127
        if(c <= 127)
        {
            size_t n = c + 1;
            for(size_t k = 0; k < n; k++)
                dst[j++] = src[p + k];
            p += n;
        }
        else if(c == 128)
            continue;
        // Compressed data "252A" : c = 252 > 127
        else
        {
            size_t n = 257 - c;
            for(size_t k = 0; k < n; k++)
                dst[j++] = src[p];
            p += 1;
        }
    }
    *out_len = j;
    return dst;
}
