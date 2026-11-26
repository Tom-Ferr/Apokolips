#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>

#define A 0x8d30aa25
#define B 0x72c28334
#define C 0xa01b04e7
#define D 0x50c5b94f

void derive_key(uint32_t seed, uint32_t key[4]) {
    uint32_t x = seed;
    for (int i = 0; i < 4; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        key[i] = x;
    }
}

void xtea_encrypt(uint32_t v[2], const uint32_t key[4]) {
    uint32_t v0 = v[0], v1 = v[1];
    uint32_t sum = 0, delta = 0x9e3779b9;
    for (unsigned int i = 0; i < 32; i++) {
        v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + key[sum & 3]);
        sum += delta;
        v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + key[(sum >> 11) & 3]);
    }
    v[0] = v0; v[1] = v1;
}

int main(int ac, char **av) {
    if (ac < 2) return 1;

    size_t len = strlen(av[1]);
    size_t padded = ((len + 1 + 7) / 8) * 8;

    uint8_t *buf = calloc(1, padded); 
    if (!buf) return 1;
    memcpy(buf, av[1], len); 

    uint32_t key[4];
    derive_key(B, key);

    uint32_t *words = (uint32_t *)buf;
    size_t nwords = padded / 4;

    for (size_t i = 0; i < nwords; i += 2)
        xtea_encrypt(&words[i], key);

    printf("uint32_t enc[%zu] = {", nwords);
    for (size_t i = 0; i < nwords; i++)
        printf("%s0x%08x", i ? ", " : "", words[i]);
    printf("};\n");

    free(buf);
    return 0;
}