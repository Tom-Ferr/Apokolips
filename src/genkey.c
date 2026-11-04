
#include <ft_pestilence.h>
t_derived_key genkey(){
    uint8_t* DK;
    uint8_t* salt;
    size_t len;
    size_t key_size;
    uint8_t* password;
    t_derived_key ret;

    len = 8;
    password = i64tov8(ft_urand());
    salt = i64tov8(ft_urand());
    if (password == NULL || salt == NULL)
    {
        free(password);
        free(salt);
        ret.key = NULL;
        ret.iv = NULL;
        return ret;
    }

    key_size = KEY_LEN*2;
    DK = pbdkf2((uint8_t*)password, len, salt, 10000, key_size, sha256, 32);

    ret.key = (uint8_t*)malloc(KEY_LEN);
    ret.iv = (uint8_t*)malloc(KEY_LEN);
    if (DK == NULL || ret.key == NULL || ret.iv == NULL)
    {
        free(password);
        free(salt);
        free(DK);
        free(ret.key);
        free(ret.iv);
        ret.key = NULL;
        ret.iv = NULL;
        return ret;
    }

    for (size_t i = 0; i < KEY_LEN; i++)
    {
        ret.key[i] = DK[i];
    }
    for(size_t i = 0; i < KEY_LEN; i++)
        ret.iv[i] = DK[i + KEY_LEN];

    free(DK);
    free(password);
    free(salt);
    return ret;
}