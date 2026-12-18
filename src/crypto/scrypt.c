#include "crypto/scrypt.h"

#include "crypto/memzero.h"
#include "crypto/sha256.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define SCRYPT_BLOCK_SIZE 64u
#define SCRYPT_HMAC_BLOCK 64u

static uint32_t load32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static uint32_t rotl32(uint32_t x, unsigned int n)
{
    return (x << n) | (x >> (32 - n));
}

static void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                        uint8_t out[SHA256_DIGEST_SIZE])
{
    uint8_t key_block[SCRYPT_HMAC_BLOCK];
    uint8_t ipad[SCRYPT_HMAC_BLOCK];
    uint8_t opad[SCRYPT_HMAC_BLOCK];
    uint8_t inner[SHA256_DIGEST_SIZE];
    uint8_t hashed_key[SHA256_DIGEST_SIZE];
    sha256_ctx ctx;
    size_t i;

    memset(key_block, 0, sizeof(key_block));
    if (key_len > SCRYPT_HMAC_BLOCK)
    {
        sha256(key, key_len, hashed_key);
        memcpy(key_block, hashed_key, sizeof(hashed_key));
    }
    else if (key_len > 0)
    {
        memcpy(key_block, key, key_len);
    }

    for (i = 0; i < SCRYPT_HMAC_BLOCK; i++)
    {
        ipad[i] = (uint8_t)(key_block[i] ^ 0x36u);
        opad[i] = (uint8_t)(key_block[i] ^ 0x5cu);
    }

    sha256_init(&ctx);
    sha256_update(&ctx, ipad, sizeof(ipad));
    if (data_len > 0)
    {
        sha256_update(&ctx, data, data_len);
    }
    sha256_final(&ctx, inner);

    sha256_init(&ctx);
    sha256_update(&ctx, opad, sizeof(opad));
    sha256_update(&ctx, inner, sizeof(inner));
    sha256_final(&ctx, out);

    secure_zero(key_block, sizeof(key_block));
    secure_zero(ipad, sizeof(ipad));
    secure_zero(opad, sizeof(opad));
    secure_zero(inner, sizeof(inner));
    secure_zero(hashed_key, sizeof(hashed_key));
}

/* PBKDF2-HMAC-SHA256 with iteration count 1, as required by scrypt. */
static int pbkdf2_sha256_one(const uint8_t *password, size_t password_len, const uint8_t *salt,
                             size_t salt_len, uint8_t *out, size_t out_len)
{
    uint8_t block[4];
    uint8_t u[SHA256_DIGEST_SIZE];
    size_t produced = 0;
    uint32_t counter = 1;

    while (produced < out_len)
    {
        size_t take = out_len - produced;

        if (take > SHA256_DIGEST_SIZE)
        {
            take = SHA256_DIGEST_SIZE;
        }

        block[0] = (uint8_t)(counter >> 24);
        block[1] = (uint8_t)(counter >> 16);
        block[2] = (uint8_t)(counter >> 8);
        block[3] = (uint8_t)counter;

        /*
         * HMAC(password, salt || INT_BE(counter)). The salt is small in
         * this application, so use a temporary buffer.
         */
        {
            size_t msg_len;
            uint8_t *msg;
            if (salt_len > SIZE_MAX - sizeof(block))
            {
                secure_zero(u, sizeof(u));
                return -1;
            }
            msg_len = salt_len + sizeof(block);
            msg = (uint8_t *)malloc(msg_len);
            if (msg == NULL)
            {
                secure_zero(u, sizeof(u));
                return -1;
            }
            if (salt_len > 0)
            {
                memcpy(msg, salt, salt_len);
            }
            memcpy(msg + salt_len, block, sizeof(block));
            hmac_sha256(password, password_len, msg, msg_len, u);
            secure_zero(msg, msg_len);
            free(msg);
        }

        memcpy(out + produced, u, take);
        produced += take;
        counter++;
    }

    secure_zero(u, sizeof(u));
    secure_zero(block, sizeof(block));
    return 0;
}

static void salsa20_8(uint32_t b[16])
{
    uint32_t x[16];
    unsigned int i;

    memcpy(x, b, 16 * sizeof(uint32_t));

    for (i = 0; i < 8; i += 2)
    {
        /* Column rounds. */
        x[4] ^= rotl32(x[0] + x[12], 7);
        x[8] ^= rotl32(x[4] + x[0], 9);
        x[12] ^= rotl32(x[8] + x[4], 13);
        x[0] ^= rotl32(x[12] + x[8], 18);

        x[9] ^= rotl32(x[5] + x[1], 7);
        x[13] ^= rotl32(x[9] + x[5], 9);
        x[1] ^= rotl32(x[13] + x[9], 13);
        x[5] ^= rotl32(x[1] + x[13], 18);

        x[14] ^= rotl32(x[10] + x[6], 7);
        x[2] ^= rotl32(x[14] + x[10], 9);
        x[6] ^= rotl32(x[2] + x[14], 13);
        x[10] ^= rotl32(x[6] + x[2], 18);

        x[3] ^= rotl32(x[15] + x[11], 7);
        x[7] ^= rotl32(x[3] + x[15], 9);
        x[11] ^= rotl32(x[7] + x[3], 13);
        x[15] ^= rotl32(x[11] + x[7], 18);

        /* Row rounds. */
        x[1] ^= rotl32(x[0] + x[3], 7);
        x[2] ^= rotl32(x[1] + x[0], 9);
        x[3] ^= rotl32(x[2] + x[1], 13);
        x[0] ^= rotl32(x[3] + x[2], 18);

        x[6] ^= rotl32(x[5] + x[4], 7);
        x[7] ^= rotl32(x[6] + x[5], 9);
        x[4] ^= rotl32(x[7] + x[6], 13);
        x[5] ^= rotl32(x[4] + x[7], 18);

        x[11] ^= rotl32(x[10] + x[9], 7);
        x[8] ^= rotl32(x[11] + x[10], 9);
        x[9] ^= rotl32(x[8] + x[11], 13);
        x[10] ^= rotl32(x[9] + x[8], 18);

        x[12] ^= rotl32(x[15] + x[14], 7);
        x[13] ^= rotl32(x[12] + x[15], 9);
        x[14] ^= rotl32(x[13] + x[12], 13);
        x[15] ^= rotl32(x[14] + x[13], 18);
    }

    for (i = 0; i < 16; i++)
    {
        b[i] += x[i];
    }

    secure_zero(x, sizeof(x));
}

static void blockmix(const uint8_t *in, uint8_t *out, uint32_t r)
{
    uint32_t x[16];
    uint32_t i;
    uint32_t j;
    uint32_t blocks = 2 * r;

    memcpy(x, in + (size_t)(blocks - 1) * SCRYPT_BLOCK_SIZE, SCRYPT_BLOCK_SIZE);

    for (i = 0; i < blocks; i++)
    {
        size_t dst;
        for (j = 0; j < 16; j++)
        {
            x[j] ^= load32_le(in + (size_t)i * SCRYPT_BLOCK_SIZE + j * 4);
        }
        salsa20_8(x);

        if ((i & 1u) == 0)
        {
            dst = (size_t)(i / 2) * SCRYPT_BLOCK_SIZE;
        }
        else
        {
            dst = (size_t)(r + i / 2) * SCRYPT_BLOCK_SIZE;
        }
        for (j = 0; j < 16; j++)
        {
            store32_le(out + dst + j * 4, x[j]);
        }
    }

    secure_zero(x, sizeof(x));
}

static int romix(uint8_t *b, uint32_t n, uint32_t r)
{
    size_t block_len = (size_t)128 * r;
    uint8_t *v;
    uint8_t *x = b;
    uint8_t *y;
    uint32_t i;

    if ((size_t)n > SIZE_MAX / block_len)
    {
        return -1;
    }

    v = (uint8_t *)malloc(block_len * (size_t)n);
    y = (uint8_t *)malloc(block_len);
    if (v == NULL || y == NULL)
    {
        free(v);
        free(y);
        return -1;
    }

    for (i = 0; i < n; i++)
    {
        uint8_t *tmp;
        memcpy(v + (size_t)i * block_len, x, block_len);
        blockmix(x, y, r);
        tmp = x;
        x = y;
        y = tmp;
    }

    for (i = 0; i < n; i++)
    {
        uint8_t *tmp;
        uint32_t j = load32_le(x + (size_t)(2 * r - 1) * SCRYPT_BLOCK_SIZE) & (n - 1u);
        size_t k;
        const uint8_t *vj = v + (size_t)j * block_len;
        for (k = 0; k < block_len; k++)
        {
            x[k] ^= vj[k];
        }
        blockmix(x, y, r);
        tmp = x;
        x = y;
        y = tmp;
    }

    if (x != b)
    {
        memcpy(b, x, block_len);
    }

    secure_zero(v, block_len * (size_t)n);
    secure_zero(y, block_len);
    free(v);
    free(y);
    return 0;
}

int scrypt_kdf(const uint8_t *password, size_t password_len, const uint8_t *salt, size_t salt_len,
               uint64_t N, uint32_t r, uint32_t p, uint8_t *out, size_t out_len)
{
    size_t block_len;
    size_t b_len;
    uint8_t *b;
    uint32_t i;
    int rc;

    if (out == NULL || out_len == 0)
    {
        return -1;
    }
    if (N < 2 || (N & (N - 1)) != 0 || N > UINT32_MAX)
    {
        return -1;
    }
    if (r == 0 || p == 0)
    {
        return -1;
    }
    if ((uint64_t)r * (uint64_t)p >= (1ull << 30))
    {
        return -1;
    }

    block_len = (size_t)128 * r;
    if (block_len / 128 != r)
    {
        return -1;
    }
    if ((size_t)p > SIZE_MAX / block_len)
    {
        return -1;
    }
    b_len = block_len * (size_t)p;
    if ((uint64_t)N > SIZE_MAX / block_len)
    {
        return -1;
    }

    b = (uint8_t *)malloc(b_len);
    if (b == NULL)
    {
        return -1;
    }

    rc = pbkdf2_sha256_one(password, password_len, salt, salt_len, b, b_len);
    if (rc != 0)
    {
        secure_zero(b, b_len);
        free(b);
        return -1;
    }

    for (i = 0; i < p; i++)
    {
        rc = romix(b + (size_t)i * block_len, (uint32_t)N, r);
        if (rc != 0)
        {
            secure_zero(b, b_len);
            free(b);
            return -1;
        }
    }

    rc = pbkdf2_sha256_one(password, password_len, b, b_len, out, out_len);
    secure_zero(b, b_len);
    free(b);
    return rc;
}
