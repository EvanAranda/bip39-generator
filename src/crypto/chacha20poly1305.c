#include "crypto/chacha20poly1305.h"

#include "crypto/memzero.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define CHACHA_BLOCK_SIZE 64u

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

static void store64_le(uint8_t *p, uint64_t v)
{
    store32_le(p, (uint32_t)v);
    store32_le(p + 4, (uint32_t)(v >> 32));
}

static uint32_t rotl32(uint32_t x, unsigned int n)
{
    return (x << n) | (x >> (32 - n));
}

#define QUARTERROUND(a, b, c, d)                                                                   \
    do                                                                                             \
    {                                                                                              \
        a += b;                                                                                    \
        d ^= a;                                                                                    \
        d = rotl32(d, 16);                                                                         \
        c += d;                                                                                    \
        b ^= c;                                                                                    \
        b = rotl32(b, 12);                                                                         \
        a += b;                                                                                    \
        d ^= a;                                                                                    \
        d = rotl32(d, 8);                                                                          \
        c += d;                                                                                    \
        b ^= c;                                                                                    \
        b = rotl32(b, 7);                                                                          \
    } while (0)

static void chacha20_block(const uint8_t key[CHACHA20_KEY_SIZE],
                           const uint8_t nonce[CHACHA20_NONCE_SIZE], uint32_t counter,
                           uint8_t out[CHACHA_BLOCK_SIZE])
{
    uint32_t state[16];
    uint32_t x[16];
    unsigned int i;

    state[0] = 0x61707865u;
    state[1] = 0x3320646eu;
    state[2] = 0x79622d32u;
    state[3] = 0x6b206574u;
    for (i = 0; i < 8; i++)
    {
        state[4 + i] = load32_le(key + i * 4);
    }
    state[12] = counter;
    state[13] = load32_le(nonce + 0);
    state[14] = load32_le(nonce + 4);
    state[15] = load32_le(nonce + 8);

    memcpy(x, state, sizeof(x));

    for (i = 0; i < 10; i++)
    {
        QUARTERROUND(x[0], x[4], x[8], x[12]);
        QUARTERROUND(x[1], x[5], x[9], x[13]);
        QUARTERROUND(x[2], x[6], x[10], x[14]);
        QUARTERROUND(x[3], x[7], x[11], x[15]);
        QUARTERROUND(x[0], x[5], x[10], x[15]);
        QUARTERROUND(x[1], x[6], x[11], x[12]);
        QUARTERROUND(x[2], x[7], x[8], x[13]);
        QUARTERROUND(x[3], x[4], x[9], x[14]);
    }

    for (i = 0; i < 16; i++)
    {
        store32_le(out + i * 4, x[i] + state[i]);
    }

    secure_zero(state, sizeof(state));
    secure_zero(x, sizeof(x));
}

static void chacha20_xor(const uint8_t key[CHACHA20_KEY_SIZE],
                         const uint8_t nonce[CHACHA20_NONCE_SIZE], uint32_t counter,
                         const uint8_t *in, uint8_t *out, size_t len)
{
    uint8_t block[CHACHA_BLOCK_SIZE];
    size_t offset = 0;

    while (offset < len)
    {
        size_t take = len - offset;
        size_t i;
        if (take > CHACHA_BLOCK_SIZE)
        {
            take = CHACHA_BLOCK_SIZE;
        }
        chacha20_block(key, nonce, counter, block);
        for (i = 0; i < take; i++)
        {
            out[offset + i] = (uint8_t)(in[offset + i] ^ block[i]);
        }
        secure_zero(block, sizeof(block));
        offset += take;
        counter++;
    }
}

typedef struct
{
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
} poly1305_ctx;

static void poly1305_init(poly1305_ctx *ctx, const uint8_t key[32])
{
    ctx->r[0] = load32_le(key + 0) & 0x3ffffffu;
    ctx->r[1] = (load32_le(key + 3) >> 2) & 0x3ffff03u;
    ctx->r[2] = (load32_le(key + 6) >> 4) & 0x3ffc0ffu;
    ctx->r[3] = (load32_le(key + 9) >> 6) & 0x3f03fffu;
    ctx->r[4] = (load32_le(key + 12) >> 8) & 0x00fffffu;

    memset(ctx->h, 0, sizeof(ctx->h));
    ctx->pad[0] = load32_le(key + 16);
    ctx->pad[1] = load32_le(key + 20);
    ctx->pad[2] = load32_le(key + 24);
    ctx->pad[3] = load32_le(key + 28);
}

static void poly1305_block(poly1305_ctx *ctx, const uint8_t m[16], uint32_t hibit)
{
    uint32_t r0 = ctx->r[0];
    uint32_t r1 = ctx->r[1];
    uint32_t r2 = ctx->r[2];
    uint32_t r3 = ctx->r[3];
    uint32_t r4 = ctx->r[4];
    uint32_t h0 = ctx->h[0];
    uint32_t h1 = ctx->h[1];
    uint32_t h2 = ctx->h[2];
    uint32_t h3 = ctx->h[3];
    uint32_t h4 = ctx->h[4];
    uint64_t d0, d1, d2, d3, d4;
    uint32_t c;

    h0 += load32_le(m + 0) & 0x3ffffffu;
    h1 += (load32_le(m + 3) >> 2) & 0x3ffffffu;
    h2 += (load32_le(m + 6) >> 4) & 0x3ffffffu;
    h3 += (load32_le(m + 9) >> 6) & 0x3ffffffu;
    h4 += (load32_le(m + 12) >> 8) | hibit;

    d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * (5u * r4) + (uint64_t)h2 * (5u * r3) +
         (uint64_t)h3 * (5u * r2) + (uint64_t)h4 * (5u * r1);
    d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * (5u * r4) +
         (uint64_t)h3 * (5u * r3) + (uint64_t)h4 * (5u * r2);
    d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * (5u * r4) +
         (uint64_t)h4 * (5u * r3);
    d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 +
         (uint64_t)h4 * (5u * r4);
    d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 +
         (uint64_t)h4 * r0;

    c = (uint32_t)(d0 >> 26);
    h0 = (uint32_t)d0 & 0x3ffffffu;
    d1 += c;
    c = (uint32_t)(d1 >> 26);
    h1 = (uint32_t)d1 & 0x3ffffffu;
    d2 += c;
    c = (uint32_t)(d2 >> 26);
    h2 = (uint32_t)d2 & 0x3ffffffu;
    d3 += c;
    c = (uint32_t)(d3 >> 26);
    h3 = (uint32_t)d3 & 0x3ffffffu;
    d4 += c;
    c = (uint32_t)(d4 >> 26);
    h4 = (uint32_t)d4 & 0x3ffffffu;
    h0 += c * 5u;
    c = h0 >> 26;
    h0 &= 0x3ffffffu;
    h1 += c;

    ctx->h[0] = h0;
    ctx->h[1] = h1;
    ctx->h[2] = h2;
    ctx->h[3] = h3;
    ctx->h[4] = h4;
}

static void poly1305_finish(poly1305_ctx *ctx, uint8_t mac[16])
{
    uint32_t h0 = ctx->h[0];
    uint32_t h1 = ctx->h[1];
    uint32_t h2 = ctx->h[2];
    uint32_t h3 = ctx->h[3];
    uint32_t h4 = ctx->h[4];
    uint32_t g0, g1, g2, g3, g4;
    uint32_t c;
    uint32_t mask;
    uint64_t f;

    c = h1 >> 26;
    h1 &= 0x3ffffffu;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ffffffu;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ffffffu;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ffffffu;
    h0 += c * 5u;
    c = h0 >> 26;
    h0 &= 0x3ffffffu;
    h1 += c;

    g0 = h0 + 5u;
    c = g0 >> 26;
    g0 &= 0x3ffffffu;
    g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x3ffffffu;
    g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x3ffffffu;
    g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x3ffffffu;
    g4 = h4 + c - (1u << 26);

    mask = (g4 >> 31) - 1u;
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0 | (h1 << 26)) & 0xffffffffu;
    h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffffu;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
    h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffffu;

    f = (uint64_t)h0 + ctx->pad[0];
    h0 = (uint32_t)f;
    f >>= 32;
    f += (uint64_t)h1 + ctx->pad[1];
    h1 = (uint32_t)f;
    f >>= 32;
    f += (uint64_t)h2 + ctx->pad[2];
    h2 = (uint32_t)f;
    f >>= 32;
    f += (uint64_t)h3 + ctx->pad[3];
    h3 = (uint32_t)f;

    store32_le(mac + 0, h0);
    store32_le(mac + 4, h1);
    store32_le(mac + 8, h2);
    store32_le(mac + 12, h3);

    secure_zero(ctx, sizeof(*ctx));
}

static void poly1305_auth(uint8_t mac[16], const uint8_t *m, size_t len, const uint8_t key[32])
{
    poly1305_ctx ctx;

    poly1305_init(&ctx, key);
    while (len >= 16)
    {
        poly1305_block(&ctx, m, 1u << 24);
        m += 16;
        len -= 16;
    }
    if (len > 0)
    {
        uint8_t buf[16];

        memset(buf, 0, sizeof(buf));
        memcpy(buf, m, len);
        buf[len] = 1;
        poly1305_block(&ctx, buf, 0);
        secure_zero(buf, sizeof(buf));
    }
    poly1305_finish(&ctx, mac);
}

static int constant_time_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint8_t diff = 0;
    size_t i;
    for (i = 0; i < len; i++)
    {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

static int build_mac_data(const uint8_t *aad, size_t aad_len, const uint8_t *ciphertext,
                          size_t ciphertext_len, uint8_t **out, size_t *out_len)
{
    size_t aad_pad = (16u - (aad_len & 15u)) & 15u;
    size_t ct_pad = (16u - (ciphertext_len & 15u)) & 15u;
    size_t aad_total;
    size_t ct_total;
    size_t len;
    uint8_t *buf;
    size_t off = 0;

    if (aad_len > SIZE_MAX - aad_pad)
    {
        return -1;
    }
    aad_total = aad_len + aad_pad;
    if (ciphertext_len > SIZE_MAX - ct_pad)
    {
        return -1;
    }
    ct_total = ciphertext_len + ct_pad;
    if (aad_total > SIZE_MAX - ct_total)
    {
        return -1;
    }
    len = aad_total + ct_total;
    if (len > SIZE_MAX - 16u)
    {
        return -1;
    }
    len += 16u;

    buf = (uint8_t *)malloc(len);
    if (buf == NULL)
    {
        return -1;
    }
    memset(buf, 0, len);

    if (aad_len > 0)
    {
        memcpy(buf + off, aad, aad_len);
    }
    off += aad_len + aad_pad;
    if (ciphertext_len > 0)
    {
        memcpy(buf + off, ciphertext, ciphertext_len);
    }
    off += ciphertext_len + ct_pad;
    store64_le(buf + off, (uint64_t)aad_len);
    store64_le(buf + off + 8, (uint64_t)ciphertext_len);

    *out = buf;
    *out_len = len;
    return 0;
}

int chacha20poly1305_encrypt(const uint8_t key[CHACHA20_KEY_SIZE],
                             const uint8_t nonce[CHACHA20_NONCE_SIZE], const uint8_t *aad,
                             size_t aad_len, const uint8_t *plaintext, size_t plaintext_len,
                             uint8_t *ciphertext, uint8_t tag[POLY1305_TAG_SIZE])
{
    uint8_t poly_key[32];
    uint8_t block[CHACHA_BLOCK_SIZE];
    uint8_t *mac_data = NULL;
    size_t mac_len = 0;
    int rc = -1;

    if (key == NULL || nonce == NULL || tag == NULL)
    {
        return -1;
    }
    if (plaintext_len > 0 && (plaintext == NULL || ciphertext == NULL))
    {
        return -1;
    }
    if (aad_len > 0 && aad == NULL)
    {
        return -1;
    }

    chacha20_block(key, nonce, 0, block);
    memcpy(poly_key, block, sizeof(poly_key));

    if (plaintext_len > 0)
    {
        chacha20_xor(key, nonce, 1, plaintext, ciphertext, plaintext_len);
    }

    if (build_mac_data(aad, aad_len, ciphertext, plaintext_len, &mac_data, &mac_len) != 0)
    {
        goto out;
    }

    poly1305_auth(tag, mac_data, mac_len, poly_key);
    rc = 0;

out:
    if (mac_data != NULL)
    {
        secure_zero(mac_data, mac_len);
        free(mac_data);
    }
    secure_zero(poly_key, sizeof(poly_key));
    secure_zero(block, sizeof(block));
    return rc;
}

int chacha20poly1305_decrypt(const uint8_t key[CHACHA20_KEY_SIZE],
                             const uint8_t nonce[CHACHA20_NONCE_SIZE], const uint8_t *aad,
                             size_t aad_len, const uint8_t *ciphertext, size_t ciphertext_len,
                             uint8_t *plaintext, const uint8_t tag[POLY1305_TAG_SIZE])
{
    uint8_t poly_key[32];
    uint8_t block[CHACHA_BLOCK_SIZE];
    uint8_t expected[POLY1305_TAG_SIZE];
    uint8_t *mac_data = NULL;
    size_t mac_len = 0;
    int rc = -1;

    if (key == NULL || nonce == NULL || tag == NULL)
    {
        return -1;
    }
    if (ciphertext_len > 0 && (ciphertext == NULL || plaintext == NULL))
    {
        return -1;
    }
    if (aad_len > 0 && aad == NULL)
    {
        return -1;
    }

    chacha20_block(key, nonce, 0, block);
    memcpy(poly_key, block, sizeof(poly_key));

    if (build_mac_data(aad, aad_len, ciphertext, ciphertext_len, &mac_data, &mac_len) != 0)
    {
        goto out;
    }

    poly1305_auth(expected, mac_data, mac_len, poly_key);
    if (!constant_time_equal(expected, tag, POLY1305_TAG_SIZE))
    {
        goto out;
    }

    if (ciphertext_len > 0)
    {
        chacha20_xor(key, nonce, 1, ciphertext, plaintext, ciphertext_len);
    }
    rc = 0;

out:
    if (mac_data != NULL)
    {
        secure_zero(mac_data, mac_len);
        free(mac_data);
    }
    secure_zero(expected, sizeof(expected));
    secure_zero(poly_key, sizeof(poly_key));
    secure_zero(block, sizeof(block));
    return rc;
}
