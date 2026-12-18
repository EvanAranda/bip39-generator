#include "entropy/dice.h"

#include "crypto/memzero.h"
#include "crypto/sha256.h"

#include <string.h>

static void store16_be(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

uint16_t dice_word_count_for_rounds(uint16_t total_rounds)
{
    if (total_rounds == DICE_ROUNDS_12_WORDS)
    {
        return 12;
    }
    if (total_rounds == DICE_ROUNDS_24_WORDS)
    {
        return 24;
    }
    return 0;
}

void dice_pool_init(dice_pool *pool, uint16_t total_rounds)
{
    memset(pool, 0, sizeof(*pool));
    pool->total = total_rounds;
    pool->count = 0;
}

int dice_pool_add(dice_pool *pool, const uint8_t dice[DICE_PER_ROUND])
{
    size_t i;

    if (pool == NULL || dice == NULL)
    {
        return -1;
    }
    if (pool->count >= pool->total || pool->count >= DICE_MAX_ROUNDS)
    {
        return -1;
    }
    for (i = 0; i < DICE_PER_ROUND; i++)
    {
        if (dice[i] < 1 || dice[i] > 6)
        {
            return -1;
        }
    }
    memcpy(pool->rounds[pool->count], dice, DICE_PER_ROUND);
    pool->count++;
    return 0;
}

int dice_pool_transcript_hash(const dice_pool *pool, uint8_t word_count, uint16_t total_rounds,
                              uint8_t out[32])
{
    sha256_ctx ctx;
    uint8_t header[16];
    static const char magic[10] = {'B', 'I', 'P', '3', '9', '-', 'D', 'I', 'C', 'E'};
    uint16_t i;

    if (pool == NULL || out == NULL)
    {
        return -1;
    }
    if (total_rounds != pool->total || total_rounds > DICE_MAX_ROUNDS)
    {
        return -1;
    }
    if (pool->count > total_rounds)
    {
        return -1;
    }
    if (dice_word_count_for_rounds(total_rounds) != word_count)
    {
        return -1;
    }

    memcpy(header, magic, sizeof(magic));
    header[10] = 1; /* transcript version */
    header[11] = word_count;
    store16_be(header + 12, total_rounds);
    store16_be(header + 14, pool->count);

    sha256_init(&ctx);
    sha256_update(&ctx, header, sizeof(header));
    for (i = 0; i < pool->count; i++)
    {
        sha256_update(&ctx, pool->rounds[i], DICE_PER_ROUND);
    }
    sha256_final(&ctx, out);
    return 0;
}

int dice_pool_finalize(const dice_pool *pool, uint8_t word_count, uint8_t entropy[32],
                       size_t *entropy_len)
{
    uint8_t hash[SHA256_DIGEST_SIZE];
    size_t len;

    if (pool == NULL || entropy == NULL || entropy_len == NULL)
    {
        return -1;
    }
    if (pool->count != pool->total)
    {
        return -1;
    }
    if (word_count == 12)
    {
        len = 16;
    }
    else if (word_count == 24)
    {
        len = 32;
    }
    else
    {
        return -1;
    }
    if (dice_pool_transcript_hash(pool, word_count, pool->total, hash) != 0)
    {
        return -1;
    }
    memcpy(entropy, hash, len);
    *entropy_len = len;
    secure_zero(hash, sizeof(hash));
    return 0;
}
