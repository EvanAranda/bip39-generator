#ifndef ENTROPY_DICE_H
#define ENTROPY_DICE_H

#include <stddef.h>
#include <stdint.h>

#define DICE_PER_ROUND 5
#define DICE_MAX_ROUNDS 32
#define DICE_ROUNDS_12_WORDS 16
#define DICE_ROUNDS_24_WORDS 32

typedef struct
{
    uint8_t rounds[DICE_MAX_ROUNDS][DICE_PER_ROUND];
    uint16_t count;
    uint16_t total;
} dice_pool;

void dice_pool_init(dice_pool *pool, uint16_t total_rounds);
int dice_pool_add(dice_pool *pool, const uint8_t dice[DICE_PER_ROUND]);
int dice_pool_transcript_hash(const dice_pool *pool, uint8_t word_count, uint16_t total_rounds,
                              uint8_t out[32]);
int dice_pool_finalize(const dice_pool *pool, uint8_t word_count, uint8_t entropy[32],
                       size_t *entropy_len);
uint16_t dice_word_count_for_rounds(uint16_t total_rounds);

#endif
