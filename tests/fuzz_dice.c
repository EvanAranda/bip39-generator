#include "entropy/dice.h"
#include "io/input.h"

#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char buf[512];
    uint8_t dice[DICE_PER_ROUND];
    dice_pool pool;

    if (size >= sizeof(buf))
    {
        size = sizeof(buf) - 1;
    }
    memcpy(buf, data, size);
    buf[size] = '\0';

    if (input_parse_dice(buf, dice) == 0)
    {
        dice_pool_init(&pool, DICE_ROUNDS_12_WORDS);
        (void)dice_pool_add(&pool, dice);
    }
    return 0;
}
