#include "bip39/bip39.h"
#include "entropy/dice.h"
#include "io/input.h"
#include "test_util.h"

#include <string.h>

static const uint8_t test_rounds[16][5] = {
    {1, 2, 3, 4, 5}, {6, 1, 2, 3, 4}, {5, 6, 1, 2, 3}, {4, 5, 6, 1, 2},
    {3, 4, 5, 6, 1}, {2, 3, 4, 5, 6}, {1, 1, 2, 2, 3}, {3, 4, 4, 5, 5},
    {6, 6, 1, 1, 2}, {2, 3, 3, 4, 4}, {5, 5, 6, 6, 1}, {1, 2, 2, 3, 3},
    {4, 4, 5, 5, 6}, {6, 1, 1, 2, 2}, {3, 3, 4, 4, 5}, {5, 6, 6, 1, 1}};

int test_dice(void)
{
    uint8_t dice[5];
    dice_pool pool;
    uint8_t hash[32];
    uint8_t expected_hash[32];
    uint8_t entropy[32];
    uint8_t expected_entropy[16];
    size_t entropy_len = 0;
    char mnemonic[BIP39_MAX_MNEMONIC_LEN];
    size_t i;

    TEST_ASSERT(input_parse_dice("3 1 5 6 2", dice) == 0);
    TEST_ASSERT(dice[0] == 3 && dice[1] == 1 && dice[2] == 5 && dice[3] == 6 && dice[4] == 2);
    TEST_ASSERT(input_parse_dice("3,1,5,6,2", dice) == 0);
    TEST_ASSERT(input_parse_dice("  3  1  5  6  2  ", dice) == 0);
    TEST_ASSERT(input_parse_dice("3 1 5 6", dice) != 0);
    TEST_ASSERT(input_parse_dice("3 1 5 6 2 4", dice) != 0);
    TEST_ASSERT(input_parse_dice("3 1 5 6 7", dice) != 0);
    TEST_ASSERT(input_parse_dice("3 1 5 6 0", dice) != 0);
    TEST_ASSERT(input_parse_dice("3 1 5 6 x", dice) != 0);
    TEST_ASSERT(input_parse_dice("", dice) != 0);

    {
        FILE *f = tmpfile();
        char line[32];
        TEST_ASSERT(f != NULL);
        TEST_ASSERT(fputs("3 1 5 6 2", f) >= 0);
        rewind(f);
        TEST_ASSERT(input_read_line(f, line, sizeof(line)) == INPUT_OK);
        TEST_ASSERT(input_parse_dice(line, dice) == 0);
        TEST_ASSERT(dice[0] == 3 && dice[4] == 2);
        fclose(f);
    }

    dice_pool_init(&pool, DICE_ROUNDS_12_WORDS);
    TEST_ASSERT(pool.count == 0 && pool.total == 16);
    for (i = 0; i < 16; i++)
    {
        TEST_ASSERT(dice_pool_add(&pool, test_rounds[i]) == 0);
    }
    TEST_ASSERT(pool.count == 16);
    TEST_ASSERT(dice_pool_add(&pool, test_rounds[0]) != 0);

    test_hex_to_bytes("0213f3565d22b31bd40992fbf19e17e0"
                      "fea104ae1265e0cc638369c9efcf56fa",
                      expected_hash, sizeof(expected_hash));
    TEST_ASSERT(dice_pool_transcript_hash(&pool, 12, 16, hash) == 0);
    TEST_ASSERT(memcmp(hash, expected_hash, sizeof(hash)) == 0);

    test_hex_to_bytes("0213f3565d22b31bd40992fbf19e17e0", expected_entropy,
                      sizeof(expected_entropy));
    TEST_ASSERT(dice_pool_finalize(&pool, 12, entropy, &entropy_len) == 0);
    TEST_ASSERT(entropy_len == 16);
    TEST_ASSERT(memcmp(entropy, expected_entropy, 16) == 0);
    TEST_ASSERT(bip39_entropy_to_mnemonic(entropy, entropy_len, mnemonic, sizeof(mnemonic)) == 0);
    TEST_ASSERT(strcmp(mnemonic, "acoustic panel stereo ripple clinic mistake expand "
                                 "crane winner mind magnet script") == 0);

    TEST_ASSERT(dice_pool_transcript_hash(&pool, 24, 16, hash) != 0);
    TEST_ASSERT(dice_pool_transcript_hash(&pool, 12, 32, hash) != 0);
    TEST_ASSERT(dice_pool_finalize(&pool, 24, entropy, &entropy_len) != 0);

    dice_pool_init(&pool, DICE_ROUNDS_24_WORDS);
    for (i = 0; i < 32; i++)
    {
        TEST_ASSERT(dice_pool_add(&pool, test_rounds[i % 16]) == 0);
    }
    TEST_ASSERT(dice_pool_finalize(&pool, 24, entropy, &entropy_len) == 0);
    TEST_ASSERT(entropy_len == 32);
    TEST_ASSERT(bip39_entropy_to_mnemonic(entropy, entropy_len, mnemonic, sizeof(mnemonic)) == 0);
    TEST_ASSERT(bip39_validate_mnemonic(mnemonic) == 0);

    return 0;
}
