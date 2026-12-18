#include "entropy/dice.h"
#include "entropy/quality.h"
#include "test_util.h"

int test_quality(void)
{
    dice_pool pool;
    quality_result result;
    uint8_t round[5];
    size_t i;

    dice_pool_init(&pool, 16);
    for (i = 0; i < 16; i++)
    {
        static const uint8_t balanced[16][5] = {
            {1, 2, 3, 4, 5}, {6, 1, 2, 3, 4}, {5, 6, 1, 2, 3}, {4, 5, 6, 1, 2},
            {3, 4, 5, 6, 1}, {2, 3, 4, 5, 6}, {1, 1, 2, 2, 3}, {3, 4, 4, 5, 5},
            {6, 6, 1, 1, 2}, {2, 3, 3, 4, 4}, {5, 5, 6, 6, 1}, {1, 2, 2, 3, 3},
            {4, 4, 5, 5, 6}, {6, 1, 1, 2, 2}, {3, 3, 4, 4, 5}, {5, 6, 6, 1, 1}};
        TEST_ASSERT(dice_pool_add(&pool, balanced[i]) == 0);
    }
    TEST_ASSERT(quality_check(&pool, &result) == 0);
    TEST_ASSERT(result.level == QUALITY_OK);

    dice_pool_init(&pool, 16);
    for (i = 0; i < 16; i++)
    {
        round[0] = round[1] = round[2] = round[3] = round[4] = 1;
        TEST_ASSERT(dice_pool_add(&pool, round) == 0);
    }
    TEST_ASSERT(quality_check(&pool, &result) == 0);
    TEST_ASSERT(result.level == QUALITY_FAIL);

    dice_pool_init(&pool, 16);
    for (i = 0; i < 16; i++)
    {
        round[0] = (uint8_t)(1 + (i % 5));
        round[1] = (uint8_t)(1 + ((i + 1) % 5));
        round[2] = (uint8_t)(1 + ((i + 2) % 5));
        round[3] = (uint8_t)(1 + ((i + 3) % 5));
        round[4] = (uint8_t)(1 + ((i + 4) % 5));
        TEST_ASSERT(dice_pool_add(&pool, round) == 0);
    }
    TEST_ASSERT(quality_check(&pool, &result) == 0);
    TEST_ASSERT(result.level == QUALITY_WARN);

    dice_pool_init(&pool, 16);
    for (i = 0; i < 16; i++)
    {
        static const uint8_t a[5] = {1, 2, 3, 4, 5};
        static const uint8_t b[5] = {6, 1, 2, 3, 4};
        TEST_ASSERT(dice_pool_add(&pool, (i & 1u) ? b : a) == 0);
    }
    TEST_ASSERT(quality_check(&pool, &result) == 0);
    TEST_ASSERT(result.level == QUALITY_WARN);

    dice_pool_init(&pool, 16);
    for (i = 0; i < 10; i++)
    {
        round[0] = round[1] = round[2] = round[3] = round[4] = 1;
        TEST_ASSERT(dice_pool_add(&pool, round) == 0);
    }
    for (i = 0; i < 6; i++)
    {
        round[0] = round[1] = round[2] = round[3] = round[4] = 2;
        TEST_ASSERT(dice_pool_add(&pool, round) == 0);
    }
    TEST_ASSERT(quality_check(&pool, &result) == 0);
    TEST_ASSERT(result.level == QUALITY_FAIL);

    /* Sorted rounds lose entropy; the quality check should warn about them. */
    {
        static const uint8_t sorted[16][5] = {
            {1, 1, 2, 3, 4}, {1, 2, 2, 3, 5}, {1, 2, 3, 3, 6}, {2, 2, 3, 4, 5},
            {2, 3, 3, 4, 6}, {3, 3, 4, 5, 6}, {1, 1, 3, 4, 5}, {1, 2, 2, 4, 6},
            {1, 2, 3, 4, 4}, {2, 2, 3, 5, 6}, {2, 3, 4, 4, 5}, {3, 3, 4, 5, 5},
            {1, 1, 2, 5, 6}, {1, 2, 4, 5, 6}, {2, 3, 4, 5, 5}, {3, 4, 4, 5, 6}};

        dice_pool_init(&pool, 16);
        for (i = 0; i < 16; i++)
        {
            TEST_ASSERT(dice_pool_add(&pool, sorted[i]) == 0);
        }
        TEST_ASSERT(quality_check(&pool, &result) == 0);
        TEST_ASSERT(result.level == QUALITY_WARN);
        TEST_ASSERT(strstr(result.message, "non-decreasing") != NULL);
    }

    return 0;
}
