#include "entropy/quality.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

int quality_check(const dice_pool *pool, quality_result *out)
{
    unsigned int face_counts[6] = {0, 0, 0, 0, 0, 0};
    size_t total_dice;
    size_t i;
    size_t j;
    unsigned int max_count = 0;
    size_t max_duplicate = 0;
    int all_same = 1;
    int all_rounds_same = 1;
    int all_rounds_sorted = 1;

    if (pool == NULL || out == NULL)
    {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    if (pool->count == 0)
    {
        out->level = QUALITY_FAIL;
        snprintf(out->message, sizeof(out->message), "No dice rounds have been collected.");
        return 0;
    }
    if (pool->count > pool->total || pool->count > DICE_MAX_ROUNDS)
    {
        out->level = QUALITY_FAIL;
        snprintf(out->message, sizeof(out->message), "Dice progress is internally inconsistent.");
        return 0;
    }

    total_dice = (size_t)pool->count * DICE_PER_ROUND;
    for (i = 0; i < pool->count; i++)
    {
        for (j = 0; j < DICE_PER_ROUND; j++)
        {
            uint8_t value = pool->rounds[i][j];
            if (value >= 1 && value <= 6)
            {
                face_counts[value - 1]++;
            }
            if (value != pool->rounds[0][0])
            {
                all_same = 0;
            }
            if (j > 0 && memcmp(pool->rounds[i], pool->rounds[0], DICE_PER_ROUND) != 0)
            {
                all_rounds_same = 0;
            }
            if (j > 0 && pool->rounds[i][j] < pool->rounds[i][j - 1])
            {
                all_rounds_sorted = 0;
            }
        }
    }

    for (i = 0; i < 6; i++)
    {
        if (face_counts[i] > max_count)
        {
            max_count = face_counts[i];
        }
    }

    for (i = 0; i < pool->count; i++)
    {
        size_t duplicate_count = 0;

        for (j = 0; j < pool->count; j++)
        {
            if (memcmp(pool->rounds[i], pool->rounds[j], DICE_PER_ROUND) == 0)
            {
                duplicate_count++;
            }
        }
        if (duplicate_count > max_duplicate)
        {
            max_duplicate = duplicate_count;
        }
    }

    if (all_same)
    {
        out->level = QUALITY_FAIL;
        snprintf(out->message, sizeof(out->message),
                 "All dice show the same value. This is not usable entropy.");
        return 0;
    }
    if (all_rounds_same && pool->count > 1)
    {
        out->level = QUALITY_FAIL;
        snprintf(out->message, sizeof(out->message),
                 "Every dice round is identical. This is not usable entropy.");
        return 0;
    }
    if ((size_t)max_count * 100u >= total_dice * 60u)
    {
        out->level = QUALITY_FAIL;
        snprintf(out->message, sizeof(out->message),
                 "One die face accounts for at least 60%% of all rolls. "
                 "Check your dice and roll again.");
        return 0;
    }

    for (i = 0; i < 6; i++)
    {
        if (face_counts[i] == 0)
        {
            out->level = QUALITY_WARN;
            snprintf(out->message, sizeof(out->message),
                     "Not every die face appeared. Consider collecting extra rounds.");
            return 0;
        }
    }

    if ((size_t)max_count * 100u >= total_dice * 40u)
    {
        out->level = QUALITY_WARN;
        snprintf(out->message, sizeof(out->message),
                 "One die face appeared unusually often. "
                 "Consider checking the dice or collecting extra rounds.");
        return 0;
    }

    if (pool->count > 1 && all_rounds_sorted)
    {
        out->level = QUALITY_WARN;
        snprintf(out->message, sizeof(out->message),
                 "Every round is in non-decreasing order. The order of the five dice "
                 "is part of the entropy; do not sort the values. Re-enter them in a "
                 "fixed positional order if this was accidental.");
        return 0;
    }

    if (pool->count >= 4 && max_duplicate * 2 >= pool->count)
    {
        out->level = QUALITY_WARN;
        snprintf(out->message, sizeof(out->message),
                 "The same five-dice pattern appears very often. "
                 "Consider re-rolling the session with checked dice.");
        return 0;
    }

    out->level = QUALITY_OK;
    snprintf(out->message, sizeof(out->message), "Dice distribution looks reasonable.");
    return 0;
}
