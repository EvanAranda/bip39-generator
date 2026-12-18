#ifndef ENTROPY_QUALITY_H
#define ENTROPY_QUALITY_H

#include "entropy/dice.h"

typedef enum
{
    QUALITY_OK = 0,
    QUALITY_WARN = 1,
    QUALITY_FAIL = 2
} quality_level;

typedef struct
{
    quality_level level;
    char message[256];
} quality_result;

int quality_check(const dice_pool *pool, quality_result *out);

#endif
