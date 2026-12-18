#ifndef IO_PROGRESS_FILE_H
#define IO_PROGRESS_FILE_H

#include "entropy/dice.h"

#include <stdint.h>

typedef struct
{
    uint8_t log2n;
    uint8_t r;
    uint8_t p;
} progress_kdf_params;

extern const progress_kdf_params progress_default_kdf;

typedef enum
{
    PROGRESS_OK = 0,
    PROGRESS_ERR_IO,
    PROGRESS_ERR_EXISTS,
    PROGRESS_ERR_FORMAT,
    PROGRESS_ERR_AUTH,
    PROGRESS_ERR_CRYPTO,
    PROGRESS_ERR_MEMORY,
    PROGRESS_ERR_WEAK_KDF
} progress_status;

/*
 * Save the completed dice rounds to a password-encrypted progress file.
 * The password is required and is not stored in the file.
 */
progress_status progress_save(const char *path, const dice_pool *pool, uint8_t word_count,
                              uint16_t total_rounds, const char *password,
                              const progress_kdf_params *params);

/*
 * Load and authenticate a progress file. On success, pool is populated and
 * word_count/total_rounds are set. The caller owns pool and must wipe it.
 * allow_weak_kdf is for tests: production callers pass 0 so files using KDF
 * parameters below the production defaults are refused.
 */
progress_status progress_load(const char *path, const char *password, dice_pool *pool,
                              uint8_t *word_count, uint16_t *total_rounds, int allow_weak_kdf);

#endif
