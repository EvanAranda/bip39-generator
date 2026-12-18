#include "io/progress_file.h"

#include "crypto/chacha20poly1305.h"
#include "crypto/memzero.h"
#include "crypto/random.h"
#include "crypto/scrypt.h"
#include "io/secure_file.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define PROGRESS_HEADER_SIZE 64u
#define PROGRESS_TAG_SIZE 16u
#define PROGRESS_SALT_SIZE 32u
#define PROGRESS_NONCE_SIZE 12u
#define PROGRESS_MAX_FILE 4096u
#define PROGRESS_MIN_PASSWORD 12u
#define PROGRESS_MIN_LOG2N 14u
#define PROGRESS_MAX_LOG2N 18u
#define PROGRESS_MAX_R 16u
#define PROGRESS_MAX_P 4u
#define PROGRESS_MAX_MEMORY (256ull * 1024ull * 1024ull)

static const uint8_t progress_magic[8] = {'B', 'I', 'P', '3', '9', 'P', 'R', 'G'};

const progress_kdf_params progress_default_kdf = {17, 8, 1};

static void store16_be(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t load16_be(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static int params_valid(const progress_kdf_params *params)
{
    uint64_t n;
    uint64_t memory;

    if (params == NULL)
    {
        return 0;
    }
    if (params->log2n < PROGRESS_MIN_LOG2N || params->log2n > PROGRESS_MAX_LOG2N)
    {
        return 0;
    }
    if (params->r < 1 || params->r > PROGRESS_MAX_R)
    {
        return 0;
    }
    if (params->p < 1 || params->p > PROGRESS_MAX_P)
    {
        return 0;
    }
    n = 1ull << params->log2n;
    memory = 128ull * params->r * n;
    if (memory > PROGRESS_MAX_MEMORY)
    {
        return 0;
    }
    return 1;
}

static progress_status map_write_error(int rc)
{
    if (rc == -EEXIST)
    {
        return PROGRESS_ERR_EXISTS;
    }
    return PROGRESS_ERR_IO;
}

progress_status progress_save(const char *path, const dice_pool *pool, uint8_t word_count,
                              uint16_t total_rounds, const char *password,
                              const progress_kdf_params *params)
{
    const progress_kdf_params *use_params;
    uint8_t key[CHACHA20_KEY_SIZE];
    uint8_t *plaintext = NULL;
    uint8_t *file = NULL;
    size_t plaintext_len;
    size_t file_len;
    size_t password_len;
    int rc;
    progress_status status = PROGRESS_ERR_CRYPTO;

    if (path == NULL || path[0] == '\0' || pool == NULL || password == NULL)
    {
        return PROGRESS_ERR_FORMAT;
    }
    if (pool->count > pool->total || pool->total != total_rounds)
    {
        return PROGRESS_ERR_FORMAT;
    }
    if (total_rounds != DICE_ROUNDS_12_WORDS && total_rounds != DICE_ROUNDS_24_WORDS)
    {
        return PROGRESS_ERR_FORMAT;
    }
    if (dice_word_count_for_rounds(total_rounds) != word_count)
    {
        return PROGRESS_ERR_FORMAT;
    }
    {
        uint16_t i;
        uint16_t j;
        for (i = 0; i < pool->count; i++)
        {
            for (j = 0; j < DICE_PER_ROUND; j++)
            {
                if (pool->rounds[i][j] < 1 || pool->rounds[i][j] > 6)
                {
                    return PROGRESS_ERR_FORMAT;
                }
            }
        }
    }
    password_len = strlen(password);
    if (password_len < PROGRESS_MIN_PASSWORD || password_len > 256)
    {
        return PROGRESS_ERR_FORMAT;
    }

    use_params = (params != NULL) ? params : &progress_default_kdf;
    if (!params_valid(use_params))
    {
        return PROGRESS_ERR_FORMAT;
    }

    plaintext_len = (size_t)pool->count * DICE_PER_ROUND + 32u;
    file_len = PROGRESS_HEADER_SIZE + plaintext_len + PROGRESS_TAG_SIZE;
    if (file_len > PROGRESS_MAX_FILE)
    {
        return PROGRESS_ERR_FORMAT;
    }

    plaintext = (uint8_t *)malloc(plaintext_len);
    file = (uint8_t *)malloc(file_len);
    if (plaintext == NULL || file == NULL)
    {
        status = PROGRESS_ERR_MEMORY;
        goto out;
    }
    secure_lock(plaintext, plaintext_len);

    memcpy(file, progress_magic, sizeof(progress_magic));
    file[8] = 1;  /* format version */
    file[9] = 1;  /* KDF: scrypt */
    file[10] = 1; /* AEAD: ChaCha20-Poly1305 */
    file[11] = word_count;
    store16_be(file + 12, total_rounds);
    store16_be(file + 14, pool->count);
    file[16] = use_params->log2n;
    file[17] = use_params->r;
    file[18] = use_params->p;
    file[19] = 0;

    if (random_bytes(file + 20, PROGRESS_SALT_SIZE) != 0 ||
        random_bytes(file + 52, PROGRESS_NONCE_SIZE) != 0)
    {
        status = PROGRESS_ERR_CRYPTO;
        goto out;
    }

    secure_lock(key, sizeof(key));
    rc = scrypt_kdf((const uint8_t *)password, password_len, file + 20, PROGRESS_SALT_SIZE,
                    1ull << use_params->log2n, use_params->r, use_params->p, key, sizeof(key));
    if (rc != 0)
    {
        status = PROGRESS_ERR_CRYPTO;
        goto out;
    }

    memcpy(plaintext, pool->rounds, (size_t)pool->count * DICE_PER_ROUND);
    rc = dice_pool_transcript_hash(pool, word_count, total_rounds,
                                   plaintext + (size_t)pool->count * DICE_PER_ROUND);
    if (rc != 0)
    {
        status = PROGRESS_ERR_FORMAT;
        goto out;
    }

    rc = chacha20poly1305_encrypt(key, file + 52, file, PROGRESS_HEADER_SIZE, plaintext,
                                  plaintext_len, file + PROGRESS_HEADER_SIZE,
                                  file + PROGRESS_HEADER_SIZE + plaintext_len);
    if (rc != 0)
    {
        status = PROGRESS_ERR_CRYPTO;
        goto out;
    }
    rc = secure_write_file(path, file, file_len);
    if (rc != 0)
    {
        status = map_write_error(rc);
        goto out;
    }

    status = PROGRESS_OK;

out:
    secure_zero(key, sizeof(key));
    secure_unlock(key, sizeof(key));
    if (plaintext != NULL)
    {
        secure_zero(plaintext, plaintext_len);
        secure_unlock(plaintext, plaintext_len);
        free(plaintext);
    }
    if (file != NULL)
    {
        secure_zero(file, file_len);
        free(file);
    }
    return status;
}

progress_status progress_load(const char *path, const char *password, dice_pool *pool,
                              uint8_t *word_count, uint16_t *total_rounds, int allow_weak_kdf)
{
    uint8_t *file = NULL;
    uint8_t *plaintext = NULL;
    uint8_t key[CHACHA20_KEY_SIZE];
    uint8_t expected_hash[32];
    size_t file_len = 0;
    size_t plaintext_len;
    size_t expected_len;
    uint8_t wc;
    uint16_t total;
    uint16_t completed;
    progress_kdf_params params;
    const uint8_t *ciphertext;
    const uint8_t *tag;
    int rc;
    progress_status status = PROGRESS_ERR_FORMAT;

    if (path == NULL || password == NULL || pool == NULL || word_count == NULL ||
        total_rounds == NULL)
    {
        return PROGRESS_ERR_FORMAT;
    }
    if (strlen(password) > 256)
    {
        return PROGRESS_ERR_FORMAT;
    }

    rc = secure_read_file(path, &file, &file_len, PROGRESS_MAX_FILE);
    if (rc != 0)
    {
        return PROGRESS_ERR_IO;
    }
    if (file_len < PROGRESS_HEADER_SIZE + PROGRESS_TAG_SIZE)
    {
        status = PROGRESS_ERR_FORMAT;
        goto out;
    }
    if (memcmp(file, progress_magic, sizeof(progress_magic)) != 0 || file[8] != 1 || file[9] != 1 ||
        file[10] != 1)
    {
        status = PROGRESS_ERR_FORMAT;
        goto out;
    }

    wc = file[11];
    total = load16_be(file + 12);
    completed = load16_be(file + 14);
    params.log2n = file[16];
    params.r = file[17];
    params.p = file[18];

    if (file[19] != 0)
    {
        status = PROGRESS_ERR_FORMAT;
        goto out;
    }
    if (wc != 12 && wc != 24)
    {
        status = PROGRESS_ERR_FORMAT;
        goto out;
    }
    if (total != DICE_ROUNDS_12_WORDS && total != DICE_ROUNDS_24_WORDS)
    {
        status = PROGRESS_ERR_FORMAT;
        goto out;
    }
    if (dice_word_count_for_rounds(total) != wc)
    {
        status = PROGRESS_ERR_FORMAT;
        goto out;
    }
    if (completed > total)
    {
        status = PROGRESS_ERR_FORMAT;
        goto out;
    }
    if (!params_valid(&params))
    {
        status = PROGRESS_ERR_FORMAT;
        goto out;
    }
    if (!allow_weak_kdf && (params.log2n < progress_default_kdf.log2n ||
                            params.r < progress_default_kdf.r || params.p < progress_default_kdf.p))
    {
        status = PROGRESS_ERR_WEAK_KDF;
        goto out;
    }

    plaintext_len = (size_t)completed * DICE_PER_ROUND + 32u;
    expected_len = PROGRESS_HEADER_SIZE + plaintext_len + PROGRESS_TAG_SIZE;
    if (file_len != expected_len)
    {
        status = PROGRESS_ERR_FORMAT;
        goto out;
    }

    ciphertext = file + PROGRESS_HEADER_SIZE;
    tag = ciphertext + plaintext_len;
    plaintext = (uint8_t *)malloc(plaintext_len);
    if (plaintext == NULL)
    {
        status = PROGRESS_ERR_MEMORY;
        goto out;
    }
    secure_lock(plaintext, plaintext_len);

    secure_lock(key, sizeof(key));
    secure_lock(expected_hash, sizeof(expected_hash));
    rc = scrypt_kdf((const uint8_t *)password, strlen(password), file + 20, PROGRESS_SALT_SIZE,
                    1ull << params.log2n, params.r, params.p, key, sizeof(key));
    if (rc != 0)
    {
        status = PROGRESS_ERR_CRYPTO;
        goto out;
    }

    rc = chacha20poly1305_decrypt(key, file + 52, file, PROGRESS_HEADER_SIZE, ciphertext,
                                  plaintext_len, plaintext, tag);
    if (rc != 0)
    {
        status = PROGRESS_ERR_AUTH;
        goto out;
    }

    memset(pool, 0, sizeof(*pool));
    pool->total = total;
    pool->count = completed;
    {
        uint16_t i;
        uint16_t j;
        for (i = 0; i < completed; i++)
        {
            for (j = 0; j < DICE_PER_ROUND; j++)
            {
                uint8_t value = plaintext[(size_t)i * DICE_PER_ROUND + j];
                if (value < 1 || value > 6)
                {
                    status = PROGRESS_ERR_FORMAT;
                    goto out;
                }
                pool->rounds[i][j] = value;
            }
        }
    }

    rc = dice_pool_transcript_hash(pool, wc, total, expected_hash);
    if (rc != 0 || memcmp(expected_hash, plaintext + (size_t)completed * DICE_PER_ROUND,
                          sizeof(expected_hash)) != 0)
    {
        status = PROGRESS_ERR_FORMAT;
        goto out;
    }

    *word_count = wc;
    *total_rounds = total;
    status = PROGRESS_OK;

out:
    secure_zero(key, sizeof(key));
    secure_unlock(key, sizeof(key));
    secure_zero(expected_hash, sizeof(expected_hash));
    secure_unlock(expected_hash, sizeof(expected_hash));
    if (plaintext != NULL)
    {
        secure_zero(plaintext, plaintext_len);
        secure_unlock(plaintext, plaintext_len);
        free(plaintext);
    }
    if (file != NULL)
    {
        secure_zero(file, file_len);
        free(file);
    }
    return status;
}
