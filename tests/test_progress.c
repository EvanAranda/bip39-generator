#include "entropy/dice.h"
#include "io/progress_file.h"
#include "test_util.h"

#include <errno.h>
#include <sys/stat.h>

static const uint8_t rounds[7][5] = {{1, 2, 3, 4, 5}, {6, 1, 2, 3, 4}, {5, 6, 1, 2, 3},
                                     {4, 5, 6, 1, 2}, {3, 4, 5, 6, 1}, {2, 3, 4, 5, 6},
                                     {1, 1, 2, 2, 3}};

static int contains_bytes(const uint8_t *hay, size_t hay_len, const uint8_t *needle,
                          size_t needle_len)
{
    size_t i;
    if (needle_len > hay_len)
    {
        return 0;
    }
    for (i = 0; i + needle_len <= hay_len; i++)
    {
        if (memcmp(hay + i, needle, needle_len) == 0)
        {
            return 1;
        }
    }
    return 0;
}

int test_progress(void)
{
    char dir[128];
    char path[256];
    char path2[256];
    const char *password = "correct horse battery staple";
    const progress_kdf_params test_params = {14, 8, 1};
    dice_pool pool;
    dice_pool loaded;
    uint8_t word_count = 0;
    uint16_t total_rounds = 0;
    uint8_t *file = NULL;
    size_t file_len = 0;
    uint8_t *file2 = NULL;
    size_t file2_len = 0;
    struct stat st;
    size_t i;

    TEST_ASSERT(test_make_tempdir(dir, sizeof(dir)) == 0);
    snprintf(path, sizeof(path), "%s/progress.bin", dir);
    snprintf(path2, sizeof(path2), "%s/progress2.bin", dir);

    dice_pool_init(&pool, 16);
    for (i = 0; i < 7; i++)
    {
        TEST_ASSERT(dice_pool_add(&pool, rounds[i]) == 0);
    }

    TEST_ASSERT(progress_save(path, &pool, 12, 16, password, &test_params) == PROGRESS_OK);
    TEST_ASSERT(stat(path, &st) == 0);
    TEST_ASSERT((st.st_mode & 0777) == 0600);

    TEST_ASSERT(progress_load(path, password, &loaded, &word_count, &total_rounds, 1) ==
                PROGRESS_OK);
    TEST_ASSERT(word_count == 12);
    TEST_ASSERT(total_rounds == 16);
    TEST_ASSERT(loaded.count == 7);
    TEST_ASSERT(loaded.total == 16);
    TEST_ASSERT(memcmp(loaded.rounds, pool.rounds, 7 * 5) == 0);

    /* Production policy refuses the reduced test KDF parameters. */
    TEST_ASSERT(progress_load(path, password, &loaded, &word_count, &total_rounds, 0) ==
                PROGRESS_ERR_WEAK_KDF);

    TEST_ASSERT(progress_load(path, "wrong password", &loaded, &word_count, &total_rounds, 1) ==
                PROGRESS_ERR_AUTH);

    TEST_ASSERT(progress_save(path, &pool, 12, 16, password, &test_params) == PROGRESS_ERR_EXISTS);

    TEST_ASSERT(progress_save(path2, &pool, 12, 16, password, &test_params) == PROGRESS_OK);
    TEST_ASSERT(test_read_file(path, &file, &file_len) == 0);
    TEST_ASSERT(test_read_file(path2, &file2, &file2_len) == 0);
    TEST_ASSERT(file_len > 64 && file2_len == file_len);
    TEST_ASSERT(memcmp(file + 20, file2 + 20, 32) != 0); /* salt */
    TEST_ASSERT(memcmp(file + 52, file2 + 52, 12) != 0); /* nonce */

    {
        uint8_t plain_rounds[35];
        for (i = 0; i < 7; i++)
        {
            memcpy(plain_rounds + i * 5, rounds[i], 5);
        }
        TEST_ASSERT(contains_bytes(file, file_len, plain_rounds, sizeof(plain_rounds)) == 0);
    }

    /* Tamper with the ciphertext. */
    file[80] ^= 0x01;
    TEST_ASSERT(test_write_file(path, file, file_len) == 0);
    TEST_ASSERT(progress_load(path, password, &loaded, &word_count, &total_rounds, 1) ==
                PROGRESS_ERR_AUTH);
    file[80] ^= 0x01;

    /* Tamper with the salt, which is authenticated header data. */
    file[20] ^= 0x01;
    TEST_ASSERT(test_write_file(path, file, file_len) == 0);
    TEST_ASSERT(progress_load(path, password, &loaded, &word_count, &total_rounds, 1) ==
                PROGRESS_ERR_AUTH);
    file[20] ^= 0x01;

    /* The reserved header byte is rejected before decryption. */
    file[19] = 1;
    TEST_ASSERT(test_write_file(path, file, file_len) == 0);
    TEST_ASSERT(progress_load(path, password, &loaded, &word_count, &total_rounds, 1) ==
                PROGRESS_ERR_FORMAT);
    file[19] = 0;

    /* Bad KDF parameters are rejected before decryption. */
    file[16] = 30;
    TEST_ASSERT(test_write_file(path, file, file_len) == 0);
    TEST_ASSERT(progress_load(path, password, &loaded, &word_count, &total_rounds, 1) ==
                PROGRESS_ERR_FORMAT);
    file[16] = test_params.log2n;

    /* Truncated file. */
    TEST_ASSERT(test_write_file(path, file, file_len - 1) == 0);
    TEST_ASSERT(progress_load(path, password, &loaded, &word_count, &total_rounds, 1) ==
                PROGRESS_ERR_FORMAT);

    /* Restore a valid file and test bad magic. */
    TEST_ASSERT(test_write_file(path, file, file_len) == 0);
    file[0] ^= 0x01;
    TEST_ASSERT(test_write_file(path, file, file_len) == 0);
    TEST_ASSERT(progress_load(path, password, &loaded, &word_count, &total_rounds, 1) ==
                PROGRESS_ERR_FORMAT);
    file[0] ^= 0x01;
    TEST_ASSERT(test_write_file(path, file, file_len) == 0);
    TEST_ASSERT(progress_load(path, password, &loaded, &word_count, &total_rounds, 1) ==
                PROGRESS_OK);
    TEST_ASSERT(loaded.count == 7);

    /* Empty progress file. */
    dice_pool_init(&pool, 16);
    TEST_ASSERT(progress_save(path, &pool, 12, 16, password, &test_params) == PROGRESS_ERR_EXISTS);
    {
        char empty_path[256];
        char empty_pw_path[256];
        snprintf(empty_path, sizeof(empty_path), "%s/empty.bin", dir);
        snprintf(empty_pw_path, sizeof(empty_pw_path), "%s/empty-pw.bin", dir);
        TEST_ASSERT(progress_save(empty_path, &pool, 12, 16, password, &test_params) ==
                    PROGRESS_OK);
        TEST_ASSERT(progress_load(empty_path, password, &loaded, &word_count, &total_rounds, 1) ==
                    PROGRESS_OK);
        TEST_ASSERT(loaded.count == 0);
        TEST_ASSERT(loaded.total == 16);
        TEST_ASSERT(progress_save(empty_pw_path, &pool, 12, 16, "", &test_params) ==
                    PROGRESS_ERR_FORMAT);
    }

    /* 24-word progress file with all 32 rounds. */
    {
        char full_path[256];
        dice_pool full;
        size_t r;
        snprintf(full_path, sizeof(full_path), "%s/full24.bin", dir);
        dice_pool_init(&full, 32);
        for (r = 0; r < 32; r++)
        {
            TEST_ASSERT(dice_pool_add(&full, rounds[r % 7]) == 0);
        }
        TEST_ASSERT(progress_save(full_path, &full, 24, 32, password, &test_params) == PROGRESS_OK);
        TEST_ASSERT(progress_load(full_path, password, &loaded, &word_count, &total_rounds, 1) ==
                    PROGRESS_OK);
        TEST_ASSERT(word_count == 24);
        TEST_ASSERT(total_rounds == 32);
        TEST_ASSERT(loaded.count == 32);
        TEST_ASSERT(memcmp(loaded.rounds, full.rounds, 32 * 5) == 0);
    }

    free(file);
    free(file2);
    test_cleanup_dir(dir);
    return 0;
}
