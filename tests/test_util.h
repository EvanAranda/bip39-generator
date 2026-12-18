#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_ASSERT(cond)                                                                          \
    do                                                                                             \
    {                                                                                              \
        if (!(cond))                                                                               \
        {                                                                                          \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                        \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

#define TEST_ASSERT_EQ_INT(expected, actual)                                                       \
    do                                                                                             \
    {                                                                                              \
        long long e_ = (long long)(expected);                                                      \
        long long a_ = (long long)(actual);                                                        \
        if (e_ != a_)                                                                              \
        {                                                                                          \
            fprintf(stderr, "FAIL %s:%d: expected %lld, got %lld\n", __FILE__, __LINE__, e_, a_);  \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

int test_sha256(void);
int test_scrypt(void);
int test_chacha(void);
int test_bip39(void);
int test_dice(void);
int test_quality(void);
int test_progress(void);
int test_encrypted_export(void);
int test_secure_file(void);
int test_blocklist(void);
int test_hex(void);
int test_app(void);

int test_make_tempdir(char *buf, size_t cap);
void test_cleanup_dir(const char *dir);
int test_write_file(const char *path, const void *data, size_t len);
int test_read_file(const char *path, uint8_t **out, size_t *out_len);
void test_hex_to_bytes(const char *hex, uint8_t *out, size_t out_len);

#endif
