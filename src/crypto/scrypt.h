#ifndef CRYPTO_SCRYPT_H
#define CRYPTO_SCRYPT_H

#include <stddef.h>
#include <stdint.h>

/*
 * scrypt key derivation (RFC 7914).
 *
 * N must be a power of two greater than 1. The function returns 0 on
 * success and -1 on invalid parameters or allocation failure.
 */
int scrypt_kdf(const uint8_t *password, size_t password_len, const uint8_t *salt, size_t salt_len,
               uint64_t N, uint32_t r, uint32_t p, uint8_t *out, size_t out_len);

#endif
