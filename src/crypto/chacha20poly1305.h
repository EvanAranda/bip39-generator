#ifndef CRYPTO_CHACHA20POLY1305_H
#define CRYPTO_CHACHA20POLY1305_H

#include <stddef.h>
#include <stdint.h>

#define CHACHA20_KEY_SIZE 32
#define CHACHA20_NONCE_SIZE 12
#define POLY1305_TAG_SIZE 16

/*
 * AEAD_CHACHA20_POLY1305 (RFC 8439).
 *
 * The output buffer may alias the input buffer. Returns 0 on success and
 * -1 on invalid parameters or allocation failure.
 */
int chacha20poly1305_encrypt(const uint8_t key[CHACHA20_KEY_SIZE],
                             const uint8_t nonce[CHACHA20_NONCE_SIZE], const uint8_t *aad,
                             size_t aad_len, const uint8_t *plaintext, size_t plaintext_len,
                             uint8_t *ciphertext, uint8_t tag[POLY1305_TAG_SIZE]);

/*
 * Returns 0 if the tag is valid and the plaintext was written, -1 if the
 * tag is invalid or parameters are invalid. Plaintext is not written when
 * authentication fails.
 */
int chacha20poly1305_decrypt(const uint8_t key[CHACHA20_KEY_SIZE],
                             const uint8_t nonce[CHACHA20_NONCE_SIZE], const uint8_t *aad,
                             size_t aad_len, const uint8_t *ciphertext, size_t ciphertext_len,
                             uint8_t *plaintext, const uint8_t tag[POLY1305_TAG_SIZE]);

#endif
