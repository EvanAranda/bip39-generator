#ifndef BIP39_H
#define BIP39_H

#include <stddef.h>
#include <stdint.h>

#define BIP39_MAX_MNEMONIC_LEN 256

/*
 * Convert 16 or 32 bytes of entropy to an English BIP39 mnemonic.
 * Returns 0 on success, -1 on invalid length or insufficient output space.
 */
int bip39_entropy_to_mnemonic(const uint8_t *entropy, size_t entropy_len, char *out,
                              size_t out_cap);

/*
 * Validate word membership, word count, and the BIP39 checksum.
 * Returns 0 if valid, -1 otherwise.
 */
int bip39_validate_mnemonic(const char *mnemonic);

/* Returns the wordlist index, or -1 if the word is not in the list. */
int bip39_word_index(const char *word);

#endif
