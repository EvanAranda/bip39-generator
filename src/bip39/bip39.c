#include "bip39/bip39.h"

#include "bip39/wordlist.h"
#include "crypto/memzero.h"
#include "crypto/sha256.h"

#include <stdint.h>
#include <string.h>

static int entropy_bit(const uint8_t *entropy, size_t entropy_bits,
                       const uint8_t hash[SHA256_DIGEST_SIZE], size_t bitpos)
{
    if (bitpos < entropy_bits)
    {
        return (int)(((unsigned int)entropy[bitpos / 8] >> (7u - (bitpos % 8u))) & 1u);
    }
    bitpos -= entropy_bits;
    return (int)(((unsigned int)hash[bitpos / 8] >> (7u - (bitpos % 8u))) & 1u);
}

int bip39_word_index(const char *word)
{
    int low = 0;
    int high = BIP39_WORDLIST_SIZE - 1;

    if (word == NULL)
    {
        return -1;
    }

    while (low <= high)
    {
        int mid = low + (high - low) / 2;
        int cmp = strcmp(word, bip39_wordlist[mid]);
        if (cmp == 0)
        {
            return mid;
        }
        if (cmp < 0)
        {
            high = mid - 1;
        }
        else
        {
            low = mid + 1;
        }
    }
    return -1;
}

int bip39_entropy_to_mnemonic(const uint8_t *entropy, size_t entropy_len, char *out, size_t out_cap)
{
    uint8_t hash[SHA256_DIGEST_SIZE];
    size_t entropy_bits;
    size_t checksum_bits;
    size_t total_bits;
    size_t words;
    size_t used = 0;
    size_t i;

    if (entropy == NULL || out == NULL)
    {
        return -1;
    }
    if (entropy_len != 16 && entropy_len != 32)
    {
        return -1;
    }

    entropy_bits = entropy_len * 8;
    checksum_bits = entropy_bits / 32;
    total_bits = entropy_bits + checksum_bits;
    words = total_bits / 11;
    if (words != 12 && words != 24)
    {
        return -1;
    }

    sha256(entropy, entropy_len, hash);

    for (i = 0; i < words; i++)
    {
        uint16_t index = 0;
        size_t j;
        const char *word;
        size_t word_len;

        for (j = 0; j < 11; j++)
        {
            index = (uint16_t)(((uint32_t)index << 1) |
                               (uint32_t)entropy_bit(entropy, entropy_bits, hash, i * 11 + j));
        }

        word = bip39_wordlist[index];
        word_len = strlen(word);
        if (used + word_len + (i > 0 ? 1u : 0u) + 1u > out_cap)
        {
            secure_zero(hash, sizeof(hash));
            return -1;
        }
        if (i > 0)
        {
            out[used++] = ' ';
        }
        memcpy(out + used, word, word_len);
        used += word_len;
    }
    out[used] = '\0';

    secure_zero(hash, sizeof(hash));
    return 0;
}

int bip39_validate_mnemonic(const char *mnemonic)
{
    char copy[BIP39_MAX_MNEMONIC_LEN];
    char *save = NULL;
    const char *token;
    uint16_t indices[24];
    size_t count = 0;
    size_t total_bits;
    size_t entropy_bits;
    size_t checksum_bits;
    uint8_t entropy[32];
    uint8_t hash[SHA256_DIGEST_SIZE];
    size_t i;
    int rc = -1;

    if (mnemonic == NULL || strlen(mnemonic) >= sizeof(copy))
    {
        return -1;
    }
    memcpy(copy, mnemonic, strlen(mnemonic) + 1);

    token = strtok_r(copy, " \t\r\n", &save);
    while (token != NULL)
    {
        int index;
        if (count >= 24)
        {
            goto out;
        }
        index = bip39_word_index(token);
        if (index < 0)
        {
            goto out;
        }
        indices[count++] = (uint16_t)index;
        token = strtok_r(NULL, " \t\r\n", &save);
    }

    if (count != 12 && count != 24)
    {
        goto out;
    }

    total_bits = count * 11;
    entropy_bits = total_bits * 32 / 33;
    checksum_bits = entropy_bits / 32;
    memset(entropy, 0, sizeof(entropy));

    for (i = 0; i < entropy_bits; i++)
    {
        size_t word = i / 11;
        size_t bit_in_word = 10 - (i % 11);
        unsigned int bit = ((unsigned int)indices[word] >> bit_in_word) & 1u;
        entropy[i / 8] |= (uint8_t)(bit << (7u - (i % 8u)));
    }

    sha256(entropy, entropy_bits / 8, hash);

    for (i = 0; i < checksum_bits; i++)
    {
        size_t word = (entropy_bits + i) / 11;
        size_t bit_in_word = 10 - ((entropy_bits + i) % 11);
        unsigned int actual = ((unsigned int)indices[word] >> bit_in_word) & 1u;
        unsigned int expected = ((unsigned int)hash[i / 8] >> (7u - (i % 8u))) & 1u;
        if (actual != expected)
        {
            goto out;
        }
    }

    rc = 0;

out:
    secure_zero(copy, sizeof(copy));
    secure_zero(indices, sizeof(indices));
    secure_zero(entropy, sizeof(entropy));
    secure_zero(hash, sizeof(hash));
    return rc;
}
