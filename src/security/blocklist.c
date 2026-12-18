#include "security/blocklist.h"

#include "crypto/memzero.h"
#include "crypto/sha256.h"
#include "security/blocklist_data.h"

#include <string.h>

static int entropy_is_degenerate(const uint8_t *entropy, size_t len)
{
    size_t i;
    uint8_t first;

    if (entropy == NULL || (len != 16 && len != 32))
    {
        return 1;
    }
    first = entropy[0];
    for (i = 1; i < len; i++)
    {
        if (entropy[i] != first)
        {
            return 0;
        }
    }
    return 1;
}

static int hash_matches_any(const uint8_t hash[32], const uint8_t hashes[][32], size_t count)
{
    size_t i;
    for (i = 0; i < count; i++)
    {
        if (memcmp(hash, hashes[i], 32) == 0)
        {
            return 1;
        }
    }
    return 0;
}

static int mnemonic_low_diversity(const char *mnemonic)
{
    char copy[256];
    char *save = NULL;
    char *token;
    char *words[24];
    size_t count = 0;
    size_t i;
    size_t j;
    size_t max_frequency = 0;
    size_t distinct = 0;
    int result = 0;

    if (mnemonic == NULL || strlen(mnemonic) >= sizeof(copy))
    {
        return 0;
    }
    memcpy(copy, mnemonic, strlen(mnemonic) + 1);

    token = strtok_r(copy, " \t\r\n", &save);
    while (token != NULL && count < 24)
    {
        words[count++] = token;
        token = strtok_r(NULL, " \t\r\n", &save);
    }
    if (token != NULL)
    {
        goto out;
    }
    if (count != 12 && count != 24)
    {
        goto out;
    }

    for (i = 0; i < count; i++)
    {
        size_t frequency = 0;
        int seen = 0;
        for (j = 0; j < i; j++)
        {
            if (strcmp(words[i], words[j]) == 0)
            {
                seen = 1;
                break;
            }
        }
        if (seen)
        {
            continue;
        }
        distinct++;
        for (j = 0; j < count; j++)
        {
            if (strcmp(words[i], words[j]) == 0)
            {
                frequency++;
            }
        }
        if (frequency > max_frequency)
        {
            max_frequency = frequency;
        }
    }

    if (distinct <= 3 || max_frequency * 2 >= count)
    {
        result = 1;
    }

out:
    secure_zero(copy, sizeof(copy));
    return result;
}

int blocklist_check(const uint8_t *entropy, size_t entropy_len, const char *mnemonic)
{
    uint8_t hash[32];
    int result = 0;

    if (entropy == NULL)
    {
        return 1;
    }
    if (entropy_is_degenerate(entropy, entropy_len))
    {
        return 1;
    }

    sha256(entropy, entropy_len, hash);
    if (hash_matches_any(hash, blocklist_entropy_hashes, BLOCKLIST_ENTROPY_COUNT))
    {
        result = 1;
        goto out;
    }

    if (mnemonic != NULL)
    {
        if (mnemonic_low_diversity(mnemonic))
        {
            result = 1;
            goto out;
        }
        sha256(mnemonic, strlen(mnemonic), hash);
        if (hash_matches_any(hash, blocklist_mnemonic_hashes, BLOCKLIST_MNEMONIC_COUNT))
        {
            result = 1;
            goto out;
        }
    }

out:
    secure_zero(hash, sizeof(hash));
    return result;
}
