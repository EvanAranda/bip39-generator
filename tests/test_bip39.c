#include "bip39/bip39.h"
#include "bip39/wordlist.h"
#include "crypto/sha256.h"
#include "test_util.h"
#include "bip39_vectors.h"

#include <string.h>

static void wordlist_hash(uint8_t out[32])
{
    sha256_ctx ctx;
    size_t i;

    sha256_init(&ctx);
    for (i = 0; i < BIP39_WORDLIST_SIZE; i++)
    {
        sha256_update(&ctx, bip39_wordlist[i], strlen(bip39_wordlist[i]));
        sha256_update(&ctx, "\n", 1);
    }
    sha256_final(&ctx, out);
}

int test_bip39(void)
{
    uint8_t entropy[32];
    uint8_t hash[32];
    char mnemonic[BIP39_MAX_MNEMONIC_LEN];
    char mutated[BIP39_MAX_MNEMONIC_LEN];
    size_t i;

    TEST_ASSERT(BIP39_WORDLIST_SIZE == 2048);
    TEST_ASSERT(strcmp(bip39_wordlist[0], "abandon") == 0);
    TEST_ASSERT(strcmp(bip39_wordlist[2047], "zoo") == 0);
    TEST_ASSERT(bip39_word_index("abandon") == 0);
    TEST_ASSERT(bip39_word_index("zoo") == 2047);
    TEST_ASSERT(bip39_word_index("notaword") < 0);

    wordlist_hash(hash);
    test_hex_to_bytes(bip39_wordlist_sha256_hex, entropy, 32);
    TEST_ASSERT(memcmp(hash, entropy, 32) == 0);

    for (i = 0; i < BIP39_VECTOR_COUNT; i++)
    {
        size_t entropy_len = strlen(bip39_vectors[i].entropy_hex) / 2;
        if (entropy_len != 16 && entropy_len != 32)
        {
            continue;
        }
        test_hex_to_bytes(bip39_vectors[i].entropy_hex, entropy, entropy_len);
        TEST_ASSERT(bip39_entropy_to_mnemonic(entropy, entropy_len, mnemonic, sizeof(mnemonic)) ==
                    0);
        TEST_ASSERT(strcmp(mnemonic, bip39_vectors[i].mnemonic) == 0);
        TEST_ASSERT(bip39_validate_mnemonic(mnemonic) == 0);

        if (i > 0)
        {
            strcpy(mutated, mnemonic);
            mutated[0] = (mutated[0] == 'a') ? 'b' : 'a';
            TEST_ASSERT(bip39_validate_mnemonic(mutated) != 0);
        }
    }

    TEST_ASSERT(bip39_entropy_to_mnemonic(entropy, 15, mnemonic, sizeof(mnemonic)) != 0);
    TEST_ASSERT(bip39_entropy_to_mnemonic(entropy, 17, mnemonic, sizeof(mnemonic)) != 0);
    TEST_ASSERT(bip39_entropy_to_mnemonic(entropy, 31, mnemonic, sizeof(mnemonic)) != 0);
    test_hex_to_bytes("00000000000000000000000000000000", entropy, 16);
    TEST_ASSERT(bip39_entropy_to_mnemonic(entropy, 16, mnemonic, 10) != 0);

    TEST_ASSERT(bip39_validate_mnemonic("abandon abandon") != 0);
    TEST_ASSERT(bip39_validate_mnemonic("") != 0);
    TEST_ASSERT(bip39_validate_mnemonic("notaword abandon abandon abandon abandon abandon "
                                        "abandon abandon abandon abandon abandon about") != 0);

    return 0;
}
