#include "bip39_vectors.h"
#include "security/blocklist.h"
#include "test_util.h"

#include <string.h>

int test_blocklist(void)
{
    uint8_t zero_entropy[16] = {0};
    uint8_t degenerate[16];
    uint8_t normal[16];
    uint8_t entropy[32];
    const char *zero_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon "
                                "abandon abandon abandon about";
    const char *normal_mnemonic = "acoustic panel stereo ripple clinic mistake expand crane winner "
                                  "mind magnet script";
    size_t i;

    test_hex_to_bytes("0213f3565d22b31bd40992fbf19e17e0", normal, sizeof(normal));
    memset(degenerate, 0x11, sizeof(degenerate));

    TEST_ASSERT(blocklist_check(zero_entropy, sizeof(zero_entropy), zero_mnemonic) == 1);
    TEST_ASSERT(blocklist_check(degenerate, sizeof(degenerate), normal_mnemonic) == 1);

    /* Every supported official vector must be blocked by both of its hashes. */
    for (i = 0; i < BIP39_VECTOR_COUNT; i++)
    {
        size_t entropy_len = strlen(bip39_vectors[i].entropy_hex) / 2;
        if (entropy_len != 16 && entropy_len != 32)
        {
            continue;
        }
        test_hex_to_bytes(bip39_vectors[i].entropy_hex, entropy, entropy_len);
        TEST_ASSERT(blocklist_check(entropy, entropy_len, bip39_vectors[i].mnemonic) == 1);
    }

    TEST_ASSERT(blocklist_check(normal, sizeof(normal), normal_mnemonic) == 0);
    TEST_ASSERT(blocklist_check(normal, 15, normal_mnemonic) == 1);
    TEST_ASSERT(blocklist_check(normal, sizeof(normal),
                                "legal legal legal legal legal legal legal legal "
                                "legal legal legal legal") == 1);

    return 0;
}
