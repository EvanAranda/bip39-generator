#include "crypto/chacha20poly1305.h"
#include "test_util.h"

#include <string.h>

int test_chacha(void)
{
    static const char plaintext[] =
        "Ladies and Gentlemen of the class of '99: If I could offer you "
        "only one tip for the future, sunscreen would be it.";
    uint8_t key[32];
    uint8_t nonce[12] = {0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
    uint8_t aad[12] = {0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7};
    uint8_t ciphertext[sizeof(plaintext) - 1];
    uint8_t decrypted[sizeof(plaintext) - 1];
    uint8_t tag[16];
    uint8_t expected_tag[16];
    uint8_t expected_ciphertext[sizeof(plaintext) - 1];
    size_t i;

    for (i = 0; i < sizeof(key); i++)
    {
        key[i] = (uint8_t)(0x80 + i);
    }

    test_hex_to_bytes("d31a8d34648e60db7b86afbc53ef7ec2"
                      "a4aded51296e08fea9e2b5a736ee62d6"
                      "3dbea45e8ca9671282fafb69da92728b"
                      "1a71de0a9e060b2905d6a5b67ecd3b36"
                      "92ddbd7f2d778b8c9803aee328091b58"
                      "fab324e4fad675945585808b4831d7bc"
                      "3ff4def08e4b7a9de576d26586cec64b"
                      "6116",
                      expected_ciphertext, sizeof(expected_ciphertext));
    test_hex_to_bytes("1ae10b594f09e26a7e902ecbd0600691", expected_tag, sizeof(expected_tag));

    TEST_ASSERT(chacha20poly1305_encrypt(key, nonce, aad, sizeof(aad), (const uint8_t *)plaintext,
                                         sizeof(plaintext) - 1, ciphertext, tag) == 0);
    TEST_ASSERT(memcmp(ciphertext, expected_ciphertext, sizeof(ciphertext)) == 0);
    TEST_ASSERT(memcmp(tag, expected_tag, sizeof(tag)) == 0);

    TEST_ASSERT(chacha20poly1305_decrypt(key, nonce, aad, sizeof(aad), ciphertext,
                                         sizeof(ciphertext), decrypted, tag) == 0);
    TEST_ASSERT(memcmp(decrypted, plaintext, sizeof(plaintext) - 1) == 0);

    tag[0] ^= 0x01;
    TEST_ASSERT(chacha20poly1305_decrypt(key, nonce, aad, sizeof(aad), ciphertext,
                                         sizeof(ciphertext), decrypted, tag) != 0);
    tag[0] ^= 0x01;

    ciphertext[0] ^= 0x01;
    TEST_ASSERT(chacha20poly1305_decrypt(key, nonce, aad, sizeof(aad), ciphertext,
                                         sizeof(ciphertext), decrypted, tag) != 0);

    return 0;
}
