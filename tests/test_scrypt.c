#include "crypto/scrypt.h"
#include "test_util.h"

#include <string.h>

int test_scrypt(void)
{
    uint8_t out[64];
    uint8_t expected[64];

    test_hex_to_bytes("77d6576238657b203b19ca42c18a0497"
                      "f16b4844e3074ae8dfdffa3fede21442"
                      "fcd0069ded0948f8326a753a0fc81f17"
                      "e8d3e0fb2e0d3628cf35e20c38d18906",
                      expected, sizeof(expected));
    TEST_ASSERT(scrypt_kdf((const uint8_t *)"", 0, (const uint8_t *)"", 0, 16, 1, 1, out,
                           sizeof(out)) == 0);
    TEST_ASSERT(memcmp(out, expected, sizeof(out)) == 0);

    test_hex_to_bytes("fdbabe1c9d3472007856e7190d01e9fe"
                      "7c6ad7cbc8237830e77376634b373162"
                      "2eaf30d92e22a3886ff109279d9830da"
                      "c727afb94a83ee6d8360cbdfa2cc0640",
                      expected, sizeof(expected));
    TEST_ASSERT(scrypt_kdf((const uint8_t *)"password", 8, (const uint8_t *)"NaCl", 4, 1024, 8, 16,
                           out, sizeof(out)) == 0);
    TEST_ASSERT(memcmp(out, expected, sizeof(out)) == 0);

    TEST_ASSERT(scrypt_kdf((const uint8_t *)"x", 1, (const uint8_t *)"y", 1, 1, 1, 1, out,
                           sizeof(out)) != 0);
    TEST_ASSERT(scrypt_kdf((const uint8_t *)"x", 1, (const uint8_t *)"y", 1, 3, 1, 1, out,
                           sizeof(out)) != 0);
    TEST_ASSERT(scrypt_kdf((const uint8_t *)"x", 1, (const uint8_t *)"y", 1, 16, 0, 1, out,
                           sizeof(out)) != 0);
    TEST_ASSERT(scrypt_kdf((const uint8_t *)"x", 1, (const uint8_t *)"y", 1, 16, 1, 0, out,
                           sizeof(out)) != 0);
    TEST_ASSERT(scrypt_kdf((const uint8_t *)"x", 1, (const uint8_t *)"y", 1, 16, 1, 1, out, 0) !=
                0);

    return 0;
}
