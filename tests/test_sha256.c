#include "crypto/sha256.h"
#include "test_util.h"

#include <string.h>

static int check_hex(const char *input, const char *expected_hex)
{
    uint8_t digest[32];
    uint8_t expected[32];

    test_hex_to_bytes(expected_hex, expected, sizeof(expected));
    sha256(input, strlen(input), digest);
    return memcmp(digest, expected, sizeof(digest)) == 0 ? 0 : -1;
}

int test_sha256(void)
{
    sha256_ctx ctx;
    uint8_t digest[32];
    uint8_t expected[32];
    size_t i;

    TEST_ASSERT(check_hex("", "e3b0c44298fc1c149afbf4c8996fb924"
                              "27ae41e4649b934ca495991b7852b855") == 0);
    TEST_ASSERT(check_hex("abc", "ba7816bf8f01cfea414140de5dae2223"
                                 "b00361a396177a9cb410ff61f20015ad") == 0);
    TEST_ASSERT(check_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                          "248d6a61d20638b8e5c026930c3e6039"
                          "a33ce45964ff2167f6ecedd419db06c1") == 0);

    sha256_init(&ctx);
    sha256_update(&ctx, "a", 1);
    sha256_update(&ctx, "b", 1);
    sha256_update(&ctx, "c", 1);
    sha256_final(&ctx, digest);
    test_hex_to_bytes("ba7816bf8f01cfea414140de5dae2223"
                      "b00361a396177a9cb410ff61f20015ad",
                      expected, sizeof(expected));
    TEST_ASSERT(memcmp(digest, expected, sizeof(digest)) == 0);

    sha256_init(&ctx);
    for (i = 0; i < 1000000; i++)
    {
        sha256_update(&ctx, "a", 1);
    }
    sha256_final(&ctx, digest);
    test_hex_to_bytes("cdc76e5c9914fb9281a1c7e284d73e67"
                      "f1809a48a497200e046d39ccc7112cd0",
                      expected, sizeof(expected));
    TEST_ASSERT(memcmp(digest, expected, sizeof(digest)) == 0);

    return 0;
}
