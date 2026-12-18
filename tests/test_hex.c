#include "test_util.h"
#include "util/hex.h"

#include <string.h>

int test_hex(void)
{
    uint8_t data[3] = {0x00, 0x0f, 0xff};
    uint8_t decoded[3];
    size_t decoded_len = 0;
    char out[7];

    TEST_ASSERT(hex_encode(data, sizeof(data), out, sizeof(out)) == 0);
    TEST_ASSERT(strcmp(out, "000fff") == 0);
    TEST_ASSERT(hex_decode(out, decoded, sizeof(decoded), &decoded_len) == 0);
    TEST_ASSERT(decoded_len == 3);
    TEST_ASSERT(memcmp(data, decoded, sizeof(data)) == 0);

    TEST_ASSERT(hex_encode(data, sizeof(data), out, 6) != 0);
    TEST_ASSERT(hex_encode(NULL, 0, NULL, 0) != 0);
    TEST_ASSERT(hex_encode(data, sizeof(data), NULL, sizeof(out)) != 0);
    TEST_ASSERT(hex_decode("0", decoded, sizeof(decoded), &decoded_len) != 0);
    TEST_ASSERT(hex_decode("00xz", decoded, sizeof(decoded), &decoded_len) != 0);
    TEST_ASSERT(hex_decode("000fff", decoded, 2, &decoded_len) != 0);
    TEST_ASSERT(hex_decode("000fff", NULL, sizeof(decoded), &decoded_len) != 0);

    return 0;
}
