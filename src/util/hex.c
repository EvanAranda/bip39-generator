#include "util/hex.h"

#include <stddef.h>

static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

int hex_encode(const uint8_t *data, size_t len, char *out, size_t out_cap)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    if (out == NULL)
    {
        return -1;
    }
    if (len > (SIZE_MAX - 1) / 2 || out_cap < len * 2 + 1)
    {
        return -1;
    }
    if (len > 0 && data == NULL)
    {
        return -1;
    }

    for (i = 0; i < len; i++)
    {
        out[i * 2] = digits[data[i] >> 4];
        out[i * 2 + 1] = digits[data[i] & 0x0f];
    }
    out[len * 2] = '\0';
    return 0;
}

int hex_decode(const char *hex, uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t len;
    size_t i;

    if (hex == NULL || out_len == NULL)
    {
        return -1;
    }
    len = 0;
    while (hex[len] != '\0')
    {
        len++;
    }
    if ((len & 1u) != 0 || len / 2 > out_cap)
    {
        return -1;
    }
    if (len > 0 && out == NULL)
    {
        return -1;
    }

    for (i = 0; i < len / 2; i++)
    {
        int hi = hex_value(hex[i * 2]);
        int lo = hex_value(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
        {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = len / 2;
    return 0;
}
