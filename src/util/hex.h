#ifndef UTIL_HEX_H
#define UTIL_HEX_H

#include <stddef.h>
#include <stdint.h>

/* Lowercase hex plus a terminating NUL. Returns 0 or -1 if too small. */
int hex_encode(const uint8_t *data, size_t len, char *out, size_t out_cap);

/* Decode a hex string. Returns 0 on success, -1 on invalid input. */
int hex_decode(const char *hex, uint8_t *out, size_t out_cap, size_t *out_len);

#endif
