#ifndef SECURITY_BLOCKLIST_H
#define SECURITY_BLOCKLIST_H

#include <stddef.h>
#include <stdint.h>

/*
 * Returns 1 if the entropy or mnemonic matches a known weak/test-vector
 * value, or if the entropy is trivially degenerate. Returns 0 otherwise.
 */
int blocklist_check(const uint8_t *entropy, size_t entropy_len, const char *mnemonic);

#endif
