#ifndef CRYPTO_RANDOM_H
#define CRYPTO_RANDOM_H

#include <stddef.h>

/* Fill buf with cryptographically secure random bytes. Returns 0 or -1. */
int random_bytes(void *buf, size_t len);

#endif
