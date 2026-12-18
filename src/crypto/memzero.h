#ifndef CRYPTO_MEMZERO_H
#define CRYPTO_MEMZERO_H

#include <stddef.h>

/* Wipe memory in a way the compiler is not allowed to optimize away. */
void secure_zero(void *ptr, size_t len);

/* Best-effort memory locking. Returns 0 on success, -1 on failure. */
int secure_lock(void *ptr, size_t len);
void secure_unlock(void *ptr, size_t len);

#endif
