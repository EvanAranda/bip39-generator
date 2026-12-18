#ifndef IO_PASSWORD_H
#define IO_PASSWORD_H

#include <stddef.h>

typedef int (*password_read_fn)(const char *prompt, char *buf, size_t cap, int confirm, void *ctx);

/*
 * Read a password from the controlling terminal with echo disabled.
 * Returns 0 on success, -1 on error or cancellation. The caller must wipe
 * the buffer after use.
 */
int password_read_tty(const char *prompt, char *buf, size_t cap, int confirm, void *ctx);

#endif
