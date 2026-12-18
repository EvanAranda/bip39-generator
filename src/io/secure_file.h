#ifndef IO_SECURE_FILE_H
#define IO_SECURE_FILE_H

#include <stddef.h>
#include <stdint.h>

/*
 * Create a new file with mode 0600 and write data to it. Existing files
 * and symlinks are refused. Returns 0 on success or a negative errno.
 */
int secure_write_file(const char *path, const void *data, size_t len);

/*
 * Read a regular file into a newly allocated buffer. Refuses symlinks and
 * files larger than max_len. Returns 0 on success or a negative errno.
 * The caller must free *out and wipe it if it contains sensitive data.
 */
int secure_read_file(const char *path, uint8_t **out, size_t *out_len, size_t max_len);

#endif
