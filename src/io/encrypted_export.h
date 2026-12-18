#ifndef IO_ENCRYPTED_EXPORT_H
#define IO_ENCRYPTED_EXPORT_H

#include <stddef.h>
#include <stdint.h>

#define EXPORT_PATH_MAX 1024

typedef enum
{
    EXPORT_TOOL_NONE = 0,
    EXPORT_TOOL_AGE,
    EXPORT_TOOL_GPG
} export_tool_kind;

typedef struct
{
    export_tool_kind kind;
    char path[EXPORT_PATH_MAX];
} export_tool;

/*
 * Locate an encryption tool. age is preferred when available; otherwise gpg.
 * Only absolute PATH components are searched, so a relative directory in PATH
 * cannot cause a tool to be executed from the current directory.
 *
 * Returns 0 on success and fills tool, or -1 if neither tool was found.
 */
int export_tool_find(export_tool *tool);

/* Returns "age", "gpg", or "none". */
const char *export_tool_name(const export_tool *tool);

/*
 * Encrypt plaintext with the selected tool and write the encrypted output to
 * path using secure_write_file(). The tool prompts for its own passphrase via
 * the controlling terminal. Plaintext is supplied through a pipe, not a
 * temporary file or argv.
 *
 * Returns 0 on success, or a negative errno. -EEXIST means path already exists.
 */
int export_encrypt(const export_tool *tool, const char *path, const uint8_t *plaintext,
                   size_t plaintext_len);

#endif
