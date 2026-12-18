#ifndef APP_H
#define APP_H

#include "io/encrypted_export.h"
#include "io/password.h"
#include "io/progress_file.h"

#include <stdio.h>

typedef struct
{
    FILE *in;
    FILE *out;
    FILE *err;
    password_read_fn read_password;
    void *password_ctx;
    /*
     * Optional KDF parameters for progress files. NULL uses the production
     * defaults. Tests use reduced parameters to keep the suite fast.
     */
    const progress_kdf_params *kdf_params;
    /*
     * Tests may allow reduced progress-file KDF parameters. Production leaves
     * this zero so a file with weaker parameters than the defaults is refused.
     */
    int allow_weak_kdf;
    /*
     * Tests may supply a fake or fixed encryption tool. Production leaves this
     * NULL and detects age, then gpg.
     */
    const export_tool *export_tool_override;
} app_io;

int app_run(const app_io *io);

#endif
