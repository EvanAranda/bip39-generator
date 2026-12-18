/*
 * Test-only helper for validation/crosscheck.py.
 *
 * Exposes the app's BIP39 conversion and validation code without changing the
 * normal interactive entrypoint. This binary is not installed.
 */
#include "bip39/bip39.h"
#include "crypto/memzero.h"
#include "util/hex.h"

#include <stdio.h>
#include <string.h>

static void print_usage(FILE *out)
{
    fprintf(out, "Usage: entropy_cli generate <hex-entropy>\n"
                 "       entropy_cli validate <mnemonic>\n"
                 "\n"
                 "Test-only helper for the live BIP39 oracle cross-check.\n"
                 "Only public test vectors or freshly generated test entropy should\n"
                 "be passed on the command line.\n");
}

static int run_generate(const char *hex)
{
    uint8_t entropy[32] = {0};
    char mnemonic[BIP39_MAX_MNEMONIC_LEN] = {0};
    size_t entropy_len = 0;
    int rc = 1;

    if (hex_decode(hex, entropy, sizeof(entropy), &entropy_len) != 0)
    {
        fprintf(stderr, "invalid hex entropy\n");
        goto out;
    }
    if (bip39_entropy_to_mnemonic(entropy, entropy_len, mnemonic, sizeof(mnemonic)) != 0)
    {
        fprintf(stderr, "invalid entropy length (expected 16 or 32 bytes)\n");
        goto out;
    }

    printf("%s\n", mnemonic);
    rc = 0;

out:
    secure_zero(entropy, sizeof(entropy));
    secure_zero(mnemonic, sizeof(mnemonic));
    return rc;
}

static int run_validate(const char *mnemonic)
{
    if (bip39_validate_mnemonic(mnemonic) != 0)
    {
        fprintf(stderr, "invalid mnemonic\n");
        return 1;
    }
    printf("valid\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0))
    {
        print_usage(stdout);
        return 0;
    }
    if (argc != 3)
    {
        print_usage(stderr);
        return 2;
    }
    if (strcmp(argv[1], "generate") == 0)
    {
        return run_generate(argv[2]);
    }
    if (strcmp(argv[1], "validate") == 0)
    {
        return run_validate(argv[2]);
    }

    print_usage(stderr);
    return 2;
}
