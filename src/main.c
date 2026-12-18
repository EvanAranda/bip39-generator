#include "app.h"
#include "bip39/wordlist.h"
#include "io/password.h"
#include "io/signals.h"

#include <locale.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/prctl.h>
#endif

#ifndef APP_VERSION
#define APP_VERSION "0.1.0"
#endif
#ifndef APP_GIT_COMMIT
#define APP_GIT_COMMIT "unknown"
#endif

static void print_usage(FILE *out)
{
    fprintf(out, "Usage: bip39-dice [--help] [--version]\n"
                 "\n"
                 "Run without arguments to start the interactive dice entropy menu.\n"
                 "The app reads dice values from stdin and writes prompts to stderr.\n"
                 "The mnemonic is written to stdout only when explicitly requested.\n");
}

int main(int argc, char **argv)
{
    struct rlimit core_limit;
    app_io io;

    if (argc == 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0))
    {
        print_usage(stdout);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--version") == 0)
    {
        printf("BIP39 Dice Seed Generator %s\n"
               "Build: %s\n"
               "Wordlist SHA-256: %s\n",
               APP_VERSION, APP_GIT_COMMIT, bip39_wordlist_sha256_hex);
        return 0;
    }
    if (argc != 1)
    {
        fprintf(stderr, "Unknown argument. Try --help.\n");
        return 2;
    }

    (void)setlocale(LC_ALL, "C");
    (void)umask((mode_t)0077);

    core_limit.rlim_cur = 0;
    core_limit.rlim_max = 0;
    (void)setrlimit(RLIMIT_CORE, &core_limit);

#if defined(__linux__)
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif

    signals_install();

    io.in = stdin;
    io.out = stdout;
    io.err = stderr;
    io.read_password = password_read_tty;
    io.password_ctx = NULL;
    io.kdf_params = NULL;
    io.allow_weak_kdf = 0;
    io.export_tool_override = NULL;

    return app_run(&io);
}
