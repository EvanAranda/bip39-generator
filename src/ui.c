#include "ui.h"

#include "bip39/wordlist.h"
#include "io/input.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#ifndef APP_VERSION
#define APP_VERSION "0.1.0"
#endif
#ifndef APP_GIT_COMMIT
#define APP_GIT_COMMIT "unknown"
#endif

void ui_banner(FILE *err)
{
    fprintf(
        err,
        "BIP39 Dice Seed Generator %s\n"
        "Build: %s\n"
        "BIP39 wordlist SHA-256: %s\n"
        "This tool handles secret material. Use a trusted, offline machine.\n"
        "Dice values are secret too: terminal echo, scrollback, and logging can capture them.\n\n",
        APP_VERSION, APP_GIT_COMMIT, bip39_wordlist_sha256_hex);
    fflush(err);
}

void ui_help(FILE *err)
{
    fprintf(err, "HOW THE DICE METHOD WORKS\n"
                 "\n"
                 "Roll five ordinary six-sided dice together. Give each die a fixed position\n"
                 "(for example, left to right) before rolling, then enter the five results in\n"
                 "that positional order, for example: 3 1 5 6 2\n"
                 "\n"
                 "Do not sort the values. Order is part of the entropy: an ordered five-dice\n"
                 "round has about 12.9 bits of raw entropy, while a sorted round has only\n"
                 "about 8.0 bits. Use the same positional convention for every round.\n"
                 "\n"
                 "The app asks for 16 rounds (80 dice) for a 12-word mnemonic and\n"
                 "32 rounds (160 dice) for a 24-word mnemonic.\n"
                 "\n"
                 "During collection you can enter:\n"
                 "  p  pause, save encrypted progress, and exit\n"
                 "  q  quit without saving\n"
                 "  h  show this help\n"
                 "\n"
                 "The progress file is encrypted with a password you choose. The\n"
                 "password must be at least 12 characters. It is only for the progress\n"
                 "file; it is not a BIP39 passphrase and does not change the mnemonic.\n"
                 "If you forget it, the progress file cannot be recovered.\n"
                 "\n"
                 "When entropy collection is complete you can:\n"
                 "  1) write the mnemonic to stdout\n"
                 "  2) save the mnemonic to a plaintext file\n"
                 "  3) save the final BIP39 entropy to a plaintext file\n"
                 "  4) save an age- or gpg-encrypted backup\n"
                 "  5) quit\n"
                 "\n"
                 "The encrypted backup contains the mnemonic and entropy. The app uses\n"
                 "age when available, otherwise gpg; the tool prompts for a passphrase.\n"
                 "It prints the exact decrypt command after writing the file.\n"
                 "\n"
                 "SECURITY NOTES\n"
                 "  - Prefer a trusted, offline machine and a terminal with logging off.\n"
                 "  - Dice values and mnemonics are both secret. Terminal echo, scrollback,\n"
                 "    tmux/screen logs, and shell redirection can capture them.\n"
                 "  - Files written by options 2 and 3 are not encrypted. The app warns\n"
                 "    before writing them. Option 4 uses a standard age or gpg format.\n"
                 "  - No wallet passphrase is created or stored by this app.\n"
                 "\n");
    fflush(err);
}

int ui_choice(FILE *in, FILE *err, const char *prompt, int min, int max, int *out)
{
    char line[128];

    for (;;)
    {
        input_status st;
        int value;

        fprintf(err, "%s", prompt);
        fflush(err);
        st = input_read_line(in, line, sizeof(line));
        if (st == INPUT_EOF)
        {
            return -1;
        }
        if (st == INPUT_TOO_LONG)
        {
            fprintf(err, "Input is too long. Please try again.\n");
            continue;
        }
        if (st != INPUT_OK)
        {
            fprintf(err, "Unable to read input.\n");
            return -1;
        }
        input_trim(line);
        if (line[0] == '\0')
        {
            continue;
        }
        if (input_parse_int(line, &value) == 0 && value >= min && value <= max)
        {
            *out = value;
            return 0;
        }
        fprintf(err, "Please enter a number from %d to %d.\n", min, max);
    }
}

int ui_confirm(FILE *in, FILE *err, const char *prompt, int default_yes)
{
    char line[128];

    for (;;)
    {
        input_status st;

        fprintf(err, "%s [%s] ", prompt, default_yes ? "Y/n" : "y/N");
        fflush(err);
        st = input_read_line(in, line, sizeof(line));
        if (st == INPUT_EOF)
        {
            return -1;
        }
        if (st == INPUT_TOO_LONG)
        {
            fprintf(err, "Input is too long. Please try again.\n");
            continue;
        }
        if (st != INPUT_OK)
        {
            return -1;
        }
        input_trim(line);
        if (line[0] == '\0')
        {
            return default_yes;
        }
        if (strcmp(line, "y") == 0 || strcmp(line, "Y") == 0 || strcmp(line, "yes") == 0 ||
            strcmp(line, "YES") == 0)
        {
            return 1;
        }
        if (strcmp(line, "n") == 0 || strcmp(line, "N") == 0 || strcmp(line, "no") == 0 ||
            strcmp(line, "NO") == 0)
        {
            return 0;
        }
        fprintf(err, "Please answer yes or no.\n");
    }
}

int ui_read_path(FILE *in, FILE *err, const char *prompt, char *buf, size_t cap)
{
    for (;;)
    {
        input_status st;

        fprintf(err, "%s", prompt);
        fflush(err);
        st = input_read_line(in, buf, cap);
        if (st == INPUT_EOF)
        {
            return -1;
        }
        if (st == INPUT_TOO_LONG)
        {
            fprintf(err, "Path is too long. Please try again.\n");
            continue;
        }
        if (st != INPUT_OK)
        {
            return -1;
        }
        input_trim(buf);
        if (buf[0] == '\0')
        {
            fprintf(err, "A path is required.\n");
            continue;
        }
        {
            size_t i;
            int bad = 0;

            for (i = 0; buf[i] != '\0'; i++)
            {
                unsigned char c = (unsigned char)buf[i];
                if (c < 0x20u || c == 0x7fu)
                {
                    bad = 1;
                    break;
                }
            }
            if (bad)
            {
                fprintf(err, "Path contains unsupported control characters.\n");
                continue;
            }
        }
        return 0;
    }
}

int ui_write_line(FILE *out, const char *text)
{
    int fd;
    size_t len;

    if (out == NULL || text == NULL)
    {
        return -1;
    }
    len = strlen(text);
    fd = fileno(out);
    if (fd >= 0)
    {
        size_t offset = 0;

        while (offset < len)
        {
            ssize_t n = write(fd, text + offset, len - offset);
            if (n < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                return -1;
            }
            if (n == 0)
            {
                return -1;
            }
            offset += (size_t)n;
        }
        if (write(fd, "\n", 1) != 1)
        {
            return -1;
        }
        return 0;
    }

    if (fwrite(text, 1, len, out) != len || fputc('\n', out) == EOF)
    {
        return -1;
    }
    return fflush(out) == 0 ? 0 : -1;
}
