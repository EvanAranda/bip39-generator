#include "app.h"

#include "bip39/bip39.h"
#include "crypto/memzero.h"
#include "crypto/sha256.h"
#include "entropy/dice.h"
#include "entropy/quality.h"
#include "io/encrypted_export.h"
#include "io/input.h"
#include "io/secure_file.h"
#include "io/signals.h"
#include "security/blocklist.h"
#include "ui.h"
#include "util/hex.h"

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define APP_PASSWORD_MIN_LEN 12u
#define APP_PASSWORD_MAX_LEN 256u
#define APP_PATH_MAX 1024u

typedef enum
{
    FLOW_CONTINUE = 0,
    FLOW_EXIT = 1
} flow_result;

typedef enum
{
    COLLECT_OK = 0,
    COLLECT_PAUSED,
    COLLECT_QUIT,
    COLLECT_ERROR
} collect_result;

static void print_main_menu(FILE *err)
{
    fprintf(err, "\nMain menu\n"
                 "  1) Generate a new mnemonic from dice entropy\n"
                 "  2) Resume from an encrypted progress file\n"
                 "  3) How the dice method works\n"
                 "  4) Quit\n");
    fflush(err);
}

static void print_result_menu(FILE *err)
{
    fprintf(err, "\nOutput\n"
                 "  1) Write mnemonic to stdout\n"
                 "  2) Save mnemonic to a plaintext file\n"
                 "  3) Save entropy to a plaintext file\n"
                 "  4) Save encrypted backup (age or gpg)\n"
                 "  5) Quit\n");
    fflush(err);
}

static int password_is_all_space(const char *s)
{
    size_t i;
    for (i = 0; s[i] != '\0'; i++)
    {
        if (!isspace((unsigned char)s[i]))
        {
            return 0;
        }
    }
    return 1;
}

static int prompt_password(const app_io *io, const char *prompt, char *buf, size_t cap, int confirm,
                           size_t min_len)
{
    int attempt;

    secure_lock(buf, cap);
    for (attempt = 0; attempt < 3; attempt++)
    {
        size_t len;

        secure_zero(buf, cap);
        if (io->read_password(prompt, buf, cap, confirm, io->password_ctx) != 0)
        {
            fprintf(io->err, "Password entry failed.\n");
            return -1;
        }
        buf[cap - 1] = '\0';
        len = strlen(buf);
        if (len < min_len)
        {
            fprintf(io->err, "Password must be at least %zu characters.\n", min_len);
            continue;
        }
        if (password_is_all_space(buf))
        {
            fprintf(io->err, "Password cannot be only whitespace.\n");
            continue;
        }
        return 0;
    }
    fprintf(io->err, "Too many invalid password attempts.\n");
    return -1;
}

static int pause_save(const app_io *io, const dice_pool *pool)
{
    char password[APP_PASSWORD_MAX_LEN];
    char path[APP_PATH_MAX];
    uint8_t word_count;
    int attempt;
    int rc = -1;

    fprintf(io->err, "\nPause and save progress\n"
                     "The rounds collected so far will be encrypted and the app will exit.\n"
                     "This password is only for the progress file, not a BIP39 passphrase.\n");

    if (prompt_password(io, "Encryption password (required, min 12 characters): ", password,
                        sizeof(password), 1, APP_PASSWORD_MIN_LEN) != 0)
    {
        fprintf(io->err, "Progress was not saved.\n");
        goto out;
    }

    word_count = (uint8_t)dice_word_count_for_rounds(pool->total);
    for (attempt = 0; attempt < 3; attempt++)
    {
        progress_status st;
        if (ui_read_path(io->in, io->err, "Progress file path: ", path, sizeof(path)) != 0)
        {
            fprintf(io->err, "Progress was not saved.\n");
            goto out;
        }

        st = progress_save(path, pool, word_count, pool->total, password, io->kdf_params);
        if (st == PROGRESS_OK)
        {
            fprintf(io->err, "Wrote encrypted progress file with mode 0600.\n"
                             "Start the app again and choose Resume to continue.\n");
            rc = 0;
            goto out;
        }
        if (st == PROGRESS_ERR_EXISTS)
        {
            fprintf(io->err, "That file already exists. Choose another path or delete it first.\n");
            continue;
        }
        if (st == PROGRESS_ERR_IO)
        {
            fprintf(io->err, "Unable to write the progress file.\n");
            goto out;
        }
        if (st == PROGRESS_ERR_MEMORY)
        {
            fprintf(io->err, "Not enough memory to encrypt the progress file.\n");
            goto out;
        }
        fprintf(io->err, "Unable to encrypt the progress file.\n");
        goto out;
    }

    fprintf(io->err, "Progress was not saved.\n");

out:
    secure_zero(password, sizeof(password));
    secure_unlock(password, sizeof(password));
    return rc;
}

static collect_result collect_remaining(const app_io *io, dice_pool *pool)
{
    char line[256];
    uint8_t dice[DICE_PER_ROUND] = {0};
    collect_result result = COLLECT_ERROR;

    secure_lock(line, sizeof(line));
    secure_lock(dice, sizeof(dice));

    while (pool->count < pool->total)
    {
        input_status st;

        if (signals_should_stop())
        {
            fprintf(io->err, "\nInterrupted.\n");
            result = COLLECT_QUIT;
            goto out;
        }

        secure_zero(line, sizeof(line));
        secure_zero(dice, sizeof(dice));
        fprintf(io->err, "Round %u/%u > ", (unsigned int)pool->count + 1u,
                (unsigned int)pool->total);
        fflush(io->err);

        st = input_read_line(io->in, line, sizeof(line));
        if (st == INPUT_EOF)
        {
            fprintf(io->err, "\nInput closed. Progress was not saved automatically.\n");
            result = COLLECT_QUIT;
            goto out;
        }
        if (st == INPUT_TOO_LONG)
        {
            fprintf(io->err, "Input is too long. Enter five dice values.\n");
            continue;
        }
        if (st != INPUT_OK)
        {
            if (signals_should_stop())
            {
                fprintf(io->err, "\nInterrupted.\n");
                result = COLLECT_QUIT;
                goto out;
            }
            fprintf(io->err, "Unable to read input.\n");
            result = COLLECT_ERROR;
            goto out;
        }

        input_trim(line);
        if (line[0] == '\0')
        {
            continue;
        }
        if (strcmp(line, "p") == 0 || strcmp(line, "P") == 0)
        {
            if (pause_save(io, pool) == 0)
            {
                result = COLLECT_PAUSED;
                goto out;
            }
            continue;
        }
        if (strcmp(line, "q") == 0 || strcmp(line, "Q") == 0)
        {
            int confirm =
                ui_confirm(io->in, io->err, "Quit without saving? Progress will be lost.", 0);
            if (confirm == 1 || confirm < 0)
            {
                result = COLLECT_QUIT;
                goto out;
            }
            continue;
        }
        if (strcmp(line, "h") == 0 || strcmp(line, "H") == 0)
        {
            ui_help(io->err);
            continue;
        }
        if (input_parse_dice(line, dice) != 0)
        {
            fprintf(io->err, "Enter exactly five values from 1 to 6, or p/q/h.\n");
            continue;
        }
        if (dice_pool_add(pool, dice) != 0)
        {
            fprintf(io->err, "Unable to add this dice round.\n");
            result = COLLECT_ERROR;
            goto out;
        }
    }
    result = COLLECT_OK;

out:
    secure_zero(line, sizeof(line));
    secure_zero(dice, sizeof(dice));
    secure_unlock(line, sizeof(line));
    secure_unlock(dice, sizeof(dice));
    return result;
}

static void print_shell_quoted(FILE *err, const char *text)
{
    const unsigned char *p = (const unsigned char *)text;

    fputc('\'', err);
    while (*p != '\0')
    {
        if (*p == '\'')
        {
            fputs("'\\''", err);
        }
        else if (*p < 0x20u || *p == 0x7fu)
        {
            fputc('?', err);
        }
        else
        {
            fputc((int)*p, err);
        }
        p++;
    }
    fputc('\'', err);
}

static int build_backup_payload(char *out, size_t cap, uint8_t word_count, const uint8_t *entropy,
                                size_t entropy_len, const char *mnemonic)
{
    char hex[65];
    int written;

    if ((word_count == 12 && entropy_len != 16) || (word_count == 24 && entropy_len != 32) ||
        (word_count != 12 && word_count != 24))
    {
        return -1;
    }
    secure_lock(hex, sizeof(hex));
    if (hex_encode(entropy, entropy_len, hex, sizeof(hex)) != 0)
    {
        secure_zero(hex, sizeof(hex));
        secure_unlock(hex, sizeof(hex));
        return -1;
    }

    written = snprintf(out, cap,
                       "BIP39-DICE encrypted backup\n"
                       "version: 1\n"
                       "words: %u\n"
                       "mnemonic: %s\n"
                       "entropy: %s\n",
                       (unsigned int)word_count, mnemonic, hex);
    secure_zero(hex, sizeof(hex));
    secure_unlock(hex, sizeof(hex));
    return (written > 0 && (size_t)written < cap) ? 0 : -1;
}

static void print_decrypt_hint(FILE *err, const export_tool *tool, const char *path)
{
    const char *name = export_tool_name(tool);

    fprintf(err, "\nDecrypt with:\n  %s %s ", name,
            (tool->kind == EXPORT_TOOL_AGE) ? "-d" : "--decrypt");
    print_shell_quoted(err, path);
    fprintf(err, "\n\nView without creating a plaintext file:\n  %s %s ", name,
            (tool->kind == EXPORT_TOOL_AGE) ? "-d" : "--decrypt");
    print_shell_quoted(err, path);
    fprintf(err, " | less\n"
                 "The viewer and terminal scrollback can still expose the mnemonic.\n");
}

static flow_result result_menu(const app_io *io, const uint8_t *entropy, size_t entropy_len,
                               const char *mnemonic)
{
    for (;;)
    {
        int choice;

        if (signals_should_stop())
        {
            return FLOW_EXIT;
        }

        print_result_menu(io->err);
        if (ui_choice(io->in, io->err, "Select [1-5]: ", 1, 5, &choice) != 0)
        {
            return FLOW_EXIT;
        }

        if (choice == 1)
        {
            int confirm = ui_confirm(io->in, io->err,
                                     "Write the mnemonic to stdout? If stdout is a terminal, "
                                     "scrollback or logging may capture it.",
                                     0);
            if (confirm < 0)
            {
                return FLOW_EXIT;
            }
            if (confirm == 1)
            {
                if (ui_write_line(io->out, mnemonic) != 0)
                {
                    fprintf(io->err, "Unable to write the mnemonic to stdout.\n");
                }
                else
                {
                    fprintf(io->err, "Mnemonic written to stdout.\n");
                }
            }
        }
        else if (choice == 2)
        {
            char path[APP_PATH_MAX];
            char line[BIP39_MAX_MNEMONIC_LEN + 2];
            size_t len = strlen(mnemonic);
            int confirm;

            if (ui_read_path(io->in, io->err, "Mnemonic file path: ", path, sizeof(path)) != 0)
            {
                return FLOW_EXIT;
            }
            confirm = ui_confirm(io->in, io->err, "Save the mnemonic as a plaintext file?", 0);
            if (confirm < 0)
            {
                return FLOW_EXIT;
            }
            if (confirm != 1)
            {
                continue;
            }
            if (len + 2 > sizeof(line))
            {
                fprintf(io->err, "Mnemonic is too long to save.\n");
                continue;
            }
            secure_lock(line, sizeof(line));
            memcpy(line, mnemonic, len);
            line[len] = '\n';
            line[len + 1] = '\0';
            {
                int rc = secure_write_file(path, line, len + 1);
                if (rc == 0)
                {
                    fprintf(io->err, "Wrote mnemonic file with mode 0600.\n"
                                     "This file is plaintext and contains secret material.\n");
                }
                else if (rc == -EEXIST)
                {
                    fprintf(io->err, "That file already exists. Choose another path.\n");
                }
                else
                {
                    fprintf(io->err, "Unable to write the mnemonic file.\n");
                }
            }
            secure_zero(line, sizeof(line));
            secure_unlock(line, sizeof(line));
        }
        else if (choice == 3)
        {
            char path[APP_PATH_MAX];
            char hex[65];
            char line[67];
            size_t hex_len;
            int confirm;

            if (ui_read_path(io->in, io->err, "Entropy file path: ", path, sizeof(path)) != 0)
            {
                return FLOW_EXIT;
            }
            confirm = ui_confirm(io->in, io->err,
                                 "Save the final BIP39 entropy as a plaintext file? "
                                 "It can regenerate the mnemonic.",
                                 0);
            if (confirm < 0)
            {
                return FLOW_EXIT;
            }
            if (confirm != 1)
            {
                continue;
            }
            secure_lock(hex, sizeof(hex));
            secure_lock(line, sizeof(line));
            if (hex_encode(entropy, entropy_len, hex, sizeof(hex)) != 0)
            {
                fprintf(io->err, "Unable to encode entropy.\n");
                secure_unlock(hex, sizeof(hex));
                secure_unlock(line, sizeof(line));
                continue;
            }
            hex_len = entropy_len * 2;
            memcpy(line, hex, hex_len);
            line[hex_len] = '\n';
            line[hex_len + 1] = '\0';
            {
                int rc = secure_write_file(path, line, hex_len + 1);
                if (rc == 0)
                {
                    fprintf(io->err, "Wrote entropy file with mode 0600.\n"
                                     "This file is plaintext and can regenerate the mnemonic.\n");
                }
                else if (rc == -EEXIST)
                {
                    fprintf(io->err, "That file already exists. Choose another path.\n");
                }
                else
                {
                    fprintf(io->err, "Unable to write the entropy file.\n");
                }
            }
            secure_zero(hex, sizeof(hex));
            secure_zero(line, sizeof(line));
            secure_unlock(hex, sizeof(hex));
            secure_unlock(line, sizeof(line));
        }
        else if (choice == 4)
        {
            export_tool tool;
            char path[APP_PATH_MAX];
            char payload[512];
            uint8_t word_count;
            int rc;

            if (io->export_tool_override != NULL)
            {
                tool = *io->export_tool_override;
            }
            else if (export_tool_find(&tool) != 0)
            {
                fprintf(io->err, "Neither age nor gpg was found in PATH.\n"
                                 "Install age or gpg, or use the stdout/plaintext options.\n");
                continue;
            }

            fprintf(io->err, "Encrypted backup will use %s.\n", export_tool_name(&tool));
            if (ui_read_path(io->in, io->err, "Encrypted backup path: ", path, sizeof(path)) != 0)
            {
                return FLOW_EXIT;
            }

            word_count = (entropy_len == 16) ? 12 : 24;
            secure_lock(payload, sizeof(payload));
            if (build_backup_payload(payload, sizeof(payload), word_count, entropy, entropy_len,
                                     mnemonic) != 0)
            {
                fprintf(io->err, "Unable to build the encrypted backup payload.\n");
                secure_zero(payload, sizeof(payload));
                secure_unlock(payload, sizeof(payload));
                continue;
            }

            rc = export_encrypt(&tool, path, (const uint8_t *)payload, strlen(payload));
            secure_zero(payload, sizeof(payload));
            secure_unlock(payload, sizeof(payload));

            if (rc == 0)
            {
                fprintf(io->err, "Wrote encrypted backup with mode 0600.\n");
                print_decrypt_hint(io->err, &tool, path);
            }
            else if (rc == -EEXIST)
            {
                fprintf(io->err, "That file already exists. Choose another path.\n");
            }
            else
            {
                fprintf(io->err, "Unable to create the encrypted backup. "
                                 "The encryption tool failed or was cancelled.\n");
            }
        }
        else
        {
            return FLOW_EXIT;
        }
    }
}

static flow_result finish_generation(const app_io *io, const dice_pool *pool)
{
    quality_result quality;
    uint8_t entropy[32];
    uint8_t entropy_hash[SHA256_DIGEST_SIZE];
    char entropy_hash_hex[65];
    char mnemonic[BIP39_MAX_MNEMONIC_LEN];
    uint8_t word_count;
    size_t entropy_len = 0;
    flow_result result = FLOW_CONTINUE;

    word_count = (uint8_t)dice_word_count_for_rounds(pool->total);
    if (quality_check(pool, &quality) != 0)
    {
        fprintf(io->err, "Unable to check dice quality.\n");
        return FLOW_CONTINUE;
    }

    if (quality.level == QUALITY_FAIL)
    {
        fprintf(io->err, "\nQuality check failed: %s\n", quality.message);
        return FLOW_CONTINUE;
    }
    if (quality.level == QUALITY_WARN)
    {
        int confirm;
        fprintf(io->err, "\nWarning: %s\n", quality.message);
        confirm = ui_confirm(io->in, io->err, "Continue with this entropy?", 0);
        if (confirm < 0)
        {
            return FLOW_EXIT;
        }
        if (confirm != 1)
        {
            return FLOW_CONTINUE;
        }
    }
    else
    {
        fprintf(io->err, "\n%s\n", quality.message);
    }

    secure_lock(entropy, sizeof(entropy));
    secure_lock(mnemonic, sizeof(mnemonic));

    if (dice_pool_finalize(pool, word_count, entropy, &entropy_len) != 0)
    {
        fprintf(io->err, "Unable to derive entropy from the dice rounds.\n");
        goto out;
    }
    if (bip39_entropy_to_mnemonic(entropy, entropy_len, mnemonic, sizeof(mnemonic)) != 0)
    {
        fprintf(io->err, "Unable to generate the BIP39 mnemonic.\n");
        goto out;
    }
    if (bip39_validate_mnemonic(mnemonic) != 0)
    {
        fprintf(io->err, "Internal error: generated mnemonic did not validate.\n");
        goto out;
    }
    if (blocklist_check(entropy, entropy_len, mnemonic))
    {
        fprintf(io->err, "\nThis entropy matches a known weak or public test phrase.\n"
                         "It must not be used for real funds. Please generate again.\n");
        goto out;
    }

    sha256(entropy, entropy_len, entropy_hash);
    if (hex_encode(entropy_hash, sizeof(entropy_hash), entropy_hash_hex,
                   sizeof(entropy_hash_hex)) != 0)
    {
        fprintf(io->err, "Unable to format checksums.\n");
        goto out;
    }

    /*
     * Only a one-way fingerprint of the entropy is shown. The transcript hash
     * is the entropy extractor output and must never be displayed.
     */
    fprintf(io->err, "\nEntropy collection complete.\nEntropy SHA-256:   %s\n", entropy_hash_hex);

    result = result_menu(io, entropy, entropy_len, mnemonic);

out:
    secure_zero(entropy, sizeof(entropy));
    secure_zero(entropy_hash, sizeof(entropy_hash));
    secure_zero(entropy_hash_hex, sizeof(entropy_hash_hex));
    secure_zero(mnemonic, sizeof(mnemonic));
    secure_unlock(entropy, sizeof(entropy));
    secure_unlock(mnemonic, sizeof(mnemonic));
    return result;
}

static flow_result do_generate(const app_io *io)
{
    int choice;
    uint16_t total_rounds;
    dice_pool pool;
    collect_result collected;

    fprintf(io->err, "\nMnemonic length\n"
                     "  1) 12 words - 128-bit entropy, 16 dice rounds (80 dice)\n"
                     "  2) 24 words - 256-bit entropy, 32 dice rounds (160 dice)\n");
    if (ui_choice(io->in, io->err, "Select [1-2]: ", 1, 2, &choice) != 0)
    {
        return FLOW_EXIT;
    }
    total_rounds = (choice == 1) ? DICE_ROUNDS_12_WORDS : DICE_ROUNDS_24_WORDS;
    dice_pool_init(&pool, total_rounds);
    secure_lock(&pool, sizeof(pool));

    fprintf(io->err,
            "\nRoll five six-sided dice together. Give each die a fixed position (for example,\n"
            "left to right) and always enter the five results in that positional order.\n"
            "Do not sort the values; the order is part of the entropy.\n"
            "Example: 3 1 5 6 2\n"
            "During collection: p = pause/save, q = quit, h = help.\n\n");

    collected = collect_remaining(io, &pool);
    if (collected == COLLECT_OK)
    {
        flow_result result = finish_generation(io, &pool);
        secure_zero(&pool, sizeof(pool));
        secure_unlock(&pool, sizeof(pool));
        return result;
    }

    secure_zero(&pool, sizeof(pool));
    secure_unlock(&pool, sizeof(pool));
    return (collected == COLLECT_ERROR) ? FLOW_CONTINUE : FLOW_EXIT;
}

static flow_result do_resume(const app_io *io)
{
    char path[APP_PATH_MAX];
    char password[APP_PASSWORD_MAX_LEN];
    dice_pool pool;
    uint8_t word_count = 0;
    uint16_t total_rounds = 0;
    int attempt;
    int loaded = 0;
    flow_result result = FLOW_CONTINUE;

    if (ui_read_path(io->in, io->err, "Progress file path: ", path, sizeof(path)) != 0)
    {
        return FLOW_EXIT;
    }

    secure_lock(&pool, sizeof(pool));
    for (attempt = 0; attempt < 3; attempt++)
    {
        progress_status st;
        if (signals_should_stop())
        {
            result = FLOW_EXIT;
            goto out;
        }
        if (prompt_password(io, "Progress file password: ", password, sizeof(password), 0, 1) != 0)
        {
            if (signals_should_stop())
            {
                result = FLOW_EXIT;
            }
            goto out;
        }
        st = progress_load(path, password, &pool, &word_count, &total_rounds, io->allow_weak_kdf);
        if (st == PROGRESS_OK)
        {
            loaded = 1;
            break;
        }
        if (st == PROGRESS_ERR_AUTH)
        {
            fprintf(io->err, "Wrong password or corrupted progress file. Try again.\n");
            continue;
        }
        if (st == PROGRESS_ERR_FORMAT)
        {
            fprintf(io->err, "That is not a valid progress file.\n");
            goto out;
        }
        if (st == PROGRESS_ERR_WEAK_KDF)
        {
            fprintf(io->err, "That progress file uses weaker KDF parameters than this build "
                             "accepts.\n");
            goto out;
        }
        if (st == PROGRESS_ERR_MEMORY)
        {
            fprintf(io->err, "Not enough memory to load the progress file.\n");
            goto out;
        }
        if (st == PROGRESS_ERR_CRYPTO)
        {
            fprintf(io->err, "Unable to decrypt the progress file.\n");
            goto out;
        }
        fprintf(io->err, "Unable to read the progress file.\n");
        goto out;
    }

    if (!loaded)
    {
        fprintf(io->err, "Too many failed password attempts.\n");
        goto out;
    }
    if (signals_should_stop())
    {
        result = FLOW_EXIT;
        goto out;
    }

    secure_zero(password, sizeof(password));
    secure_unlock(password, sizeof(password));

    fprintf(io->err, "\nLoaded %u-word progress: %u of %u rounds complete.\n",
            (unsigned int)word_count, (unsigned int)pool.count, (unsigned int)total_rounds);

    {
        int confirm = ui_confirm(io->in, io->err, "Delete the encrypted progress file now?", 0);
        if (confirm == 1)
        {
            if (unlink(path) == 0)
            {
                fprintf(io->err, "Deleted the progress file.\n");
            }
            else
            {
                fprintf(io->err, "Unable to delete the progress file.\n");
            }
        }
        else if (confirm < 0)
        {
            if (signals_should_stop())
            {
                result = FLOW_EXIT;
            }
            goto out;
        }
    }

    {
        collect_result collected = collect_remaining(io, &pool);
        if (collected == COLLECT_OK)
        {
            result = finish_generation(io, &pool);
        }
        else if (collected == COLLECT_ERROR)
        {
            result = FLOW_CONTINUE;
        }
        else
        {
            result = FLOW_EXIT;
        }
    }

out:
    secure_zero(password, sizeof(password));
    secure_unlock(password, sizeof(password));
    secure_zero(&pool, sizeof(pool));
    secure_unlock(&pool, sizeof(pool));
    return result;
}

int app_run(const app_io *io)
{
    if (io == NULL || io->in == NULL || io->out == NULL || io->err == NULL ||
        io->read_password == NULL)
    {
        return 1;
    }

    ui_banner(io->err);

    for (;;)
    {
        int choice;

        if (signals_should_stop())
        {
            return 0;
        }

        print_main_menu(io->err);
        if (ui_choice(io->in, io->err, "Select [1-4]: ", 1, 4, &choice) != 0)
        {
            return 0;
        }

        if (choice == 1)
        {
            if (do_generate(io) == FLOW_EXIT)
            {
                return 0;
            }
        }
        else if (choice == 2)
        {
            if (do_resume(io) == FLOW_EXIT)
            {
                return 0;
            }
        }
        else if (choice == 3)
        {
            ui_help(io->err);
        }
        else
        {
            return 0;
        }
    }
}
