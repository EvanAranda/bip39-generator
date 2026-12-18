#include "app.h"
#include "bip39/bip39.h"
#include "entropy/dice.h"
#include "io/progress_file.h"
#include "test_util.h"
#include "util/hex.h"

#include <stdarg.h>
#include <sys/stat.h>
#include <unistd.h>

static const uint8_t test_rounds[16][5] = {
    {1, 2, 3, 4, 5}, {6, 1, 2, 3, 4}, {5, 6, 1, 2, 3}, {4, 5, 6, 1, 2},
    {3, 4, 5, 6, 1}, {2, 3, 4, 5, 6}, {1, 1, 2, 2, 3}, {3, 4, 4, 5, 5},
    {6, 6, 1, 1, 2}, {2, 3, 3, 4, 4}, {5, 5, 6, 6, 1}, {1, 2, 2, 3, 3},
    {4, 4, 5, 5, 6}, {6, 1, 1, 2, 2}, {3, 3, 4, 4, 5}, {5, 6, 6, 1, 1}};

static const char expected_mnemonic[] =
    "acoustic panel stereo ripple clinic mistake expand crane winner "
    "mind magnet script";
static const char expected_mnemonic_line[] =
    "acoustic panel stereo ripple clinic mistake expand crane winner "
    "mind magnet script\n";

typedef struct
{
    char data[8192];
    size_t len;
} script_buf;

typedef struct
{
    const char *const *passwords;
    size_t count;
    size_t index;
} fake_pw_ctx;

static void script_add(script_buf *s, const char *fmt, ...)
{
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(s->data + s->len, sizeof(s->data) - s->len, fmt, ap);
    va_end(ap);
    if (n > 0)
    {
        s->len += (size_t)n;
        if (s->len >= sizeof(s->data))
        {
            s->len = sizeof(s->data) - 1;
        }
    }
}

static void script_add_rounds(script_buf *s, const uint8_t rounds[][5], size_t count)
{
    size_t i;
    for (i = 0; i < count; i++)
    {
        script_add(s, "%u %u %u %u %u\n", (unsigned int)rounds[i][0], (unsigned int)rounds[i][1],
                   (unsigned int)rounds[i][2], (unsigned int)rounds[i][3],
                   (unsigned int)rounds[i][4]);
    }
}

static int fake_password(const char *prompt, char *buf, size_t cap, int confirm, void *ctx)
{
    fake_pw_ctx *p = (fake_pw_ctx *)ctx;
    const char *password;

    (void)prompt;
    (void)confirm;
    if (p == NULL || p->count == 0)
    {
        return -1;
    }
    password = p->passwords[p->index < p->count ? p->index : p->count - 1];
    p->index++;
    if (strlen(password) + 1 > cap)
    {
        return -1;
    }
    strcpy(buf, password);
    return 0;
}

static int read_stream(FILE *f, char **out, size_t *out_len)
{
    long size;
    char *buf;

    if (fflush(f) != 0 || fseek(f, 0, SEEK_END) != 0)
    {
        return -1;
    }
    size = ftell(f);
    if (size < 0 || fseek(f, 0, SEEK_SET) != 0)
    {
        return -1;
    }
    buf = (char *)malloc((size_t)size + 1);
    if (buf == NULL)
    {
        return -1;
    }
    if (size > 0 && fread(buf, 1, (size_t)size, f) != (size_t)size)
    {
        free(buf);
        return -1;
    }
    buf[size] = '\0';
    *out = buf;
    *out_len = (size_t)size;
    return 0;
}

static int run_script(const char *script, const char *const *passwords, size_t password_count,
                      const progress_kdf_params *params, const export_tool *export_tool_override,
                      char **out, size_t *out_len, char **err_out, size_t *err_len)
{
    FILE *in = tmpfile();
    FILE *out_file = tmpfile();
    FILE *err_file = tmpfile();
    fake_pw_ctx pw;
    app_io io;
    int rc;

    if (in == NULL || out_file == NULL || err_file == NULL)
    {
        if (in != NULL)
            fclose(in);
        if (out_file != NULL)
            fclose(out_file);
        if (err_file != NULL)
            fclose(err_file);
        return -1;
    }

    fputs(script, in);
    rewind(in);

    pw.passwords = passwords;
    pw.count = password_count;
    pw.index = 0;

    io.in = in;
    io.out = out_file;
    io.err = err_file;
    io.read_password = fake_password;
    io.password_ctx = &pw;
    io.kdf_params = params;
    io.allow_weak_kdf = 1;
    io.export_tool_override = export_tool_override;

    rc = app_run(&io);

    if (read_stream(out_file, out, out_len) != 0 || read_stream(err_file, err_out, err_len) != 0)
    {
        rc = -1;
    }

    fclose(in);
    fclose(out_file);
    fclose(err_file);
    return rc;
}

static void strip_newline(char *s)
{
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r'))
    {
        s[--len] = '\0';
    }
}

static int assert_no_secret_leak(const char *err, size_t rounds_count, uint8_t word_count,
                                 const char *mnemonic)
{
    dice_pool pool;
    uint8_t entropy[32];
    char entropy_hex[65];
    size_t entropy_len = 0;
    size_t i;

    dice_pool_init(&pool, (uint16_t)rounds_count);
    for (i = 0; i < rounds_count; i++)
    {
        if (dice_pool_add(&pool, test_rounds[i % 16]) != 0)
        {
            return -1;
        }
    }
    if (dice_pool_finalize(&pool, word_count, entropy, &entropy_len) != 0)
    {
        return -1;
    }
    if (hex_encode(entropy, entropy_len, entropy_hex, sizeof(entropy_hex)) != 0)
    {
        return -1;
    }
    if (strstr(err, entropy_hex) != NULL || strstr(err, mnemonic) != NULL ||
        strstr(err, "Transcript SHA-256") != NULL ||
        strstr(err, "Partial transcript SHA-256") != NULL)
    {
        return -1;
    }
    return 0;
}

int test_app(void)
{
    const progress_kdf_params test_params = {14, 8, 1};
    const char *password = "correct horse battery staple";
    const char *passwords[] = {password};
    const char *wrong_then_right[] = {"wrong password", password};
    const char *short_then_right[] = {"short", password};
    char dir[128];
    char progress_path[256];
    char entropy_path[256];
    char mnemonic_path[256];
    char encrypted_path[256];
    export_tool fake_tool;
    char *out = NULL;
    char *err = NULL;
    size_t out_len = 0;
    size_t err_len = 0;
    script_buf script;
    struct stat st;

    TEST_ASSERT(test_make_tempdir(dir, sizeof(dir)) == 0);
    snprintf(progress_path, sizeof(progress_path), "%s/progress.bin", dir);
    snprintf(entropy_path, sizeof(entropy_path), "%s/entropy.txt", dir);
    snprintf(mnemonic_path, sizeof(mnemonic_path), "%s/mnemonic.txt", dir);
    snprintf(encrypted_path, sizeof(encrypted_path), "%s/backup.age", dir);
    memset(&fake_tool, 0, sizeof(fake_tool));
    fake_tool.kind = EXPORT_TOOL_AGE;
    snprintf(fake_tool.path, sizeof(fake_tool.path), "%s",
             access("/usr/bin/tee", X_OK) == 0 ? "/usr/bin/tee" : "/bin/tee");
    TEST_ASSERT(access(fake_tool.path, X_OK) == 0);

    /* 12-word generation, print to stdout, quit. */
    memset(&script, 0, sizeof(script));
    script_add(&script, "1\n1\n");
    script_add_rounds(&script, test_rounds, 16);
    script_add(&script, "1\ny\n5\n");
    TEST_ASSERT(run_script(script.data, passwords, 1, &test_params, NULL, &out, &out_len, &err,
                           &err_len) == 0);
    TEST_ASSERT(strcmp(out, expected_mnemonic_line) == 0);
    TEST_ASSERT(assert_no_secret_leak(err, 16, 12, expected_mnemonic) == 0);
    free(out);
    free(err);
    out = NULL;
    err = NULL;

    /* 12-word generation, quit without printing: stderr must stay clean. */
    memset(&script, 0, sizeof(script));
    script_add(&script, "1\n1\n");
    script_add_rounds(&script, test_rounds, 16);
    script_add(&script, "5\n");
    TEST_ASSERT(run_script(script.data, passwords, 1, &test_params, NULL, &out, &out_len, &err,
                           &err_len) == 0);
    TEST_ASSERT(out_len == 0);
    TEST_ASSERT(assert_no_secret_leak(err, 16, 12, expected_mnemonic) == 0);
    free(out);
    free(err);
    out = NULL;
    err = NULL;

    /* 12-word generation, save mnemonic file. */
    memset(&script, 0, sizeof(script));
    script_add(&script, "1\n1\n");
    script_add_rounds(&script, test_rounds, 16);
    script_add(&script, "2\n%s\ny\n5\n", mnemonic_path);
    TEST_ASSERT(run_script(script.data, passwords, 1, &test_params, NULL, &out, &out_len, &err,
                           &err_len) == 0);
    {
        uint8_t *file_data = NULL;
        size_t file_len = 0;
        TEST_ASSERT(test_read_file(mnemonic_path, &file_data, &file_len) == 0);
        TEST_ASSERT(file_len == strlen(expected_mnemonic_line));
        TEST_ASSERT(memcmp(file_data, expected_mnemonic_line, file_len) == 0);
        TEST_ASSERT(stat(mnemonic_path, &st) == 0);
        TEST_ASSERT((st.st_mode & 0777) == 0600);
        free(file_data);
    }
    TEST_ASSERT(assert_no_secret_leak(err, 16, 12, expected_mnemonic) == 0);
    free(out);
    free(err);
    out = NULL;
    err = NULL;

    /* 12-word generation, encrypted backup through a fake age-compatible tool. */
    memset(&script, 0, sizeof(script));
    script_add(&script, "1\n1\n");
    script_add_rounds(&script, test_rounds, 16);
    script_add(&script, "4\n%s\n5\n", encrypted_path);
    TEST_ASSERT(run_script(script.data, passwords, 1, &test_params, &fake_tool, &out, &out_len,
                           &err, &err_len) == 0);
    TEST_ASSERT(out_len == 0);
    {
        uint8_t *file_data = NULL;
        size_t file_len = 0;
        const char *prefix = "BIP39-DICE encrypted backup\n";
        char *text;

        TEST_ASSERT(test_read_file(encrypted_path, &file_data, &file_len) == 0);
        TEST_ASSERT(file_len > strlen(prefix));
        TEST_ASSERT(memcmp(file_data, prefix, strlen(prefix)) == 0);
        text = (char *)malloc(file_len + 1);
        TEST_ASSERT(text != NULL);
        memcpy(text, file_data, file_len);
        text[file_len] = '\0';
        TEST_ASSERT(strstr(text, expected_mnemonic) != NULL);
        free(text);
        free(file_data);
    }
    TEST_ASSERT(stat(encrypted_path, &st) == 0);
    TEST_ASSERT((st.st_mode & 0777) == 0600);
    TEST_ASSERT(strstr(err, "age -d") != NULL);
    TEST_ASSERT(strstr(err, "| less") != NULL);
    TEST_ASSERT(assert_no_secret_leak(err, 16, 12, expected_mnemonic) == 0);
    free(out);
    free(err);
    out = NULL;
    err = NULL;

    /* 24-word generation, save entropy file, print mnemonic. */
    memset(&script, 0, sizeof(script));
    script_add(&script, "1\n2\n");
    script_add_rounds(&script, test_rounds, 16);
    script_add_rounds(&script, test_rounds, 16);
    script_add(&script, "3\n%s\ny\n1\ny\n5\n", entropy_path);
    TEST_ASSERT(run_script(script.data, passwords, 1, &test_params, NULL, &out, &out_len, &err,
                           &err_len) == 0);
    {
        char mnemonic[BIP39_MAX_MNEMONIC_LEN];
        uint8_t entropy[32];
        size_t entropy_len = 0;
        uint8_t *file_data = NULL;
        size_t file_len = 0;

        TEST_ASSERT(out_len > 0);
        snprintf(mnemonic, sizeof(mnemonic), "%s", out);
        strip_newline(mnemonic);
        TEST_ASSERT(bip39_validate_mnemonic(mnemonic) == 0);
        TEST_ASSERT(assert_no_secret_leak(err, 32, 24, mnemonic) == 0);

        TEST_ASSERT(test_read_file(entropy_path, &file_data, &file_len) == 0);
        TEST_ASSERT(file_len == 65);
        TEST_ASSERT(file_data[64] == '\n');
        file_data[64] = '\0';
        TEST_ASSERT(hex_decode((char *)file_data, entropy, sizeof(entropy), &entropy_len) == 0);
        TEST_ASSERT(entropy_len == 32);
        {
            char regenerated[BIP39_MAX_MNEMONIC_LEN];
            TEST_ASSERT(bip39_entropy_to_mnemonic(entropy, entropy_len, regenerated,
                                                  sizeof(regenerated)) == 0);
            TEST_ASSERT(strcmp(regenerated, mnemonic) == 0);
        }
        TEST_ASSERT(stat(entropy_path, &st) == 0);
        TEST_ASSERT((st.st_mode & 0777) == 0600);
        free(file_data);
    }
    free(out);
    free(err);
    out = NULL;
    err = NULL;

    /* Pause after four rounds. */
    memset(&script, 0, sizeof(script));
    script_add(&script, "1\n1\n");
    script_add_rounds(&script, test_rounds, 4);
    script_add(&script, "p\n%s\n", progress_path);
    TEST_ASSERT(run_script(script.data, passwords, 1, &test_params, NULL, &out, &out_len, &err,
                           &err_len) == 0);
    TEST_ASSERT(stat(progress_path, &st) == 0);
    TEST_ASSERT((st.st_mode & 0777) == 0600);
    free(out);
    free(err);
    out = NULL;
    err = NULL;

    /* Resume, keep the progress file, and finish. */
    memset(&script, 0, sizeof(script));
    script_add(&script, "2\n%s\nn\n", progress_path);
    script_add_rounds(&script, test_rounds + 4, 12);
    script_add(&script, "1\ny\n5\n");
    TEST_ASSERT(run_script(script.data, passwords, 1, &test_params, NULL, &out, &out_len, &err,
                           &err_len) == 0);
    TEST_ASSERT(strcmp(out, expected_mnemonic_line) == 0);
    TEST_ASSERT(access(progress_path, F_OK) == 0);
    TEST_ASSERT(assert_no_secret_leak(err, 16, 12, expected_mnemonic) == 0);
    free(out);
    free(err);
    out = NULL;
    err = NULL;

    /* Resume with a wrong password first, then delete the progress file. */
    memset(&script, 0, sizeof(script));
    script_add(&script, "2\n%s\ny\n", progress_path);
    script_add_rounds(&script, test_rounds + 4, 12);
    script_add(&script, "1\ny\n5\n");
    TEST_ASSERT(run_script(script.data, wrong_then_right, 2, &test_params, NULL, &out, &out_len,
                           &err, &err_len) == 0);
    TEST_ASSERT(strcmp(out, expected_mnemonic_line) == 0);
    TEST_ASSERT(access(progress_path, F_OK) != 0);
    TEST_ASSERT(assert_no_secret_leak(err, 16, 12, expected_mnemonic) == 0);
    free(out);
    free(err);
    out = NULL;
    err = NULL;

    /* Short password is rejected, then a valid password is accepted. */
    memset(&script, 0, sizeof(script));
    script_add(&script, "1\n1\n");
    script_add_rounds(&script, test_rounds, 4);
    script_add(&script, "p\n%s\n", progress_path);
    TEST_ASSERT(run_script(script.data, short_then_right, 2, &test_params, NULL, &out, &out_len,
                           &err, &err_len) == 0);
    TEST_ASSERT(access(progress_path, F_OK) == 0);
    free(out);
    free(err);
    out = NULL;
    err = NULL;

    /* Invalid dice input is rejected; quit from the result menu. */
    memset(&script, 0, sizeof(script));
    script_add(&script, "1\n1\nbad\n1 2 3\n");
    script_add_rounds(&script, test_rounds, 16);
    script_add(&script, "5\n");
    TEST_ASSERT(run_script(script.data, passwords, 1, &test_params, NULL, &out, &out_len, &err,
                           &err_len) == 0);
    TEST_ASSERT(out_len == 0);
    TEST_ASSERT(assert_no_secret_leak(err, 16, 12, expected_mnemonic) == 0);
    free(out);
    free(err);
    out = NULL;
    err = NULL;

    /* Quit without saving during collection. */
    memset(&script, 0, sizeof(script));
    script_add(&script, "1\n1\nq\ny\n");
    TEST_ASSERT(run_script(script.data, passwords, 1, &test_params, NULL, &out, &out_len, &err,
                           &err_len) == 0);
    TEST_ASSERT(out_len == 0);
    free(out);
    free(err);

    test_cleanup_dir(dir);
    return 0;
}
