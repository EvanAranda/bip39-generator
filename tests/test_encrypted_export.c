#include "io/encrypted_export.h"
#include "test_util.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *tee_path(void)
{
    if (access("/usr/bin/tee", X_OK) == 0)
    {
        return "/usr/bin/tee";
    }
    return "/bin/tee";
}

int test_encrypted_export(void)
{
    char dir[128];
    char age_path[256];
    char gpg_path[256];
    char output_path[256];
    char fail_output[256];
    char empty_output[256];
    char missing_tool[256];
    const char *saved_path;
    char *saved_path_copy = NULL;
    const uint8_t payload[] = "synthetic mnemonic backup\n";
    const char *tee = tee_path();
    export_tool tool;
    uint8_t *file_data = NULL;
    size_t file_len = 0;
    struct stat st;

    TEST_ASSERT(access(tee, X_OK) == 0);
    TEST_ASSERT(access("/bin/true", X_OK) == 0);
    TEST_ASSERT(access("/bin/false", X_OK) == 0);

    TEST_ASSERT(test_make_tempdir(dir, sizeof(dir)) == 0);
    snprintf(age_path, sizeof(age_path), "%s/age", dir);
    snprintf(gpg_path, sizeof(gpg_path), "%s/gpg", dir);
    snprintf(output_path, sizeof(output_path), "%s/output.age", dir);
    snprintf(fail_output, sizeof(fail_output), "%s/fail.age", dir);
    snprintf(empty_output, sizeof(empty_output), "%s/empty.age", dir);
    snprintf(missing_tool, sizeof(missing_tool), "%s/missing-tool", dir);

    /* Tool discovery prefers age, then gpg. Symlinks avoid relying on tmp exec. */
    TEST_ASSERT(symlink(tee, age_path) == 0);
    TEST_ASSERT(symlink("/bin/true", gpg_path) == 0);
    saved_path = getenv("PATH");
    if (saved_path != NULL)
    {
        saved_path_copy = strdup(saved_path);
        TEST_ASSERT(saved_path_copy != NULL);
    }
    TEST_ASSERT(setenv("PATH", dir, 1) == 0);
    TEST_ASSERT(export_tool_find(&tool) == 0);
    TEST_ASSERT(tool.kind == EXPORT_TOOL_AGE);
    TEST_ASSERT(strcmp(export_tool_name(&tool), "age") == 0);
    TEST_ASSERT(unlink(age_path) == 0);
    TEST_ASSERT(export_tool_find(&tool) == 0);
    TEST_ASSERT(tool.kind == EXPORT_TOOL_GPG);
    TEST_ASSERT(strcmp(export_tool_name(&tool), "gpg") == 0);
    TEST_ASSERT(unlink(gpg_path) == 0);
    TEST_ASSERT(export_tool_find(&tool) != 0);
    if (saved_path_copy != NULL)
    {
        TEST_ASSERT(setenv("PATH", saved_path_copy, 1) == 0);
    }
    else
    {
        (void)unsetenv("PATH");
    }
    free(saved_path_copy);
    saved_path_copy = NULL;

    /* A real executable receives the payload on stdin and writes stdout. */
    memset(&tool, 0, sizeof(tool));
    tool.kind = EXPORT_TOOL_AGE;
    snprintf(tool.path, sizeof(tool.path), "%s", tee);
    TEST_ASSERT(export_encrypt(&tool, output_path, payload, sizeof(payload) - 1) == 0);
    TEST_ASSERT(stat(output_path, &st) == 0);
    TEST_ASSERT((st.st_mode & 0777) == 0600);
    TEST_ASSERT(test_read_file(output_path, &file_data, &file_len) == 0);
    TEST_ASSERT(file_len == sizeof(payload) - 1);
    TEST_ASSERT(memcmp(file_data, payload, file_len) == 0);
    free(file_data);
    file_data = NULL;

    /* Existing output is refused. */
    TEST_ASSERT(export_encrypt(&tool, output_path, payload, sizeof(payload) - 1) == -EEXIST);

    /* A failing tool produces no file. */
    tool.kind = EXPORT_TOOL_GPG;
    snprintf(tool.path, sizeof(tool.path), "/bin/false");
    TEST_ASSERT(export_encrypt(&tool, fail_output, payload, sizeof(payload) - 1) != 0);
    TEST_ASSERT(access(fail_output, F_OK) != 0);

    /* Successful exit with empty output is treated as failure. */
    tool.kind = EXPORT_TOOL_AGE;
    snprintf(tool.path, sizeof(tool.path), "/bin/true");
    TEST_ASSERT(export_encrypt(&tool, empty_output, payload, sizeof(payload) - 1) != 0);
    TEST_ASSERT(access(empty_output, F_OK) != 0);

    /* Missing tool and invalid arguments fail closed. */
    tool.kind = EXPORT_TOOL_AGE;
    snprintf(tool.path, sizeof(tool.path), "%s", missing_tool);
    TEST_ASSERT(export_encrypt(&tool, fail_output, payload, sizeof(payload) - 1) != 0);
    TEST_ASSERT(export_encrypt(NULL, fail_output, payload, sizeof(payload) - 1) != 0);
    TEST_ASSERT(export_encrypt(&tool, fail_output, NULL, 1) != 0);

    test_cleanup_dir(dir);
    return 0;
}
