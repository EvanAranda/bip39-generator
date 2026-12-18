#include "io/secure_file.h"
#include "test_util.h"

#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

int test_secure_file(void)
{
    char dir[128];
    char path[256];
    char link_path[256];
    char fifo_path[256];
    uint8_t *data = NULL;
    size_t len = 0;
    struct stat st;
    int rc;

    TEST_ASSERT(test_make_tempdir(dir, sizeof(dir)) == 0);
    snprintf(path, sizeof(path), "%s/secret.txt", dir);
    snprintf(link_path, sizeof(link_path), "%s/link.txt", dir);
    snprintf(fifo_path, sizeof(fifo_path), "%s/fifo", dir);

    TEST_ASSERT(secure_write_file(path, "secret\n", 7) == 0);
    TEST_ASSERT(stat(path, &st) == 0);
    TEST_ASSERT((st.st_mode & 0777) == 0600);

    TEST_ASSERT(secure_read_file(path, &data, &len, 64) == 0);
    TEST_ASSERT(len == 7);
    TEST_ASSERT(memcmp(data, "secret\n", 7) == 0);
    free(data);
    data = NULL;

    rc = secure_write_file(path, "again\n", 6);
    TEST_ASSERT(rc == -EEXIST);

    TEST_ASSERT(symlink(path, link_path) == 0);
    TEST_ASSERT(secure_read_file(link_path, &data, &len, 64) != 0);
    TEST_ASSERT(secure_write_file(link_path, "x", 1) != 0);

    TEST_ASSERT(secure_read_file(path, &data, &len, 3) != 0);
    TEST_ASSERT(secure_read_file(dir, &data, &len, 64) != 0);

    TEST_ASSERT(mkfifo(fifo_path, 0600) == 0);
    TEST_ASSERT(secure_read_file(fifo_path, &data, &len, 64) != 0);
    TEST_ASSERT(unlink(fifo_path) == 0);

    test_cleanup_dir(dir);
    return 0;
}
