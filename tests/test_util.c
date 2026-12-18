#include "test_util.h"

#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

int test_make_tempdir(char *buf, size_t cap)
{
    const char *base = getenv("TMPDIR");
    char tmp[128];
    int n;

    if (base == NULL || base[0] == '\0')
    {
        base = (access("/tmp/opencode", W_OK) == 0) ? "/tmp/opencode" : "/tmp";
    }
    n = snprintf(tmp, sizeof(tmp), "%s/bip39-test-XXXXXX", base);
    if (n < 0 || (size_t)n >= sizeof(tmp) || (size_t)n + 1 > cap)
    {
        return -1;
    }
    if (mkdtemp(tmp) == NULL)
    {
        return -1;
    }
    strcpy(buf, tmp);
    return 0;
}

void test_cleanup_dir(const char *dir)
{
    DIR *d;
    struct dirent *entry;

    d = opendir(dir);
    if (d != NULL)
    {
        while ((entry = readdir(d)) != NULL)
        {
            char path[1024];
            if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            {
                continue;
            }
            snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name);
            (void)unlink(path);
        }
        closedir(d);
    }
    (void)rmdir(dir);
}

int test_write_file(const char *path, const void *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL)
    {
        return -1;
    }
    if (len > 0 && fwrite(data, 1, len, f) != len)
    {
        fclose(f);
        return -1;
    }
    return fclose(f) == 0 ? 0 : -1;
}

int test_read_file(const char *path, uint8_t **out, size_t *out_len)
{
    FILE *f;
    long size;
    uint8_t *buf;

    f = fopen(path, "rb");
    if (f == NULL)
    {
        return -1;
    }
    if (fseek(f, 0, SEEK_END) != 0)
    {
        fclose(f);
        return -1;
    }
    size = ftell(f);
    if (size < 0 || fseek(f, 0, SEEK_SET) != 0)
    {
        fclose(f);
        return -1;
    }
    buf = (uint8_t *)malloc((size_t)size == 0 ? 1 : (size_t)size);
    if (buf == NULL)
    {
        fclose(f);
        return -1;
    }
    if (size > 0 && fread(buf, 1, (size_t)size, f) != (size_t)size)
    {
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);
    *out = buf;
    *out_len = (size_t)size;
    return 0;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

void test_hex_to_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    size_t i;
    for (i = 0; i < out_len; i++)
    {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        out[i] = (uint8_t)((hi << 4) | lo);
    }
}
