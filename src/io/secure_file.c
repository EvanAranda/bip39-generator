#include "io/secure_file.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

int secure_write_file(const char *path, const void *data, size_t len)
{
    int fd;
    int saved_errno;
    const uint8_t *p = (const uint8_t *)data;
    size_t offset = 0;
    struct stat st;

    if (path == NULL || path[0] == '\0' || (len > 0 && data == NULL))
    {
        return -EINVAL;
    }

    fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, (mode_t)0600);
    if (fd < 0)
    {
        return -errno;
    }

    if (fstat(fd, &st) != 0)
    {
        saved_errno = errno;
        close(fd);
        unlink(path);
        return -saved_errno;
    }
    if (!S_ISREG(st.st_mode))
    {
        close(fd);
        unlink(path);
        return -EINVAL;
    }

    if (fchmod(fd, (mode_t)0600) != 0)
    {
        saved_errno = errno;
        close(fd);
        unlink(path);
        return -saved_errno;
    }

    while (offset < len)
    {
        ssize_t n = write(fd, p + offset, len - offset);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            saved_errno = errno;
            close(fd);
            unlink(path);
            return -saved_errno;
        }
        if (n == 0)
        {
            close(fd);
            unlink(path);
            return -EIO;
        }
        offset += (size_t)n;
    }

    if (fsync(fd) != 0)
    {
        saved_errno = errno;
        close(fd);
        unlink(path);
        return -saved_errno;
    }

    if (close(fd) != 0)
    {
        saved_errno = errno;
        unlink(path);
        return -saved_errno;
    }

    return 0;
}

int secure_read_file(const char *path, uint8_t **out, size_t *out_len, size_t max_len)
{
    int fd;
    int saved_errno;
    struct stat st;
    uint8_t *buf;
    size_t size;
    size_t offset = 0;

    if (path == NULL || path[0] == '\0' || out == NULL || out_len == NULL)
    {
        return -EINVAL;
    }

    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
    {
        return -errno;
    }

    if (fstat(fd, &st) != 0)
    {
        saved_errno = errno;
        close(fd);
        return -saved_errno;
    }
    if (!S_ISREG(st.st_mode))
    {
        close(fd);
        return -EINVAL;
    }
    if (st.st_size < 0 || (uintmax_t)st.st_size > (uintmax_t)max_len)
    {
        close(fd);
        return -EFBIG;
    }

    size = (size_t)st.st_size;
    buf = (uint8_t *)malloc(size == 0 ? 1 : size);
    if (buf == NULL)
    {
        close(fd);
        return -ENOMEM;
    }

    while (offset < size)
    {
        ssize_t n = read(fd, buf + offset, size - offset);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            saved_errno = errno;
            free(buf);
            close(fd);
            return -saved_errno;
        }
        if (n == 0)
        {
            free(buf);
            close(fd);
            return -EIO;
        }
        offset += (size_t)n;
    }

    if (close(fd) != 0)
    {
        saved_errno = errno;
        free(buf);
        return -saved_errno;
    }

    *out = buf;
    *out_len = size;
    return 0;
}
