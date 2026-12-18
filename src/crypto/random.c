#include "crypto/random.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/random.h>
#endif

static int urandom_fallback(uint8_t *buf, size_t len)
{
    int fd;
    size_t offset = 0;

    fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        return -1;
    }

    while (offset < len)
    {
        ssize_t n = read(fd, buf + offset, len - offset);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0)
        {
            close(fd);
            return -1;
        }
        offset += (size_t)n;
    }

    close(fd);
    return 0;
}

int random_bytes(void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;

    if (len == 0)
    {
        return 0;
    }
    if (p == NULL)
    {
        return -1;
    }

#if defined(__linux__)
    {
        size_t offset = 0;
        while (offset < len)
        {
            ssize_t n = getrandom(p + offset, len - offset, 0);
            if (n < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                if (errno == ENOSYS)
                {
                    return urandom_fallback(p, len);
                }
                return -1;
            }
            if (n == 0)
            {
                return -1;
            }
            offset += (size_t)n;
        }
        return 0;
    }
#else
    return urandom_fallback(p, len);
#endif
}
