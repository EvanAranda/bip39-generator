#include "io/password.h"

#include "crypto/memzero.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

static int write_all(int fd, const char *buf, size_t len)
{
    size_t offset = 0;
    while (offset < len)
    {
        ssize_t n = write(fd, buf + offset, len - offset);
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
    return 0;
}

static int read_hidden_line(int read_fd, int write_fd, const char *prompt, char *buf, size_t cap)
{
    struct termios old_term;
    struct termios new_term;
    size_t used = 0;
    int too_long = 0;
    int rc = -1;

    if (cap < 2)
    {
        return -1;
    }
    if (tcgetattr(read_fd, &old_term) != 0)
    {
        return -1;
    }
    new_term = old_term;
    new_term.c_lflag &= (tcflag_t) ~(ECHO | ECHONL);
    new_term.c_iflag &= (tcflag_t) ~(IXON | IXOFF);
    if (tcsetattr(read_fd, TCSAFLUSH, &new_term) != 0)
    {
        return -1;
    }

    if (write_all(write_fd, prompt, strlen(prompt)) != 0)
    {
        goto restore;
    }

    while (used < cap - 1)
    {
        char c;
        ssize_t n = read(read_fd, &c, 1);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                goto restore;
            }
            goto restore;
        }
        if (n == 0)
        {
            goto restore;
        }
        if (c == '\n' || c == '\r')
        {
            break;
        }
        buf[used++] = c;
    }
    buf[used] = '\0';

    if (used == cap - 1)
    {
        char extra;
        ssize_t n = read(read_fd, &extra, 1);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                goto restore;
            }
            goto restore;
        }
        if (n == 0)
        {
            goto restore;
        }
        if (extra != '\n' && extra != '\r')
        {
            too_long = 1;
            while ((n = read(read_fd, &extra, 1)) > 0)
            {
                if (extra == '\n' || extra == '\r')
                {
                    break;
                }
            }
            if (n < 0 && errno != EINTR)
            {
                goto restore;
            }
        }
    }

    if (!too_long)
    {
        rc = 0;
    }
    else
    {
        (void)write_all(write_fd, "Password is too long.\n", 22);
    }

restore:
    (void)tcsetattr(read_fd, TCSAFLUSH, &old_term);
    (void)write_all(write_fd, "\n", 1);
    if (rc != 0)
    {
        secure_zero(buf, cap);
    }
    return rc;
}

static int constant_time_equal(const char *a, const char *b)
{
    size_t a_len = strlen(a);
    size_t b_len = strlen(b);
    size_t i;
    unsigned int diff = (unsigned int)(a_len ^ b_len);

    for (i = 0; i < a_len && i < b_len; i++)
    {
        diff |= (unsigned int)((unsigned char)a[i] ^ (unsigned char)b[i]);
    }
    return diff == 0;
}

int password_read_tty(const char *prompt, char *buf, size_t cap, int confirm, void *ctx)
{
    char second[256];
    int read_fd;
    int write_fd;
    int close_fd = 0;
    int attempts = confirm ? 3 : 1;
    int attempt;
    int rc = -1;

    (void)ctx;

    if (prompt == NULL || buf == NULL || cap < 2 || cap > sizeof(second))
    {
        return -1;
    }

    secure_lock(second, sizeof(second));
    read_fd = open("/dev/tty", O_RDWR | O_CLOEXEC);
    if (read_fd >= 0)
    {
        write_fd = read_fd;
        close_fd = 1;
    }
    else if (isatty(STDIN_FILENO))
    {
        read_fd = STDIN_FILENO;
        write_fd = STDERR_FILENO;
    }
    else
    {
        secure_zero(second, sizeof(second));
        secure_unlock(second, sizeof(second));
        return -1;
    }

    for (attempt = 0; attempt < attempts; attempt++)
    {
        secure_zero(buf, cap);
        if (read_hidden_line(read_fd, write_fd, prompt, buf, cap) != 0)
        {
            goto out;
        }
        if (!confirm)
        {
            rc = 0;
            break;
        }
        secure_zero(second, sizeof(second));
        if (read_hidden_line(read_fd, write_fd, "Confirm password: ", second, sizeof(second)) != 0)
        {
            goto out;
        }
        if (constant_time_equal(buf, second))
        {
            rc = 0;
            break;
        }
        (void)write_all(write_fd, "Passwords do not match. Try again.\n",
                        strlen("Passwords do not match. Try again.\n"));
        secure_zero(buf, cap);
    }

    if (rc != 0 && confirm)
    {
        (void)write_all(write_fd, "Too many password attempts.\n",
                        strlen("Too many password attempts.\n"));
    }

out:
    secure_zero(second, sizeof(second));
    secure_unlock(second, sizeof(second));
    if (rc != 0)
    {
        secure_zero(buf, cap);
    }
    if (close_fd)
    {
        close(read_fd);
    }
    return rc;
}
