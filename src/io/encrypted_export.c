#include "io/encrypted_export.h"

#include "io/secure_file.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define EXPORT_MAX_OUTPUT ((size_t)(64u * 1024u))
#define EXPORT_DEFAULT_PATH "/usr/local/bin:/usr/bin:/bin"

static int executable_file(const char *path)
{
    struct stat st;

    if (stat(path, &st) != 0)
    {
        return 0;
    }
    if (!S_ISREG(st.st_mode))
    {
        return 0;
    }
    return access(path, X_OK) == 0;
}

static int find_in_path(const char *name, char path_out[EXPORT_PATH_MAX])
{
    const char *path = getenv("PATH");
    const char *p;
    size_t name_len = strlen(name);

    if (path == NULL)
    {
        path = EXPORT_DEFAULT_PATH;
    }

    p = path;
    while (*p != '\0')
    {
        size_t component_len = strcspn(p, ":");

        if (component_len > 0 && p[0] == '/')
        {
            size_t total = component_len + 1u + name_len + 1u;
            if (total <= EXPORT_PATH_MAX)
            {
                memcpy(path_out, p, component_len);
                path_out[component_len] = '/';
                memcpy(path_out + component_len + 1u, name, name_len + 1u);
                if (executable_file(path_out))
                {
                    return 0;
                }
            }
        }

        p += component_len;
        if (*p == ':')
        {
            p++;
        }
    }
    return -1;
}

int export_tool_find(export_tool *tool)
{
    if (tool == NULL)
    {
        return -1;
    }

    memset(tool, 0, sizeof(*tool));
    tool->kind = EXPORT_TOOL_NONE;

    if (find_in_path("age", tool->path) == 0)
    {
        tool->kind = EXPORT_TOOL_AGE;
        return 0;
    }
    if (find_in_path("gpg", tool->path) == 0)
    {
        tool->kind = EXPORT_TOOL_GPG;
        return 0;
    }
    return -1;
}

const char *export_tool_name(const export_tool *tool)
{
    if (tool == NULL)
    {
        return "none";
    }
    if (tool->kind == EXPORT_TOOL_AGE)
    {
        return "age";
    }
    if (tool->kind == EXPORT_TOOL_GPG)
    {
        return "gpg";
    }
    return "none";
}

static int set_cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFD);

    if (flags < 0)
    {
        return -1;
    }
    if (fcntl(fd, F_SETFD, flags | FD_CLOEXEC) != 0)
    {
        return -1;
    }
    return 0;
}

static int make_pipe(int fds[2])
{
    if (pipe(fds) != 0)
    {
        return -1;
    }
    if (set_cloexec(fds[0]) != 0 || set_cloexec(fds[1]) != 0)
    {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    return 0;
}

static int move_fd(int fd, int target)
{
    if (fd == target)
    {
        int flags = fcntl(fd, F_GETFD);

        if (flags < 0)
        {
            return -1;
        }
        return fcntl(fd, F_SETFD, flags & ~FD_CLOEXEC) == 0 ? 0 : -1;
    }
    if (dup2(fd, target) < 0)
    {
        return -1;
    }
    (void)close(fd);
    return 0;
}

/*
 * gpg-agent uses GPG_TTY to find the terminal for pinentry. The child's stdin
 * and stdout are pipes, so without this the agent may have no usable tty even
 * though stderr is still the terminal.
 */
static void set_gpg_tty(void)
{
    const char *current = getenv("GPG_TTY");
    char tty[EXPORT_PATH_MAX];
    const char *value = "/dev/tty";

    if (current != NULL && current[0] != '\0')
    {
        return;
    }
    if ((ttyname_r(STDERR_FILENO, tty, sizeof(tty)) == 0 && tty[0] == '/') ||
        (ttyname_r(STDIN_FILENO, tty, sizeof(tty)) == 0 && tty[0] == '/'))
    {
        value = tty;
    }
    (void)setenv("GPG_TTY", value, 1);
}

static int write_all(int fd, const uint8_t *data, size_t len)
{
    size_t offset = 0;

    while (offset < len)
    {
        ssize_t n = write(fd, data + offset, len - offset);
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

static int read_output(int fd, uint8_t *buf, size_t cap, size_t *out_len)
{
    size_t used = 0;
    int too_big = 0;

    for (;;)
    {
        uint8_t chunk[4096];
        ssize_t n = read(fd, chunk, sizeof(chunk));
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
            break;
        }
        if (!too_big)
        {
            size_t take = (size_t)n;
            if (take > cap - used)
            {
                too_big = 1;
            }
            else
            {
                memcpy(buf + used, chunk, take);
                used += take;
            }
        }
    }

    if (too_big)
    {
        return -1;
    }
    *out_len = used;
    return 0;
}

static void close_fd(int *fd)
{
    if (*fd >= 0)
    {
        (void)close(*fd);
        *fd = -1;
    }
}

int export_encrypt(const export_tool *tool, const char *path, const uint8_t *plaintext,
                   size_t plaintext_len)
{
    static char *const age_argv[] = {(char *)"age", (char *)"-p", (char *)"-a", NULL};
    static char *const gpg_argv[] = {(char *)"gpg",
                                     (char *)"--symmetric",
                                     (char *)"--cipher-algo",
                                     (char *)"AES256",
                                     (char *)"--s2k-digest-algo",
                                     (char *)"SHA512",
                                     (char *)"--s2k-mode",
                                     (char *)"3",
                                     (char *)"--s2k-count",
                                     (char *)"65011712",
                                     (char *)"--armor",
                                     (char *)"--no-symkey-cache",
                                     (char *)"--output",
                                     (char *)"-",
                                     NULL};
    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    uint8_t *output = NULL;
    size_t output_len = 0;
    pid_t pid = -1;
    int status = 0;
    int write_failed = 0;
    int read_failed = 0;
    int wait_failed = 0;
    int rc;

    if (tool == NULL || path == NULL || path[0] == '\0' || (plaintext_len > 0 && plaintext == NULL))
    {
        return -EINVAL;
    }
    if (tool->kind != EXPORT_TOOL_AGE && tool->kind != EXPORT_TOOL_GPG)
    {
        return -EINVAL;
    }
    if (tool->path[0] != '/')
    {
        return -EINVAL;
    }
    if (plaintext_len == 0)
    {
        return -EINVAL;
    }

    output = (uint8_t *)malloc(EXPORT_MAX_OUTPUT);
    if (output == NULL)
    {
        return -ENOMEM;
    }
    if (make_pipe(in_pipe) != 0 || make_pipe(out_pipe) != 0)
    {
        rc = -EIO;
        goto out;
    }

    pid = fork();
    if (pid < 0)
    {
        rc = -EIO;
        goto out;
    }
    if (pid == 0)
    {
        char *const *argv = (tool->kind == EXPORT_TOOL_AGE) ? age_argv : gpg_argv;

        free(output);
        output = NULL;
        (void)close(in_pipe[1]);
        (void)close(out_pipe[0]);
        if (move_fd(in_pipe[0], STDIN_FILENO) != 0 || move_fd(out_pipe[1], STDOUT_FILENO) != 0)
        {
            _exit(127);
        }
        if (tool->kind == EXPORT_TOOL_GPG)
        {
            set_gpg_tty();
        }
        execv(tool->path, argv);
        _exit(127);
    }

    close_fd(&in_pipe[0]);
    close_fd(&out_pipe[1]);

    if (write_all(in_pipe[1], plaintext, plaintext_len) != 0)
    {
        write_failed = 1;
    }
    close_fd(&in_pipe[1]);

    if (read_output(out_pipe[0], output, EXPORT_MAX_OUTPUT, &output_len) != 0)
    {
        read_failed = 1;
    }
    close_fd(&out_pipe[0]);

    for (;;)
    {
        pid_t waited = waitpid(pid, &status, 0);
        if (waited == pid)
        {
            break;
        }
        if (waited < 0 && errno == EINTR)
        {
            continue;
        }
        wait_failed = 1;
        break;
    }
    pid = -1;

    if (write_failed || read_failed || wait_failed || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0 || output_len == 0)
    {
        rc = -EIO;
        goto out;
    }

    rc = secure_write_file(path, output, output_len);

out:
    close_fd(&in_pipe[0]);
    close_fd(&in_pipe[1]);
    close_fd(&out_pipe[0]);
    close_fd(&out_pipe[1]);
    if (pid > 0)
    {
        (void)waitpid(pid, NULL, 0);
    }
    if (output != NULL)
    {
        free(output);
    }
    return rc;
}
