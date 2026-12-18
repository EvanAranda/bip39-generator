#include "io/input.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

input_status input_read_line(FILE *in, char *buf, size_t cap)
{
    size_t len;

    if (in == NULL || buf == NULL || cap == 0)
    {
        return INPUT_ERROR;
    }
    if (fgets(buf, (int)cap, in) == NULL)
    {
        if (feof(in))
        {
            return INPUT_EOF;
        }
        return INPUT_ERROR;
    }

    len = strlen(buf);
    if (len > 0 && buf[len - 1] == '\n')
    {
        buf[len - 1] = '\0';
        if (len > 1 && buf[len - 2] == '\r')
        {
            buf[len - 2] = '\0';
        }
        return INPUT_OK;
    }

    {
        int c = fgetc(in);

        if (c == EOF)
        {
            if (ferror(in))
            {
                return INPUT_ERROR;
            }
            if (len > 0 && buf[len - 1] == '\r')
            {
                buf[len - 1] = '\0';
            }
            /* A complete final line without a trailing newline. */
            return INPUT_OK;
        }
        if (c == '\n')
        {
            if (len > 0 && buf[len - 1] == '\r')
            {
                buf[len - 1] = '\0';
            }
            return INPUT_OK;
        }

        /* The line did not fit. Drain the rest so the next prompt is clean. */
        while (c != EOF && c != '\n')
        {
            c = fgetc(in);
        }
        if (ferror(in))
        {
            return INPUT_ERROR;
        }
    }
    return INPUT_TOO_LONG;
}

void input_trim(char *s)
{
    char *start;
    size_t len;

    if (s == NULL)
    {
        return;
    }
    start = s;
    while (*start != '\0' && isspace((unsigned char)*start))
    {
        start++;
    }
    if (start != s)
    {
        memmove(s, start, strlen(start) + 1);
    }

    len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1]))
    {
        s[--len] = '\0';
    }
}

int input_parse_int(const char *s, int *out)
{
    char *end = NULL;
    long value;

    if (s == NULL || out == NULL)
    {
        return -1;
    }
    errno = 0;
    value = strtol(s, &end, 10);
    if (errno != 0 || end == s)
    {
        return -1;
    }
    while (*end != '\0' && isspace((unsigned char)*end))
    {
        end++;
    }
    if (*end != '\0')
    {
        return -1;
    }
    if (value < INT_MIN || value > INT_MAX)
    {
        return -1;
    }
    *out = (int)value;
    return 0;
}

int input_parse_dice(const char *s, uint8_t dice[5])
{
    const char *p = s;
    int count = 0;

    if (s == NULL || dice == NULL)
    {
        return -1;
    }

    while (*p != '\0')
    {
        int value = 0;

        while (*p != '\0' && (isspace((unsigned char)*p) || *p == ','))
        {
            p++;
        }
        if (*p == '\0')
        {
            break;
        }
        if (!isdigit((unsigned char)*p))
        {
            return -1;
        }
        while (isdigit((unsigned char)*p))
        {
            value = value * 10 + (*p - '0');
            if (value > 6)
            {
                return -1;
            }
            p++;
        }
        if (value < 1 || value > 6)
        {
            return -1;
        }
        if (count >= 5)
        {
            return -1;
        }
        dice[count++] = (uint8_t)value;

        if (*p != '\0' && !isspace((unsigned char)*p) && *p != ',')
        {
            return -1;
        }
    }

    return count == 5 ? 0 : -1;
}
