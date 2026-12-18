#ifndef IO_INPUT_H
#define IO_INPUT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef enum
{
    INPUT_OK = 0,
    INPUT_EOF,
    INPUT_TOO_LONG,
    INPUT_ERROR
} input_status;

input_status input_read_line(FILE *in, char *buf, size_t cap);
void input_trim(char *s);
int input_parse_int(const char *s, int *out);
int input_parse_dice(const char *s, uint8_t dice[5]);

#endif
