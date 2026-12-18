#ifndef UI_H
#define UI_H

#include <stddef.h>
#include <stdio.h>

void ui_banner(FILE *err);
void ui_help(FILE *err);

int ui_choice(FILE *in, FILE *err, const char *prompt, int min, int max, int *out);
int ui_confirm(FILE *in, FILE *err, const char *prompt, int default_yes);
int ui_read_path(FILE *in, FILE *err, const char *prompt, char *buf, size_t cap);
int ui_write_line(FILE *out, const char *text);

#endif
