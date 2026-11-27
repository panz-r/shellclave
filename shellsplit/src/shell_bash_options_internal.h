/* Option names of the reference Bash 5.3, as its invocation accepts them. */
#ifndef SHELL_BASH_OPTIONS_INTERNAL_H
#define SHELL_BASH_OPTIONS_INTERNAL_H

#include "shell_contract.h"

#include <stdbool.h>
#include <stddef.h>

/* Whether name[0..length) is an option name of `set -o` (`bash -o` and
 * `bash +o` take the same names). name may hold any bytes. */
bool shell_bash_set_option_name(const char *name, size_t length)
    SHELL_NONNULL(1);

/* Whether name[0..length) is a `shopt` option name (`bash -O` and `bash +O`
 * take the same names). name may hold any bytes. */
bool shell_bash_shopt_name(const char *name, size_t length) SHELL_NONNULL(1);

#endif /* SHELL_BASH_OPTIONS_INTERNAL_H */
