/* Option names of the reference Bash 5.3, as its invocation accepts them. */
#ifndef SHELL_BASH_OPTIONS_INTERNAL_H
#define SHELL_BASH_OPTIONS_INTERNAL_H

#include "shell_contract.h"

#include <stdbool.h>
#include <stddef.h>

typedef enum {
  SHELL_BASH_OPTION_INVALID,
  SHELL_BASH_OPTION_UNKNOWN,
  SHELL_BASH_OPTION_OFF,
  SHELL_BASH_OPTION_ON
} shell_bash_option_state_t;

/* Whether name[0..length) is an option name of `set -o` (`bash -o` and
 * `bash +o` take the same names). name may hold any bytes. */
bool shell_bash_set_option_name(const char *name, size_t length)
    SHELL_NONNULL(1);

/* Whether name[0..length) is a `shopt` option name (`bash -O` and `bash +O`
 * take the same names). name may hold any bytes. */
bool shell_bash_shopt_name(const char *name, size_t length) SHELL_NONNULL(1);

/* Only options guaranteed off by the dependency executor contract. This
 * says nothing about other recognized names or the analyzer's shell. Use
 * only where source admission excludes option mutations. */
bool shell_bash_executor_option_off(const char *name, size_t length,
                                    bool set_namespace) SHELL_NONNULL(1);

#endif /* SHELL_BASH_OPTIONS_INTERNAL_H */
