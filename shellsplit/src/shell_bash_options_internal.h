/* Option names of the reference Bash 5.3, as its invocation accepts them. */
#ifndef SHELL_BASH_OPTIONS_INTERNAL_H
#define SHELL_BASH_OPTIONS_INTERNAL_H

#include "shell_contract.h"

#include <stdbool.h>
#include <stddef.h>

typedef enum {
  SHELL_BASH_OPTION_UNSPECIFIED,
  SHELL_BASH_OPTION_CLEAN_DEPENDENCY
} shell_bash_option_domain_t;

typedef enum {
  SHELL_BASH_OPTION_INVALID,
  SHELL_BASH_OPTION_UNKNOWN,
  SHELL_BASH_OPTION_OFF,
  SHELL_BASH_OPTION_ON
} shell_bash_option_state_t;

/* A valid option has unknown state unless the supplied domain establishes it.
 * The two Bash option namespaces are distinct. Names may hold any bytes. */
shell_bash_option_state_t
shell_bash_option_state(const char *name, size_t length, bool set_options,
                        shell_bash_option_domain_t domain) SHELL_NONNULL(1);

/* Whether name[0..length) is an option name of `set -o` (`bash -o` and
 * `bash +o` take the same names). name may hold any bytes. */
bool shell_bash_set_option_name(const char *name, size_t length)
    SHELL_NONNULL(1);

/* Whether name[0..length) is a `shopt` option name (`bash -O` and `bash +O`
 * take the same names). name may hold any bytes. */
bool shell_bash_shopt_name(const char *name, size_t length) SHELL_NONNULL(1);

/* Known no-change writes under the fixed dependency-executor contract.
 * sign is '-' to enable or '+' to disable; unknown states never qualify. */
bool shell_bash_set_short_preserves_clean(unsigned char sign,
                                          unsigned char option);
bool shell_bash_set_named_preserves_clean(unsigned char sign, const char *name,
                                          size_t length) SHELL_NONNULL(2);

enum {
  SHELL_SHOPT_PRINT = 1u << 0,
  SHELL_SHOPT_SET = 1u << 1,
  SHELL_SHOPT_UNSET = 1u << 2,
  SHELL_SHOPT_SET_NAMESPACE = 1u << 3,
  SHELL_SHOPT_QUIET = 1u << 4,
  SHELL_SHOPT_MUTATE = SHELL_SHOPT_SET | SHELL_SHOPT_UNSET,
  SHELL_SHOPT_NAME_CAP = 32u,
};

typedef struct {
  char name[SHELL_SHOPT_NAME_CAP];
  size_t length;
  unsigned flags;
  bool bad;
} shell_shopt_word_t;

typedef enum {
  SHELL_SHOPT_OPERAND,
  SHELL_SHOPT_END_OPTIONS,
  SHELL_SHOPT_FLAGS,
  SHELL_SHOPT_USAGE,
} shell_shopt_word_kind_t;

/* Both source admission and graph status receive the same complete,
 * literal argument. The bounded prefix is only for named option lookup;
 * the flag decoder itself has no length cap. */
static inline SHELL_NONNULL(2) bool shell_shopt_word_byte(unsigned char byte,
                                                          void *context) {
  shell_shopt_word_t *word = (shell_shopt_word_t *)context;
  size_t i = word->length++;
  if (i < sizeof(word->name))
    word->name[i] = (char)byte;
  if (i && word->name[0] == '-') {
    switch (byte) {
    case 'p':
      word->flags |= SHELL_SHOPT_PRINT;
      break;
    case 's':
      word->flags |= SHELL_SHOPT_SET;
      break;
    case 'u':
      word->flags |= SHELL_SHOPT_UNSET;
      break;
    case 'o':
      word->flags |= SHELL_SHOPT_SET_NAMESPACE;
      break;
    case 'q':
      word->flags |= SHELL_SHOPT_QUIET;
      break;
    default:
      word->bad = true;
    }
  }
  return true;
}

static inline SHELL_NONNULL(1) shell_shopt_word_kind_t
    shell_shopt_word_kind(const shell_shopt_word_t *word, bool options) {
  if (!options || word->length < 2u || word->name[0] != '-')
    return SHELL_SHOPT_OPERAND;
  if (word->length == 2u && word->name[1] == '-')
    return SHELL_SHOPT_END_OPTIONS;
  return word->bad ? SHELL_SHOPT_USAGE : SHELL_SHOPT_FLAGS;
}

static inline SHELL_NONNULL(1) shell_bash_option_state_t
    shell_shopt_operand_state(const shell_shopt_word_t *word, unsigned flags,
                              shell_bash_option_domain_t domain) {
  return word->length > sizeof(word->name)
             ? SHELL_BASH_OPTION_INVALID
             : shell_bash_option_state(word->name, word->length,
                                       flags & SHELL_SHOPT_SET_NAMESPACE,
                                       domain);
}

/* Known no-change setting, not a read-only query or a conflicting mode. */
static inline bool
shell_shopt_setting_preserves_clean(shell_bash_option_state_t state,
                                    unsigned flags) {
  unsigned mutation = flags & SHELL_SHOPT_MUTATE;
  return (mutation == SHELL_SHOPT_UNSET && state == SHELL_BASH_OPTION_OFF) ||
         (mutation == SHELL_SHOPT_SET && state == SHELL_BASH_OPTION_ON);
}

#endif /* SHELL_BASH_OPTIONS_INTERNAL_H */
